#define _GNU_SOURCE	/* nftw */
#include "config.h"

#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <ftw.h>
#include <time.h>
#include <errno.h>
#include <margo.h>
#ifdef USE_ABT_IO
#include <abt-io.h>
#endif

#include "path.h"
#include "ring_types.h"
#include "ring_list.h"
#include "kv_types.h"
#include "kv.h"
#include "kv_err.h"
#include "fs_err.h"
#include "fs_types.h"
#include "fs.h"
#include "file.h"
#include "backend.h"
#include "timespec.h"
#include "lock.h"
#include "log.h"

#ifndef USE_XATTR
struct metadata {
	size_t chunk_size;
	uint16_t msize;
	uint16_t flags;
};

static int msize = sizeof(struct metadata);
#else
static int msize = 0;
#endif

#ifdef USE_ABT_IO
static abt_io_instance_id abtio;
static __thread int __r;

#define open(path, flags, mode) \
	((__r = abt_io_open(abtio, path, flags, mode)) < 0 ? \
	 (errno = -__r), -1 : __r)
#define close(fd) abt_io_close(abtio, fd)
#define write(fd, buf, count) \
	((__r = abt_io_write(abtio, fd, buf, count)) < 0 ? \
	 (errno = -__r), -1 : __r)
#define read(fd, buf, count) \
	((__r = abt_io_read(abtio, fd, buf, count)) < 0 ? \
	 (errno = -__r), -1 : __r)
#define pwrite(fd, buf, count, off) \
	((__r = abt_io_pwrite(abtio, fd, buf, count, off)) < 0 ? \
	 (errno = -__r), -1 : __r)
#define pread(fd, buf, count, off) \
	((__r = abt_io_pread(abtio, fd, buf, count, off)) < 0 ? \
	 (errno = -__r), -1 : __r)
#ifdef HAVE_ABT_IO_TRUNCATE
#define truncate(path, len) \
	((__r = abt_io_truncate(abtio, path, len)) < 0 ? \
	 (errno = -__r), -1 : __r)
#endif
#define unlink(path) \
	((__r = abt_io_unlink(abtio, path)) < 0 ? (errno = -__r), -1 : __r)
#endif

static void
count_cache(size_t limit);

void
fs_inode_init(char *dir, size_t db_size, int niothreads)
{
	int r;

	r = chdir(dir);
	if (r == -1 && errno == ENOENT) {
		r = fs_mkdir_p(dir, 0755, NULL);
		if (r == 0)
			r = chdir(dir);
	}
	if (r == -1)
		log_fatal("%s: %s", dir, strerror(errno));

#ifdef USE_ABT_IO
	abtio = abt_io_init(niothreads);
	if (abtio == ABT_IO_INSTANCE_NULL)
		log_fatal("abt_io_init failed, abort");
#endif
	log_info("fs_inode_init: path %s", dir);
	count_cache(db_size);
}

/*
 * A key is "name" or "name\0index", and its path is "name" or "name:index".
 * CHUNK_SEP in the name is doubled in the path.  Otherwise, chunk 1 of
 * "log" and a file "log:1" are the same path
 */
#define CHUNK_SEP	':'

/* free needed */
static char *
key_to_path(char *key, size_t key_size)
{
	char *path, *p;
	size_t klen, i, num_sep = 0;

	while (*key == '/')
		++key, --key_size;
	if (*key == '\0')
		return (strdup("."));

	klen = strlen(key);
	for (i = 0; i < klen; ++i)
		if (key[i] == CHUNK_SEP)
			++num_sep;
	p = path = malloc(key_size + num_sep);
	if (path == NULL)
		return (NULL);
	for (i = 0; i < klen; ++i) {
		if (key[i] == CHUNK_SEP)
			*p++ = CHUNK_SEP;
		*p++ = key[i];
	}
	if (klen + 1 < key_size) {
		*p++ = CHUNK_SEP;
		/* index including '\0' */
		memcpy(p, key + klen + 1, key_size - klen - 1);
	} else
		*p = '\0';
	return (path);
}

/*
 * converts a path made by key_to_path() to the key in place, and returns
 * the key size.  It returns 0 if key_to_path() does not make the path,
 * e.g., "log:x" created by the previous version
 */
static size_t
path_to_key(char *path)
{
	char *s = path, *d = path;
	size_t len;

	while (*s != '\0') {
		if (*s == CHUNK_SEP && *++s != CHUNK_SEP) {
			/* index */
			len = strlen(s);
			if (len == 0 || strspn(s, "0123456789") != len)
				return (0);
			*d++ = '\0';
			memmove(d, s, len + 1);
			return (d - path + len + 1);
		}
		*d++ = *s++;
	}
	*d = '\0';
	return (d - path + 1);
}

/*
 * chfsd opens a file in the scratch directory for each access, so the owner
 * always has the read and write permissions of the file.  The permissions not
 * in the mode of the file in CHFS are kept in the flags of the metadata.
 * These flags are not sent to clients, see MODE_FLAGS
 */
#define FS_NO_READ	0x100
#define FS_NO_WRITE	0x200

static int16_t
mode_to_flags(mode_t mode)
{
	return (((mode & S_IRUSR) ? 0 : FS_NO_READ) |
		((mode & S_IWUSR) ? 0 : FS_NO_WRITE));
}

/* returns the mode in CHFS from that in the scratch directory */
static mode_t
chfs_mode(mode_t mode, int16_t flags)
{
	if (flags & FS_NO_READ)
		mode &= ~S_IRUSR;
	if (flags & FS_NO_WRITE)
		mode &= ~S_IWUSR;
	return (mode);
}

#define FS_XATTR_CHUNK_SIZE "user.chunk_size"
#define FS_XATTR_CACHE_FLAGS "user.cache_flags"

static int
set_metadata(const char *path, size_t size, int16_t flags)
{
	static const char diag[] = "set_metadata";
	int r;

#ifdef USE_XATTR
	r = setxattr(path, FS_XATTR_CHUNK_SIZE, &size, sizeof(size), 0);
	if (r == 0)
		r = setxattr(path, FS_XATTR_CACHE_FLAGS, &flags, sizeof(flags),
			0);
	if (r == -1) {
		r = -errno;
		/* it may be removed during the flush */
		if (errno == ENOENT)
			log_info("%s (%s): %s", diag, path, strerror(errno));
		else
			log_error("%s (%s): %s", diag, path, strerror(errno));
	}
#else
	struct metadata mdata;
	int fd;

	fd = open(path, O_WRONLY, 0);
	if (fd == -1) {
		r = -errno;
		/* it may be removed during the flush */
		if (errno == ENOENT)
			log_info("%s (%s): %s", diag, path, strerror(errno));
		else
			log_error("%s (%s): %s", diag, path, strerror(errno));
		return (r);
	}
	mdata.chunk_size = size;
	mdata.msize = msize;
	mdata.flags = flags;
	r = write(fd, &mdata, msize);
	if (r == -1) {
		r = -errno;
		log_error("%s (%s): %s", diag, path, strerror(errno));
	} else if (r != msize) {
		log_error("%s (%s): %d of %d bytes written", diag, path,
			r, msize);
		r = -ENOSPC;
	}
	close(fd);
#endif
	return (r);
}

static int
get_metadata(const char *path, size_t *size, int16_t *flags)
{
	static const char diag[] = "get_metadata";
	int r;

#ifdef USE_XATTR
	r = getxattr(path, FS_XATTR_CHUNK_SIZE, size, sizeof(*size));
	if (r > 0)
		r = getxattr(path, FS_XATTR_CACHE_FLAGS, flags, sizeof(*flags));
	if (r == -1) {
		r = -errno;
		log_info("%s (%s): %s", diag, path, strerror(errno));
	}
#else
	struct metadata mdata;
	struct stat sb;
	int fd;

	r = lstat(path, &sb);
	if (r == -1) {
		r = -errno;
		log_info("%s (%s): %s", diag, path, strerror(errno));
		return (r);
	} else if (!S_ISREG(sb.st_mode)) {
		log_info("%s (%s): not a regular file", diag, path);
		return (-EINVAL);
	}
	fd = open(path, O_RDONLY, 0);
	if (fd == -1) {
		r = -errno;
		log_info("%s (%s): %s", diag, path, strerror(errno));
		return (r);
	}
	r = read(fd, &mdata, msize);
	if (r == -1) {
		r = -errno;
		log_error("%s (%s): %s", diag, path, strerror(errno));
	} else if (r != msize) {
		log_error("%s (%s): %d of %d bytes read", diag, path, r, msize);
		r = -EIO;
	} else if (mdata.msize != msize) {
		log_error("%s (%s): metadata size mismatch", diag, path);
		r = -EIO;
	} else {
		*size = mdata.chunk_size;
		*flags = mdata.flags;
	}
	close(fd);
#endif
	return (r);
}

/* returns 1 if the write of size bytes at offset covers all the data */
static int
is_covered(int fd, size_t size, off_t offset)
{
	struct stat sb;

	return (offset == 0 && fstat(fd, &sb) == 0 &&
		size + msize >= sb.st_size);
}

/*
 * marks a chunk dirty after size bytes are written at offset.  It fails if
 * the chunk is evicted and is not read back, since the rest is not the data
 */
static int
fs_inode_dirty(int fd, const char *p, size_t size, off_t offset)
{
	static const char diag[] = "fs_inode_dirty";
	int r;

#ifdef USE_XATTR
	int16_t flags;

	r = fgetxattr(fd, FS_XATTR_CACHE_FLAGS, &flags, sizeof(flags));
	if (r > 0 && (flags & CHFS_FS_EVICTED) &&
		!is_covered(fd, size, offset))
		return (-EIO);
	if (r > 0 && !(flags & CHFS_FS_DIRTY)) {
		flags = (flags | CHFS_FS_DIRTY) & ~CHFS_FS_EVICTED;
		r = fsetxattr(fd, FS_XATTR_CACHE_FLAGS, &flags, sizeof(flags),
			0);
	}
	if (r == -1) {
		r = -errno;
		log_error("%s (xattr): %s: %s", diag, p, strerror(errno));
	}
#else
	struct metadata mdata;

	r = pread(fd, &mdata, msize, 0);
	if (r == -1) {
		r = -errno;
		log_error("%s (read): %s: %s", diag, p, strerror(errno));
	} else if (r != msize) {
		log_error("%s (read): %s: %d of %d bytes read", diag, p, r,
			msize);
		r = -EIO;
	} else if (mdata.msize != msize) {
		log_error("%s: %s: metadata size mismatch", diag, p);
		r = -EIO;
	} else if ((mdata.flags & CHFS_FS_EVICTED) &&
		!is_covered(fd, size, offset)) {
		r = -EIO;
	} else if ((mdata.flags & CHFS_FS_DIRTY) == 0) {
		mdata.flags = (mdata.flags | CHFS_FS_DIRTY) & ~CHFS_FS_EVICTED;
		r = pwrite(fd, &mdata, msize, 0);
		if (r == -1) {
			r = -errno;
			log_error("%s (write): %s: %s", diag, p,
				strerror(errno));
		} else if (r != msize) {
			log_error("%s (write): %s: %d of %d bytes written",
				diag, p, r, msize);
			r = -ENOSPC;
		}
	}
#endif
	return (r);
}

/*
 * the limit of the data in the scratch directory, and the current usage.
 * The usage is not counted when the limit is 0.  It may be negative when a
 * file is removed before it is counted at start
 */
static size_t cache_limit;
static ssize_t cache_usage;

/* returns 1 if the usage exceeds the limit by adding size */
int
fs_inode_is_over_limit(size_t size)
{
	ssize_t usage;

	if (cache_limit == 0)
		return (0);
	usage = __atomic_load_n(&cache_usage, __ATOMIC_RELAXED);
	return ((usage > 0 ? usage : 0) + size > cache_limit);
}

/* returns the size of the data in the scratch directory */
static size_t
data_size(const char *p)
{
	struct stat sb;
	size_t chunk_size;
	int16_t flags;

	if (lstat(p, &sb) == -1 || !S_ISREG(sb.st_mode) ||
		sb.st_size <= msize)
		return (0);
	if (get_metadata(p, &chunk_size, &flags) < 0 ||
		(flags & CHFS_FS_EVICTED))
		return (0);
	return (sb.st_size - msize);
}

/* a chunk not in the backend directory cannot be evicted */
static int
has_backend(const char *key)
{
	char *dst = path_backend(key);

	free(dst);
	return (dst != NULL);
}

int
fs_inode_is_evicted(char *key, size_t key_size)
{
	char *p = key_to_path(key, key_size);
	size_t chunk_size;
	int16_t flags;
	int r;

	if (p == NULL)
		return (0);
	r = get_metadata(p, &chunk_size, &flags) >= 0 &&
		(flags & CHFS_FS_EVICTED);
	free(p);
	return (r);
}

/*
 * an operation that changes the size of the data is between usage_begin()
 * and usage_end().  The key is locked not to count concurrent operations
 * twice
 */
static size_t
usage_begin(char *key, size_t key_size, const char *p, const char *diag)
{
	if (cache_limit == 0)
		return (0);
	kv_lock(key, key_size, diag, 0, 0);
	return (data_size(p));
}

static void
usage_end(char *key, size_t key_size, const char *p, size_t old)
{
	if (cache_limit == 0)
		return;
	__atomic_add_fetch(&cache_usage, data_size(p) - old, __ATOMIC_RELAXED);
	kv_unlock(key, key_size);
}

static int
set_cache_flag(const char *path)
{
	return (set_metadata(path, 0, CHFS_FS_CACHE));
}

/*
 * creates the parent directory.  It may be only in the backend.  Returns
 * -ENOSPC if there is no space, otherwise the operation can be retried
 */
static int
create_parent(const char *path, int (*func)(const char *))
{
	if (fs_mkdir_parent(path, func) == -1 &&
		(errno == ENOSPC || errno == EDQUOT))
		return (-ENOSPC);
	return (0);
}

static int
fs_open(const char *path, int flags, mode_t mode, size_t *chunk_size,
	int16_t *cache_flags, int *set_metadata_p)
{
	int16_t mode_flags = mode_to_flags(mode);
	int fd, r = 0;

	if ((flags & O_ACCMODE) == O_RDONLY) {
		r = get_metadata(path, chunk_size, cache_flags);
		if (r < 0)
			return (r);
	}
	mode |= S_IRUSR | S_IWUSR;
	fd = open(path, flags, mode);
	if (fd == -1 && errno == ENOENT && (flags & O_ACCMODE) != O_RDONLY) {
		r = create_parent(path, set_cache_flag);
		if (r < 0)
			return (r);
		flags |= O_CREAT;
		fd = open(path, flags, mode);
	}
	if (fd == -1)
		return (-errno);
	if (flags & O_CREAT) {
		r = set_metadata(path, *chunk_size, *cache_flags | mode_flags);
		if (r < 0) {
			close(fd);
			/* do not leave a chunk without the metadata */
			unlink(path);
		} else if (set_metadata_p)
			*set_metadata_p = 1;
	}
	return (r < 0 ? r : fd);
}

static int
fs_inode_create_unlocked(char *key, size_t key_size, uint32_t uid,
	uint32_t gid, uint32_t emode, size_t chunk_size, const void *buf,
	size_t size)
{
	char *p;
	mode_t mode = MODE_MASK(emode);
	int16_t flags = FLAGS_FROM_MODE(emode);
	size_t old;
	int r, fd;
	static const char diag[] = "fs_inode_create";

	p = key_to_path(key, key_size);
	if (p == NULL)
		return (KV_ERR_NO_MEMORY);

	log_debug("%s: %s mode %o chunk_size %ld", diag, p, mode, chunk_size);
	old = usage_begin(key, key_size, p, diag);
	if (S_ISREG(mode)) {
		if (!(flags & CHFS_FS_CACHE))
			flags |= CHFS_FS_DIRTY;
		fd = r = fs_open(p, O_CREAT|O_WRONLY|O_TRUNC, mode, &chunk_size,
			&flags, NULL);
		if (fd >= 0) {
			if (buf && size > 0) {
				if (size > chunk_size)
					size = chunk_size;
				r = pwrite(fd, buf, size, msize);
				if (r == -1)
					r = -errno;
			}
			close(fd);
		}
	} else if (S_ISDIR(mode)) {
		r = fs_mkdir_p(p, mode, NULL);
		if (r == -1)
			r = -errno;
		else
			r = set_metadata(p, 0, flags);
	} else if (S_ISLNK(mode)) {
		r = symlink(buf, p);
		if (r == -1) {
			r = create_parent(p, NULL);
			if (r == 0)
				r = symlink(buf, p);
		}
		if (r == -1)
			r = -errno;
	} else
		r = -ENOTSUP;
	usage_end(key, key_size, p, old);
	if (r < 0)
		log_error("%s: %s (%o): %s", diag, p, mode, strerror(-r));
	else if (!(flags & CHFS_FS_CACHE))
		fs_inode_flush_enq(key, key_size);
	free(p);
	return (fs_err(r, diag));
}

/* a flush running concurrently keeps the chunk dirty */
int
fs_inode_create(char *key, size_t key_size, uint32_t uid, uint32_t gid,
	uint32_t emode, size_t chunk_size, const void *buf, size_t size)
{
	int r;
	static const char diag[] = "fs_inode_create";

	/*
	 * locks also without the backend.  Otherwise, a create without
	 * CHFS_S_EXCL runs between the check and the create of an exclusive
	 * create, which truncates the new file, or sees it without the
	 * metadata
	 */
	kv_lock_write(key, key_size, diag, size, 0);
	r = fs_inode_create_unlocked(key, key_size, uid, gid, emode,
		chunk_size, buf, size);
	kv_unlock(key, key_size);
	return (r);
}

static int
fs_inode_create_stat_unlocked(char *key, size_t key_size, struct fs_stat *st,
	const void *buf, size_t size)
{
	char *p;
	struct timespec times[2];
	mode_t mode = MODE_MASK(st->mode);
	int16_t flags = 0;
	size_t old;
	int r, fd;
	static const char diag[] = "fs_inode_create_stat";

	p = key_to_path(key, key_size);
	if (p == NULL)
		return (KV_ERR_NO_MEMORY);

	log_debug("%s: %s mode %o chunk_size %ld", diag, p, mode,
		st->chunk_size);
	if (S_ISREG(mode)) {
		old = usage_begin(key, key_size, p, diag);
		fd = r = fs_open(p, O_CREAT|O_WRONLY|O_TRUNC, mode,
			&st->chunk_size, &flags, NULL);
		if (fd >= 0) {
			if (buf && size > 0) {
				if (size > st->chunk_size + msize)
					size = st->chunk_size + msize;
				r = pwrite(fd, buf, size, 0);
				if (r == -1)
					r = -errno;
			}
			close(fd);
		}
		usage_end(key, key_size, p, old);
	} else
		r = fs_inode_create(key, key_size, st->uid, st->gid, st->mode,
			st->chunk_size, buf, size);
	if (r == KV_SUCCESS) {
		times[0] = times[1] = st->mtime;
		utimensat(AT_FDCWD, p, times, AT_SYMLINK_NOFOLLOW);
	}
	free(p);
	return (r);
}

/* a flush running concurrently keeps the chunk dirty */
int
fs_inode_create_stat(char *key, size_t key_size, struct fs_stat *st,
	const void *buf, size_t size)
{
	int r;
	static const char diag[] = "fs_inode_create_stat";

	if (path_backend_root())
		kv_lock_write(key, key_size, diag, size, 0);
	r = fs_inode_create_stat_unlocked(key, key_size, st, buf, size);
	if (path_backend_root())
		kv_unlock(key, key_size);
	return (r);
}

int
fs_inode_stat(char *key, size_t key_size, uint32_t flag, struct fs_stat *st)
{
	char *p;
	struct stat sb;
	int r;
	int16_t flags = 0;
	static const char diag[] = "fs_inode_stat";

	p = key_to_path(key, key_size);
	if (p == NULL)
		return (KV_ERR_NO_MEMORY);

	log_debug("%s: %s %d", diag, p, flag);
	r = (flag ? lstat : stat)(p, &sb);
	if (r == -1) {
		r = -errno;
		goto err;
	}
	if (S_ISREG(sb.st_mode)) {
		r = get_metadata(p, &st->chunk_size, &flags);
		if (r < 0)
			goto err;
	} else
		st->chunk_size = 0;

	st->mode = MODE_FLAGS(chfs_mode(sb.st_mode, flags), flags);
	st->uid = sb.st_uid;
	st->gid = sb.st_gid;
	st->size = sb.st_size;
	if (S_ISREG(sb.st_mode))
		st->size -= msize;
	st->mtime = sb.st_mtim;
	st->ctime = sb.st_ctim;
err:
	log_debug("%s: %d", diag, r);
	free(p);
	return (fs_err(r, diag));
}

int
fs_inode_utimensat(char *key, size_t key_size, struct timespec times[2])
{
	char *p;
	int r;
	static const char diag[] = "fs_inode_utimensat";

	p = key_to_path(key, key_size);
	if (p == NULL)
		return (KV_ERR_NO_MEMORY);

	log_debug("%s: %s", diag, p);
	r = utimensat(AT_FDCWD, p, times, AT_SYMLINK_NOFOLLOW);
	free(p);
	return (fs_err(r, diag));
}

int
fs_inode_write(char *key, size_t key_size, const void *buf, size_t *size,
	off_t offset, uint32_t emode, size_t chunk_size)
{
	char *p;
	mode_t mode = MODE_MASK(emode);
	int16_t flags = FLAGS_FROM_MODE(emode);
	size_t ss, old;
	int fd, r = 0, r2, does_create = 0;
	static const char diag[] = "fs_inode_write";

	p = key_to_path(key, key_size);
	if (p == NULL)
		return (KV_ERR_NO_MEMORY);

	log_debug("%s: %s size %ld offset %ld flags %o", diag, p, *size,
		offset, flags);
	ss = *size;
	if (ss + offset > chunk_size) {
		if (offset >= chunk_size) {
			*size = 0;
			goto err;
		}
		ss = chunk_size - offset;
	}
	if (!(flags & CHFS_FS_CACHE))
		flags |= CHFS_FS_DIRTY;
	old = usage_begin(key, key_size, p, diag);
	if (offset + ss > old && fs_inode_is_over_limit(offset + ss - old) &&
		!has_backend(key)) {
		usage_end(key, key_size, p, old);
		log_info("%s: %s: over the cache limit", diag, p);
		free(p);
		return (KV_ERR_NO_SPACE);
	}
	/* lock chunk */
	fd = r = fs_open(p, O_RDWR, mode, &chunk_size, &flags, &does_create);
	if (fd >= 0) {
		r = pwrite(fd, buf, ss, offset + msize);
		if (r == -1)
			r = -errno;
		else if (!does_create && !(flags & CHFS_FS_CACHE) &&
			(r2 = fs_inode_dirty(fd, p, r, offset)) < 0)
			r = r < ss ? -ENOSPC : r2;
		if (!(flags & CHFS_FS_CACHE))
			fs_inode_flush_enq(key, key_size);
		close(fd);
	}
	/* an empty chunk hides the data in the backend */
	if (r == -ENOSPC && does_create && (flags & CHFS_FS_CACHE))
		unlink(p);
	/* an evicted chunk is read back */
	if (r >= 0 && !does_create && (flags & CHFS_FS_CACHE) &&
		get_metadata(p, &chunk_size, &flags) >= 0 &&
		(flags & CHFS_FS_EVICTED)) {
		if (r < ss)
			r = -ENOSPC;
		else if ((r2 = set_metadata(p, chunk_size,
				flags & ~CHFS_FS_EVICTED)) < 0)
			r = r2;
	}
	usage_end(key, key_size, p, old);
	if (r >= 0)
		*size = r;
err:
	if (r < 0)
		log_error("%s: %s: %s", diag, p, strerror(-r));
	else
		log_debug("%s: %s: ret %d", diag, p, r);
	free(p);
	return (fs_err(r, diag));
}

int
fs_inode_read(char *key, size_t key_size, void *buf, size_t *size,
	off_t offset)
{
	char *p;
	struct stat sb;
	size_t ss, chunk_size;
	int16_t flags = 0;
	int fd, r;
	static const char diag[] = "fs_inode_read";

	p = key_to_path(key, key_size);
	if (p == NULL)
		return (KV_ERR_NO_MEMORY);

	log_debug("%s: %s size %ld offset %ld", diag, p, *size, offset);
	if (lstat(p, &sb) == 0 && S_ISLNK(sb.st_mode)) {
		r = readlink(p, buf, *size);
		if (r == -1)
			r = -errno;
		else
			*size = r;
		goto done;
	}
	fd = r = fs_open(p, O_RDONLY, 0644, &chunk_size, &flags, NULL);
	if (r < 0)
		goto done;
	if (flags & CHFS_FS_EVICTED) {
		/* the caller reads the backend */
		close(fd);
		r = has_backend(key) ? -ENOENT : -EIO;
		goto done;
	}
	log_debug("%s: chunk_size %ld", diag, chunk_size);

	ss = *size;
	if (ss + offset > chunk_size) {
		if (offset >= chunk_size)
			ss = 0;
		else
			ss = chunk_size - offset;
	}
	if (ss == 0)
		r = 0;
	else {
		r = pread(fd, buf, ss, offset + msize);
		if (r == -1)
			r = -errno;
	}
	close(fd);
	if (r < 0)
		goto done;
	*size = r;
done:
	log_debug("%s: ret %d", diag, r);
	free(p);
	return (fs_err(r, diag));
}

static char *
make_path(const char *dir, const char *entry)
{
	int dir_len, entry_len, slash = 1;
	char *p;

	if (dir == NULL || entry == NULL)
		return (NULL);

	dir_len = strlen(dir);
	entry_len = strlen(entry);

	if (dir_len > 0 && dir[dir_len - 1] == '/')
		slash = 0;
	p = malloc(dir_len + slash + entry_len + 1);
	if (p == NULL)
		return (NULL);
	strcpy(p, dir);
	if (slash)
		strcat(p, "/");
	strcat(p, entry);

	return (p);
}

static int
rmdir_r(const char *dir)
{
	DIR *d;
	struct dirent *dent;
	char *p;
	int r, save_errno;

	r = rmdir(dir);
	if (r == 0 || (errno != ENOTEMPTY && errno != EEXIST))
		return (r);

	d = opendir(dir);
	if (d == NULL)
		return (-1);

	while ((dent = readdir(d)) != NULL) {
		if (dent->d_name[0] == '.' && (dent->d_name[1] == '\0' ||
		    (dent->d_name[1] == '.' && dent->d_name[2] == '\0')))
			continue;

		p = make_path(dir, dent->d_name);
		if (p == NULL) {
			r = -1;
			errno = ENOMEM;
			break;
		}
		r = rmdir_r(p);
		free(p);
		if (r == -1)
			break;
	}
	save_errno = errno;
	closedir(d);
	errno = save_errno;
	if (r == 0)
		r = rmdir(dir);
	return (r);
}

static int
fs_inode_truncate_unlocked(char *key, size_t key_size, off_t len)
{
	char *p;
	size_t old;
	int r, fd;
	static const char diag[] = "fs_inode_truncate";

	p = key_to_path(key, key_size);
	if (p == NULL)
		return (KV_ERR_NO_MEMORY);

	log_debug("%s: %s len %ld", diag, p, len);
	old = usage_begin(key, key_size, p, diag);
	r = truncate(p, len + msize);
	if (r == -1)
		r = -errno;
	else {
		fd = open(p, O_RDWR, 0);
		if (fd >= 0) {
			/* the data is covered only when len is 0 */
			r = fs_inode_dirty(fd, p, 0, 0);
			fs_inode_flush_enq(key, key_size);
			close(fd);
		} else
			r = -errno;
	}
	usage_end(key, key_size, p, old);
	free(p);
	return (fs_err(r, diag));
}

/* a flush running concurrently keeps the chunk dirty */
int
fs_inode_truncate(char *key, size_t key_size, off_t len)
{
	int r;
	static const char diag[] = "fs_inode_truncate";

	if (path_backend_root())
		kv_lock_write(key, key_size, diag, len, 0);
	r = fs_inode_truncate_unlocked(key, key_size, len);
	if (path_backend_root())
		kv_unlock(key, key_size);
	return (r);
}

int
fs_inode_remove(char *key, size_t key_size)
{
	char *p;
	struct stat sb;
	size_t old;
	int r;
	static const char diag[] = "fs_inode_remove";

	p = key_to_path(key, key_size);
	if (p == NULL)
		return (KV_ERR_NO_MEMORY);

	log_debug("%s: %s", diag, p);
	old = usage_begin(key, key_size, p, diag);
	if ((r = lstat(p, &sb)) == 0) {
		if (S_ISDIR(sb.st_mode))
			r = rmdir_r(p);
		else
			r = unlink(p);
	}
	if (r == -1)
		r = -errno;
	usage_end(key, key_size, p, old);
	free(p);
	return (fs_err(r, diag));
}

/*
 * returns 1 if the file name in the scratch directory is chunk 1 or later,
 * or is not made by key_to_path()
 */
static int
is_chunk_or_invalid(const char *name)
{
	while ((name = strchr(name, CHUNK_SEP)) != NULL) {
		if (name[1] != CHUNK_SEP)
			return (1);
		name += 2;
	}
	return (0);
}

int
fs_inode_readdir(char *path, void (*cb)(struct dirent *, struct stat *, void *),
	void *arg)
{
	char *p = key_to_path(path, strlen(path) + 1), *pp;
	struct dirent *dent;
	DIR *dp;
	size_t size;
	int16_t flags;
	struct stat sb;
	int r, r2 = 0;
	static const char diag[] = "fs_inode_readdir";

	if (p == NULL)
		return (KV_ERR_NO_MEMORY);

	log_debug("%s: %s", diag, p);
	dp = opendir(p);
	if (dp != NULL) {
		r = 0;
		while ((dent = readdir(dp)) != NULL) {
			if (is_chunk_or_invalid(dent->d_name))
				continue;
			pp = make_path(p, dent->d_name);
			if (pp != NULL) {
				r2 = get_metadata(pp, &size, &flags);
				free(pp);
				if (r2 > 0 && flags & CHFS_FS_CACHE)
					continue;
			}
			if (fstatat(dirfd(dp), dent->d_name, &sb,
				AT_SYMLINK_NOFOLLOW))
				continue;
			if (S_ISREG(sb.st_mode)) {
				sb.st_size -= msize;
				if (r2 > 0)
					sb.st_mode = chfs_mode(sb.st_mode,
						flags);
			}
			/* d_name is changed to the name in CHFS */
			path_to_key(dent->d_name);
			cb(dent, &sb, arg);
		}
		closedir(dp);
	} else
		r = -errno;
	free(p);
	return (fs_err(r, diag));
}

int
fs_inode_unlink_chunk_all(char *path, int i)
{
	char p[PATH_MAX], *pp;
	size_t old;
	int len, klen, r;
	static const char diag[] = "fs_inode_unlink_chunk_all";

	if (path == NULL)
		return (0);
	len = strlen(path);
	strcpy(p, path);
	for (;; ++i) {
		sprintf(p + len + 1, "%d", i);
		klen = len + 1 + strlen(p + len + 1) + 1;
		if (!ring_list_is_in_charge(p, klen))
			continue;
		pp = key_to_path(p, klen);
		if (pp == NULL)
			break;
		old = usage_begin(p, klen, pp, diag);
		r = unlink(pp);
		usage_end(p, klen, pp, old);
		free(pp);
		if (r)
			break;
	}
	return (0);
}

/* nftw() starts at TOP_DIR, and a path is TOP_DIR "/" key */
#define TOP_DIR		"."
#define TOP_DIR_LEN	(sizeof(TOP_DIR "/") - 1)
/* maximum number of directories nftw() keeps open */
#define NFTW_NOPENFD	16

static int
add_usage(const char *path, const struct stat *sb, int type, struct FTW *ftw)
{
	if (type == FTW_F)
		__atomic_add_fetch(&cache_usage, data_size(path),
			__ATOMIC_RELAXED);
	return (0);
}

/* sets the limit, and counts the data left by the previous execution */
static void
count_cache(size_t limit)
{
	static const char diag[] = "count_cache";

	cache_limit = limit;
	if (cache_limit == 0)
		return;
	if (nftw(TOP_DIR, add_usage, NFTW_NOPENFD, FTW_PHYS) == -1)
		log_error("%s: %s", diag, strerror(errno));
	log_notice("%s: %ld bytes, limit %lu bytes", diag, cache_usage,
		cache_limit);
}

static int num_dirty;

/*
 * returns 1 if a directory or a symlink should be created in the backend.
 * It does not have the dirty flag, so the backend is checked
 */
static int
is_missing_in_backend(const char *key)
{
	char *dst = path_backend(key);
	struct stat sb;
	int r;

	if (dst == NULL)
		return (0);
	r = lstat(dst, &sb) == -1 && errno == ENOENT;
	free(dst);
	return (r);
}

/*
 * enqueues a dirty chunk, or a directory or a symlink that is not in the
 * backend
 */
static int
enq_dirty(const char *path, const struct stat *sb, int type, struct FTW *ftw)
{
	char *key;
	size_t size, key_size;
	int16_t flags = 0;
	int r;

	if (ftw->level == 0 ||
		(type != FTW_F && type != FTW_D && type != FTW_SL))
		return (0);
	/* a symlink does not have the metadata */
	r = type == FTW_SL ? 0 : get_metadata(path, &size, &flags);
	if (type == FTW_F && (r <= 0 || !(flags & CHFS_FS_DIRTY)))
		return (0);
	/* a parent directory created for a cached file */
	if (type == FTW_D && r > 0 && (flags & CHFS_FS_CACHE))
		return (0);
	key = strdup(path + TOP_DIR_LEN);
	if (key == NULL)
		return (0);
	key_size = path_to_key(key);
	if (key_size == 0) {
		log_error("enq_dirty: %s: invalid name, not flushed", path);
		goto free_key;
	}
	if (type != FTW_F && !is_missing_in_backend(key))
		goto free_key;
	fs_inode_flush_enq(key, key_size);
	++num_dirty;
free_key:
	free(key);
	return (0);
}

/*
 * enqueues dirty chunks, directories and symlinks in the scratch directory
 * left by the previous execution, so that they are flushed.  It returns the
 * number
 */
int
fs_inode_flush_enq_dirty(void)
{
	num_dirty = 0;
	if (nftw(TOP_DIR, enq_dirty, NFTW_NOPENFD, FTW_PHYS) == -1)
		log_error("fs_inode_flush_enq_dirty: %s", strerror(errno));
	return (num_dirty);
}

/*
 * removes the data of a clean chunk from the scratch directory.  The size and
 * the metadata are kept, so that stat and unlink need not look up the backend.
 * It should be called with the key locked.  CHFS_FS_EVICTED is set before,
 * since the hole should not be read as the data after a crash
 */
static void
evict(char *key, size_t key_size, const char *p, size_t chunk_size,
	int16_t flags)
{
	struct stat sb;
	struct timespec times[2];
	size_t old;
	int fd, r = 0;
	static const char diag[] = "evict";

	/* the data cannot be read back without the read permission */
	if (lstat(p, &sb) == -1 || sb.st_size <= msize || (flags & FS_NO_READ))
		return;
	old = usage_begin(key, key_size, p, diag);
	if (set_metadata(p, chunk_size, flags | CHFS_FS_EVICTED) < 0)
		goto done;
	fd = open(p, O_WRONLY, 0);
	if (fd == -1)
		r = -1;
	else {
		r = fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
			msize, sb.st_size - msize);
		if (r == -1)
			log_error("%s: %s: %s", diag, p, strerror(errno));
		close(fd);
	}
	if (r == -1)
		set_metadata(p, chunk_size, flags);
	times[0] = sb.st_atim;
	times[1] = sb.st_mtim;
	utimensat(AT_FDCWD, p, times, AT_SYMLINK_NOFOLLOW);
done:
	usage_end(key, key_size, p, old);
}

/*
 * evicts a chunk unless it is dirty.  A chunk without data is also marked as
 * evicted for the following write to the backend.  evict() does not mark it,
 * since an empty chunk is not evicted by the flush
 */
void
fs_inode_evict(char *key, size_t key_size, size_t chunk_size)
{
	char *p = key_to_path(key, key_size);
	size_t size;
	struct stat sb;
	int16_t flags;

	if (p == NULL)
		return;
	if (get_metadata(p, &size, &flags) >= 0 && !(flags & CHFS_FS_DIRTY)) {
		if (lstat(p, &sb) == 0 && sb.st_size == msize)
			set_metadata(p, size, flags | CHFS_FS_EVICTED);
		else
			evict(key, key_size, p, size, flags);
	}
	free(p);
}

/* sets the size of an evicted chunk, which is larger than before */
int
fs_inode_extend_evicted(char *key, size_t key_size, size_t size)
{
	char *p = key_to_path(key, key_size);
	int r;
	static const char diag[] = "fs_inode_extend_evicted";

	if (p == NULL)
		return (KV_ERR_NO_MEMORY);
	r = truncate(p, size + msize);
	if (r == -1)
		r = -errno;
	free(p);
	return (fs_err(r, diag));
}

int
fs_inode_flush(void *key, size_t key_size)
{
	int index, keylen, r = KV_SUCCESS, src_fd, flags, dirty_flush;
	int flushed = 0;
	unsigned long write_count;
	size_t chunk_size;
	int16_t cache_flags;
	char *dst, *p, *buf, sym_buf[PATH_MAX];
	struct stat sb;
	static const char diag[] = "flush";

	keylen = strlen(key) + 1;
	if (keylen == key_size)
		index = 0;
	else
		index = atoi((char *)key + keylen);
	log_info("%s: %s:%d", diag, (char *)key, index);

	p = key_to_path(key, key_size);
	if (p == NULL)
		return (KV_ERR_NO_MEMORY);

	dst = path_backend(key);
	if (dst == NULL) {
		r = KV_ERR_NO_BACKEND_PATH;
		goto free_p;
	}
	/* detects writes during the flush, which keep the chunk dirty */
	write_count = kv_lock_flush_start(key, key_size, diag);
	if (lstat(p, &sb) == -1) {
		r = fs_err(-errno, diag);
		goto free_dst;
	}
	if (S_ISREG(sb.st_mode))
		goto regular_file;

	if (S_ISDIR(sb.st_mode))
		r = backend_mkdir(dst, sb.st_mode);
	else if (S_ISLNK(sb.st_mode)) {
		r = readlink(p, sym_buf, sizeof(sym_buf) - 1);
		if (r == -1)
			r = fs_err(-errno, diag);
		else {
			sym_buf[r] = '\0';
			r = backend_symlink(sym_buf, dst);
		}
	} else
		r = KV_ERR_NOT_SUPPORTED;
	goto free_dst;

regular_file:
	src_fd = r = fs_open(p, O_RDONLY, sb.st_mode, &chunk_size,
		&cache_flags, NULL);
	if (r < 0) {
		r = fs_err(r, diag);
		goto free_dst;
	}
	if (!(cache_flags & CHFS_FS_DIRTY)) {
		log_info("%s: clean", diag);
		r = KV_SUCCESS;
		goto close_src_fd;
	}

	buf = malloc(sb.st_size - msize);
	if (buf == NULL) {
		r = KV_ERR_NO_MEMORY;
		goto close_src_fd;
	}

	flags = O_WRONLY;
	if (!(cache_flags & CHFS_FS_CACHE))
		flags |= O_CREAT;

	flushed = 1;
	r = pread(src_fd, buf, sb.st_size - msize, msize);
	if (r == -1)
		r = fs_err(-errno, diag);
	else {
		/*
		 * the chunk may be truncated after lstat().  The truncate
		 * keeps the chunk dirty, and it is flushed again
		 */
		if (r != sb.st_size - msize)
			log_info("%s: %s: %d of %ld bytes read", diag, p, r,
				sb.st_size - msize);
		r = backend_write(dst, flags, chfs_mode(sb.st_mode,
			cache_flags), buf, r, index * chunk_size);
	}
	free(buf);
close_src_fd:
	close(src_fd);
free_dst:
	free(dst);
	/* marks the chunk clean unless it is written during the flush */
	if (flushed && r == KV_SUCCESS) {
		dirty_flush = kv_lock_flush(key, key_size, diag, write_count);
		if (dirty_flush) {
			/*
			 * the chunk was written during the flush.  It is
			 * flushed again since a write to another key that
			 * shares the lock does not enqueue this key
			 */
			log_info("%s: %s: dirty flush", diag, p);
			fs_inode_flush_enq(key, key_size);
		} else {
			cache_flags &= ~CHFS_FS_DIRTY;
			cache_flags |= CHFS_FS_CACHE;
			r = set_metadata(p, chunk_size, cache_flags);
			if (r >= 0 && fs_inode_is_over_limit(0))
				evict(key, key_size, p, chunk_size,
					cache_flags);
			r = fs_err(r, diag);
		}
		kv_unlock_flush(key, key_size);
	}
	kv_flush_end(key, key_size);
free_p:
	if (r == KV_ERR_NO_ENTRY || r == KV_SUCCESS)
		log_info("%s: %s: %s", diag, p, kv_err_string(r));
	else
		log_error("%s: %s: %s", diag, p, kv_err_string(r));
	free(p);
	return (r);
}
