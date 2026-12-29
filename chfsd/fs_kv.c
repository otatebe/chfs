#include <stdlib.h>
#include <time.h>
#include <sys/stat.h>
#include <margo.h>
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
#include "log.h"
#include "fs_kv.h"
#include "lock.h"

/*
 * chunks are evicted over the limit, which is a part of the pool.  The rest is
 * for the fragmentation and concurrent writes.  Without a backend, the limit
 * is 0, chunks are not evicted, and the usage is not counted.  The usage may
 * be negative when a chunk is removed before it is counted at start
 */
#define LIMIT_PERCENT	70
/*
 * space of a pool that is not counted.  About 8 MiB cannot be used for entries
 * regardless of the size of the pool.  The rest is for the regions of about
 * 4 MiB, which pmemkv allocates for each thread and for each size of values
 */
#define POOL_OVERHEAD	(32UL * 1024 * 1024)
#define PERCENT		100
/* space used by pmemkv for an entry besides the value */
#define ENTRY_OVERHEAD	1024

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

static void
add_usage(ssize_t size)
{
	__atomic_add_fetch(&cache_usage, size, __ATOMIC_RELAXED);
}

static size_t
entry_size(char *key, size_t key_size)
{
	size_t size;

	if (kv_get_size(key, key_size, &size) != KV_SUCCESS)
		return (0);
	return (size + ENTRY_OVERHEAD);
}

/* kv_put() and kv_remove() that count the usage.  The key is locked */
static int
put_entry(char *key, size_t key_size, void *value, size_t size)
{
	size_t old = 0;
	int r;

	if (cache_limit > 0)
		old = entry_size(key, key_size);
	r = kv_put(key, key_size, value, size);
	if (cache_limit > 0 && r == KV_SUCCESS)
		add_usage(size + ENTRY_OVERHEAD - old);
	return (r);
}

static int
remove_entry(char *key, size_t key_size)
{
	size_t old = 0;
	int r;
	static const char diag[] = "remove_entry";

	if (cache_limit == 0)
		return (kv_remove(key, key_size));
	kv_lock(key, key_size, diag, 0, 0);
	old = entry_size(key, key_size);
	r = kv_remove(key, key_size);
	if (r == KV_SUCCESS)
		add_usage(-old);
	kv_unlock(key, key_size);
	return (r);
}

static int
count_entry(const char *key, size_t key_size, const char *value,
	size_t value_size, void *arg)
{
	add_usage(value_size + ENTRY_OVERHEAD);
	return (0);
}

/* sets the limit, and counts the data left by the previous execution */
void
fs_inode_init_limit(void)
{
	static const char diag[] = "fs_inode_init_limit";

	if (path_backend_root() == NULL)
		return;
	cache_limit = kv_pool_size();
	/* 1 means that all chunks are evicted */
	if (cache_limit > POOL_OVERHEAD + PERCENT)
		cache_limit = (cache_limit - POOL_OVERHEAD) / PERCENT *
			LIMIT_PERCENT;
	else
		cache_limit = 1;
	kv_get_all_cb(count_entry, NULL);
	log_notice("%s: %ld bytes, limit %lu bytes", diag, cache_usage,
		cache_limit);
}

static int
get_inode(char *key, size_t key_size, struct inode *inode)
{
	size_t s = fs_msize;

	return (kv_pget(key, key_size, 0, inode, &s));
}

int
fs_inode_is_evicted(char *key, size_t key_size)
{
	struct inode inode;

	return (get_inode(key, key_size, &inode) == KV_SUCCESS &&
		(inode.flags & CHFS_FS_EVICTED));
}

/* puts an evicted chunk of the original size, whose data is not used */
static int
put_evicted_chunk(char *key, size_t key_size, struct inode *inode)
{
	size_t size = fs_msize + inode->chunk_size;
	struct inode *value = calloc(size, 1);
	int r;

	if (value == NULL)
		return (KV_ERR_NO_MEMORY);
	*value = *inode;
	r = put_entry(key, key_size, value, size);
	free(value);
	return (r);
}

/*
 * replaces a clean chunk with its metadata.  It should be called with the key
 * locked.  The entry is removed before, since kv_put() of a smaller value does
 * not free the space.  If the metadata is lost by a crash, the chunk is the
 * same as that only in the backend
 */
void
fs_inode_evict(char *key, size_t key_size, size_t chunk_size)
{
	struct inode inode;
	int r;
	static const char diag[] = "evict";

	if (cache_limit == 0 ||
		get_inode(key, key_size, &inode) != KV_SUCCESS)
		return;
	/* the data cannot be read back without the read permission */
	if (!S_ISREG(MODE_MASK(inode.mode)) || inode.size == 0 ||
		!(inode.mode & S_IRUSR) ||
		(inode.flags & (CHFS_FS_DIRTY | CHFS_FS_EVICTED)))
		return;
	inode.flags |= CHFS_FS_EVICTED;
	r = remove_entry(key, key_size);
	if (r == KV_SUCCESS)
		r = put_entry(key, key_size, &inode, fs_msize);
	if (r == KV_ERR_NO_SPACE)
		/* the space of the chunk just removed can be used again */
		r = put_evicted_chunk(key, key_size, &inode);
	if (r != KV_SUCCESS)
		log_error("%s: %s: %s", diag, key, kv_err_string(r));
}

static struct inode *
create_inode_all(uint32_t uid, uint32_t gid, uint32_t mode, size_t chunk_size,
	struct timespec *mtime, struct timespec *ctime,
	const void *buf, size_t size, off_t offset)
{
	struct inode *inode;

	if (offset > chunk_size)
		return (NULL);
	if (offset + size > chunk_size)
		size = chunk_size - offset;
	if (size == 0)
		offset = 0;

	if (buf == NULL)
		inode = calloc(fs_msize + chunk_size, 1);
	else
		inode = malloc(fs_msize + chunk_size);
	if (inode == NULL)
		return (NULL);

	inode->mode = MODE_MASK(mode);
	inode->uid = uid;
	inode->gid = gid;
	inode->msize = fs_msize;
	inode->flags = FLAGS_FROM_MODE(mode);
	if (!(inode->flags & CHFS_FS_CACHE))
		inode->flags |= CHFS_FS_DIRTY;
	inode->size = offset + size;
	inode->chunk_size = chunk_size;
	inode->mtime = *mtime;
	inode->ctime = *ctime;
	if (buf) {
		char *base = (char *)inode + fs_msize;

		if (offset > 0)
			memset(base, 0, offset);
		memcpy(base + offset, buf, size);
		if (chunk_size > offset + size)
			memset(base + offset + size, 0,
				chunk_size - offset - size);
	}
	return (inode);
}

static struct inode *
create_inode(uint32_t uid, uint32_t gid, uint32_t mode, size_t chunk_size,
	const void *buf, size_t size, off_t offset)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME_COARSE, &ts);
	return (create_inode_all(uid, gid, mode, chunk_size, &ts, &ts,
			buf, size, offset));
}

#define IS_MODE_CACHE(mode)	(FLAGS_FROM_MODE(mode) & CHFS_FS_CACHE)

static int
fs_inode_create_data(char *key, size_t key_size, uint32_t uid, uint32_t gid,
	uint32_t mode, size_t chunk_size, const void *buf, size_t size,
	off_t off)
{
	struct inode *inode;
	int r;
	static const char diag[] = "fs_inode_create";

	inode = create_inode(uid, gid, mode, chunk_size, buf, size, off);
	if (inode == NULL)
		return (KV_ERR_NO_MEMORY);
	r = put_entry(key, key_size, inode, fs_msize + chunk_size);
	free(inode);
	if (r != KV_SUCCESS)
		log_error("%s: %s: %s", diag, key, kv_err_string(r));
	else if (!IS_MODE_CACHE(mode))
		fs_inode_flush_enq(key, key_size);
	return (r);
}

/* a flush running concurrently keeps the chunk dirty */
int
fs_inode_create(char *key, size_t key_size, uint32_t uid, uint32_t gid,
	uint32_t mode, size_t chunk_size, const void *buf, size_t size)
{
	int r;
	static const char diag[] = "fs_inode_create";

	kv_lock_write(key, key_size, diag, size, 0);
	r = fs_inode_create_data(key, key_size, uid, gid, mode, chunk_size,
		buf, size, 0);
	kv_unlock(key, key_size);
	return (r);
}

/* a flush running concurrently keeps the chunk dirty */
int
fs_inode_create_stat(char *key, size_t key_size, struct fs_stat *st,
	const void *buf, size_t size)
{
	int r;
	static const char diag[] = "fs_inode_create_stat";

	kv_lock_write(key, key_size, diag, size, 0);
	r = put_entry(key, key_size, (void *)buf, size);
	kv_unlock(key, key_size);
	if (r != KV_SUCCESS)
		log_error("%s: %s: %s", diag, key, kv_err_string(r));
	return (r);
}

int
fs_inode_stat(char *key, size_t key_size, uint32_t flag, struct fs_stat *stat)
{
	struct inode inode;
	int r;
	static const char diag[] = "fs_inode_stat";

	r = get_inode(key, key_size, &inode);
	if (r == KV_ERR_NO_ENTRY && cache_limit > 0) {
		/* the entry is removed for a while by the eviction */
		kv_lock(key, key_size, diag, 0, 0);
		r = get_inode(key, key_size, &inode);
		kv_unlock(key, key_size);
	}
	if (r != KV_SUCCESS)
		return (r);
	if (fs_msize != inode.msize)
		return (KV_ERR_METADATA_SIZE_MISMATCH);
	stat->mode = MODE_FLAGS(inode.mode, inode.flags);
	stat->uid = inode.uid;
	stat->gid = inode.gid;
	stat->size = inode.size;
	stat->chunk_size = inode.chunk_size;
	stat->mtime = inode.mtime;
	stat->ctime = inode.ctime;
	return (KV_SUCCESS);
}

int
fs_inode_utimensat(char *key, size_t key_size, struct timespec times[2])
{
	size_t s;
	int r;
	static const char diag[] = "fs_inode_utimensat";

	s = sizeof(times[1]);
	r = kv_update(key, key_size, offsetof(struct inode, mtime), &times[1],
		&s);
	if (r != KV_SUCCESS)
		log_error("%s: %s: %s", diag, key, kv_err_string(r));
	return (r);
}

static int
fs_inode_update_size(char *key, size_t key_size, size_t size)
{
	size_t ss;
	int r;
	static const char diag[] = "fs_inode_update_size";

	ss = sizeof(size);
	r = kv_update(key, key_size, offsetof(struct inode, size), &size, &ss);
	if (r != KV_SUCCESS)
		log_error("%s: %s: %s", diag, key, kv_err_string(r));
	return (r);
}

/* sets the size of an evicted chunk, which is larger than before */
int
fs_inode_extend_evicted(char *key, size_t key_size, size_t size)
{
	return (fs_inode_update_size(key, key_size, size));
}

static int
fs_inode_dirty(char *key, size_t key_size, uint16_t flags)
{
	size_t ss;
	int r;
	static const char diag[] = "fs_inode_dirty";

	if (flags & CHFS_FS_DIRTY)
		return (KV_SUCCESS);

	flags |= CHFS_FS_DIRTY;
	ss = sizeof(flags);
	r = kv_update(key, key_size, offsetof(struct inode, flags),
		&flags, &ss);
	if (r != KV_SUCCESS)
		log_error("%s: %s: %s", diag, key, kv_err_string(r));
	return (r);
}

/*
 * writes an evicted chunk.  The write should cover all the data.  Otherwise,
 * the rest is not available without reading it back
 */
static int
restore_chunk(char *key, size_t key_size, struct inode *old, const void *buf,
	size_t size, off_t offset, uint32_t mode)
{
	struct inode *inode;
	int r;

	if (offset != 0 || size < old->size)
		return (KV_ERR_IO);
	inode = create_inode_all(old->uid, old->gid, old->mode,
		old->chunk_size, &old->mtime, &old->ctime, buf, size, 0);
	if (inode == NULL)
		return (KV_ERR_NO_MEMORY);
	inode->flags = old->flags & ~CHFS_FS_EVICTED;
	if (!IS_MODE_CACHE(mode))
		inode->flags |= CHFS_FS_DIRTY;
	r = put_entry(key, key_size, inode, fs_msize + old->chunk_size);
	free(inode);
	return (r);
}

int
fs_inode_write(char *key, size_t key_size, const void *buf, size_t *size,
	off_t offset, uint32_t mode, size_t chunk_size)
{
	struct inode inode;
	size_t s = fs_msize;
	int r;
	static const char diag[] = "fs_inode_write";

	kv_lock_write(key, key_size, diag, *size, offset);
	r = kv_pget(key, key_size, 0, &inode, &s);
	if (r != KV_SUCCESS) {
		r = fs_inode_create_data(key, key_size, 0, 0, mode, chunk_size,
			buf, *size, offset);
		kv_unlock(key, key_size);
		if (r != KV_SUCCESS)
			log_error("%s: %s: %s", diag, key, kv_err_string(r));
		return (r);
	}
	if (inode.flags & CHFS_FS_EVICTED) {
		if (*size > inode.chunk_size)
			*size = inode.chunk_size;
		r = restore_chunk(key, key_size, &inode, buf, *size, offset,
			mode);
		inode.size = *size;
		inode.flags |= CHFS_FS_DIRTY;
	} else
		r = kv_update(key, key_size, fs_msize + offset, (void *)buf,
			size);
	if (r == KV_SUCCESS && !IS_MODE_CACHE(mode))
		r = fs_inode_dirty(key, key_size, inode.flags);
	if (r != KV_SUCCESS) {
		kv_unlock(key, key_size);
		log_error("%s: %s", diag, kv_err_string(r));
		return (r);
	}
	s = offset + *size;
	if (inode.size < s)
		r = fs_inode_update_size(key, key_size, s);
	kv_unlock(key, key_size);
	if (r != KV_SUCCESS)
		log_error("%s: %s: %s", diag, key, kv_err_string(r));
	else if (!IS_MODE_CACHE(mode))
		fs_inode_flush_enq(key, key_size);
	return (r);
}

int
fs_inode_read(char *key, size_t key_size, void *buf, size_t *size,
	off_t offset)
{
	struct inode inode;
	size_t s = fs_msize, ss = *size;
	char *p;
	int r;

	r = kv_pget(key, key_size, 0, &inode, &s);
	if (r != KV_SUCCESS)
		return (r);
	if (inode.flags & CHFS_FS_EVICTED) {
		/* the caller reads the backend */
		p = path_backend(key);
		free(p);
		return (p != NULL ? KV_ERR_NO_ENTRY : KV_ERR_IO);
	}
	if (offset + *size > inode.size) {
		if (offset >= inode.size) {
			*size = 0;
			return (KV_SUCCESS);
		}
		ss = inode.size - offset;
	}
	r = kv_pget(key, key_size, fs_msize + offset, buf, &ss);
	if (r == KV_SUCCESS)
		*size = ss;
	return (r);
}

int
fs_inode_truncate(char *key, size_t key_size, off_t len)
{
	struct inode inode;
	size_t s = fs_msize;
	int r;
	static const char diag[] = "fs_inode_truncate";

	kv_lock_write(key, key_size, diag, len, 0);
	r = kv_pget(key, key_size, 0, &inode, &s);
	if (r != KV_SUCCESS) {
		kv_unlock(key, key_size);
		log_error("%s: %s: %s", diag, key, kv_err_string(r));
		return (r);
	}
	if (inode.chunk_size < len || len < 0) {
		kv_unlock(key, key_size);
		r = KV_ERR_OUT_OF_RANGE;
		log_error("%s: %s: %s", diag, key, kv_err_string(r));
		return (r);
	}
	if (inode.flags & CHFS_FS_EVICTED) {
		/* fs_truncate() reads it back unless len is 0 */
		inode.size = len;
		r = len > 0 ? KV_ERR_IO : restore_chunk(key, key_size, &inode,
			NULL, 0, 0, 0);
		kv_unlock(key, key_size);
		if (r != KV_SUCCESS)
			log_error("%s: %s: %s", diag, key, kv_err_string(r));
		else
			fs_inode_flush_enq(key, key_size);
	} else if (inode.size != len) {
		r = fs_inode_update_size(key, key_size, len);
		if (r == KV_SUCCESS)
			r = fs_inode_dirty(key, key_size, inode.flags);
		kv_unlock(key, key_size);
		if (r != KV_SUCCESS)
			log_error("%s: %s: %s", diag, key, kv_err_string(r));
		else
			fs_inode_flush_enq(key, key_size);
	} else
		kv_unlock(key, key_size);
	return (r);
}

int
fs_inode_remove(char *key, size_t key_size)
{
	return (remove_entry(key, key_size));
}

int
fs_inode_unlink_chunk_all(char *path, int i)
{
	char p[PATH_MAX];
	int len, klen;

	if (path == NULL)
		return (0);
	len = strlen(path);
	strcpy(p, path);
	for (;; ++i) {
		sprintf(p + len + 1, "%d", i);
		klen = len + 1 + strlen(p + len + 1) + 1;
		if (!ring_list_is_in_charge(p, klen))
			continue;
		if (remove_entry(p, klen))
			break;
	}
	return (0);
}

#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

struct flush_cb_arg {
	char *dst;
	int index;
	int flushed;	/* the chunk is dirty and written to the backend */
	int r;
};

/*
 * writes the chunk to the backend.  It does not take the lock of the key,
 * since pmemkv blocks a put of the key, e.g., by create holding the lock,
 * until the callback returns.
 */
void
flush_cb(const char *value, size_t value_size, void *arg)
{
	struct flush_cb_arg *a = arg;
	struct inode *inode = (void *)value;
	mode_t mode = MODE_MASK(inode->mode);
	int r, flags;
	static const char diag[] = "flush_cb";

	log_debug("%s: dst=%s flags=%d size=%ld", diag, a->dst, inode->flags,
		inode->size);
	if (!(inode->flags & CHFS_FS_DIRTY)) {
		log_info("%s: %s: clean", diag, a->dst);
		return;
	}
	a->flushed = 1;

	if (S_ISREG(mode))
		goto regular_file;

	if (S_ISDIR(mode))
		r = fs_mkdir_p(a->dst, mode, NULL);
	else if (S_ISLNK(mode)) {
		r = symlink(value + fs_msize, a->dst);
		if (r == -1) {
			fs_mkdir_parent(a->dst, NULL);
			r = symlink(value + fs_msize, a->dst);
		}
	} else {
		r = KV_ERR_NOT_SUPPORTED;
		goto done;
	}
	if (r == -1)
		r = fs_err(-errno, diag);
	else
		r = KV_SUCCESS;
	goto done;

regular_file:
	flags = O_WRONLY;
	if (!(inode->flags & CHFS_FS_CACHE))
		flags |= O_CREAT;

	r = backend_write(a->dst, flags, mode, value + fs_msize, inode->size,
		a->index * inode->chunk_size);
done:
	a->r = r;
}

/*
 * marks the chunk clean after the flush, unless it is written during the
 * flush.  The lock of the key is taken before pmemkv as in write.
 */
static void
flush_end(void *key, size_t key_size, const char *dst, int r,
	unsigned long write_count)
{
	struct inode inode;
	size_t s = fs_msize;
	uint16_t flags;
	static const char diag[] = "flush";

	if (r != KV_SUCCESS) {
		log_error("%s: %s: %s", diag, dst, kv_err_string(r));
		return;
	}
	if (kv_lock_flush(key, key_size, diag, write_count)) {
		/*
		 * the chunk was written during the flush.  It is flushed
		 * again since a write to another key that shares the lock
		 * does not enqueue this key
		 */
		log_info("%s: %s: dirty flush", diag, dst);
		fs_inode_flush_enq(key, key_size);
		kv_unlock_flush(key, key_size);
		return;
	}
	r = kv_pget(key, key_size, 0, &inode, &s);
	if (r == KV_SUCCESS) {
		flags = (inode.flags & ~CHFS_FS_DIRTY) | CHFS_FS_CACHE;
		s = sizeof(flags);
		r = kv_update(key, key_size, offsetof(struct inode, flags),
			&flags, &s);
	}
	if (r == KV_SUCCESS && fs_inode_is_over_limit(0))
		fs_inode_evict(key, key_size, inode.chunk_size);
	kv_unlock_flush(key, key_size);
	/* it may be removed during the flush */
	if (r != KV_SUCCESS && r != KV_ERR_NO_ENTRY)
		log_error("%s: %s: %s", diag, dst, kv_err_string(r));
}

static int
enq_dirty(const char *key, size_t key_size, const char *value,
	size_t value_size, void *arg)
{
	const struct inode *inode = (const struct inode *)value;
	int *num_dirty = arg;

	if (value_size >= sizeof(*inode) && (inode->flags & CHFS_FS_DIRTY)) {
		fs_inode_flush_enq((void *)key, key_size);
		++*num_dirty;
	}
	return (0);
}

/*
 * enqueues dirty chunks and directories left by the previous execution, so
 * that they are flushed.  It returns the number
 */
int
fs_inode_flush_enq_dirty(void)
{
	int num_dirty = 0;

	kv_get_all_cb(enq_dirty, &num_dirty);
	return (num_dirty);
}

int
fs_inode_flush(void *key, size_t key_size)
{
	struct flush_cb_arg *arg;
	int index, keylen, r = KV_SUCCESS;
	unsigned long write_count;
	char *dst;
	static const char diag[] = "flush";

	keylen = strlen(key) + 1;
	if (keylen == key_size)
		index = 0;
	else
		index = atoi((char *)key + keylen);
	log_info("%s: %s:%d", diag, (char *)key, index);

	dst = path_backend(key);
	if (dst == NULL) {
		r = KV_ERR_NO_BACKEND_PATH;
		log_debug("%s: %s", diag, kv_err_string(r));
		return (r);
	}

	arg = malloc(sizeof(*arg));
	if (arg == NULL)
		r = KV_ERR_NO_MEMORY;
	else {
		arg->dst = dst;
		arg->index = index;
		arg->flushed = 0;
		arg->r = KV_SUCCESS;
		/*
		 * the lock is not taken in the callback, which may block
		 * updates of the key in pmemkv
		 */
		write_count = kv_lock_flush_start(key, key_size, diag);
		r = kv_get_cb(key, key_size, flush_cb, arg);
		if (r == KV_SUCCESS && arg->flushed) {
			flush_end(key, key_size, dst, arg->r, write_count);
			/* the error of the backend is retried */
			r = arg->r;
		}
		kv_flush_end(key, key_size);
		free(arg);
	}
	free(dst);
	if (r == KV_ERR_NO_ENTRY || r == KV_SUCCESS)
		log_info("%s: %s:%d: %s", diag, (char *)key, index,
			kv_err_string(r));
	else
		log_error("%s: %s:%d: %s", diag, (char *)key, index,
			kv_err_string(r));
	return (r);
}
