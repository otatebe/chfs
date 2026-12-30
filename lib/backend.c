#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#include <margo.h>
#include <mercury_proc_string.h>
#include "timespec.h"
#include "path.h"
#include "file.h"
#include "kv_err.h"
#include "kv_types.h"
#include "fs_types.h"
#include "fs_err.h"
#include "key.h"
#include "log.h"

#define OPEN_RETRY_MAX	10

/*
 * opens a file to write.  The mode of the file may not have the write
 * permission, since it was checked when the file was opened in CHFS.  In this
 * case, the permission is added during the open.  It is retried since another
 * process that writes another chunk may remove the permission before the open
 */
static int
backend_open(const char *dst, int flags, mode_t mode)
{
	struct stat sb;
	int fd, i, save_errno;

	fd = open(dst, flags, mode);
	for (i = 0; fd == -1 && errno == EACCES && i < OPEN_RETRY_MAX; ++i) {
		if (lstat(dst, &sb) == -1 || !S_ISREG(sb.st_mode) ||
			chmod(dst, sb.st_mode | S_IWUSR) == -1) {
			errno = EACCES;
			break;
		}
		fd = open(dst, flags, mode);
		save_errno = errno;
		/* it may have the permission added by another process */
		if (!(mode & S_IWUSR) || !(sb.st_mode & S_IWUSR))
			chmod(dst, sb.st_mode & ~S_IWUSR);
		errno = save_errno;
	}
	return (fd);
}

int
backend_write(char *dst, int flags, mode_t mode,
	const char *buf, size_t size, off_t off)
{
	struct timespec ts1, ts2, ts3, ts4, ts5, ts6, ts7, ts8;
	int fd, r;
	static const char diag[] = "backend_write";

	clock_gettime(CLOCK_REALTIME, &ts1);
	fd = backend_open(dst, flags, mode);
	if (fd == -1) {
		fs_mkdir_parent(dst, NULL);
		fd = backend_open(dst, flags, mode);
	}
	clock_gettime(CLOCK_REALTIME, &ts2);
	if (fd == -1)
		r = fs_err(-errno, diag);
	else {
		r = pwrite(fd, buf, size, off);
		if (r == -1)
			r = fs_err(-errno, diag);
		else if (r != size) {
			log_info("%s: %s: %d of %ld bytes written", diag,
				dst, r, size);
			r = KV_ERR_PARTIAL_WRITE;
		} else
			r = KV_SUCCESS;
		clock_gettime(CLOCK_REALTIME, &ts3);
		/* an error such as quota may be reported at close */
		if (close(fd) == -1 && r == KV_SUCCESS)
			r = fs_err(-errno, diag);
	}
	clock_gettime(CLOCK_REALTIME, &ts4);

	timespec_sub(&ts1, &ts4, &ts5);
	if (r == KV_SUCCESS && S_ISREG(mode) && ts5.tv_sec > 0) {
		timespec_sub(&ts1, &ts2, &ts6);
		timespec_sub(&ts2, &ts3, &ts7);
		timespec_sub(&ts3, &ts4, &ts8);
		log_notice("%s: %s size %ld off %ld flush %ld.%09ld sec "
			"(open %ld.%09ld sec, write %ld.%09ld sec, "
			"close %ld.%09ld sec)", diag, dst, size, off,
			ts5.tv_sec, ts5.tv_nsec, ts6.tv_sec, ts6.tv_nsec,
			ts7.tv_sec, ts7.tv_nsec, ts8.tv_sec, ts8.tv_nsec);
	} else if (ts5.tv_sec > 0)
		log_notice("%s: %s size %ld off %ld flush %ld.%09ld sec", diag,
			dst, size, off, ts5.tv_sec, ts5.tv_nsec);

	return (r);
}

int
backend_write_key(const char *key, mode_t mode,
	const char *buf, size_t size, off_t off)
{
	char *dst;
	int r;
	static const char diag[] = "backend_write_key";

	/*
	 * it is called when there is no space in chfsd.  Without a backend,
	 * it is reported as no space
	 */
	dst = path_backend(key);
	if (dst == NULL) {
		log_debug("%s: %s", diag,
			kv_err_string(KV_ERR_NO_BACKEND_PATH));
		return (KV_ERR_NO_SPACE);
	}
	r = backend_write(dst, O_WRONLY|O_CREAT, mode, buf, size, off);
	free(dst);
	return (r);
}

int
backend_mkdir(char *dst, mode_t mode)
{
	static const char diag[] = "backend_mkdir";

	if (fs_mkdir_p(dst, mode, NULL) == -1)
		return (fs_err(-errno, diag));
	return (KV_SUCCESS);
}

int
backend_symlink(const char *target, const char *dst)
{
	int r;
	static const char diag[] = "backend_symlink";

	r = symlink(target, dst);
	if (r == -1 && errno == ENOENT) {
		fs_mkdir_parent(dst, NULL);
		r = symlink(target, dst);
	}
	return (r == -1 ? fs_err(-errno, diag) : KV_SUCCESS);
}

/* removes the data of the backend file if it exists */
int
backend_truncate(const char *dst)
{
	static const char diag[] = "backend_truncate";

	if (truncate(dst, 0) == -1 && errno != ENOENT)
		return (fs_err(-errno, diag));
	return (KV_SUCCESS);
}

int
backend_stat(char *path, size_t psize, size_t chunk_size, uint32_t flag,
	struct fs_stat *st)
{
	int r = KV_SUCCESS;
	char *bp;
	struct stat sb;
	int index = key_index(path, psize);
	static const char diag[] = "backend_stat";

	if ((bp = path_backend(path)) == NULL) {
		r = KV_ERR_NO_BACKEND_PATH;
		goto out;
	}
	if ((flag ? lstat : stat)(bp, &sb) == -1) {
		r = fs_err(-errno, diag);
		free(bp);
		goto out;
	}
	free(bp);

	if (index > 0 && index * chunk_size > sb.st_size) {
		r = KV_ERR_NO_ENTRY;
		goto out;
	}
	if (st) {
		st->mode = sb.st_mode;
		st->uid = sb.st_uid;
		st->gid = sb.st_gid;
		st->chunk_size = chunk_size;
		st->mtime = sb.st_mtim;
		st->ctime = sb.st_ctim;
		st->size = sb.st_size;
		if (index > 0) {
			st->size -= index * chunk_size;
			if (st->size > chunk_size)
				st->size = chunk_size;
		}
	}
out:
	log_debug("%s: key=%s index=%d: %s", diag, path, index,
			kv_err_string(r));
	return (r);
}

char *
backend_read(char *path, size_t psize, size_t chunk_size,
	struct fs_stat *st, size_t *size)
{
	char *buf = malloc(chunk_size), *bp;
	int s, r;
	size_t rr = 0;
	int index = key_index(path, psize);
	off_t offset = index * chunk_size;

	if (buf == NULL)
		return (NULL);
	if ((bp = path_backend(path)) == NULL)
		goto err_free_buf;
	if (backend_stat(path, psize, chunk_size, 0, st) != KV_SUCCESS) {
		free(bp);
		goto err_free_buf;
	}
	if ((s = open(bp, O_RDONLY)) == -1) {
		free(bp);
		goto err_free_buf;
	}
	free(bp);
	r = pread(s, buf, chunk_size, offset);
	while (r > 0) {
		rr += r;
		r = pread(s, buf + rr, chunk_size - rr, offset + rr);
	}
	close(s);
	if (r < 0 || rr == 0)
		goto err_free_buf;

	if (size)
		*size = rr;
	return (buf);

err_free_buf:
	free(buf);
	return (NULL);
}
