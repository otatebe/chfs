#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <margo.h>
#include <mercury_proc_string.h>
#include "ring_list.h"
#include "kv_err.h"
#include "kv_types.h"
#include "fs_types.h"
#include "fs_rpc.h"
#include "fs_err.h"
#include "backend.h"
#include "backend_local.h"
#include "fs.h"
#include "key.h"
#include "log.h"

static void
backend_cache_local(char *path, size_t psize, char *buf, size_t size,
	struct fs_stat *st, size_t chunk_size)
{
	size_t ss = size;
	struct timespec times[2];
	int index = key_index(path, psize), err;
	static const char diag[] = "backend_cache_local";

	err = fs_inode_write(path, psize, buf, &ss, 0,
			st->mode | CHFS_O_CACHE, chunk_size);
	if (err != KV_SUCCESS) {
		if (err == KV_ERR_NO_SPACE)
			log_notice("%s: %s: %s", diag, path,
					kv_err_string(err));
		else
			log_error("%s: %s: %s", diag, path, kv_err_string(err));
		return;
	}
	if (size != ss) {
		err = fs_inode_remove(path, psize);
		if (err == KV_SUCCESS)
			log_info("%s: %s: partial cache removed", diag, path);
		else
			log_error("%s: %s: partial cache cannot be removed: "
				"%s", diag, path, kv_err_string(err));
		return;
	} else {
		times[0] = times[1] = st->mtime;
		fs_inode_utimensat(path, psize, times);
	}
	log_debug("%s: path=%s index=%d size=%ld", diag, path, index, size);
}

char *
backend_read_cache_local(char *path, size_t psize, size_t chunk_size,
	struct fs_stat *stp, size_t *size)
{
	size_t s;
	struct fs_stat st;
	char *buf = backend_read(path, psize, chunk_size, &st, &s);

	if (buf != NULL) {
		backend_cache_local(path, psize, buf, s, &st, chunk_size);
		if (size)
			*size = s;
		if (stp)
			*stp = st;
	}
	return (buf);
}

/* the size of chunk index of path in the cache, not in the backend */
static int
cached_chunk_size(const char *path, int index, size_t chunk_size,
	size_t *size)
{
	struct fs_stat st;
	size_t len = strlen(path) + 1, key_size;
	char *key, *target;
	hg_return_t ret;
	int r;

	key = malloc(len + 12);
	if (key == NULL)
		return (KV_ERR_NO_MEMORY);
	memcpy(key, path, len);
	key_size = len;
	if (index > 0)
		key_size += sprintf(key + len, "%d", index) + 1;

	if (ring_list_is_in_charge(key, key_size))
		r = fs_inode_stat(key, key_size, 0, &st);
	else if ((target = ring_list_lookup(key, key_size)) == NULL)
		r = KV_ERR_SERVER_DOWN;
	else {
		ret = fs_rpc_inode_stat(target, key, key_size, chunk_size,
			CHFS_STAT_NO_BACKEND, &st, &r);
		if (ret != HG_SUCCESS)
			r = KV_ERR_SERVER_DOWN;
		free(target);
	}
	free(key);
	if (r == KV_SUCCESS)
		*size = st.size;
	return (r);
}

/*
 * the size of the file in the cache from chunk index of size bytes.  The
 * chunks after it are found as chfs_stat() does, but only in the cache
 */
static int
cached_file_size(const char *path, int index, size_t chunk_size,
	size_t size, off_t *file_size)
{
	off_t fsize = (off_t)index * chunk_size + size;
	size_t s;
	int i, j, r;

	for (j = index, i = 1; size == chunk_size;) {
		r = cached_chunk_size(path, j + i, chunk_size, &s);
		if (r == KV_ERR_NO_ENTRY) {
			if (i == 1)
				break;
			i /= 2;
			fsize += chunk_size * i;
			j += i;
			i = 1;
			continue;
		}
		if (r != KV_SUCCESS)
			return (r);
		if (s < chunk_size) {
			fsize += chunk_size * (i - 1) + s;
			break;
		}
		i *= 2;
	}
	*file_size = fsize;
	return (KV_SUCCESS);
}

/*
 * truncates the backend file dst after the chunk of size bytes, which has
 * been written to it.  Chunks written after the truncate, which are in the
 * cache, are kept
 */
int
backend_truncate_local(const char *dst, char *key, size_t key_size,
	size_t chunk_size, size_t size)
{
	struct stat sb;
	off_t len;
	int index = key_index(key, key_size), r;
	static const char diag[] = "backend_truncate_local";

	if (stat(dst, &sb) == -1)
		return (fs_err(-errno, diag));
	if (sb.st_size <= (off_t)index * chunk_size + size)
		return (KV_SUCCESS);
	r = cached_file_size(key, index, chunk_size, size, &len);
	if (r != KV_SUCCESS) {
		log_error("%s: %s:%d: %s", diag, key, index,
			kv_err_string(r));
		return (r);
	}
	if (sb.st_size <= len)
		return (KV_SUCCESS);
	if (truncate(dst, len) == -1)
		return (fs_err(-errno, diag));
	log_info("%s: %s: %ld to %ld bytes", diag, dst, (long)sb.st_size,
		(long)len);
	return (KV_SUCCESS);
}
