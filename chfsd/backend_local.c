#include <sys/types.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <margo.h>
#include <mercury_proc_string.h>
#include "kv_err.h"
#include "kv_types.h"
#include "fs_types.h"
#include "fs_rpc.h"
#include "ring_types.h"
#include "ring_list.h"
#include "path.h"
#include "backend.h"
#include "backend_local.h"
#include "fs.h"
#include "key.h"
#include "lock.h"
#include "murmur3.h"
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

/*
 * truncates the backend file to 0 if chunk 0 has CHFS_FS_TRUNC.  It should be
 * called between kv_lock_flush_start() and kv_flush_end() of chunk 0, so that
 * chunk 0 is not being flushed.  The lock keeps CHFS_FS_TRUNC set by the next
 * truncate from being cleared
 */
int
backend_truncate_pending_local(char *key, size_t key_size)
{
	struct fs_stat st;
	char *dst;
	int r;
	static const char diag[] = "backend_truncate_pending";

	kv_lock(key, key_size, diag, 0, 0);
	r = fs_inode_stat(key, key_size, CHFS_STAT_NOFOLLOW, &st);
	if (r != KV_SUCCESS || !S_ISREG(MODE_MASK(st.mode)) ||
		!(st.mode & CHFS_S_TRUNC))
		goto unlock;

	dst = path_backend(key);
	if (dst == NULL) {
		r = KV_ERR_NO_BACKEND_PATH;
		goto unlock;
	}
	r = backend_truncate(dst, 0);
	free(dst);
	if (r == KV_SUCCESS)
		r = fs_inode_clear_flags(key, key_size, CHFS_FS_TRUNC);
unlock:
	kv_unlock(key, key_size);
	/* it may be removed */
	if (r == KV_ERR_NO_ENTRY)
		r = KV_SUCCESS;
	if (r != KV_SUCCESS)
		log_error("%s: %s: %s", diag, key, kv_err_string(r));
	return (r);
}

/*
 * paths whose chunks 1 and later in the backend are old, since the backend
 * file has not been truncated yet.  All servers have it
 */
struct old_entry {
	struct old_entry *next;
	unsigned long id;
	char path[];
};

#define OLD_TABLE_SIZE	65521
#define OLD_HASH_SEED	1234

static struct old_entry *old_table[OLD_TABLE_SIZE];
static unsigned long old_id;
static ABT_mutex_memory old_mutex_mem = ABT_MUTEX_INITIALIZER;

static int
old_index(const char *path)
{
	uint32_t hash;

	MurmurHash3_x86_32(path, strlen(path), OLD_HASH_SEED, &hash);
	return (hash % OLD_TABLE_SIZE);
}

/* it should be called with the mutex locked */
static struct old_entry *
old_find(const char *path)
{
	struct old_entry *e = old_table[old_index(path)];

	while (e != NULL && strcmp(e->path, path) != 0)
		e = e->next;
	return (e);
}

/* returns the id of the path, or 0 if it is not old */
static unsigned long
old_get(const char *path)
{
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&old_mutex_mem);
	struct old_entry *e;
	unsigned long id;

	ABT_mutex_lock(mutex);
	e = old_find(path);
	id = e != NULL ? e->id : 0;
	ABT_mutex_unlock(mutex);
	return (id);
}

/* removes the path unless it is added again after old_get() */
static void
old_remove(const char *path, unsigned long id)
{
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&old_mutex_mem);
	struct old_entry **p, *e;

	ABT_mutex_lock(mutex);
	e = old_find(path);
	if (e != NULL && e->id == id) {
		p = &old_table[old_index(path)];
		while (*p != e)
			p = &(*p)->next;
		*p = e->next;
		free(e);
	}
	ABT_mutex_unlock(mutex);
}

/*
 * called after chunk 0 has CHFS_FS_TRUNC.  The flush of chunk 1 is enqueued
 * even if this server does not have it, to truncate the backend file and to
 * remove the path from the table
 */
void
backend_old_add(char *path)
{
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&old_mutex_mem);
	size_t len = strlen(path) + 1;
	struct old_entry *e;
	static const char index[] = "1";
	char *key;
	int i;
	static const char diag[] = "backend_old_add";

	if (path_backend_root() == NULL)
		return;
	ABT_mutex_lock(mutex);
	e = old_find(path);
	if (e == NULL) {
		e = malloc(sizeof(*e) + len);
		if (e != NULL) {
			memcpy(e->path, path, len);
			i = old_index(path);
			e->next = old_table[i];
			old_table[i] = e;
		}
	}
	if (e != NULL)
		e->id = ++old_id;
	else
		log_error("%s: %s: no memory", diag, path);
	ABT_mutex_unlock(mutex);

	key = malloc(len + sizeof(index));
	if (key == NULL) {
		log_error("%s: %s: no memory", diag, path);
		return;
	}
	memcpy(key, path, len);
	memcpy(key + len, index, sizeof(index));
	fs_inode_flush_enq(key, len + sizeof(index));
	free(key);
}

/* returns 1 if the chunk in the backend should not be read */
int
backend_is_old(char *key, size_t key_size)
{
	return (key_index(key, key_size) > 0 && old_get(key) != 0);
}

static int
backend_truncate_pending_path(char *path);

/*
 * called before the flush of chunk 1 or later.  It should not be called
 * between kv_lock_flush_start() and kv_flush_end() to avoid a deadlock
 */
int
backend_truncate_pending(char *key, size_t key_size)
{
	struct fs_stat st;
	unsigned long id = old_get(key);
	int r;

	/* the chunk has CHFS_FS_TRUNC also after restart */
	if (id == 0 && (fs_inode_stat(key, key_size, CHFS_STAT_NOFOLLOW, &st)
		!= KV_SUCCESS || !(st.mode & CHFS_S_TRUNC)))
		return (KV_SUCCESS);
	r = backend_truncate_pending_path(key);
	if (r == KV_SUCCESS && id != 0)
		old_remove(key, id);
	return (r);
}

/* truncates the backend file for the client or another server */
int
backend_truncate_pending_chunk0(char *path, size_t size)
{
	int r;
	static const char diag[] = "backend_truncate_pending";

	kv_lock_flush_start(path, size, diag);
	r = backend_truncate_pending_local(path, size);
	kv_flush_end(path, size);
	return (r);
}

/*
 * does it by the server of chunk 0.
 */
static int
backend_truncate_pending_path(char *path)
{
	size_t size = strlen(path) + 1;
	struct fs_stat st;
	char *target;
	hg_return_t ret;
	int r;
	static const char diag[] = "backend_truncate_pending";

	if (ring_list_is_in_charge(path, size))
		return (backend_truncate_pending_chunk0(path, size));
	target = ring_list_lookup(path, size);
	if (target == NULL)
		return (KV_ERR_SERVER_DOWN);
	ret = fs_rpc_inode_stat(target, path, size, 0,
		CHFS_STAT_NO_BACKEND | CHFS_STAT_TRUNC_BACKEND, &st, &r);
	if (ret != HG_SUCCESS) {
		log_error("%s: %s at %s: %s", diag, path, target,
			HG_Error_to_string(ret));
		r = KV_ERR_SERVER_DOWN;
	}
	free(target);
	return (r == KV_ERR_NO_ENTRY ? KV_SUCCESS : r);
}
