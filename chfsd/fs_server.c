#include <stdlib.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <margo.h>
#include "config.h"
#include "path.h"
#include "ring.h"
#include "ring_types.h"
#include "ring_rpc.h"
#include "ring_list.h"
#include "kv_types.h"
#include "kv_err.h"
#include "kv.h"
#include "fs_types.h"
#include "fs_rpc.h"
#include "fs_hook.h"
#include "fs.h"
#include "backend.h"
#include "backend_local.h"
#include "flush.h"
#include "key.h"
#include "lock.h"
#include "log.h"

static struct {
	margo_instance_id mid;
	char *self;
} env;

DECLARE_MARGO_RPC_HANDLER(inode_create)
DECLARE_MARGO_RPC_HANDLER(inode_stat)
DECLARE_MARGO_RPC_HANDLER(inode_write)
DECLARE_MARGO_RPC_HANDLER(inode_write_rdma)
DECLARE_MARGO_RPC_HANDLER(inode_read)
#ifndef USE_ZERO_COPY_READ_RDMA
DECLARE_MARGO_RPC_HANDLER(inode_read_rdma)
#endif
DECLARE_MARGO_RPC_HANDLER(inode_copy_rdma)
DECLARE_MARGO_RPC_HANDLER(inode_truncate)
DECLARE_MARGO_RPC_HANDLER(inode_remove)
DECLARE_MARGO_RPC_HANDLER(inode_unlink_chunk_all)
DECLARE_MARGO_RPC_HANDLER(inode_sync)

void
fs_server_init(margo_instance_id mid, char *db_dir, size_t db_size, int timeout,
	int niothreads)
{
	hg_id_t create_rpc, stat_rpc, remove_rpc, copy_rdma_rpc;
	hg_id_t write_rpc, write_rdma_rpc, read_rpc, read_rdma_rpc = 0;
	hg_id_t truncate_rpc, unlink_all_rpc, sync_rpc;

	/* RPCs may be received before fs_server_init_more() returns */
	env.mid = mid;
	env.self = ring_get_self();
	create_rpc = MARGO_REGISTER(mid, "inode_create", fs_create_in_t,
		int32_t, inode_create);
	stat_rpc = MARGO_REGISTER(mid, "inode_stat", fs_stat_in_t,
		fs_stat_out_t, inode_stat);
	write_rpc = MARGO_REGISTER(mid, "inode_write", fs_write_in_t,
		kv_get_rdma_out_t, inode_write);
	write_rdma_rpc = MARGO_REGISTER(mid, "inode_write_rdma",
		fs_write_rdma_in_t, kv_get_rdma_out_t, inode_write_rdma);
	read_rpc = MARGO_REGISTER(mid, "inode_read", fs_read_in_t, kv_get_out_t,
		inode_read);
#ifndef USE_ZERO_COPY_READ_RDMA
	read_rdma_rpc = MARGO_REGISTER(mid, "inode_read_rdma",
		fs_read_rdma_in_t, kv_get_rdma_out_t, inode_read_rdma);
#endif
	copy_rdma_rpc = MARGO_REGISTER(mid, "inode_copy_rdma",
		fs_copy_rdma_in_t, int32_t, inode_copy_rdma);
	truncate_rpc = MARGO_REGISTER(mid, "inode_truncate", fs_truncate_in_t,
		int32_t, inode_truncate);
	remove_rpc = MARGO_REGISTER(mid, "inode_remove", kv_byte_t, int32_t,
		inode_remove);
	unlink_all_rpc = MARGO_REGISTER(mid, "inode_unlink_chunk_all",
		fs_unlink_all_t, int32_t, inode_unlink_chunk_all);
	sync_rpc = MARGO_REGISTER(mid, "inode_sync", void, int32_t, inode_sync);

	fs_client_init_internal(mid, timeout, create_rpc, stat_rpc, write_rpc,
		write_rdma_rpc, read_rpc, read_rdma_rpc, copy_rdma_rpc,
		truncate_rpc, remove_rpc, unlink_all_rpc, sync_rpc);
	fs_server_init_more(mid, db_dir, db_size, niothreads);
}

void
fs_server_term()
{
	fs_server_term_more();
	margo_finalize(env.mid);
}

static int
create_in_backend(fs_create_in_t *in)
{
	mode_t mode = MODE_MASK(in->mode);
	char *dst;
	int r;

	if (S_ISREG(mode))
		return (backend_write_key(in->key.v, mode, "", 0, 0));

	dst = path_backend(in->key.v);
	if (dst == NULL)
		return (KV_ERR_NO_SPACE);
	if (S_ISDIR(mode))
		r = backend_mkdir(dst, mode);
	else
		r = backend_symlink(in->value.v, dst);
	free(dst);
	return (r);
}

/*
 * creates an inode.  With CHFS_S_EXCL, it fails if the inode exists in CHFS
 * or in the backend.  The lock is recursive, and is also taken by
 * fs_inode_create(), so only one of concurrent creates succeeds
 */
static int
inode_create_local(fs_create_in_t *in)
{
	struct fs_stat sb;
	int excl = (in->mode & CHFS_S_EXCL) != 0, err = KV_ERR_NO_ENTRY;
	static const char diag[] = "inode_create_local";

	if (excl) {
		kv_lock(in->key.v, in->key.s, diag, in->value.s, 0);
		err = fs_inode_stat(in->key.v, in->key.s, 1, &sb);
		if (err == KV_ERR_NO_ENTRY)
			err = backend_stat(in->key.v, in->key.s,
				in->chunk_size, 1, &sb);
		if (err == KV_SUCCESS)
			err = KV_ERR_EXIST;
	}
	if (err == KV_ERR_NO_ENTRY || err == KV_ERR_NO_BACKEND_PATH)
		err = fs_inode_create(in->key.v, in->key.s, in->uid, in->gid,
			in->mode & ~CHFS_S_EXCL, in->chunk_size, in->value.v,
			in->value.s);
	/* the data written with CHFS_O_CACHE is already in the backend */
	if (err == KV_ERR_NO_SPACE &&
		!(FLAGS_FROM_MODE(in->mode) & CHFS_FS_CACHE)) {
		err = create_in_backend(in);
		/* the client truncates the chunk if it exists in CHFS */
		if (err == KV_SUCCESS && S_ISREG(MODE_MASK(in->mode)))
			err = KV_ERR_NO_SPACE;
	}
	if (excl)
		kv_unlock(in->key.v, in->key.s);
	return (err);
}

static void
inode_create(hg_handle_t h)
{
	hg_return_t ret;
	fs_create_in_t in;
	int32_t err = KV_SUCCESS;
	char *target;
	int index;
	static const char diag[] = "inode_create RPC";

	fs_server_rpc_begin((void *)inode_create, diag);
	ret = margo_get_input(h, &in);
	if (ret != HG_SUCCESS) {
		log_error("%s (get_input): %s", diag, HG_Error_to_string(ret));
		goto destroy;
	}
	index = key_index(in.key.v, in.key.s);
	log_debug("%s: key=%s index=%d", diag, (char *)in.key.v, index);

	target = ring_list_lookup(in.key.v, in.key.s);
	if (target && strcmp(env.self, target) != 0) {
		ret = fs_rpc_inode_create(target, in.key.v, in.key.s, in.uid,
			in.gid, in.mode, in.chunk_size, in.value.v, in.value.s,
			&err);
		if (ret != HG_SUCCESS) {
			log_error("%s (rpc_create) %s:%d: %s", diag,
				(char *)in.key.v, index,
				HG_Error_to_string(ret));
			err = KV_ERR_SERVER_DOWN;
		}
	} else
		err = inode_create_local(&in);
	free(target);
	if (err != KV_SUCCESS && err != KV_ERR_EXIST)
		log_error("%s: %s:%d: %s", diag, (char *)in.key.v, index,
				kv_err_string(err));

	ret = margo_free_input(h, &in);
	if (ret != HG_SUCCESS)
		log_error("%s (free_input): %s", diag, HG_Error_to_string(ret));

	ret = margo_respond(h, &err);
	if (ret != HG_SUCCESS)
		log_error("%s (respond): %s", diag, HG_Error_to_string(ret));
destroy:
	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy): %s", diag, HG_Error_to_string(ret));

	if (err == KV_ERR_SERVER_DOWN)
		ring_start_election();
	fs_server_rpc_end((void *)inode_create, diag);
}
DEFINE_MARGO_RPC_HANDLER(inode_create)

static void
inode_stat(hg_handle_t h)
{
	hg_return_t ret;
	struct fs_stat sb;
	fs_stat_in_t in;
	fs_stat_out_t out;
	char *target;
	int index;
	static const char diag[] = "inode_stat RPC";

	fs_server_rpc_begin((void *)inode_stat, diag);
	memset(&out, 0, sizeof(out));
	ret = margo_get_input(h, &in);
	if (ret != HG_SUCCESS) {
		log_error("%s (get_input): %s", diag, HG_Error_to_string(ret));
		goto destroy;
	}
	index = key_index(in.key.v, in.key.s);
	log_debug("%s: key=%s index=%d", diag, (char *)in.key.v, index);

	target = ring_list_lookup(in.key.v, in.key.s);
	if (target && strcmp(env.self, target) != 0) {
		ret = fs_rpc_inode_stat(target, in.key.v, in.key.s,
				in.chunk_size, in.flag, &sb, &out.err);
		if (ret != HG_SUCCESS) {
			log_error("%s (rpc_stat) %s:%d: %s", diag,
				(char *)in.key.v, index,
				HG_Error_to_string(ret));
			out.err = KV_ERR_SERVER_DOWN;
		}
	} else {
		out.err = fs_inode_stat(in.key.v, in.key.s, in.flag, &sb);
		if (out.err == KV_ERR_NO_ENTRY) {
			out.err = backend_stat(in.key.v, in.key.s,
					in.chunk_size, in.flag, &sb);
			if (out.err == KV_ERR_NO_BACKEND_PATH)
				out.err = KV_ERR_NO_ENTRY;
		}
	}
	free(target);
	if (out.err != KV_SUCCESS && out.err != KV_ERR_NO_ENTRY)
		log_error("%s: %s:%d: %s", diag, (char *)in.key.v, index,
				kv_err_string(out.err));

	ret = margo_free_input(h, &in);
	if (ret != HG_SUCCESS)
		log_error("%s (free_input): %s", diag, HG_Error_to_string(ret));

	log_debug("inode_stat: %s", kv_err_string(out.err));
	if (out.err == KV_SUCCESS)
		out.st = sb;

	ret = margo_respond(h, &out);
	if (ret != HG_SUCCESS)
		log_error("%s (respond): %s", diag, HG_Error_to_string(ret));
destroy:
	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy): %s", diag, HG_Error_to_string(ret));

	if (out.err == KV_ERR_SERVER_DOWN)
		ring_start_election();
	fs_server_rpc_end((void *)inode_stat, diag);
}
DEFINE_MARGO_RPC_HANDLER(inode_stat)

/*
 * writes a chunk back over the limit, which evicts the chunk.  If it fails,
 * the chunk stays dirty and is retried by the flush threads, but the error
 * such as no space or quota is reported so that the cache does not grow
 */
static int
fs_write_back(char *key, size_t key_size)
{
	int r = fs_inode_flush(key, key_size);

	switch (r) {
	case KV_ERR_NO_ENTRY:		/* it is removed concurrently */
	case KV_ERR_NO_BACKEND_PATH:	/* it is only in the cache */
		return (KV_SUCCESS);
	case KV_ERR_PARTIAL_WRITE:
		return (KV_ERR_NO_SPACE);
	default:
		return (r);
	}
}

/* returns 1 if the backend has the data written with CHFS_O_CACHE */
static int
is_in_backend(char *key, size_t key_size, size_t size, off_t offset,
	size_t chunk_size)
{
	struct fs_stat sb;

	return (backend_stat(key, key_size, chunk_size, 0, &sb) == KV_SUCCESS
		&& offset + size <= sb.size);
}

/* returns 1 if a write replaces all data of the chunk in the backend */
static int
is_replacing_backend(char *key, size_t key_size, size_t size, off_t offset,
	size_t chunk_size)
{
	struct fs_stat sb;

	return (offset == 0 && backend_stat(key, key_size, chunk_size, 0, &sb)
		== KV_SUCCESS && size >= sb.size);
}

/*
 * returns 1 if an evicted chunk can be written by write_evicted().  The offset
 * should not be larger than the size of the chunk, since the backend may have
 * old data beyond the size
 */
static int
is_writable_evicted(struct fs_stat *sb, off_t offset)
{
	return ((FLAGS_FROM_MODE(sb->mode) & CHFS_FS_EVICTED) &&
		offset <= sb->size);
}

/*
 * writes an evicted chunk to the backend without reading it back.  It is
 * clean, so no flush writes older data after that.  The key should be locked
 */
static int
write_evicted(char *key, size_t key_size, const void *buf, size_t *size,
	off_t offset, struct fs_stat *sb)
{
	struct timespec times[2];
	char *dst;
	int r;

	if (offset >= sb->chunk_size) {
		*size = 0;
		return (KV_SUCCESS);
	}
	if (offset + *size > sb->chunk_size)
		*size = sb->chunk_size - offset;
	dst = path_backend(key);
	if (dst == NULL)
		return (KV_ERR_IO);
	r = backend_write(dst, O_WRONLY, MODE_MASK(sb->mode), buf, *size,
		key_index(key, key_size) * sb->chunk_size + offset);
	free(dst);
	if (r == KV_ERR_PARTIAL_WRITE)
		return (KV_ERR_NO_SPACE);
	if (r == KV_SUCCESS && offset + *size > sb->size)
		r = fs_inode_extend_evicted(key, key_size, offset + *size);
	if (r == KV_SUCCESS) {
		clock_gettime(CLOCK_REALTIME, &times[0]);
		times[1] = times[0];
		fs_inode_utimensat(key, key_size, times);
	}
	return (r);
}

/*
 * writes an evicted chunk at any offset.  Zero is written between the size of
 * the chunk and the offset, since the backend may have old data
 */
static int
write_evicted_fill(char *key, size_t key_size, const void *buf, size_t *size,
	off_t offset, struct fs_stat *sb)
{
	size_t fill_size;
	void *zero;
	int r;

	if (offset > sb->size) {
		fill_size = offset - sb->size;
		zero = calloc(fill_size, 1);
		if (zero == NULL)
			return (KV_ERR_NO_MEMORY);
		r = write_evicted(key, key_size, zero, &fill_size, sb->size,
			sb);
		free(zero);
		if (r != KV_SUCCESS)
			return (r);
		sb->size = offset;
	}
	return (write_evicted(key, key_size, buf, size, offset, sb));
}

/*
 * evicts a clean chunk, or a chunk without data.  When the chunk was not
 * cached before the write, the rest of the chunk is in the backend.  Returns
 * KV_ERR_NO_SPACE if it is not evicted.  The key should be locked
 */
static int
evict_chunk(char *key, size_t key_size, int is_new, struct fs_stat *sb)
{
	struct fs_stat bsb;
	int r;

	fs_inode_evict(key, key_size, sb->chunk_size);
	r = fs_inode_stat(key, key_size, 1, sb);
	if (r != KV_SUCCESS)
		return (r);
	if (!(FLAGS_FROM_MODE(sb->mode) & CHFS_FS_EVICTED))
		return (KV_ERR_NO_SPACE);
	if (is_new && backend_stat(key, key_size, sb->chunk_size, 0, &bsb) ==
		KV_SUCCESS) {
		if (bsb.size > sb->chunk_size)
			bsb.size = sb->chunk_size;
		if (bsb.size > sb->size) {
			r = fs_inode_extend_evicted(key, key_size, bsb.size);
			sb->size = bsb.size;
		}
	}
	return (r);
}

/*
 * creates a clean chunk without data to keep the metadata.  If an empty chunk
 * exists, it is no longer evicted
 */
static int
create_empty_chunk(char *key, size_t key_size, uint32_t emode,
	size_t chunk_size, struct fs_stat *sb)
{
	size_t size = 0;
	int r;

	r = fs_inode_write(key, key_size, "", &size, 0, emode | CHFS_O_CACHE,
		chunk_size);
	if (r == KV_SUCCESS)
		r = fs_inode_stat(key, key_size, 1, sb);
	return (r);
}

/* a concurrent write may make the chunk dirty again after the flush */
#define NO_SPACE_RETRY_MAX	10

/*
 * flushes a dirty chunk, and locks the key.  The key is locked only when it
 * returns KV_SUCCESS.  The chunk is not dirty, or does not exist
 */
static int
lock_clean_chunk(char *key, size_t key_size, size_t size, off_t offset)
{
	struct fs_stat sb;
	int r, i;
	static const char diag[] = "lock_clean_chunk";

	for (i = 0; i < NO_SPACE_RETRY_MAX; ++i) {
		kv_lock_write(key, key_size, diag, size, offset);
		r = fs_inode_stat(key, key_size, 1, &sb);
		if (r != KV_SUCCESS ||
			!(FLAGS_FROM_MODE(sb.mode) & CHFS_FS_DIRTY))
			return (KV_SUCCESS);
		kv_unlock(key, key_size);
		r = fs_write_back(key, key_size);
		if (r != KV_SUCCESS)
			return (r);
	}
	return (KV_ERR_NO_SPACE);
}

/*
 * there is no space for the chunk.  The data written before is flushed and
 * evicted, and then the data is written to the backend.  The metadata such as
 * the size is kept in the chunk.  The key should not be locked, since the
 * flush waits for another flush that may wait for the lock.  When it returns
 * KV_ERR_NO_SPACE, the client writes the backend
 */
static int
write_no_space(char *key, size_t key_size, const void *buf, size_t *size,
	off_t offset, uint32_t emode, size_t chunk_size, int is_new)
{
	struct fs_stat sb;
	char *dst = path_backend(key);
	int r, created;

	if (dst == NULL)
		return (KV_ERR_NO_SPACE);
	free(dst);

	r = lock_clean_chunk(key, key_size, *size, offset);
	if (r != KV_SUCCESS)
		return (r);

	r = fs_inode_stat(key, key_size, 1, &sb);
	created = r == KV_ERR_NO_ENTRY;
	if (created)
		r = create_empty_chunk(key, key_size, emode, chunk_size, &sb);
	if (r == KV_SUCCESS)
		r = evict_chunk(key, key_size, is_new || created, &sb);
	if (r == KV_SUCCESS) {
		r = write_evicted_fill(key, key_size, buf, size, offset, &sb);
		/* an empty chunk is not evicted, since it cannot be read */
		if (r != KV_SUCCESS && !created && sb.size == 0)
			create_empty_chunk(key, key_size, emode, chunk_size,
				&sb);
	} else
		r = KV_ERR_NO_SPACE;
	/* the client creates the file in the backend */
	if (r == KV_ERR_NO_ENTRY)
		r = KV_ERR_NO_SPACE;
	/* the chunk without data hides the data written by the client */
	if (r != KV_SUCCESS && created)
		fs_inode_remove(key, key_size);
	kv_unlock(key, key_size);
	return (r);
}

/* returns 1 if a write of req bytes failed, or was short, by no space */
static int
is_no_space(int r, size_t size, size_t req, off_t offset, size_t chunk_size)
{
	return (r == KV_ERR_NO_SPACE ||
		(r == KV_SUCCESS && size < req && offset + size < chunk_size));
}

static int
fs_write(char *key, size_t key_size, const void *buf, size_t *size,
	off_t offset, uint32_t emode, size_t chunk_size)
{
	struct fs_stat sb;
	size_t req = *size;
	int is_cache = (emode & CHFS_O_CACHE) != 0;
	int r = KV_SUCCESS, over, is_new = 0;
	static const char diag[] = "fs_write";

	if (path_backend_root() == NULL)
		return (fs_inode_write(key, key_size, buf, size, offset, emode,
			chunk_size));

	kv_lock_write(key, key_size, diag, *size, offset);
	/*
	 * a chunk only in the backend is read back unless the write covers
	 * the whole chunk.  Otherwise, the rest of the chunk is hidden
	 */
	if (offset > 0 || *size < chunk_size) {
		r = fs_inode_stat(key, key_size, 1, &sb);
		if (r == KV_SUCCESS && !is_cache &&
			is_writable_evicted(&sb, offset) &&
			fs_inode_is_over_limit(sb.chunk_size)) {
			r = write_evicted(key, key_size, buf, size, offset,
				&sb);
			kv_unlock(key, key_size);
			return (r);
		}
		is_new = r != KV_SUCCESS;
		if (is_new || (FLAGS_FROM_MODE(sb.mode) & CHFS_FS_EVICTED))
			r = backend_read_back_local(key, key_size, chunk_size);
		/* the data that cannot be read back is not necessary */
		if (r == KV_ERR_NO_SPACE && is_new && is_replacing_backend(key,
			key_size, *size, offset, chunk_size))
			r = KV_SUCCESS;
	}
	if (r == KV_SUCCESS)
		r = fs_inode_write(key, key_size, buf, size, offset, emode,
			chunk_size);
	if (!is_cache && is_no_space(r, *size, req, offset, chunk_size)) {
		kv_unlock(key, key_size);
		*size = req;
		return (write_no_space(key, key_size, buf, size, offset,
			emode, chunk_size, is_new));
	}
	over = r == KV_SUCCESS && fs_inode_is_over_limit(0);
	/* chstagein.  The data is clean, and is not flushed */
	if (over && is_cache &&
		is_in_backend(key, key_size, *size, offset, chunk_size))
		fs_inode_evict(key, key_size, chunk_size);
	kv_unlock(key, key_size);
	if (over && !is_cache)
		r = fs_write_back(key, key_size);
	return (r);
}

static void
inode_write(hg_handle_t h)
{
	hg_return_t ret;
	fs_write_in_t in;
	kv_get_rdma_out_t out;
	char *target;
	int index;
	static const char diag[] = "inode_write RPC";

	fs_server_rpc_begin((void *)inode_write, diag);
	memset(&out, 0, sizeof(out));
	ret = margo_get_input(h, &in);
	if (ret != HG_SUCCESS) {
		log_error("%s (get_input): %s", diag, HG_Error_to_string(ret));
		goto destroy;
	}
	index = key_index(in.key.v, in.key.s);
	log_debug("%s: key=%s index=%d", diag, (char *)in.key.v, index);

	out.value_size = in.value.s;
	target = ring_list_lookup(in.key.v, in.key.s);
	if (target && strcmp(env.self, target) != 0) {
		ret = fs_rpc_inode_write(target, in.key.v, in.key.s, in.value.v,
			&out.value_size, in.offset, in.mode, in.chunk_size,
			&out.err);
		if (ret != HG_SUCCESS) {
			log_error("%s (rpc_write) %s:%d: %s", diag,
				(char *)in.key.v, index,
				HG_Error_to_string(ret));
			out.err = KV_ERR_SERVER_DOWN;
		}
	} else
		out.err = fs_write(in.key.v, in.key.s, in.value.v,
			&out.value_size, in.offset, in.mode, in.chunk_size);
	free(target);
	if (out.err != KV_SUCCESS)
		log_error("%s: %s:%d: %s", diag, (char *)in.key.v, index,
				kv_err_string(out.err));

	ret = margo_free_input(h, &in);
	if (ret != HG_SUCCESS)
		log_error("%s (free_input): %s", diag, HG_Error_to_string(ret));

	ret = margo_respond(h, &out);
	if (ret != HG_SUCCESS)
		log_error("%s (respond): %s", diag, HG_Error_to_string(ret));
destroy:
	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy): %s", diag, HG_Error_to_string(ret));

	if (out.err == KV_ERR_SERVER_DOWN)
		ring_start_election();
	fs_server_rpc_end((void *)inode_write, diag);
}
DEFINE_MARGO_RPC_HANDLER(inode_write)

static void
inode_write_rdma(hg_handle_t h)
{
	hg_return_t ret;
	fs_write_rdma_in_t in;
	kv_get_rdma_out_t out;
	char *target;
	margo_instance_id mid = margo_hg_handle_get_instance(h);
	hg_addr_t client_addr;
	hg_bulk_t bulk;
	void *buf;
	int index;
	static const char diag[] = "inode_write_rdma RPC";

	fs_server_rpc_begin((void *)inode_write_rdma, diag);
	memset(&out, 0, sizeof(out));
	ret = margo_get_input(h, &in);
	if (ret != HG_SUCCESS) {
		log_error("%s (get_input): %s", diag, HG_Error_to_string(ret));
		goto destroy;
	}
	index = key_index(in.key.v, in.key.s);
	log_debug("%s: key=%s index=%d", diag, (char *)in.key.v, index);

	out.value_size = in.value_size;
	if (out.value_size == 0) {
		out.err = KV_SUCCESS;
		goto free_input;
	}
	ret = margo_addr_lookup(mid, in.client, &client_addr);
	if (ret != HG_SUCCESS) {
		log_error("%s (lookup): %s", diag, HG_Error_to_string(ret));
		out.err = KV_ERR_LOOKUP;
		goto free_input;
	}

	target = ring_list_lookup(in.key.v, in.key.s);
	if (target && strcmp(env.self, target) != 0) {
		ret = fs_rpc_inode_write_rdma_bulk(target, in.key.v, in.key.s,
			in.client, in.value, &out.value_size, in.offset,
			in.mode, in.chunk_size, &out.err);
		if (ret != HG_SUCCESS) {
			log_error("%s (rpc_write_rdma_bulk) %s:%d: %s", diag,
				(char *)in.key.v, index,
				HG_Error_to_string(ret));
			out.err = KV_ERR_SERVER_DOWN;
		}
	} else {
		buf = malloc(out.value_size);
		if (buf == NULL) {
			log_error("%s: no memory", diag);
			out.err = KV_ERR_NO_MEMORY;
			goto free_target;
		}
		ret = margo_bulk_create(mid, 1, &buf, &out.value_size,
			HG_BULK_WRITE_ONLY, &bulk);
		if (ret != HG_SUCCESS) {
			log_error("%s (bulk_create): %s", diag,
				HG_Error_to_string(ret));
			out.err = KV_ERR_BULK_CREATE;
			goto free_buf;
		}
		ret = margo_bulk_transfer(mid, HG_BULK_PULL, client_addr,
			in.value, 0, bulk, 0, out.value_size);
		if (ret != HG_SUCCESS) {
			log_error("%s (bulk_transfer): %s", diag,
				HG_Error_to_string(ret));
			out.err = KV_ERR_BULK_TRANSFER;
		}
		ret = margo_bulk_free(bulk);
		if (ret != HG_SUCCESS)
			log_error("%s (bulk_free): %s", diag,
				HG_Error_to_string(ret));
		if (out.err == 0)
			out.err = fs_write(in.key.v, in.key.s, buf,
				&out.value_size, in.offset, in.mode,
				in.chunk_size);
free_buf:
		free(buf);
	}
free_target:
	free(target);
	margo_addr_free(mid, client_addr);
	if (out.err != KV_SUCCESS)
		log_error("%s: %s:%d: %s", diag, (char *)in.key.v, index,
				kv_err_string(out.err));
free_input:
	ret = margo_free_input(h, &in);
	if (ret != HG_SUCCESS)
		log_error("%s (free_input): %s", diag, HG_Error_to_string(ret));

	ret = margo_respond(h, &out);
	if (ret != HG_SUCCESS)
		log_error("%s (respond) %s", diag, HG_Error_to_string(ret));
destroy:
	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy) %s", diag, HG_Error_to_string(ret));

	if (out.err == KV_ERR_SERVER_DOWN)
		ring_start_election();
	fs_server_rpc_end((void *)inode_write_rdma, diag);
}
DEFINE_MARGO_RPC_HANDLER(inode_write_rdma)

static void
inode_read(hg_handle_t h)
{
	hg_return_t ret;
	fs_read_in_t in;
	kv_get_out_t out;
	char *target;
	int index;
	static const char diag[] = "inode_read RPC";

	fs_server_rpc_begin((void *)inode_read, diag);
	memset(&out, 0, sizeof(out));
	ret = margo_get_input(h, &in);
	if (ret != HG_SUCCESS) {
		log_error("%s (get_input): %s", diag, HG_Error_to_string(ret));
		goto destroy;
	}
	index = key_index(in.key.v, in.key.s);
	log_debug("%s: key=%s index=%d", diag, (char *)in.key.v, index);

	out.value.s = in.size;
	out.value.v = malloc(out.value.s);
	if (out.value.s == 0) {
		out.err = KV_SUCCESS;
		goto free_input;
	}
	if (out.value.v == NULL) {
		log_error("%s: no memory", diag);
		out.value.s = 0;
		out.err = KV_ERR_NO_MEMORY;
		goto free_input;
	}
	target = ring_list_lookup(in.key.v, in.key.s);
	if (target && strcmp(env.self, target) != 0) {
		ret = fs_rpc_inode_read(target, in.key.v, in.key.s,
			out.value.v, &out.value.s, in.offset,
			in.chunk_size, &out.err);
		if (ret != HG_SUCCESS) {
			log_error("%s (rpc_read) %s:%d: %s", diag,
				(char *)in.key.v, index,
				HG_Error_to_string(ret));
			out.err = KV_ERR_SERVER_DOWN;
		}
	} else {
		if (path_backend_root())
			kv_lock(in.key.v, in.key.s, diag, out.value.s,
				in.offset);
		out.err = fs_inode_read(in.key.v, in.key.s, out.value.v,
			&out.value.s, in.offset);
		if (path_backend_root() && out.err == KV_ERR_NO_ENTRY &&
			in.chunk_size != CHUNK_SIZE_READLINK) {
			size_t cs;
			char *bdata = backend_read_cache_local(
				in.key.v, in.key.s, in.chunk_size, NULL, &cs);

			if (bdata != NULL) {
				if (cs > in.offset) {
					if (in.offset + in.size > cs)
						out.value.s = cs - in.offset;
					memcpy(out.value.v, bdata + in.offset,
						out.value.s);
				} else
					out.value.s = 0;
				free(bdata);
				out.err = KV_SUCCESS;
			} else if (fs_inode_is_evicted(in.key.v, in.key.s))
				out.err = KV_ERR_IO;
		}
		if (path_backend_root())
			kv_unlock(in.key.v, in.key.s);
	}
	free(target);
	if (out.err != KV_SUCCESS && out.err != KV_ERR_NO_ENTRY)
		log_error("%s: %s:%d: %s", diag, (char *)in.key.v, index,
				kv_err_string(out.err));
free_input:
	ret = margo_free_input(h, &in);
	if (ret != HG_SUCCESS)
		log_error("%s (free_input): %s", diag, HG_Error_to_string(ret));

	ret = margo_respond(h, &out);
	if (ret != HG_SUCCESS)
		log_error("%s (respond): %s", diag, HG_Error_to_string(ret));
	free(out.value.v);
destroy:
	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy): %s", diag, HG_Error_to_string(ret));

	if (out.err == KV_ERR_SERVER_DOWN)
		ring_start_election();
	fs_server_rpc_end((void *)inode_read, diag);
}
DEFINE_MARGO_RPC_HANDLER(inode_read)

#ifndef USE_ZERO_COPY_READ_RDMA
static void
inode_read_rdma(hg_handle_t h)
{
	hg_return_t ret;
	fs_read_rdma_in_t in;
	kv_get_rdma_out_t out;
	char *target;
	margo_instance_id mid = margo_hg_handle_get_instance(h);
	hg_addr_t client_addr;
	hg_bulk_t bulk;
	void *buf;
	int index;
	static const char diag[] = "inode_read_rdma RPC";

	fs_server_rpc_begin((void *)inode_read_rdma, diag);
	memset(&out, 0, sizeof(out));
	ret = margo_get_input(h, &in);
	if (ret != HG_SUCCESS) {
		log_error("%s (get_input): %s", diag, HG_Error_to_string(ret));
		goto destroy;
	}
	index = key_index(in.key.v, in.key.s);
	log_debug("%s: key=%s index=%d", diag, (char *)in.key.v, index);

	out.value_size = in.value_size;
	if (out.value_size == 0) {
		out.err = KV_SUCCESS;
		goto free_input;
	}
	ret = margo_addr_lookup(mid, in.client, &client_addr);
	if (ret != HG_SUCCESS) {
		log_error("%s (lookup): %s", diag, HG_Error_to_string(ret));
		out.err = KV_ERR_LOOKUP;
		goto free_input;
	}

	target = ring_list_lookup(in.key.v, in.key.s);
	if (target && strcmp(env.self, target) != 0) {
		ret = fs_rpc_inode_read_rdma_bulk(target, in.key.v, in.key.s,
			in.client, in.value, &out.value_size, in.offset,
			in.chunk_size, &out.err);
		if (ret != HG_SUCCESS) {
			log_error("%s (rpc_read_rdma_bulk) %s:%d: %s", diag,
				(char *)in.key.v, index,
				HG_Error_to_string(ret));
			out.err = KV_ERR_SERVER_DOWN;
		}
	} else {
		buf = malloc(out.value_size);
		if (buf == NULL) {
			log_error("%s: no memory", diag);
			out.err = KV_ERR_NO_MEMORY;
			goto free_target;
		}
		if (path_backend_root())
			kv_lock(in.key.v, in.key.s, diag, out.value_size,
				in.offset);
		out.err = fs_inode_read(in.key.v, in.key.s, buf,
			&out.value_size, in.offset);
		if (path_backend_root() && out.err == KV_ERR_NO_ENTRY) {
			size_t cs;
			char *bdata = backend_read_cache_local(
				in.key.v, in.key.s, in.chunk_size, NULL, &cs);

			if (bdata != NULL) {
				if (cs > in.offset) {
					if (in.offset + in.value_size > cs)
						out.value_size = cs - in.offset;
					memcpy(buf, bdata + in.offset,
						out.value_size);
				} else
					out.value_size = 0;
				free(bdata);
				out.err = KV_SUCCESS;
			} else if (fs_inode_is_evicted(in.key.v, in.key.s))
				out.err = KV_ERR_IO;
		}
		if (path_backend_root())
			kv_unlock(in.key.v, in.key.s);
		if (out.err == KV_SUCCESS && out.value_size > 0) {
			ret = margo_bulk_create(mid, 1, &buf, &out.value_size,
				HG_BULK_READ_ONLY, &bulk);
			if (ret != HG_SUCCESS) {
				log_error("%s (bulk_create): %s", diag,
					HG_Error_to_string(ret));
				out.err = KV_ERR_BULK_CREATE;
				goto free_buf;
			}
			ret = margo_bulk_transfer(mid, HG_BULK_PUSH,
				client_addr, in.value, 0, bulk, 0,
				out.value_size);
			if (ret != HG_SUCCESS) {
				log_error("%s (bulk_transfer): %s", diag,
					HG_Error_to_string(ret));
				out.err = KV_ERR_BULK_TRANSFER;
			}
			ret = margo_bulk_free(bulk);
			if (ret != HG_SUCCESS)
				log_error("%s (bulk_free): %s", diag,
					HG_Error_to_string(ret));
		}
free_buf:
		free(buf);
	}
free_target:
	free(target);
	margo_addr_free(mid, client_addr);
	if (out.err != KV_SUCCESS && out.err != KV_ERR_NO_ENTRY)
		log_error("%s: %s:%d: %s", diag, (char *)in.key.v, index,
				kv_err_string(out.err));
free_input:
	ret = margo_free_input(h, &in);
	if (ret != HG_SUCCESS)
		log_error("%s (free_input): %s", diag, HG_Error_to_string(ret));

	ret = margo_respond(h, &out);
	if (ret != HG_SUCCESS)
		log_error("%s (respond) %s", diag, HG_Error_to_string(ret));
destroy:
	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy) %s", diag, HG_Error_to_string(ret));

	if (out.err == KV_ERR_SERVER_DOWN)
		ring_start_election();
	fs_server_rpc_end((void *)inode_read_rdma, diag);
}
DEFINE_MARGO_RPC_HANDLER(inode_read_rdma)
#endif

static void
inode_copy_rdma(hg_handle_t h)
{
	hg_return_t ret;
	fs_copy_rdma_in_t in;
	int32_t out = KV_SUCCESS;
	char *target;
	margo_instance_id mid = margo_hg_handle_get_instance(h);
	hg_addr_t client_addr;
	hg_bulk_t bulk;
	void *buf;
	int index;
	static const char diag[] = "inode_copy_rdma RPC";

	fs_server_rpc_begin((void *)inode_copy_rdma, diag);
	ret = margo_get_input(h, &in);
	if (ret != HG_SUCCESS) {
		log_error("%s (get_input): %s", diag, HG_Error_to_string(ret));
		goto destroy;
	}
	index = key_index(in.key.v, in.key.s);
	log_debug("%s: key=%s index=%d", diag, (char *)in.key.v, index);

	ret = margo_addr_lookup(mid, in.client, &client_addr);
	if (ret != HG_SUCCESS) {
		log_error("%s (lookup): %s", diag, HG_Error_to_string(ret));
		out = KV_ERR_LOOKUP;
		goto free_input;
	}

	if (in.flag == 0) {
		/* may forward RPC */
		target = ring_list_lookup(in.key.v, in.key.s);
		if (target && strcmp(env.self, target) != 0) {
			ret = fs_rpc_inode_copy_rdma_bulk(target,
				in.key.v, in.key.s, in.client, &in.stat,
				in.value, in.value_size, &out);
			if (ret != HG_SUCCESS) {
				log_error("%s (rpc_copy_rdma_bulk) %s:%d: %s",
					diag, (char *)in.key.v, index,
					HG_Error_to_string(ret));
				out = KV_ERR_SERVER_DOWN;
			}
			free(target);
			goto free_addr;
		}
		free(target);
	}

	buf = malloc(in.value_size);
	if (buf == NULL) {
		log_error("%s: no memory", diag);
		out = KV_ERR_NO_MEMORY;
		goto free_addr;
	}
	ret = margo_bulk_create(mid, 1, &buf, &in.value_size,
		HG_BULK_WRITE_ONLY, &bulk);
	if (ret != HG_SUCCESS) {
		log_error("%s (bulk_create): %s", diag,
			HG_Error_to_string(ret));
		out = KV_ERR_BULK_CREATE;
		goto free_buf;
	}
	ret = margo_bulk_transfer(mid, HG_BULK_PULL, client_addr,
		in.value, 0, bulk, 0, in.value_size);
	if (ret != HG_SUCCESS) {
		log_error("%s (bulk_transfer): %s", diag,
			HG_Error_to_string(ret));
		out = KV_ERR_BULK_TRANSFER;
	}
	ret = margo_bulk_free(bulk);
	if (ret != HG_SUCCESS)
		log_error("%s (bulk_free): %s", diag, HG_Error_to_string(ret));
	if (out == KV_SUCCESS)
		out = fs_inode_create_stat(in.key.v, in.key.s, &in.stat,
			buf, in.value_size);
free_buf:
	free(buf);

free_addr:
	margo_addr_free(mid, client_addr);
	if (out != KV_SUCCESS)
		log_error("%s: %s:%d: %s", diag, (char *)in.key.v, index,
				kv_err_string(out));
free_input:
	ret = margo_free_input(h, &in);
	if (ret != HG_SUCCESS)
		log_error("%s (free_input): %s", diag, HG_Error_to_string(ret));

	ret = margo_respond(h, &out);
	if (ret != HG_SUCCESS)
		log_error("%s (respond) %s", diag, HG_Error_to_string(ret));
destroy:
	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy) %s", diag, HG_Error_to_string(ret));

	if (out == KV_ERR_SERVER_DOWN)
		ring_start_election();
	fs_server_rpc_end((void *)inode_copy_rdma, diag);
}
DEFINE_MARGO_RPC_HANDLER(inode_copy_rdma)

static int
fs_truncate(char *key, size_t key_size, off_t len)
{
	struct fs_stat sb;
	int r = KV_SUCCESS;
	static const char diag[] = "fs_truncate";

	if (path_backend_root())
		kv_lock(key, key_size, diag, len, 0);
	/* the rest of an evicted chunk is necessary */
	if (path_backend_root() && len > 0 &&
		fs_inode_stat(key, key_size, 1, &sb) == KV_SUCCESS &&
		(FLAGS_FROM_MODE(sb.mode) & CHFS_FS_EVICTED))
		r = backend_read_back_local(key, key_size, sb.chunk_size);
	if (r == KV_SUCCESS)
		r = fs_inode_truncate(key, key_size, len);
	if (path_backend_root())
		kv_unlock(key, key_size);
	return (r);
}

static void
inode_truncate(hg_handle_t h)
{
	hg_return_t ret;
	fs_truncate_in_t in;
	int32_t err = KV_SUCCESS;
	char *target;
	int index;
	static const char diag[] = "inode_truncate RPC";

	fs_server_rpc_begin((void *)inode_truncate, diag);
	ret = margo_get_input(h, &in);
	if (ret != HG_SUCCESS) {
		log_error("%s (get_input): %s", diag, HG_Error_to_string(ret));
		goto destroy;
	}
	index = key_index(in.key.v, in.key.s);
	log_debug("%s: key=%s index=%d, len=%ld", diag, (char *)in.key.v,
			index, in.len);

	target = ring_list_lookup(in.key.v, in.key.s);
	if (target && strcmp(env.self, target) != 0) {
		ret = fs_rpc_inode_truncate(target, in.key.v, in.key.s, in.len,
			&err);
		if (ret != HG_SUCCESS) {
			log_error("%s (rpc_truncate) %s:%d: %s", diag,
				(char *)in.key.v, index,
				HG_Error_to_string(ret));
			err = KV_ERR_SERVER_DOWN;
		}
	} else {
		err = fs_truncate(in.key.v, in.key.s, in.len);
		if (err == KV_ERR_NO_ENTRY) {
			err = backend_stat(in.key.v, in.key.s, 0, 0, NULL);
			if (err == KV_ERR_NO_BACKEND_PATH)
				err = KV_ERR_NO_ENTRY;
		}
	}
	free(target);
	if (err != KV_SUCCESS)
		log_error("%s: %s:%d: %s", diag, (char *)in.key.v, index,
				kv_err_string(err));

	ret = margo_free_input(h, &in);
	if (ret != HG_SUCCESS)
		log_error("%s (free_input): %s", diag, HG_Error_to_string(ret));

	ret = margo_respond(h, &err);
	if (ret != HG_SUCCESS)
		log_error("%s (respond): %s", diag, HG_Error_to_string(ret));
destroy:
	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy): %s", diag, HG_Error_to_string(ret));

	if (err == KV_ERR_SERVER_DOWN)
		ring_start_election();
	fs_server_rpc_end((void *)inode_truncate, diag);
}
DEFINE_MARGO_RPC_HANDLER(inode_truncate)

static void
inode_remove(hg_handle_t h)
{
	hg_return_t ret;
	kv_byte_t key;
	int32_t err = KV_SUCCESS;
	char *target;
	int index;
	static const char diag[] = "inode_remove RPC";

	fs_server_rpc_begin((void *)inode_remove, diag);
	ret = margo_get_input(h, &key);
	if (ret != HG_SUCCESS) {
		log_error("%s (get_input): %s", diag, HG_Error_to_string(ret));
		goto destroy;
	}
	index = key_index(key.v, key.s);
	log_debug("%s: key=%s index=%d", diag, (char *)key.v, index);

	target = ring_list_lookup(key.v, key.s);
	if (target && strcmp(env.self, target) != 0) {
		ret = fs_rpc_inode_remove(target, key.v, key.s, &err);
		if (ret != HG_SUCCESS) {
			log_error("%s (rpc_remove) %s:%d: %s", diag,
				(char *)key.v, index,
				HG_Error_to_string(ret));
			err = KV_ERR_SERVER_DOWN;
		}
	} else
		err = fs_inode_remove(key.v, key.s);
	free(target);
	/* when index > 0, KV_ERR_NO_ENTRY is norm */
	if (err != KV_SUCCESS && index == 0)
		log_error("%s: %s:%d: %s", diag, (char *)key.v, index,
				kv_err_string(err));

	ret = margo_free_input(h, &key);
	if (ret != HG_SUCCESS)
		log_error("%s (free_input): %s", diag, HG_Error_to_string(ret));

	ret = margo_respond(h, &err);
	if (ret != HG_SUCCESS)
		log_error("%s (respond): %s", diag, HG_Error_to_string(ret));
destroy:
	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy): %s", diag, HG_Error_to_string(ret));

	if (err == KV_ERR_SERVER_DOWN)
		ring_start_election();
	fs_server_rpc_end((void *)inode_remove, diag);
}
DEFINE_MARGO_RPC_HANDLER(inode_remove)

static void
inode_unlink_chunk_all(hg_handle_t h)
{
	hg_return_t ret;
	fs_unlink_all_t in;
	int32_t out = KV_SUCCESS;
	static const char diag[] = "inode_unlink_chunk_all RPC";

	fs_server_rpc_begin((void *)inode_unlink_chunk_all, diag);
	ret = margo_get_input(h, &in);
	if (ret != HG_SUCCESS) {
		log_error("%s (get_input): %s", diag, HG_Error_to_string(ret));
		goto destroy;
	}
	log_debug("%s: path=%s index=%d", diag, in.path, in.index);

	fs_inode_unlink_chunk_all(in.path, in.index);

	ret = margo_free_input(h, &in);
	if (ret != HG_SUCCESS)
		log_error("%s (free_input): %s", diag, HG_Error_to_string(ret));

	ret = margo_respond(h, &out);
	if (ret != HG_SUCCESS)
		log_error("%s (respond): %s", diag, HG_Error_to_string(ret));
destroy:
	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy): %s", diag, HG_Error_to_string(ret));
	fs_server_rpc_end((void *)inode_unlink_chunk_all, diag);
}
DEFINE_MARGO_RPC_HANDLER(inode_unlink_chunk_all)

#ifndef USE_ZERO_COPY_READ_RDMA
void
inode_copy_all(void)
{
}
#endif

static void
inode_sync(hg_handle_t h)
{
	hg_return_t ret;
	int32_t err = KV_SUCCESS;
	static const char diag[] = "inode_sync RPC";

	log_debug("%s", diag);
	fs_inode_flush_sync();

	ret = margo_respond(h, &err);
	if (ret != HG_SUCCESS)
		log_error("%s (respond): %s", diag, HG_Error_to_string(ret));

	ret = margo_destroy(h);
	if (ret != HG_SUCCESS)
		log_error("%s (destroy): %s", diag, HG_Error_to_string(ret));
}
DEFINE_MARGO_RPC_HANDLER(inode_sync)
