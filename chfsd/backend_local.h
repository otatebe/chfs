char *backend_read_cache_local(char *path, size_t psize, size_t chunk_size,
	struct fs_stat *st, size_t *size);
int backend_truncate_pending_local(char *key, size_t key_size);
void backend_old_add(char *path);
int backend_is_old(char *key, size_t key_size);
int backend_truncate_pending(char *key, size_t key_size);
int backend_truncate_pending_chunk0(char *path, size_t size);
