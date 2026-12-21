char *backend_read_cache_local(char *path, size_t psize, size_t chunk_size,
	struct fs_stat *st, size_t *size);
int backend_truncate_local(const char *dst, char *key, size_t key_size,
	size_t chunk_size, size_t size);
