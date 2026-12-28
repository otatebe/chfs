char *backend_read_cache_local(char *path, size_t psize, size_t chunk_size,
	struct fs_stat *st, size_t *size);
int backend_read_back_local(char *path, size_t psize, size_t chunk_size);
