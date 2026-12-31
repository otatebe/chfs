int backend_read_missing_local(char *path, size_t psize, size_t chunk_size,
	char **bufp, size_t *size);
int backend_read_back_local(char *path, size_t psize, size_t chunk_size);
