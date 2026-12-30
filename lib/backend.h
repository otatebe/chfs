int backend_write(char *dst, int flags, mode_t mode,
	const char *buf, size_t size, off_t off);
int backend_write_key(const char *key, mode_t mode,
	const char *buf, size_t size, off_t off);
int backend_mkdir(char *dst, mode_t mode);
int backend_symlink(const char *target, const char *dst);
int backend_truncate(const char *dst);
int backend_stat(char *path, size_t psize, size_t chunk_size, uint32_t flag,
	struct fs_stat *st);
char *backend_read(char *path, size_t psize, size_t chunk_size,
	struct fs_stat *st, size_t *size);
