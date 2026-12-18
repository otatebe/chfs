void kv_lock(char *key, size_t key_size,
	const char *diag, size_t size, off_t off);
void kv_lock_write(char *key, size_t key_size,
	const char *diag, size_t size, off_t off);
void kv_unlock(char *key, size_t key_size);
unsigned long kv_lock_flush_start(char *key, size_t key_size,
	const char *diag, size_t size, off_t off);
int kv_lock_flush(char *key, size_t key_size,
	const char *diag, size_t size, off_t off, unsigned long count);
void kv_unlock_flush(char *key, size_t key_size);
void kv_flush_end(char *key, size_t key_size);
