struct fs_stat;
struct dirent;
struct stat;

int fs_inode_is_over_limit(size_t size);
int fs_inode_is_evicted(char *key, size_t key_size);
void fs_inode_evict(char *key, size_t key_size, size_t chunk_size);
int fs_inode_extend_evicted(char *key, size_t key_size, size_t size);
void fs_inode_init(char *db_dir, size_t db_size, int niothreads);
void fs_inode_init_limit(void);
int fs_inode_create(char *key, size_t key_size, uint32_t uid, uint32_t gid,
	uint32_t mode, size_t chunk_size, const void *buf, size_t size);
int fs_inode_create_stat(char *key, size_t key_size, struct fs_stat *st,
	const void *buf, size_t size);
int fs_inode_stat(char *key, size_t key_size, uint32_t, struct fs_stat *stat);
int fs_inode_utimensat(char *key, size_t key_size, struct timespec times[2]);
int fs_inode_write(char *key, size_t key_size, const void *buf,
	size_t *size, off_t offset, uint32_t mode, size_t chunk_size);
int fs_inode_read(char *key, size_t key_size, void *buf, size_t *size,
	off_t offset);
int fs_inode_truncate(char *key, size_t key_size, off_t len);
int fs_inode_remove(char *key, size_t key_size);
int fs_inode_unlink_chunk_all(char *path, int index);
int fs_inode_readdir(char *path,
	void (*cb)(struct dirent *, struct stat *, void *), void *arg);

int fs_inode_flush(void *key, size_t key_size);
int fs_inode_flush_enq(void *key, size_t key_size);
