#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <chfs.h>

/*
 * No inode can be created in the scratch directory of chfsd.  Files,
 * directories and symlinks should be created in the backend.
 */

#define _(p) assert((p) == 0)
#define SIZE	200000
#define SIZE2	100
#define NUM_FILES	10

static char buf[SIZE], rbuf[SIZE + 1];
static int nerr;

static void
check(int ok, const char *name, const char *msg)
{
	if (ok)
		return;
	printf("FAIL: %s: %s\n", name, msg);
	++nerr;
}

static void
write_file(const char *name, int flags, const char *b, ssize_t size)
{
	int fd = chfs_create(name, flags, 0644);

	assert(fd >= 0);
	if (size > 0)
		check(chfs_write(fd, b, size) == size, name, "write");
	check(chfs_close(fd) == 0, name, "close");
}

static void
check_file(const char *name, const char *b, ssize_t size)
{
	struct stat st;
	int fd;

	check(chfs_stat(name, &st) == 0 && S_ISREG(st.st_mode) &&
		(st.st_mode & 0777) == 0644 && st.st_size == size, name,
		"stat");
	fd = chfs_open(name, O_RDONLY);
	check(fd >= 0, name, "open");
	if (fd < 0)
		return;
	check(chfs_pread(fd, rbuf, sizeof rbuf, 0) == size &&
		memcmp(rbuf, b, size) == 0, name, "read");
	_(chfs_close(fd));
}

static void
check_exist(int r, const char *name)
{
	check(r < 0 && errno == EEXIST, name, "EEXIST is expected");
}

static int
count(void *b, const char *name, const struct stat *st, off_t off)
{
	if (name[0] != '.')
		++*(int *)b;
	return (0);
}

int
main(void)
{
	char name[64], target[64];
	struct stat st;
	int i, n;

	for (i = 0; i < SIZE; ++i)
		buf[i] = 'a' + i % 23;
	umask(022);
	_(chfs_init(NULL));
	for (i = 0; i < NUM_FILES; ++i) {
		snprintf(name, sizeof name, "/empty%d", i);
		write_file(name, O_CREAT|O_WRONLY, buf, 0);
		check_file(name, buf, 0);
		check_exist(chfs_create(name, O_CREAT|O_EXCL|O_WRONLY, 0644),
			name);

		snprintf(name, sizeof name, "/file%d", i);
		write_file(name, O_CREAT|O_WRONLY, buf, SIZE);
		check_file(name, buf, SIZE);
		write_file(name, O_CREAT|O_TRUNC|O_WRONLY, buf + 1, SIZE2);
		check_file(name, buf + 1, SIZE2);

		snprintf(name, sizeof name, "/dir%d", i);
		check(chfs_mkdir(name, 0755) == 0, name, "mkdir");
		check_exist(chfs_mkdir(name, 0755), name);
		check(chfs_stat(name, &st) == 0 && S_ISDIR(st.st_mode), name,
			"stat");
		snprintf(name, sizeof name, "/dir%d/sub", i);
		check(chfs_mkdir(name, 0755) == 0, name, "mkdir");
		snprintf(name, sizeof name, "/dir%d/file", i);
		write_file(name, O_CREAT|O_WRONLY, buf, SIZE);
		check_file(name, buf, SIZE);

		snprintf(name, sizeof name, "/dir%d/link", i);
		check(chfs_symlink("file", name) == 0, name, "symlink");
		check_exist(chfs_symlink("file2", name), name);
		memset(target, 0, sizeof target);
		check(chfs_readlink(name, target, sizeof target) == 4 &&
			strcmp(target, "file") == 0, name, "readlink");
		check(chfs_lstat(name, &st) == 0 && S_ISLNK(st.st_mode), name,
			"lstat");

		snprintf(name, sizeof name, "/dir%d", i);
		n = 0;
		check(chfs_readdir(name, &n, count) == 0 && n == 3, name,
			"readdir");
	}
	chfs_term();
	printf("no inode: %s\n", nerr ? "FAIL" : "OK");
	return (nerr > 0);
}
