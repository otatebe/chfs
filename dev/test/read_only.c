#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <chfs.h>

/*
 * usage: read_only [backend_dir]
 *	  read_only stagein backend_dir
 *
 * Files are created with modes that may not have the permission of the owner.
 * They can be read and written by the file descriptor returned by the create,
 * also after they are flushed, but cannot be opened to write.  The mode is not
 * changed in CHFS and in the backend.
 *
 * stagein: a read-only file in the backend is staged in, and is not changed.
 *
 * A file in the backend without the read permission is partially written.  The
 * rest of the data is not changed.
 *
 * A symlink in the backend is still a symlink after readlink, both with a
 * small buffer and with a large buffer that is transferred by RDMA.
 */

#define CHUNK		65536
#define NUM_CHUNKS	32
#define SIZE		(CHUNK * NUM_CHUNKS + 100)
#define PERM_MASK	07777
#define SMALL		5

static const mode_t modes[] = { 0644, 0444, 0400, 0000, 0200, 0555, 0755 };
#define NUM_MODES	(sizeof modes / sizeof modes[0])

static const char *backend_dir;
static char data[SIZE], rbuf[SIZE];
static char path[64];
static int nerr;

#define CHECK(p) do { \
	if (!(p)) { \
		printf("FAIL: %s:%d: %s: %s\n", path, __LINE__, #p, \
			strerror(errno)); \
		++nerr; \
	} \
} while (0)

static void
check_stat(const struct stat *sb, mode_t mode, size_t size)
{
	CHECK(sb->st_size == size);
	CHECK((sb->st_mode & PERM_MASK) == mode);
}

static void
check_backend(mode_t mode, size_t size)
{
	char bpath[4096];
	struct stat sb;
	int fd;

	if (backend_dir == NULL)
		return;
	chfs_sync();
	snprintf(bpath, sizeof bpath, "%s%s", backend_dir, path);
	CHECK(stat(bpath, &sb) == 0);
	check_stat(&sb, mode, size);
	if (!(mode & S_IRUSR))
		return;
	fd = open(bpath, O_RDONLY);
	CHECK(fd >= 0);
	CHECK(read(fd, rbuf, sizeof rbuf) == size);
	CHECK(memcmp(rbuf, data, size) == 0);
	close(fd);
}

static void
check(int fd, mode_t mode, size_t size)
{
	struct stat sb;

	memset(rbuf, 0, sizeof rbuf);
	CHECK(chfs_pread(fd, rbuf, sizeof rbuf, 0) == size);
	CHECK(memcmp(rbuf, data, size) == 0);
	CHECK(chfs_stat(path, &sb) == 0);
	check_stat(&sb, mode, size);
	check_backend(mode, size);
}

static int
is_denied(int r)
{
	return (r == -1 && errno == EACCES);
}

/* an existing file cannot be changed without the write permission */
static void
check_open(mode_t mode)
{
	int fd;

	/* root can write any file */
	if ((mode & S_IWUSR) || getuid() == 0)
		return;
	CHECK(is_denied(chfs_open(path, O_WRONLY)));
	CHECK(is_denied(chfs_open(path, O_RDWR)));
	CHECK(is_denied(chfs_open(path, O_RDONLY | O_TRUNC)));
	CHECK(is_denied(chfs_create(path, O_WRONLY | O_CREAT | O_TRUNC,
		0644)));
	CHECK(is_denied(chfs_truncate(path, 0)));
	fd = chfs_open(path, O_RDONLY);
	CHECK(fd >= 0);
	chfs_close(fd);
}

static void
test_mode(mode_t mode)
{
	char bpath[4096];
	int fd;

	snprintf(path, sizeof path, "/test-read-only-%04o", mode);
	fd = chfs_create(path, O_RDWR | O_CREAT | O_EXCL, mode);
	CHECK(fd >= 0);
	CHECK(chfs_pwrite(fd, data, SIZE, 0) == SIZE);
	check(fd, mode, SIZE);
	check_open(mode);
	check(fd, mode, SIZE);

	/* after the flush */
	data[1] = data[CHUNK + 1] = 'X';
	CHECK(chfs_pwrite(fd, data + 1, 1, 1) == 1);
	CHECK(chfs_pwrite(fd, data + CHUNK + 1, 1, CHUNK + 1) == 1);
	check(fd, mode, SIZE);
	CHECK(chfs_ftruncate(fd, SMALL) == 0);
	CHECK(chfs_pwrite(fd, data, SIZE, 0) == SIZE);
	check(fd, mode, SIZE);
	CHECK(chfs_close(fd) == 0);

	CHECK(chfs_unlink(path) == 0);
	if (backend_dir != NULL) {
		snprintf(bpath, sizeof bpath, "%s%s", backend_dir, path);
		unlink(bpath);
	}
}

static void
test_unreadable(void)
{
	const off_t off[] = { 1000, 1010, CHUNK + 50, 2 * CHUNK - 1 };
	char bpath[4096];
	int fd, i;

	/* root can read any file */
	if (getuid() == 0)
		return;
	snprintf(path, sizeof path, "/test-read-only-unreadable");
	snprintf(bpath, sizeof bpath, "%s%s", backend_dir, path);
	fd = open(bpath, O_WRONLY | O_CREAT, 0200);
	CHECK(fd >= 0);
	CHECK(write(fd, data, SIZE) == SIZE);
	close(fd);

	fd = chfs_open(path, O_WRONLY);
	CHECK(fd >= 0);
	for (i = 0; i < sizeof off / sizeof off[0]; ++i) {
		data[off[i]] = 'Y';
		CHECK(chfs_pwrite(fd, data + off[i], 1, off[i]) == 1);
		CHECK(chfs_fsync(fd) == 0);
	}
	CHECK(chfs_close(fd) == 0);
	chfs_sync();
	CHECK(chmod(bpath, 0600) == 0);
	check_backend(0600, SIZE);
	/* it may be only in the backend */
	chfs_unlink(path);
	unlink(bpath);
}

static void
test_symlink(void)
{
	static const char target[] = "test-read-only-target";
	const size_t len[] = { sizeof target, CHUNK };
	char bpath[4096], tpath[4096];
	struct stat sb;
	int fd, i;

	snprintf(tpath, sizeof tpath, "%s/%s", backend_dir, target);
	fd = open(tpath, O_WRONLY | O_CREAT, 0644);
	CHECK(fd >= 0);
	CHECK(write(fd, data, SIZE) == SIZE);
	close(fd);
	for (i = 0; i < sizeof len / sizeof len[0]; ++i) {
		snprintf(path, sizeof path, "/test-read-only-link%d", i);
		snprintf(bpath, sizeof bpath, "%s%s", backend_dir, path);
		CHECK(symlink(target, bpath) == 0);
		CHECK(chfs_readlink(path, rbuf, len[i]) == strlen(target));
		CHECK(memcmp(rbuf, target, strlen(target)) == 0);
		CHECK(chfs_lstat(path, &sb) == 0 && S_ISLNK(sb.st_mode));
		unlink(bpath);
	}
	unlink(tpath);
}

static void
test_stage_in(void)
{
	const mode_t mode = 0444;
	int fd;

	snprintf(path, sizeof path, "test-read-only-stagein");
	fd = open(path, O_WRONLY | O_CREAT, mode);
	CHECK(fd >= 0);
	CHECK(write(fd, data, SIZE) == SIZE);
	close(fd);

	CHECK(chfs_stagein(path) == 0);
	check_open(mode);
	fd = chfs_open(path, O_RDONLY);
	CHECK(fd >= 0);
	backend_dir = "";
	check(fd, mode, SIZE);
	chfs_close(fd);
	unlink(path);
}

int
main(int argc, char *argv[])
{
	int i, stage_in = argc > 2 && strcmp(argv[1], "stagein") == 0;

	/* a relative path is the same in the backend and in CHFS */
	if (stage_in && chdir(argv[2]) == -1) {
		perror(argv[2]);
		return (1);
	}
	if (!stage_in && argc > 1)
		backend_dir = argv[1];
	if (chfs_init(NULL) == -1)
		return (1);
	chfs_set_chunk_size(CHUNK);
	for (i = 0; i < SIZE; ++i)
		data[i] = 'a' + i / 7 % 26;
	if (stage_in)
		test_stage_in();
	else {
		for (i = 0; i < NUM_MODES; ++i)
			test_mode(modes[i]);
		if (backend_dir != NULL) {
			test_unreadable();
			test_symlink();
		}
	}
	chfs_term();
	printf("read_only: %d errors\n", nerr);
	return (nerr > 0);
}
