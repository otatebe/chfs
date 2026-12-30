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
 * usage: no_space_both scratch_dir backend_dir
 *
 * Both directories are full.  A write to an empty file should fail by ENOSPC,
 * and the file can be read.  It can be written when there is space.
 */

#define _(p) assert((p) == 0)
#define SIZE	65536
#define PAGE	4096

static char buf[SIZE], rbuf[SIZE];

static void
fill(const char *dir, int is_fill)
{
	char path[4096], page[PAGE];
	int fd;

	snprintf(path, sizeof path, "%s/fill", dir);
	if (!is_fill) {
		_(unlink(path));
		return;
	}
	memset(page, 1, sizeof page);
	fd = open(path, O_CREAT|O_WRONLY|O_TRUNC, 0644);
	assert(fd >= 0);
	while (write(fd, page, sizeof page) > 0)
		;
	_(close(fd));
}

static ssize_t
check(int fd)
{
	struct stat st;

	_(chfs_fstat(fd, &st));
	assert(chfs_pread(fd, rbuf, sizeof rbuf, 0) == st.st_size);
	assert(memcmp(buf, rbuf, st.st_size) == 0);
	return (st.st_size);
}

int
main(int argc, char *argv[])
{
	ssize_t r;
	int fd;

	if (argc != 3) {
		fprintf(stderr, "usage: %s scratch_dir backend_dir\n",
			argv[0]);
		return (1);
	}
	memset(buf, 'a', sizeof buf);
	_(chfs_init(NULL));
	fd = chfs_create("/both", O_CREAT|O_RDWR, 0644);
	assert(fd >= 0);
	chfs_sync();
	fill(argv[1], 1);
	fill(argv[2], 1);
	r = chfs_pwrite(fd, buf, SIZE, 0);
	if (r >= 0)
		r = chfs_fsync(fd);
	assert(r == -1 && errno == ENOSPC);
	/* a part of the data may be written */
	assert(check(fd) < SIZE);

	fill(argv[1], 0);
	fill(argv[2], 0);
	assert(chfs_pwrite(fd, buf + 100, SIZE - 100, 100) == SIZE - 100);
	assert(chfs_pwrite(fd, buf, 100, 0) == 100);
	_(chfs_fsync(fd));
	assert(check(fd) == SIZE);
	_(chfs_close(fd));
	chfs_term();
	printf("no space in both: OK\n");
	return (0);
}
