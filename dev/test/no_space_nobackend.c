#include <assert.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <chfs.h>

/*
 * usage: no_space_nobackend file_size_in_MiB
 *
 * Writes a file to a server whose scratch directory or pmemkv pool is
 * smaller than it, without a backend, and checks that the write fails by
 * ENOSPC, both by the buffer and without the buffer.
 */

#define CHUNK_SIZE	65536

static int file_size;

static int
write_until_error(char *f, int bsize)
{
	static char buf[1 << 20];
	ssize_t r = 0;
	int fd, n, err;

	fd = chfs_create_chunk_size(f, O_WRONLY, 0644, CHUNK_SIZE);
	assert(fd != -1);
	for (n = 0; n < file_size; n += r) {
		r = chfs_write(fd, buf, bsize);
		if (r != bsize)
			break;
	}
	if (n == file_size)
		r = chfs_fsync(fd);
	err = errno;
	chfs_close(fd);
	chfs_unlink(f);
	printf("write %d bytes at a time: %d bytes written: %s\n", bsize, n,
		r == -1 ? strerror(err) : "no error");
	return (r == -1 && err == ENOSPC ? 0 : 1);
}

int
main(int argc, char *argv[])
{
	int fail = 0;

	if (argc != 2) {
		fprintf(stderr, "usage: no_space_nobackend file_size_in_MiB\n");
		return (2);
	}
	file_size = atoi(argv[1]) << 20;
	assert(chfs_init(NULL) == 0);
	/* the size of the buffer */
	fail |= write_until_error("no-space-1", CHUNK_SIZE);
	/* larger than the buffer */
	fail |= write_until_error("no-space-2", 1 << 20);
	chfs_term();
	return (fail);
}
