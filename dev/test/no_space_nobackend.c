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
 * usage: no_space_nobackend file_size_in_MiB [short]
 *
 * Writes a file to a server whose scratch directory or pmemkv pool is
 * smaller than it, without a backend, and checks that the write fails by
 * ENOSPC, both by the buffer and without the buffer.  An existing file is
 * truncated by O_TRUNC even if there is no space.
 *
 * short: several chunks are written at once, where only the first chunk needs
 * space.  The return value should not include the data after a short write.
 * It is not for pmemkv, which always allocates the whole chunk.
 */

#define CHUNK_SIZE	65536
#define NUM_CHUNKS	2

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

static int
truncate_no_space(char *f, char *big)
{
	static const char old[] = "0123456789", new[] = "ab";
	static char buf[CHUNK_SIZE];
	struct stat st;
	int fd, n;
	ssize_t r;

	fd = chfs_create_chunk_size(f, O_WRONLY, 0644, CHUNK_SIZE);
	assert(fd != -1);
	assert(chfs_write(fd, old, sizeof old) == sizeof old);
	assert(chfs_close(fd) == 0);

	fd = chfs_create_chunk_size(big, O_WRONLY, 0644, CHUNK_SIZE);
	assert(fd != -1);
	for (n = 0; n < file_size; n += sizeof buf)
		if (chfs_write(fd, buf, sizeof buf) != sizeof buf ||
			chfs_fsync(fd) != 0)
			break;
	chfs_close(fd);

	fd = chfs_open(f, O_RDWR | O_TRUNC);
	assert(fd != -1);
	assert(chfs_write(fd, new, sizeof new) == sizeof new);
	assert(chfs_fsync(fd) == 0);
	r = chfs_pread(fd, buf, sizeof buf, 0);
	assert(chfs_close(fd) == 0);
	assert(chfs_stat(f, &st) == 0);
	chfs_unlink(big);
	chfs_unlink(f);
	printf("O_TRUNC without space (%d bytes written before): size %ld, "
		"read %ld\n", n, (long)st.st_size, (long)r);
	return (n < file_size && st.st_size == sizeof new && r == sizeof new &&
		memcmp(buf, new, sizeof new) == 0 ? 0 : 1);
}

static int
short_write(char *f, char *big)
{
	static char buf[CHUNK_SIZE * NUM_CHUNKS], rbuf[sizeof buf];
	static char zero[CHUNK_SIZE];
	ssize_t r = 0;
	int fd, fd2, n, err, ok;

	fd = chfs_create_chunk_size(f, O_RDWR, 0644, CHUNK_SIZE);
	assert(fd != -1);
	n = CHUNK_SIZE / 2;
	assert(chfs_pwrite(fd, buf, n, 0) == n);
	n = sizeof buf - CHUNK_SIZE;
	assert(chfs_pwrite(fd, buf, n, CHUNK_SIZE) == n);
	assert(chfs_fsync(fd) == 0);

	fd2 = chfs_create_chunk_size(big, O_WRONLY, 0644, CHUNK_SIZE);
	assert(fd2 != -1);
	for (n = 0; n < file_size; n += sizeof zero)
		if (chfs_write(fd2, zero, sizeof zero) != sizeof zero ||
			chfs_fsync(fd2) != 0)
			break;
	chfs_close(fd2);

	/* retries from the returned position, as cp does */
	memset(buf, 'a', sizeof buf);
	for (n = 0; n < sizeof buf; n += r) {
		r = chfs_pwrite(fd, buf + n, sizeof buf - n, n);
		if (r <= 0)
			break;
	}
	err = errno;
	ok = chfs_pread(fd, rbuf, sizeof rbuf, 0) >= n &&
		memcmp(buf, rbuf, n) == 0 &&
		(n == sizeof buf || (r == -1 && err == ENOSPC));
	chfs_close(fd);
	chfs_unlink(big);
	chfs_unlink(f);
	printf("short write: %d of %ld bytes written: %s: %s\n", n,
		(long)sizeof buf, r == -1 ? strerror(err) : "no error",
		ok ? "OK" : "wrong data");
	return (!ok);
}

int
main(int argc, char *argv[])
{
	int fail = 0;

	if (argc < 2) {
		fprintf(stderr, "usage: no_space_nobackend "
			"file_size_in_MiB [short]\n");
		return (2);
	}
	file_size = atoi(argv[1]) << 20;
	assert(chfs_init(NULL) == 0);
	/* it should be the first, since it needs space for a file */
	fail |= truncate_no_space("no-space-1", "no-space-2");
	if (argc > 2)
		fail |= short_write("no-space-5", "no-space-6");
	/* the size of the buffer */
	fail |= write_until_error("no-space-3", CHUNK_SIZE);
	/* larger than the buffer */
	fail |= write_until_error("no-space-4", 1 << 20);
	chfs_term();
	return (fail);
}
