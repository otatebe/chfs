#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <chfs.h>

/*
 * usage: truncate_backend backend_dir chfs_dir
 *
 * chfs_dir is the directory in CHFS corresponding to backend_dir.
 *
 * Checks that truncate and create with O_TRUNC also truncate the backend
 * file by the flush of chfsd, and the data beyond the size is not read.
 *
 *	flushed		a file flushed to the backend is truncated
 *	o_trunc		a file flushed to the backend is created with O_TRUNC
 *	o_trunc_write	a file flushed to the backend is created with O_TRUNC,
 *			and written before the flush.  The chunks written
 *			are kept
 *	backend		a file only in the backend is truncated
 */

#define CHUNK_SIZE	4096
#define NUM_CHUNKS	10
#define TRUNC_SIZE	(CHUNK_SIZE * 5 + 10)
#define WRITE_SIZE	(CHUNK_SIZE * 2)

static char buf[CHUNK_SIZE * NUM_CHUNKS];

/* creates name with flags, and writes size bytes */
static int
create_chfs(const char *name, int flags, int size)
{
	int fd;

	fd = chfs_create_chunk_size(name, O_WRONLY | flags, 0644, CHUNK_SIZE);
	if (fd == -1) {
		perror("chfs_create");
		return (-1);
	}
	if (size > 0 && chfs_write(fd, buf, size) != size) {
		perror("chfs_write");
		chfs_close(fd);
		return (-1);
	}
	if (chfs_close(fd) == -1) {
		perror("chfs_close");
		return (-1);
	}
	return (0);
}

static int
create_backend(const char *path)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd == -1) {
		perror(path);
		return (-1);
	}
	if (write(fd, buf, sizeof buf) != sizeof buf) {
		perror("write");
		close(fd);
		return (-1);
	}
	close(fd);
	return (0);
}

/* returns 0 if the sizes in the backend and CHFS are size */
static int
check(const char *test, const char *path, const char *name, off_t size)
{
	struct stat sb;
	off_t bsize = -1, csize = -1;
	ssize_t r = -1;
	char b[CHUNK_SIZE];
	int fd, st;

	if (stat(path, &sb) == 0)
		bsize = sb.st_size;
	if (chfs_stat(name, &sb) == 0)
		csize = sb.st_size;
	/* the data beyond the size should not be read */
	fd = chfs_open(name, O_RDONLY);
	if (fd >= 0) {
		r = chfs_pread(fd, b, sizeof b, size);
		chfs_close(fd);
	}
	st = bsize == size && csize == size && r == 0;
	printf("%s: backend: %ld, CHFS: %ld, read beyond: %ld (%ld expected)\n"
		"%s\n", test, (long)bsize, (long)csize, (long)r, (long)size,
		st ? "OK" : "FAIL");
	return (st ? 0 : 1);
}

int
main(int argc, char *argv[])
{
	char path[4096 + 32], name[4096 + 32];
	int st = 0;

	if (argc != 3) {
		fprintf(stderr, "usage: truncate_backend backend_dir "
			"chfs_dir\n");
		return (2);
	}
	memset(buf, 'A', sizeof buf);
	if (chfs_init(NULL) == -1) {
		perror("chfs_init");
		return (2);
	}

	snprintf(path, sizeof path, "%s/truncate-flushed", argv[1]);
	snprintf(name, sizeof name, "%s/truncate-flushed", argv[2]);
	if (create_chfs(name, 0, sizeof buf))
		return (2);
	chfs_sync();
	if (chfs_truncate(name, TRUNC_SIZE) == -1) {
		perror("chfs_truncate");
		st = 1;
	}
	chfs_sync();
	st |= check("flushed", path, name, TRUNC_SIZE);
	chfs_unlink(name);
	unlink(path);

	snprintf(path, sizeof path, "%s/truncate-o_trunc", argv[1]);
	snprintf(name, sizeof name, "%s/truncate-o_trunc", argv[2]);
	if (create_chfs(name, 0, sizeof buf))
		return (2);
	chfs_sync();
	if (create_chfs(name, O_TRUNC, 0))
		st = 1;
	chfs_sync();
	st |= check("o_trunc", path, name, 0);
	chfs_unlink(name);
	unlink(path);

	snprintf(path, sizeof path, "%s/truncate-o_trunc_write", argv[1]);
	snprintf(name, sizeof name, "%s/truncate-o_trunc_write", argv[2]);
	if (create_chfs(name, 0, sizeof buf))
		return (2);
	chfs_sync();
	if (create_chfs(name, O_TRUNC, WRITE_SIZE))
		st = 1;
	chfs_sync();
	st |= check("o_trunc_write", path, name, WRITE_SIZE);
	chfs_unlink(name);
	unlink(path);

	snprintf(path, sizeof path, "%s/truncate-backend", argv[1]);
	snprintf(name, sizeof name, "%s/truncate-backend", argv[2]);
	if (create_backend(path))
		return (2);
	if (chfs_truncate(name, TRUNC_SIZE) == -1) {
		perror("chfs_truncate");
		st = 1;
	}
	chfs_sync();
	st |= check("backend", path, name, TRUNC_SIZE);
	chfs_unlink(name);
	unlink(path);

	chfs_term();
	return (st);
}
