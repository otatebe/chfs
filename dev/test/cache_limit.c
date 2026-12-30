#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <chfs.h>

/*
 * usage: cache_limit write backend_dir
 *	  cache_limit check backend_dir
 *	  cache_limit update backend_dir
 *	  cache_limit stagein backend_dir
 *	  cache_limit nobackend
 *	  cache_limit nospace
 *	  cache_limit full
 *
 * The data is larger than the cache limit of chfsd.
 *
 * write: creates files of several sizes, and checks them.  A part of a file
 * only in the backend is also written.
 * check: checks the files in CHFS, and in the backend after sync.
 * update: changes the files, whose chunks may be evicted, checks them, and
 * removes them.  Chunks should not be left when they are created again.
 * stagein: stages files in, which are larger than the limit, and checks them.
 * nobackend: after "write", chfsd is executed again without a backend.  Reads
 * and partial writes of evicted chunks fail by EIO, and do not return a wrong
 * data.
 * nospace: a write fails by ENOSPC without a backend.
 * full: a write over the limit fails by ENOSPC when the backend is full.
 */

#define _(p) assert((p) == 0)

#define CHUNK		65536
#define MAX_SIZE	(CHUNK * 8)
#define NUM_FILES	100
#define BASE_10		10

/* sizes of the files, and changes of the files */
static const int file_size[] = { 10, CHUNK, CHUNK * 3 / 2, CHUNK * 5 };
#define NUM_SIZE	(sizeof file_size / sizeof file_size[0])

enum { OVERWRITE, OVERWRITE_CHUNK, APPEND, TRUNCATE, TRUNC_ZERO, REWRITE,
	NUM_OP };
static const char *op_name[] = { "overwrite", "overwrite a chunk", "append",
	"truncate", "truncate to 0", "O_TRUNC" };

static const char *backend_dir;
/* "" for the path relative to CHFS_SUBDIR_PATH */
static const char *top_dir = "/";
static int nerr;
/* it is changed by the environment variable NUM_FILES */
static int num_files = NUM_FILES;

static void
file_name(char *path, size_t size, int i)
{
	snprintf(path, size, "%stest-limit-%d", top_dir, i);
}

static int
file_data(char *buf, int i)
{
	int j, size = file_size[i % NUM_SIZE];

	for (j = 0; j < size; ++j)
		buf[j] = 'a' + (i + j / 7) % 26;
	return (size);
}

static void
error(int i, const char *msg, const char *where, long size, long expected)
{
	printf("FAIL: file %d (%s): %s: %ld bytes, %ld expected\n", i, msg,
		where, size, expected);
	++nerr;
}

static void
check(int i, const char *buf, int size, const char *msg)
{
	static char rbuf[MAX_SIZE + 1];
	char path[64];
	struct stat st;
	int fd, r;

	file_name(path, sizeof path, i);
	_(chfs_stat(path, &st));
	if (st.st_size != size)
		error(i, msg, "stat", st.st_size, size);
	fd = chfs_open(path, O_RDONLY);
	assert(fd >= 0);
	r = chfs_pread(fd, rbuf, sizeof rbuf, 0);
	_(chfs_close(fd));
	if (r != size || memcmp(rbuf, buf, size) != 0)
		error(i, msg, "read", r, size);
}

/* the backend file may be longer after truncate */
static void
check_backend(int i, const char *buf, int size, int longer, const char *msg)
{
	static char rbuf[MAX_SIZE + 1];
	char path[4096], name[64];
	int fd, r = -1;

	file_name(name, sizeof name, i);
	snprintf(path, sizeof path, "%s/%s", backend_dir, name);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		r = read(fd, rbuf, sizeof rbuf);
		close(fd);
	}
	if (r < size || (r > size && !longer) || memcmp(rbuf, buf, size) != 0)
		error(i, msg, "backend", r, size);
}

static void
write_file(int i, int flags, const char *buf, int size, int offset)
{
	char path[64];
	int fd;

	file_name(path, sizeof path, i);
	if (flags & O_CREAT)
		fd = chfs_create(path, flags, 0644);
	else
		fd = chfs_open(path, flags);
	assert(fd >= 0);
	assert(chfs_pwrite(fd, buf, size, offset) == size);
	_(chfs_close(fd));
}

static int
update(int i, int op, char *buf)
{
	int size = file_data(buf, i), s;
	char path[64];

	file_name(path, sizeof path, i);
	switch (op) {
	case OVERWRITE:
		s = size / 2;
		memset(buf + s, 'X', 3);
		write_file(i, O_WRONLY, buf + s, 3, s);
		break;
	case OVERWRITE_CHUNK:
		s = size < CHUNK ? size : CHUNK;
		memset(buf, 'X', s);
		write_file(i, O_WRONLY, buf, s, 0);
		break;
	case APPEND:
		memset(buf + size, 'X', CHUNK);
		write_file(i, O_WRONLY, buf + size, CHUNK, size);
		size += CHUNK;
		break;
	case TRUNCATE:
		size -= 5;
		_(chfs_truncate(path, size));
		break;
	case TRUNC_ZERO:
		size = 0;
		_(chfs_truncate(path, size));
		break;
	case REWRITE:
		size = 3;
		memset(buf, 'X', size);
		write_file(i, O_WRONLY | O_TRUNC, buf, size, 0);
		break;
	}
	return (size);
}

static void
update_all(void)
{
	static char buf[MAX_SIZE];
	char path[4096], name[64];
	int i, op, size;

	for (i = 0; i < num_files; ++i) {
		op = i / NUM_SIZE % NUM_OP;
		size = update(i, op, buf);
		check(i, buf, size, op_name[op]);
	}
	chfs_sync();
	for (i = 0; i < num_files; ++i) {
		op = i / NUM_SIZE % NUM_OP;
		size = file_data(buf, i);
		switch (op) {
		case OVERWRITE:
			memset(buf + size / 2, 'X', 3);
			break;
		case OVERWRITE_CHUNK:
			memset(buf, 'X', size < CHUNK ? size : CHUNK);
			break;
		case APPEND:
			memset(buf + size, 'X', CHUNK);
			size += CHUNK;
			break;
		case TRUNCATE:
			size -= 5;
			break;
		case TRUNC_ZERO:
			size = 0;
			break;
		case REWRITE:
			size = 3;
			memset(buf, 'X', size);
			break;
		}
		check(i, buf, size, op_name[op]);
		check_backend(i, buf, size, op == TRUNCATE || op == TRUNC_ZERO,
			op_name[op]);
	}
	for (i = 0; i < num_files; ++i) {
		file_name(name, sizeof name, i);
		_(chfs_unlink(name));
		snprintf(path, sizeof path, "%s/%s", backend_dir, name);
		unlink(path);
		memset(buf, 'Y', CHUNK);
		write_file(i, O_WRONLY | O_CREAT, buf, CHUNK, 0);
		check(i, buf, CHUNK, "create after unlink");
		_(chfs_unlink(name));
	}
	chfs_sync();
	for (i = 0; i < num_files; ++i) {
		file_name(name, sizeof name, i);
		snprintf(path, sizeof path, "%s/%s", backend_dir, name);
		unlink(path);
	}
}

/* a part of a file only in the backend is written over the limit */
static void
write_backend_only(int i)
{
	static char buf[MAX_SIZE];
	char path[4096], name[64];
	int fd, size = CHUNK * 2;

	file_name(name, sizeof name, i);
	snprintf(path, sizeof path, "%s/%s", backend_dir, name);
	memset(buf, 'Z', size);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	assert(fd >= 0);
	assert(write(fd, buf, size) == size);
	close(fd);
	memset(buf + CHUNK, 'X', 3);
	write_file(i, O_WRONLY, buf + CHUNK, 3, CHUNK);
	check(i, buf, size, "write a file in the backend");
	chfs_sync();
	check_backend(i, buf, size, 0, "write a file in the backend");
	/* it fails if chunk 0 is not cached */
	chfs_unlink(name);
	unlink(path);
}

/* files staged in are clean.  They are read again after they are updated */
static void
stage_in(void)
{
	static char buf[MAX_SIZE];
	char path[4096], name[64];
	int i, fd, size;

	for (i = 0; i < num_files; ++i) {
		file_name(name, sizeof name, i);
		size = file_data(buf, i);
		snprintf(path, sizeof path, "%s/%s", backend_dir, name);
		fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		assert(fd >= 0);
		assert(write(fd, buf, size) == size);
		close(fd);
		_(chfs_stagein(name));
		check(i, buf, size, "stagein");
	}
	for (i = 0; i < num_files; ++i) {
		size = file_data(buf, i);
		check(i, buf, size, "read after stagein");
		check_backend(i, buf, size, 0, "stagein");
	}
}

/* all the data is read, or it fails by EIO after a part of it is read */
static void
read_or_fail(int i, const char *buf, int size)
{
	static char rbuf[MAX_SIZE];
	char path[64];
	int fd, r, err, s = 0;

	file_name(path, sizeof path, i);
	fd = chfs_open(path, O_RDONLY);
	assert(fd >= 0);
	while ((r = chfs_pread(fd, rbuf + s, sizeof rbuf - s, s)) > 0)
		s += r;
	err = errno;
	_(chfs_close(fd));
	if ((r == -1 ? err != EIO : s != size) || memcmp(rbuf, buf, s) != 0)
		error(i, "evicted", "read all", s, size);
}

/* chunk 0 of each file is read and written.  Some of them are evicted */
static void
no_backend(void)
{
	static char buf[MAX_SIZE], rbuf[CHUNK];
	char path[64];
	int i, fd, size, r, err, nevicted = 0;

	for (i = 0; i < num_files; ++i) {
		file_name(path, sizeof path, i);
		size = file_data(buf, i);
		read_or_fail(i, buf, size);
		if (size > CHUNK)
			size = CHUNK;
		fd = chfs_open(path, O_RDONLY);
		assert(fd >= 0);
		r = chfs_pread(fd, rbuf, CHUNK, 0);
		err = errno;
		_(chfs_close(fd));
		if (r == size && memcmp(rbuf, buf, size) == 0)
			continue;
		++nevicted;
		if (r != -1 || err != EIO)
			error(i, "evicted", "read", r, -1);
		fd = chfs_open(path, O_WRONLY);
		assert(fd >= 0);
		r = chfs_pwrite(fd, "X", 1, 1);
		if (r == 1)
			r = chfs_fsync(fd);
		chfs_close(fd);
		if (r != -1)
			error(i, "evicted", "partial write", r, -1);
		if (chfs_truncate(path, 2) != -1)
			error(i, "evicted", "truncate", 2, -1);
		/* a write of the whole chunk does not need the old data */
		memset(buf, 'X', CHUNK);
		fd = chfs_open(path, O_WRONLY);
		assert(fd >= 0);
		r = chfs_pwrite(fd, buf, CHUNK, 0);
		if (r == CHUNK && chfs_fsync(fd) == -1)
			r = -1;
		err = errno;
		chfs_close(fd);
		/* the pool of pmemkv may be full */
		if (r == -1 && err == ENOSPC)
			continue;
		fd = chfs_open(path, O_RDONLY);
		assert(fd >= 0);
		r = chfs_pread(fd, rbuf, CHUNK, 0);
		_(chfs_close(fd));
		if (r != CHUNK || memcmp(rbuf, buf, CHUNK) != 0)
			error(i, "evicted", "read after write", r, CHUNK);
	}
	printf("%d evicted files\n", nevicted);
	if (nevicted == 0)
		++nerr;
}

/* if the backend is full, the first write may fail */
static int
no_space(int backend_full)
{
	static char buf[CHUNK];
	char path[64];
	int i, fd, r = 0, err = 0;

	for (i = 0; i < num_files * NUM_SIZE; ++i) {
		file_name(path, sizeof path, i);
		fd = chfs_create(path, O_WRONLY | O_CREAT, 0644);
		assert(fd >= 0);
		r = chfs_write(fd, buf, sizeof buf);
		if (r == sizeof buf)
			r = chfs_fsync(fd);
		err = errno;
		chfs_close(fd);
		if (r == -1)
			break;
	}
	printf("%d files written: %s\n", i, r == -1 ? strerror(err) :
		"no error");
	if (r != -1 || err != ENOSPC || (i == 0 && !backend_full))
		return (1);
	if (backend_full)
		return (0);
	/* a file can be written after another file is removed */
	file_name(path, sizeof path, 0);
	_(chfs_unlink(path));
	write_file(0, O_WRONLY | O_CREAT, buf, sizeof buf, 0);
	check(0, buf, sizeof buf, "write after unlink");
	return (nerr > 0);
}

int
main(int argc, char *argv[])
{
	static char buf[MAX_SIZE];
	int i, size, r = 0;

	if (argc < 2 || (argc < 3 && strcmp(argv[1], "nospace") != 0 &&
		strcmp(argv[1], "full") != 0 &&
		strcmp(argv[1], "nobackend") != 0)) {
		fprintf(stderr, "usage: cache_limit write|check|update|stagein "
			"backend_dir\n"
			"\tcache_limit nobackend|nospace|full\n");
		return (2);
	}
	backend_dir = argv[2];
	if (getenv("NUM_FILES") != NULL)
		num_files = strtol(getenv("NUM_FILES"), NULL, BASE_10);
	/* a relative path is the same in the backend and in CHFS */
	if (strcmp(argv[1], "stagein") == 0) {
		_(chdir(backend_dir));
		top_dir = "";
	}
	_(chfs_init(NULL));
	chfs_set_chunk_size(CHUNK);
	if (strcmp(argv[1], "nospace") == 0)
		r = no_space(0);
	else if (strcmp(argv[1], "full") == 0)
		r = no_space(1);
	else if (strcmp(argv[1], "nobackend") == 0)
		no_backend();
	else if (strcmp(argv[1], "stagein") == 0)
		stage_in();
	else if (strcmp(argv[1], "update") == 0)
		update_all();
	else {
		if (strcmp(argv[1], "write") == 0)
			for (i = 0; i < num_files; ++i) {
				size = file_data(buf, i);
				write_file(i, O_WRONLY | O_CREAT, buf, size,
					0);
				check(i, buf, size, "write");
			}
		else
			chfs_sync();
		for (i = 0; i < num_files; ++i) {
			size = file_data(buf, i);
			check(i, buf, size, argv[1]);
			if (strcmp(argv[1], "check") == 0)
				check_backend(i, buf, size, 0, argv[1]);
		}
		if (strcmp(argv[1], "write") == 0)
			write_backend_only(num_files);
	}
	_(chfs_term());
	printf("%s: %d errors\n", argv[1], nerr);
	return (r || nerr > 0);
}
