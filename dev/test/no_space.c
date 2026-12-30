#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <dirent.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <chfs.h>

/*
 * usage: no_space chunk_size free_pages backend_dir scratch_dir
 *
 * The scratch directory of chfsd is filled except free_pages pages.  Then,
 * data is written to the backend instead.  It should be read via CHFS, and
 * the data in the backend should not be broken.
 */

#define _(p) assert((p) == 0)

#define NUM_CHUNKS	32
#define MAX_CHUNK	65536
#define MAX_SIZE	(NUM_CHUNKS * MAX_CHUNK)
#define PAGE		4096
#define NUM_PROCS	4
/* size of a piece in a chunk */
#define NUM_PIECES	8

static char buf[MAX_SIZE], rbuf[MAX_SIZE];
static const char *backend_dir, *scratch_dir;
static int chunk_size, free_pages, nerr;
static long size;

static void
check(const char *name, const char *msg, long s)
{
	int i, wrong = 0;

	for (i = 0; i < NUM_CHUNKS; ++i)
		if (s < (long)(i + 1) * chunk_size || memcmp(
			buf + i * chunk_size, rbuf + i * chunk_size,
			chunk_size))
			++wrong;
	if (s == size && wrong == 0)
		return;
	printf("FAIL: %s: %s: %ld bytes, %ld expected, %d wrong chunks\n",
		name, msg, s, size, wrong);
	++nerr;
}

static void
check_file(const char *name, const char *msg)
{
	struct stat st;
	int fd, i;
	long s;

	_(chfs_stat(name, &st));
	if (st.st_size != size) {
		printf("FAIL: %s: %s: stat: %ld bytes, %ld expected\n", name,
			msg, (long)st.st_size, size);
		++nerr;
	}
	fd = chfs_open(name, O_RDONLY);
	assert(fd >= 0);
	/* the first read may cache the data */
	for (i = 0; i < 2; ++i) {
		memset(rbuf, 0, size);
		s = chfs_pread(fd, rbuf, size, 0);
		check(name, msg, s);
	}
	_(chfs_close(fd));
}

static void
check_backend(const char *name)
{
	char path[4096];
	long s = -1;
	int fd;

	chfs_sync();
	snprintf(path, sizeof path, "%s%s", backend_dir, name);
	memset(rbuf, 0, size);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		s = read(fd, rbuf, size);
		close(fd);
	}
	check(name, "backend", s);
}

static void
create_backend(const char *name)
{
	char path[4096];
	int fd;

	snprintf(path, sizeof path, "%s%s", backend_dir, name);
	fd = open(path, O_CREAT|O_WRONLY|O_TRUNC, 0644);
	assert(fd >= 0);
	assert(write(fd, buf, size) == size);
	_(close(fd));
}

/* number of the files that fill the scratch directory */
static int num_fill;

static void
fill_path(char *path, size_t s, int i)
{
	snprintf(path, s, "%s/fill%d", scratch_dir, i);
}

/* the space freed before is also filled */
static void
fill(void)
{
	char path[4096], page[PAGE];
	long s = 0;
	int fd;

	memset(page, 0, sizeof page);
	fill_path(path, sizeof path, num_fill++);
	fd = open(path, O_CREAT|O_WRONLY|O_TRUNC, 0644);
	assert(fd >= 0);
	while (write(fd, page, sizeof page) == sizeof page)
		s += sizeof page;
	s -= (long)free_pages * PAGE;
	if (s > 0)
		_(ftruncate(fd, s));
	_(close(fd));
}

/* creates a file when there is space */
static int
create(const char *name)
{
	char path[4096];
	int fd;

	while (num_fill > 0) {
		fill_path(path, sizeof path, --num_fill);
		_(unlink(path));
	}
	fd = chfs_create_chunk_size(name, O_RDWR, 0644, chunk_size);
	assert(fd >= 0);
	return (fd);
}

static void
write_all(int fd, const char *b, long s, off_t off)
{
	ssize_t r;

	for (; s > 0; b += r, s -= r, off += r) {
		r = chfs_pwrite(fd, b, s, off);
		assert(r > 0);
	}
}

static void
change(int fd, long off)
{
	memset(buf + off, 'X', 10);
	write_all(fd, buf + off, 10, off);
}

/* writes every nprocs-th piece from the last one */
static void
write_pieces(int fd, int id, int nprocs)
{
	int p = chunk_size / NUM_PIECES, i;

	for (i = NUM_CHUNKS * NUM_PIECES - 1; i >= 0; --i)
		if (i % nprocs == id)
			write_all(fd, buf + i * p, p, (off_t)i * p);
}

static void
write_parallel(const char *name)
{
	pid_t pid[NUM_PROCS];
	int i, fd, st;

	for (i = 0; i < NUM_PROCS; ++i) {
		pid[i] = fork();
		assert(pid[i] >= 0);
		if (pid[i] == 0) {
			_(chfs_init(NULL));
			fd = chfs_open(name, O_WRONLY);
			assert(fd >= 0);
			write_pieces(fd, i, NUM_PROCS);
			_(chfs_close(fd));
			chfs_term();
			_exit(0);
		}
	}
	for (i = 0; i < NUM_PROCS; ++i) {
		assert(waitpid(pid[i], &st, 0) == pid[i]);
		if (st != 0) {
			printf("FAIL: %s: status %x\n", name, st);
			++nerr;
		}
	}
}

/* no chunk should be left in the scratch directory */
static void
remove_file(const char *name)
{
	struct dirent *d;
	DIR *dir;

	_(chfs_unlink(name));
	dir = opendir(scratch_dir);
	assert(dir != NULL);
	while ((d = readdir(dir)) != NULL)
		if (strncmp(d->d_name, name + 1, strlen(name + 1)) == 0) {
			printf("FAIL: %s is left\n", d->d_name);
			++nerr;
		}
	closedir(dir);
}

int
main(int argc, char *argv[])
{
	int fd, i, half;

	if (argc != 5) {
		fprintf(stderr, "usage: %s chunk_size free_pages backend_dir "
			"scratch_dir\n", argv[0]);
		return (1);
	}
	chunk_size = atoi(argv[1]);
	free_pages = atoi(argv[2]);
	backend_dir = argv[3];
	scratch_dir = argv[4];
	assert(chunk_size > 0 && chunk_size <= MAX_CHUNK);
	half = chunk_size / 2;
	size = (long)NUM_CHUNKS * chunk_size;
	for (i = 0; i < size; ++i)
		buf[i] = 1 + (i / chunk_size * 7 + i) % 251;

	/* processes are created before chfs_init() of this process */
	fflush(stdout);
	if (fork() == 0) {
		_(chfs_init(NULL));
		_(chfs_close(create("/parallel")));
		chfs_term();
		_exit(0);
	}
	wait(NULL);
	fill();
	write_parallel("/parallel");

	_(chfs_init(NULL));
	check_file("/parallel", "written by processes");
	check_backend("/parallel");

	/* a new file */
	fd = create("/new");
	fill();
	write_all(fd, buf, size, 0);
	_(chfs_fsync(fd));
	check_file("/new", "write");
	change(fd, chunk_size * 5 + half);
	_(chfs_close(fd));
	check_file("/new", "partial write");
	check_backend("/new");

	/* the first half is in the cache */
	fd = create("/half");
	for (i = 0; i < NUM_CHUNKS; ++i)
		write_all(fd, buf + i * chunk_size, half,
			(off_t)i * chunk_size);
	_(chfs_fsync(fd));
	fill();
	for (i = 0; i < NUM_CHUNKS; ++i)
		write_all(fd, buf + i * chunk_size + half, half,
			(off_t)i * chunk_size + half);
	_(chfs_close(fd));
	check_file("/half", "write of the second half");
	check_backend("/half");

	/* the pieces are written from the last one */
	fd = create("/reverse");
	fill();
	write_pieces(fd, 0, 1);
	_(chfs_close(fd));
	check_file("/reverse", "reverse order");
	check_backend("/reverse");

	/* files only in the backend */
	create_backend("/read");
	create_backend("/update");
	fill();
	check_file("/read", "backend only");
	fd = chfs_open("/update", O_RDWR);
	assert(fd >= 0);
	for (i = 0; i < NUM_CHUNKS; i += 3) {
		fill();
		change(fd, (long)i * chunk_size + chunk_size - 100);
	}
	_(chfs_close(fd));
	check_backend("/update");
	check_file("/update", "partial write of the backend");

	remove_file("/new");
	remove_file("/half");
	remove_file("/reverse");
	remove_file("/parallel");
	chfs_term();
	printf("chunk size %d, %d free pages: %s\n", chunk_size, free_pages,
		nerr ? "FAIL" : "OK");
	return (nerr > 0);
}
