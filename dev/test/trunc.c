#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <chfs.h>

/*
 * usage: trunc [backend_dir chfs_dir]
 *
 * chfs_dir is the directory in CHFS corresponding to backend_dir.
 *
 * An existing file is truncated, and written with shorter data.  The old data
 * should not be seen in CHFS just after that, and in the backend after sync.
 */

#define _(p) assert((p) == 0)

#define CHUNK		4096
#define OLD_SIZE	(CHUNK * 10)
#define NEW_SIZE	(CHUNK * 5)

/* where the old data is */
enum { DIRTY, FLUSHED, BACKEND, NUM_STATE };
static const char *state_name[] = { "dirty", "flushed", "backend" };

enum { OPEN, CREATE, CREATE_COMPAT, CREATE_CHUNK_SIZE, TRUNCATE, FTRUNCATE,
	REVERSE, REVERSE_SYNC, NUM_OP };
static const char *op_name[] = { "open", "create", "create without O_CREAT",
	"create with another chunk size", "truncate", "ftruncate",
	"reverse order", "reverse order with sync" };

static char old[OLD_SIZE], new[NEW_SIZE], rbuf[OLD_SIZE + 1];
static const char *backend_dir, *chfs_dir = ".";
static int nerr;

static void
check(const char *path, const char *bpath, int size, const char *msg)
{
	struct stat st;
	int fd, r, br = size;

	_(chfs_stat(path, &st));
	fd = chfs_open(path, O_RDONLY);
	assert(fd >= 0);
	r = chfs_pread(fd, rbuf, sizeof rbuf, 0);
	if (r == size && memcmp(rbuf, new, size) != 0)
		r = -1;
	/* chunks after the size */
	if (chfs_pread(fd, rbuf, sizeof rbuf, CHUNK * 8) != 0)
		r = -1;
	_(chfs_close(fd));

	if (backend_dir) {
		chfs_sync();
		fd = open(bpath, O_RDONLY);
		assert(fd >= 0);
		br = read(fd, rbuf, sizeof rbuf);
		if (br == size && memcmp(rbuf, new, size) != 0)
			br = -1;
		close(fd);
	}
	if (st.st_size == size && r == size && br == size)
		return;
	printf("FAIL: %s, %d bytes: stat %ld, read %d, backend %d\n", msg,
		size, (long)st.st_size, r, br);
	++nerr;
}

static void
create_old(const char *path, const char *bpath, int state)
{
	int fd;

	if (state == BACKEND) {
		fd = open(bpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		assert(fd >= 0);
		assert(write(fd, old, sizeof old) == sizeof old);
		close(fd);
		return;
	}
	fd = chfs_create_chunk_size(path, O_WRONLY | O_CREAT, 0600, CHUNK);
	assert(fd >= 0);
	assert(chfs_write(fd, old, sizeof old) == sizeof old);
	_(chfs_close(fd));
	if (state == FLUSHED)
		chfs_sync();
}

static void
write_new(const char *path, int op, int size)
{
	int fd, i, chunk = CHUNK;

	if (op == CREATE_CHUNK_SIZE)
		chunk *= 2;
	switch (op) {
	case TRUNCATE:
		_(chfs_truncate(path, 0));
		/* FALLTHROUGH */
	case FTRUNCATE:
		fd = chfs_open(path, O_WRONLY);
		break;
	case CREATE:
	case CREATE_CHUNK_SIZE:
		fd = chfs_create_chunk_size(path,
			O_WRONLY | O_CREAT | O_TRUNC, 0644, chunk);
		break;
	case CREATE_COMPAT:
		fd = chfs_create_chunk_size(path, O_WRONLY, 0644, chunk);
		break;
	default:
		fd = chfs_open(path, O_WRONLY | O_TRUNC);
	}
	assert(fd >= 0);
	if (op == FTRUNCATE)
		_(chfs_ftruncate(fd, 0));
	if (op == REVERSE || op == REVERSE_SYNC) {
		/* the last chunk may be flushed before chunk 0 is written */
		for (i = (size - 1) / CHUNK; size > 0 && i >= 0; --i) {
			chunk = size - i * CHUNK;
			if (chunk > CHUNK)
				chunk = CHUNK;
			assert(chfs_pwrite(fd, new + i * CHUNK, chunk,
				i * CHUNK) == chunk);
			_(chfs_fsync(fd));
			if (op == REVERSE_SYNC)
				chfs_sync();
		}
	} else
		assert(chfs_write(fd, new, size) == size);
	_(chfs_close(fd));
}

int
main(int argc, char *argv[])
{
	static const int size[] = { 0, 10, CHUNK, CHUNK * 3 / 2, NEW_SIZE };
	char path[4096], bpath[4096], msg[128];
	int state, op, i, n = 0;

	if (argc > 2) {
		backend_dir = argv[1];
		chfs_dir = argv[2];
	}
	_(chfs_init(NULL));
	chfs_set_chunk_size(CHUNK);
	memset(old, 'A', sizeof old);
	for (i = 0; i < sizeof new; ++i)
		new[i] = 'a' + i % 23;
	for (state = 0; state < (backend_dir ? NUM_STATE : 1); ++state)
		for (op = 0; op <= NUM_OP; ++op)
			for (i = 0; i < sizeof size / sizeof size[0]; ++i) {
				snprintf(path, sizeof path,
					"%s/test-trunc-%d-%d", chfs_dir,
					(int)getpid(), n);
				snprintf(bpath, sizeof bpath,
					"%s/test-trunc-%d-%d", backend_dir ?
					backend_dir : "", (int)getpid(), n++);
				create_old(path, bpath, state);
				snprintf(msg, sizeof msg, "%s: %s",
					state_name[state], op < NUM_OP ?
					op_name[op] : "shorten");
				if (op < NUM_OP)
					write_new(path, op, size[i]);
				else {
					/* the rest is not changed */
					memset(new, 'A', sizeof new);
					_(chfs_truncate(path, size[i]));
				}
				check(path, bpath, size[i], msg);
				if (op == NUM_OP) {
					int j;

					for (j = 0; j < sizeof new; ++j)
						new[j] = 'a' + j % 23;
				}
				_(chfs_unlink(path));
				if (backend_dir)
					unlink(bpath);
			}
	_(chfs_term());
	printf("%d of %d cases failed\n", nerr, n);
	return (nerr > 0);
}
