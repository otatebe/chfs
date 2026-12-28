#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <chfs.h>

/*
 * usage: trunc_restart write backend_dir chfs_dir
 *	  trunc_restart check backend_dir
 *
 * write: existing files are truncated by O_TRUNC, and written with shorter
 * data.  chfsd is stopped or killed just after that by the script.
 *
 * check: the backend should have only the new data.
 */

#define _(p) assert((p) == 0)

#define CHUNK		4096
#define NUM_FILES	60
#define OLD_CHUNKS	40
#define NEW_CHUNKS	20

/* where the old data is */
enum { DIRTY, FLUSHED, BACKEND, NUM_STATE };

static char old[OLD_CHUNKS * CHUNK], new[NEW_CHUNKS * CHUNK];
static char buf[sizeof old + 1];

static void
set_path(char *path, size_t size, const char *dir, int i)
{
	snprintf(path, size, "%s/test-trunc-restart-%d", dir, i);
}

static void
write_old(const char *bpath, const char *path, int state)
{
	int fd;

	if (state == BACKEND) {
		fd = open(bpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		assert(fd >= 0);
		assert(write(fd, old, sizeof old) == sizeof old);
		_(close(fd));
		return;
	}
	unlink(bpath);
	fd = chfs_create(path, O_WRONLY | O_CREAT, 0644);
	assert(fd >= 0);
	assert(chfs_write(fd, old, sizeof old) == sizeof old);
	_(chfs_close(fd));
}

int
main(int argc, char *argv[])
{
	char path[4096], bpath[4096];
	int i, state, fd, r, nerr = 0;

	if (argc < 3) {
		fprintf(stderr, "usage: trunc_restart write backend_dir "
			"chfs_dir\n       trunc_restart check backend_dir\n");
		return (2);
	}
	memset(old, 'A', sizeof old);
	for (i = 0; i < sizeof new; ++i)
		new[i] = 'a' + i / CHUNK;

	if (strcmp(argv[1], "check") == 0) {
		for (i = 0; i < NUM_FILES; ++i) {
			set_path(bpath, sizeof bpath, argv[2], i);
			fd = open(bpath, O_RDONLY);
			r = read(fd, buf, sizeof buf);
			close(fd);
			if (r != sizeof new || memcmp(buf, new, r) != 0)
				++nerr;
		}
		printf("%d of %d files failed\n", nerr, NUM_FILES);
		return (nerr > 0);
	}

	assert(argc > 3);
	_(chfs_init(NULL));
	chfs_set_chunk_size(CHUNK);
	for (state = NUM_STATE - 1; state >= 0; --state) {
		for (i = state; i < NUM_FILES; i += NUM_STATE) {
			set_path(path, sizeof path, argv[3], i);
			set_path(bpath, sizeof bpath, argv[2], i);
			write_old(bpath, path, state);
		}
		if (state == FLUSHED)
			chfs_sync();
	}
	for (i = 0; i < NUM_FILES; ++i) {
		set_path(path, sizeof path, argv[3], i);
		fd = chfs_open(path, O_WRONLY | O_TRUNC);
		assert(fd >= 0);
		assert(chfs_write(fd, new, sizeof new) == sizeof new);
		_(chfs_close(fd));
	}
	_(chfs_term());
	return (0);
}
