#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <chfs.h>

/*
 * usage: trunc_parallel backend_dir chfs_dir
 *
 * chfs_dir is the directory in CHFS corresponding to backend_dir.
 *
 * Processes truncate a file, and write chunks of it in parallel after that.
 * The data should be correct in CHFS and the backend.
 */

#define _(p) assert((p) == 0)

#define CHUNK		4096
#define NUM_PROCS	8
#define NUM_FILES	3
#define OLD_CHUNKS	32
#define NEW_CHUNKS	24
#define NEW_SIZE	(CHUNK * NEW_CHUNKS - CHUNK / 2)
#define DELAY		200	/* usec */

enum { FIRST, ALL_OPEN, ALL_CREATE, ALL_COMPAT, FTRUNCATE, NUM_OP };
static const char *op_name[] = { "the first process opens by O_TRUNC",
	"all open by O_TRUNC", "all create by O_TRUNC",
	"all create without O_CREAT", "one truncates after all open" };

static char buf[CHUNK * (OLD_CHUNKS + 1)];

static int
is_broken(const char *data, ssize_t size)
{
	int i;

	if (size != NEW_SIZE)
		return (1);
	for (i = 0; i < size; ++i)
		if (data[i] != 'a' + i / CHUNK % 26)
			return (1);
	return (0);
}

static int
open_file(const char *path, int op)
{
	switch (op) {
	case ALL_OPEN:
		return (chfs_open(path, O_WRONLY | O_TRUNC));
	case ALL_CREATE:
		return (chfs_create(path, O_WRONLY | O_CREAT | O_TRUNC, 0644));
	case ALL_COMPAT:
		return (chfs_create(path, O_WRONLY, 0644));
	}
	return (chfs_open(path, O_WRONLY));
}

int
main(int argc, char *argv[])
{
	char path[4096], bpath[4096], chunk[CHUNK];
	pthread_barrier_t *barrier;
	pthread_barrierattr_t attr;
	int rank, op, new, i, k, fd = -1, size, status, nerr = 0, broken;
	pid_t pid = getpid();
	struct stat st;
	ssize_t r;

	if (argc < 3) {
		fprintf(stderr, "usage: trunc_parallel backend_dir "
			"chfs_dir\n");
		return (2);
	}
	barrier = mmap(NULL, sizeof(*barrier), PROT_READ | PROT_WRITE,
		MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	assert(barrier != MAP_FAILED);
	pthread_barrierattr_init(&attr);
	pthread_barrierattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
	pthread_barrier_init(barrier, &attr, NUM_PROCS);
	for (rank = 1; rank < NUM_PROCS; ++rank)
		if (fork() == 0)
			break;
	if (rank == NUM_PROCS)
		rank = 0;
	_(chfs_init(NULL));
	chfs_set_chunk_size(CHUNK);

	/* new: 0 - flushed file, 1 - new file, or empty file */
	for (i = 0; i < NUM_OP * 2 * NUM_FILES; ++i) {
		op = i / NUM_FILES / 2;
		new = i / NUM_FILES % 2;
		snprintf(path, sizeof path, "%s/test-trunc-par-%d-%d",
			argv[2], (int)pid, i);
		snprintf(bpath, sizeof bpath, "%s/test-trunc-par-%d-%d",
			argv[1], (int)pid, i);
		if (rank == 0 && !(new && (op == ALL_CREATE ||
			op == ALL_COMPAT))) {
			memset(buf, 'A', sizeof buf);
			fd = chfs_create(path, O_WRONLY | O_CREAT, 0644);
			assert(fd >= 0);
			if (!new)
				assert(chfs_write(fd, buf, OLD_CHUNKS * CHUNK)
					== OLD_CHUNKS * CHUNK);
			_(chfs_close(fd));
			if (!new)
				chfs_sync();
		}
		pthread_barrier_wait(barrier);
		if (rank == 0 && op == FIRST)
			fd = chfs_open(path, O_WRONLY | O_TRUNC);
		if (op == FIRST)
			pthread_barrier_wait(barrier);
		if (rank > 0 || op != FIRST)
			fd = open_file(path, op);
		assert(fd >= 0);
		pthread_barrier_wait(barrier);
		if (rank == 0 && op == FTRUNCATE)
			_(chfs_ftruncate(fd, 0));
		pthread_barrier_wait(barrier);

		/* the last chunk is written first */
		usleep((NUM_PROCS - rank) * DELAY);
		for (k = NEW_CHUNKS - NUM_PROCS + rank; k >= 0;
			k -= NUM_PROCS) {
			memset(chunk, 'a' + k % 26, sizeof chunk);
			size = k == NEW_CHUNKS - 1 ? CHUNK / 2 : CHUNK;
			assert(chfs_pwrite(fd, chunk, size, (off_t)k * CHUNK)
				== size);
			_(chfs_fsync(fd));
		}
		_(chfs_close(fd));
		pthread_barrier_wait(barrier);
		if (rank > 0)
			continue;

		_(chfs_stat(path, &st));
		fd = chfs_open(path, O_RDONLY);
		assert(fd >= 0);
		r = chfs_pread(fd, buf, sizeof buf, 0);
		_(chfs_close(fd));
		broken = st.st_size != NEW_SIZE || is_broken(buf, r);
		chfs_sync();
		fd = open(bpath, O_RDONLY);
		r = read(fd, buf, sizeof buf);
		close(fd);
		if (broken || is_broken(buf, r)) {
			printf("FAIL: %s, %s file: %s broken\n", op_name[op],
				new ? "new" : "existing",
				broken ? "CHFS" : "backend");
			++nerr;
		}
		_(chfs_unlink(path));
		unlink(bpath);
	}
	_(chfs_term());
	if (rank > 0)
		_exit(0);
	while (wait(&status) > 0)
		if (status != 0)
			++nerr;
	printf("%d of %d files failed\n", nerr, i);
	return (nerr > 0);
}
