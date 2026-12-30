#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <chfs.h>

/*
 * usage: create_race
 *
 * NPROCS processes open the same files at the same time.
 *
 * - by O_CREAT, and write a byte at the offset of the rank.  All bytes
 *   should be written, i.e., the file is not truncated by a later open
 * - by O_CREAT|O_EXCL.  Only one process should succeed for each file
 */

#define NPROCS	8
#define NFILES	100

static void
file_name(char *name, size_t size, const char *op, pid_t pid, int i)
{
	snprintf(name, size, "test-race-%s-%d-%d", op, (int)pid, i);
}

/* returns the number of files created by O_EXCL, or 255 on an error */
static int
child(int rank, int start_fd)
{
	char name[256], c = 'a' + rank;
	int i, fd, won = 0;

	if (chfs_init(NULL) == -1)
		return (255);
	/* waits until the parent closes the pipe */
	if (read(start_fd, name, 1) != 0)
		return (255);
	for (i = 0; i < NFILES; ++i) {
		file_name(name, sizeof name, "creat", getppid(), i);
		fd = chfs_create(name, O_WRONLY | O_CREAT, 0644);
		if (fd == -1 || chfs_pwrite(fd, &c, 1, rank) != 1 ||
			chfs_close(fd) == -1) {
			perror(name);
			return (255);
		}
		file_name(name, sizeof name, "excl", getppid(), i);
		fd = chfs_create(name, O_WRONLY | O_CREAT | O_EXCL, 0644);
		if (fd >= 0) {
			++won;
			chfs_close(fd);
		} else if (errno != EEXIST) {
			perror(name);
			return (255);
		}
	}
	chfs_term();
	return (won);
}

int
main(void)
{
	char name[256], buf[NPROCS + 1];
	pid_t pid[NPROCS];
	int p[2], i, j, fd, r, status, won = 0, lost = 0, err = 0;

	if (pipe(p) == -1) {
		perror("pipe");
		return (1);
	}
	for (i = 0; i < NPROCS; ++i) {
		pid[i] = fork();
		if (pid[i] == 0) {
			close(p[1]);
			_exit(child(i, p[0]));
		}
	}
	close(p[0]);
	sleep(1);
	close(p[1]);
	for (i = 0; i < NPROCS; ++i) {
		if (pid[i] == -1 || waitpid(pid[i], &status, 0) == -1 ||
			!WIFEXITED(status) || WEXITSTATUS(status) == 255)
			++err;
		else
			won += WEXITSTATUS(status);
	}
	if (chfs_init(NULL) == -1)
		return (1);
	for (i = 0; i < NFILES; ++i) {
		file_name(name, sizeof name, "creat", getpid(), i);
		memset(buf, 0, sizeof buf);
		fd = chfs_open(name, O_RDONLY);
		r = chfs_pread(fd, buf, sizeof buf, 0);
		chfs_close(fd);
		for (j = 0; j < NPROCS; ++j)
			if (r != NPROCS || buf[j] != 'a' + j)
				break;
		if (j < NPROCS)
			++lost;
		chfs_unlink(name);
		file_name(name, sizeof name, "excl", getpid(), i);
		chfs_unlink(name);
	}
	chfs_term();
	printf("create_race: %d files: %d with lost data, %d created by "
		"O_EXCL, %d processes failed\n", NFILES, lost, won, err);
	return (lost > 0 || won != NFILES || err > 0);
}
