#define _GNU_SOURCE
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <chfs.h>

/*
 * usage: flush_race backend_dir [hold_sec]
 *
 * Writes a chunk while it is being flushed, and checks that the new data
 * is also flushed to the backend.  The flush is held in open(2) of the
 * backend file by a read lease on it.  The lease holder is notified by
 * SIGIO after the flush read the chunk.
 *
 * The lease is held for hold_sec seconds after the write.  When it is
 * longer than the flush interval of chfsd, the flush enqueued by the write
 * is also held by another flush thread, and the two flushes of the chunk
 * run concurrently.
 */

#define FILE_NAME	"flush-race"
#define CHUNK_SIZE	4096
#define TIMEOUT		60

static int
write_chunk(int c)
{
	char buf[CHUNK_SIZE];
	int fd;

	fd = chfs_open(FILE_NAME, O_WRONLY);
	if (fd == -1) {
		perror("chfs_open");
		return (-1);
	}
	memset(buf, c, sizeof buf);
	if (chfs_pwrite(fd, buf, sizeof buf, 0) != sizeof buf) {
		perror("chfs_pwrite");
		chfs_close(fd);
		return (-1);
	}
	if (chfs_close(fd) == -1) {
		perror("chfs_close");
		return (-1);
	}
	return (0);
}

/* returns the character of the chunk, or -1 if it is not uniform */
static int
uniform(const char *label, const char *buf, int r)
{
	int i;

	if (r != CHUNK_SIZE) {
		fprintf(stderr, "%s: %d bytes read\n", label, r);
		return (-1);
	}
	for (i = 1; i < r; ++i)
		if (buf[i] != buf[0])
			return (-1);
	return (buf[0]);
}

static int
read_backend(const char *path)
{
	char buf[CHUNK_SIZE];
	int fd, r;

	fd = open(path, O_RDONLY);
	if (fd == -1) {
		perror(path);
		return (-1);
	}
	r = read(fd, buf, sizeof buf);
	close(fd);
	return (uniform(path, buf, r));
}

static int
read_chfs(void)
{
	char buf[CHUNK_SIZE];
	int fd, r;

	fd = chfs_open(FILE_NAME, O_RDONLY);
	if (fd == -1) {
		perror("chfs_open");
		return (-1);
	}
	r = chfs_pread(fd, buf, sizeof buf, 0);
	chfs_close(fd);
	return (uniform(FILE_NAME, buf, r));
}

static void
sync_timeout(int sig)
{
	static const char msg[] = "chfs_sync does not return\nFAIL\n";

	if (write(2, msg, sizeof msg - 1) == -1)
		_exit(1);
	_exit(1);
}

int
main(int argc, char *argv[])
{
	char path[4096];
	struct timespec ts = { TIMEOUT, 0 };
	sigset_t sigs;
	int fd, bfd, c, cc, hold = 0;

	if (argc != 2 && argc != 3) {
		fprintf(stderr, "usage: flush_race backend_dir [hold_sec]\n");
		return (2);
	}
	if (argc == 3)
		hold = atoi(argv[2]);
	snprintf(path, sizeof path, "%s/%s", argv[1], FILE_NAME);

	/* SIGIO is received by sigtimedwait() */
	sigemptyset(&sigs);
	sigaddset(&sigs, SIGIO);
	sigprocmask(SIG_BLOCK, &sigs, NULL);

	if (chfs_init(NULL) == -1) {
		perror("chfs_init");
		return (2);
	}

	/* 'A' is flushed to the backend */
	fd = chfs_create_chunk_size(FILE_NAME, O_WRONLY, 0644, CHUNK_SIZE);
	if (fd == -1) {
		perror("chfs_create");
		return (2);
	}
	chfs_close(fd);
	if (write_chunk('A'))
		return (2);
	chfs_sync();
	if ((c = read_backend(path)) != 'A') {
		fprintf(stderr, "%s: 'A' is not flushed\n", path);
		return (2);
	}

	/* hold the flush of 'B' in open(2) of the backend file */
	bfd = open(path, O_RDONLY);
	if (bfd == -1) {
		perror(path);
		return (2);
	}
	if (fcntl(bfd, F_SETLEASE, F_RDLCK) == -1) {
		perror("F_SETLEASE");
		return (2);
	}
	if (write_chunk('B'))
		return (2);
	if (sigtimedwait(&sigs, NULL, &ts) == -1) {
		perror("the flush is not started");
		return (2);
	}

	/* 'C' is written while 'B' is being flushed */
	if (write_chunk('C'))
		return (2);
	if (hold > 0)
		sleep(hold);
	fcntl(bfd, F_SETLEASE, F_UNLCK);
	close(bfd);

	/* the flushes should not be repeated forever */
	signal(SIGALRM, sync_timeout);
	alarm(TIMEOUT);
	chfs_sync();
	alarm(0);
	c = read_backend(path);
	cc = read_chfs();
	chfs_unlink(FILE_NAME);
	chfs_term();

	printf("backend: %c, CHFS: %c\n", c == -1 ? '?' : c,
		cc == -1 ? '?' : cc);
	if (c != 'C' || cc != 'C') {
		puts("FAIL");
		return (1);
	}
	puts("OK");
	return (0);
}
