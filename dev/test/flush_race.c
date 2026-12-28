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
#include <stdint.h>
#include <pthread.h>
#include <chfs.h>
/* internal functions of libchfs to find a key sharing the lock */
#include "murmur3.h"
#include "ring_list.h"
#include "path.h"

/*
 * usage: flush_race backend_dir chfs_dir [hold_sec [op]]
 *
 * chfs_dir is the directory in CHFS corresponding to backend_dir.
 *
 * Changes a chunk while it is being flushed, and checks that the change is
 * also flushed to the backend, and the flushes end.  The flush is held in
 * open(2) of the backend file by a read lease on it.  The lease holder is
 * notified by SIGIO after the flush read the chunk.  op is one of
 *
 *	write		writes 'C' to the chunk
 *	truncate	truncates the file to TRUNC_SIZE
 *	create		creates the file again with O_TRUNC
 *	collision	writes 'C' to another file whose chunk shares the lock
 *			of chfsd with the chunk.  The chunk is kept dirty and
 *			flushed again
 *
 * The lease is released hold_sec seconds (at least 1 second) after op
 * starts, by another thread since op may wait for the flush.  When it is
 * longer than the flush interval of chfsd, the flush enqueued by op is also
 * held by another flush thread, and the two flushes of the chunk run
 * concurrently.
 *
 * The backend file is not truncated by truncate.  It is truncated by create,
 * but the flush of 'B' may write it after that.
 */

#define FILE_NAME	"flush-race"
#define CHUNK_SIZE	4096
#define TRUNC_SIZE	100
#define TIMEOUT		60
#define LOCK_TABLE_SIZE	16381	/* chfsd/lock.c */


static int
write_chunk(const char *name, int c)
{
	char buf[CHUNK_SIZE];
	int fd;

	fd = chfs_open(name, O_WRONLY);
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

/* returns the character of the data, '0' if empty, or -1 */
static int
uniform(const char *label, const char *buf, int r, int size)
{
	int i;

	if (r != size) {
		fprintf(stderr, "%s: %d bytes read, %d expected\n", label, r,
			size);
		return (-1);
	}
	if (r == 0)
		return ('0');
	for (i = 1; i < r; ++i)
		if (buf[i] != buf[0])
			return (-1);
	return (buf[0]);
}

static int
read_backend(const char *path, int size)
{
	char buf[CHUNK_SIZE + 1];
	int fd, r;

	fd = open(path, O_RDONLY);
	if (fd == -1) {
		perror(path);
		return (-1);
	}
	r = read(fd, buf, sizeof buf);
	close(fd);
	return (uniform(path, buf, r, size));
}

static int
read_chfs(const char *name, int size)
{
	char buf[CHUNK_SIZE + 1];
	int fd, r;

	fd = chfs_open(name, O_RDONLY);
	if (fd == -1) {
		perror("chfs_open");
		return (-1);
	}
	r = chfs_pread(fd, buf, sizeof buf, 0);
	chfs_close(fd);
	return (uniform(name, buf, r, size));
}

static int
create_file(const char *name)
{
	int fd;

	fd = chfs_create_chunk_size(name, O_WRONLY, 0644, CHUNK_SIZE);
	if (fd == -1) {
		perror("chfs_create");
		return (-1);
	}
	chfs_close(fd);
	return (0);
}

/* the index of the lock of chunk 0, and its server if server is not NULL */
static int
lock_index(const char *name, char **server)
{
	char *key = canonical_fullpath(name);
	uint32_t hash;
	int key_size;

	if (key == NULL)
		return (-1);
	key_size = strlen(key) + 1;
	MurmurHash3_x86_32(key, key_size, 1234, &hash);
	if (server)
		*server = ring_list_lookup(key, key_size);
	free(key);
	return (hash % LOCK_TABLE_SIZE);
}

/*
 * finds a file name-<i> whose chunk 0 is in the same chfsd and the same
 * lock as name, and returns i, or -1
 */
static int
collision_index(const char *name)
{
	char other[4096 + 16], *server, *s;
	int i, n, found = 0;

	n = lock_index(name, &server);
	if (n == -1 || server == NULL)
		return (-1);
	for (i = 0; i < 10000000; ++i) {
		snprintf(other, sizeof other, "%s-%d", name, i);
		if (lock_index(other, NULL) != n)
			continue;
		lock_index(other, &s);
		found = s != NULL && strcmp(s, server) == 0;
		free(s);
		if (found)
			break;
	}
	free(server);
	return (found ? i : -1);
}

static int lease_fd, hold;

static void *
release_lease(void *arg)
{
	sleep(hold > 0 ? hold : 1);
	fcntl(lease_fd, F_SETLEASE, F_UNLCK);
	return (NULL);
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
	char path[4096], name[4096], other[4096 + 16], other_path[4096 + 16];
	const char *op = "write";
	struct timespec ts = { TIMEOUT, 0 };
	sigset_t sigs;
	pthread_t th;
	int fd, c, cc, size = CHUNK_SIZE, ec = 'C', oc = 0, occ = 0, r, i;

	if (argc < 3 || argc > 5) {
		fprintf(stderr, "usage: flush_race backend_dir chfs_dir "
			"[hold_sec [op]]\n");
		return (2);
	}
	if (argc >= 4)
		hold = atoi(argv[3]);
	if (argc >= 5)
		op = argv[4];
	snprintf(path, sizeof path, "%s/%s", argv[1], FILE_NAME);
	snprintf(name, sizeof name, "%s/%s", argv[2], FILE_NAME);

	/* SIGIO is received by sigtimedwait() */
	sigemptyset(&sigs);
	sigaddset(&sigs, SIGIO);
	sigprocmask(SIG_BLOCK, &sigs, NULL);

	if (chfs_init(NULL) == -1) {
		perror("chfs_init");
		return (2);
	}
	if (strcmp(op, "collision") == 0) {
		i = collision_index(name);
		if (i == -1) {
			fprintf(stderr, "no file sharing the lock\n");
			return (2);
		}
		snprintf(other, sizeof other, "%s-%d", name, i);
		snprintf(other_path, sizeof other_path, "%s-%d", path, i);
		printf("%s shares the lock with %s\n", other, name);
		if (create_file(other) || write_chunk(other, 'A'))
			return (2);
	} else if (strcmp(op, "write") && strcmp(op, "truncate") &&
		strcmp(op, "create")) {
		fprintf(stderr, "%s: unknown op\n", op);
		return (2);
	}

	/* 'A' is flushed to the backend */
	if (create_file(name) || write_chunk(name, 'A'))
		return (2);
	chfs_sync();
	if ((c = read_backend(path, CHUNK_SIZE)) != 'A') {
		fprintf(stderr, "%s: 'A' is not flushed\n", path);
		return (2);
	}

	/* hold the flush of 'B' in open(2) of the backend file */
	lease_fd = open(path, O_RDONLY);
	if (lease_fd == -1) {
		perror(path);
		return (2);
	}
	if (fcntl(lease_fd, F_SETLEASE, F_RDLCK) == -1) {
		perror("F_SETLEASE");
		return (2);
	}
	if (write_chunk(name, 'B'))
		return (2);
	if (sigtimedwait(&sigs, NULL, &ts) == -1) {
		perror("the flush is not started");
		return (2);
	}

	/* op while 'B' is being flushed */
	pthread_create(&th, NULL, release_lease, NULL);
	if (strcmp(op, "write") == 0)
		r = write_chunk(name, 'C');
	else if (strcmp(op, "truncate") == 0) {
		r = chfs_truncate(name, TRUNC_SIZE);
		if (r == -1)
			perror("chfs_truncate");
		size = TRUNC_SIZE;
		ec = 'B';
	} else if (strcmp(op, "create") == 0) {
		fd = r = chfs_create_chunk_size(name, O_WRONLY | O_TRUNC,
			0644, CHUNK_SIZE);
		if (fd == -1)
			perror("chfs_create");
		else
			chfs_close(fd);
		size = 0;
		ec = '0';
	} else {
		r = write_chunk(other, 'C');
		ec = 'B';
	}
	pthread_join(th, NULL);
	close(lease_fd);
	if (r == -1)
		return (2);

	/* the flushes should not be repeated forever */
	signal(SIGALRM, sync_timeout);
	alarm(TIMEOUT);
	chfs_sync();
	alarm(0);
	c = read_backend(path, size);
	/* 'B' may be left in the backend */
	if (c == -1 && size < CHUNK_SIZE &&
		read_backend(path, CHUNK_SIZE) == 'B')
		c = ec;
	cc = read_chfs(name, size);
	chfs_unlink(name);
	if (strcmp(op, "collision") == 0) {
		oc = read_backend(other_path, CHUNK_SIZE);
		occ = read_chfs(other, CHUNK_SIZE);
		chfs_unlink(other);
		unlink(other_path);
	}
	chfs_term();

	printf("%s: backend: %c, CHFS: %c", op, c == -1 ? '?' : c,
		cc == -1 ? '?' : cc);
	if (strcmp(op, "collision") == 0)
		printf(", other backend: %c, other CHFS: %c",
			oc == -1 ? '?' : oc, occ == -1 ? '?' : occ);
	printf("\n");
	if (c != ec || cc != ec ||
		(strcmp(op, "collision") == 0 && (oc != 'C' || occ != 'C'))) {
		puts("FAIL");
		return (1);
	}
	puts("OK");
	return (0);
}
