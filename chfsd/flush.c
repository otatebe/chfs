#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <abt.h>
#include "kv_err.h"
#include "fs_hook.h"
#include "fs.h"
#include "key.h"
#include "murmur3.h"
#include "log.h"

static int num_threads = 0;
static int stop_requested = 0;
static int num_stopped_threads = 0;

struct entry {
	struct entry *next;
	void *key;
	size_t size;
	int retry;		/* number of retries */
	struct timespec due;	/* time to retry */
	struct entry *hash_next;	/* next entry in retry_table */
};

/*
 * a failed flush is retried after RETRY_INTERVAL_MIN seconds, and the
 * interval is doubled up to RETRY_INTERVAL_MAX seconds.  retry_thread()
 * checks the retries every RETRY_CHECK_INTERVAL seconds
 */
#define RETRY_INTERVAL_MIN	1
#define RETRY_INTERVAL_MAX	60
#define RETRY_CHECK_INTERVAL	1

static ABT_mutex_memory mutex_mem = ABT_MUTEX_INITIALIZER;
static ABT_cond_memory notempty_cond_mem = ABT_COND_INITIALIZER;
static ABT_cond_memory wait_cond_mem = ABT_COND_INITIALIZER;
static ABT_cond_memory sync_cond_mem = ABT_COND_INITIALIZER;

static struct fs_flush_list {
	struct entry *head;
	struct entry **tail;
} flush_list = {
	NULL, &flush_list.head
};

/* entries waiting for a retry, which are not ordered */
static struct entry *retry_list = NULL;
static int num_retry = 0;

/* hash table of the entries in retry_list to find the same key */
#define RETRY_TABLE_SIZE	16381
#define RETRY_HASH_SEED		1234
static struct entry *retry_table[RETRY_TABLE_SIZE];

static int
get_num_threads(void)
{
	int num;
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&mutex_mem);

	ABT_mutex_lock(mutex);
	num = num_threads;
	ABT_mutex_unlock(mutex);
	return (num);
}

static void
set_num_threads(int num)
{
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&mutex_mem);

	ABT_mutex_lock(mutex);
	num_threads = num;
	ABT_mutex_unlock(mutex);
}

static void
flush_thread_term(void)
{
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&mutex_mem);
	ABT_cond wait_cond = ABT_COND_MEMORY_GET_HANDLE(&wait_cond_mem);

	ABT_mutex_lock(mutex);
	++num_stopped_threads;
	if (num_stopped_threads == num_threads)
		ABT_cond_signal(wait_cond);
	ABT_mutex_unlock(mutex);
}

static int
eq_entry(struct entry *e1, struct entry *e2)
{
	if (e1 == NULL || e2 == NULL)
		return (0);
	return (e1->size == e2->size &&
		memcmp(e1->key, e2->key, e1->size) == 0);
}

int
fs_inode_flush_enq(void *key, size_t size)
{
	struct entry *e;
	int index = key_index(key, size), duplicate = 0;
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&mutex_mem);
	ABT_cond notempty_cond =
		ABT_COND_MEMORY_GET_HANDLE(&notempty_cond_mem);
	static const char diag[] = "fs_inode_flush_enq";

	if (get_num_threads() <= 0)
		return (0);

	log_debug("%s: %s:%d", diag, (char *)key, index);
	e = malloc(sizeof *e);
	if (e == NULL) {
		log_error("%s: %s:%d: no memory", diag, (char *)key, index);
		return (1);
	}
	e->next = NULL;
	e->key = malloc(size);
	if (e->key == NULL) {
		log_error("%s: %s:%d: no memory", diag, (char *)key, index);
		free(e);
		return (1);
	}
	memcpy(e->key, key, size);
	e->size = size;
	e->retry = 0;

	ABT_mutex_lock(mutex);
	if (flush_list.head == NULL ||
		!eq_entry((struct entry *)flush_list.tail, e)) {
		*flush_list.tail = e;
		flush_list.tail = &e->next;
		ABT_cond_signal(notempty_cond);
	} else
		duplicate = 1;
	ABT_mutex_unlock(mutex);

	if (duplicate) {
		log_info("%s: duplicate %s:%d", diag, (char *)key, index);
		free(e->key);
		free(e);
	}

	return (0);
}

static int num_deq_wait = 0;

static int
timespec_le(const struct timespec *t1, const struct timespec *t2)
{
	return (t1->tv_sec < t2->tv_sec ||
		(t1->tv_sec == t2->tv_sec && t1->tv_nsec <= t2->tv_nsec));
}

/*
 * returns the index of retry_table.  The functions of retry_list and
 * retry_table except this should be called with the mutex locked
 */
static int
retry_table_index(struct entry *e)
{
	uint32_t hash;

	MurmurHash3_x86_32(e->key, e->size, RETRY_HASH_SEED, &hash);
	return (hash % RETRY_TABLE_SIZE);
}

/* adds an entry, and returns 0 if the same key is already in retry_list */
static int
retry_list_enq(struct entry *e)
{
	struct entry *r;
	int i = retry_table_index(e);

	for (r = retry_table[i]; r != NULL; r = r->hash_next)
		if (eq_entry(r, e))
			return (0);
	e->hash_next = retry_table[i];
	retry_table[i] = e;
	e->next = retry_list;
	retry_list = e;
	++num_retry;
	return (1);
}

/* removes the entry pointed by prev from retry_list */
static struct entry *
retry_list_remove(struct entry **prev)
{
	struct entry *e = *prev, **p = &retry_table[retry_table_index(e)];

	*prev = e->next;
	e->next = NULL;
	while (*p != e)
		p = &(*p)->hash_next;
	*p = e->hash_next;
	--num_retry;
	return (e);
}

/*
 * moves entries due from retry_list to flush_list every second.
 * ABT_cond_timedwait() is not used since it polls
 */
static void *
retry_thread(void *a)
{
	struct entry *e, **prev;
	struct timespec now;
	int moved;
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&mutex_mem);
	ABT_cond notempty_cond =
		ABT_COND_MEMORY_GET_HANDLE(&notempty_cond_mem);

	while (1) {
		sleep(RETRY_CHECK_INTERVAL);
		ABT_mutex_lock(mutex);
		if (stop_requested) {
			ABT_mutex_unlock(mutex);
			break;
		}
		moved = 0;
		clock_gettime(CLOCK_MONOTONIC, &now);
		prev = &retry_list;
		while (*prev != NULL) {
			if (!timespec_le(&(*prev)->due, &now)) {
				prev = &(*prev)->next;
				continue;
			}
			e = retry_list_remove(prev);
			*flush_list.tail = e;
			flush_list.tail = &e->next;
			++moved;
		}
		if (moved > 0)
			ABT_cond_broadcast(notempty_cond);
		ABT_mutex_unlock(mutex);
	}
	return (NULL);
}

static struct entry *
fs_inode_flush_deq(void)
{
	struct entry *e = NULL;
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&mutex_mem);
	ABT_cond notempty_cond =
		ABT_COND_MEMORY_GET_HANDLE(&notempty_cond_mem);
	ABT_cond sync_cond = ABT_COND_MEMORY_GET_HANDLE(&sync_cond_mem);

	ABT_mutex_lock(mutex);
	while (flush_list.head == NULL && !stop_requested) {
		++num_deq_wait;
		if (num_deq_wait == num_threads)
			ABT_cond_broadcast(sync_cond);
		ABT_cond_wait(notempty_cond, mutex);
		--num_deq_wait;
	}
	/* when stop is requested, entries to retry are tried once more */
	if (flush_list.head == NULL && retry_list != NULL && stop_requested)
		e = retry_list_remove(&retry_list);
	else if (flush_list.head) {
		e = flush_list.head;
		flush_list.head = e->next;
	}
	if (flush_list.head == NULL)
		flush_list.tail = &flush_list.head;
	ABT_mutex_unlock(mutex);

	return (e);
}

/*
 * a failed flush is retried later, since the chunk stays dirty, and the
 * data is lost when it is removed from the scratch directory.  When stop is
 * requested, it is tried once more, and then left dirty
 */
static int
fs_inode_flush_retry(struct entry *e, int err)
{
	int interval, stop, i, added = 0;
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&mutex_mem);
	static const char diag[] = "flush";

	switch (err) {
	case KV_SUCCESS:
	case KV_ERR_NO_ENTRY:		/* removed */
	case KV_ERR_EXIST:		/* symlink exists in the backend */
	case KV_ERR_NO_BACKEND_PATH:	/* no backend */
	case KV_ERR_NOT_SUPPORTED:
		return (0);
	}
	interval = RETRY_INTERVAL_MIN;
	for (i = 0; i < e->retry && interval < RETRY_INTERVAL_MAX; ++i)
		interval *= 2;
	if (interval > RETRY_INTERVAL_MAX)
		interval = RETRY_INTERVAL_MAX;

	ABT_mutex_lock(mutex);
	stop = stop_requested && e->retry > 0;
	if (!stop) {
		++e->retry;
		clock_gettime(CLOCK_MONOTONIC, &e->due);
		e->due.tv_sec += interval;
		/* not added if the same chunk is already to be retried */
		added = retry_list_enq(e);
		/* e may be freed by another thread after unlock */
		if (added)
			log_notice("%s: %s:%d: %s, retry %d in %d seconds",
				diag, (char *)e->key,
				key_index(e->key, e->size),
				kv_err_string(err), e->retry, interval);
	}
	ABT_mutex_unlock(mutex);

	if (stop)
		log_error("%s: %s:%d: %s, left dirty", diag, (char *)e->key,
			key_index(e->key, e->size), kv_err_string(err));
	return (added);
}

void
fs_inode_flush_sync(void)
{
	int n;
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&mutex_mem);
	ABT_cond sync_cond = ABT_COND_MEMORY_GET_HANDLE(&sync_cond_mem);

	if (get_num_threads() <= 0)
		return;

	fs_server_rpc_wait_disable();
	ABT_mutex_lock(mutex);
	/*
	 * a thread waiting in fs_inode_flush_deq() is still counted after
	 * it is signaled by fs_inode_flush_enq() until it runs, so the list
	 * is also checked
	 */
	while ((num_deq_wait < num_threads || flush_list.head != NULL) &&
		!stop_requested)
		ABT_cond_wait(sync_cond, mutex);
	/* does not wait for retries */
	n = num_retry;
	ABT_mutex_unlock(mutex);
	fs_server_rpc_wait_enable();
	if (n > 0)
		log_notice("fs_inode_flush_sync: %d chunks to retry flush", n);
}

void
fs_inode_flush_wait(void)
{
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&mutex_mem);
	ABT_cond notempty_cond =
		ABT_COND_MEMORY_GET_HANDLE(&notempty_cond_mem);
	ABT_cond sync_cond = ABT_COND_MEMORY_GET_HANDLE(&sync_cond_mem);
	ABT_cond wait_cond = ABT_COND_MEMORY_GET_HANDLE(&wait_cond_mem);

	if (get_num_threads() <= 0)
		return;

	fs_server_rpc_wait_disable();
	ABT_mutex_lock(mutex);
	stop_requested = 1;
	ABT_cond_broadcast(notempty_cond);
	ABT_cond_broadcast(sync_cond);
	ABT_mutex_unlock(mutex);

	ABT_mutex_lock(mutex);
	while (num_stopped_threads < num_threads)
		ABT_cond_wait(wait_cond, mutex);
	ABT_mutex_unlock(mutex);
}

static struct entry *
fs_inode_flush_traverse(int (*func)(void *, size_t, void *), void *u)
{
	struct entry **prev, *n, *next;
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&mutex_mem);

	ABT_mutex_lock(mutex);
	prev = &flush_list.head;
	for (n = flush_list.head; n != NULL; n = next) {
		next = n->next;
		switch (func(n->key, n->size, u)) {
		case 0:
			/* continues */
			prev = &n->next;
			break;
		case 1:
			/* delete the entry */
			*prev = next;
			if (next == NULL)
				flush_list.tail = prev;
			ABT_mutex_unlock(mutex);
			return (n);
		case -1:
		default:
			/* traversal stops */
			ABT_mutex_unlock(mutex);
			return (NULL);
		}
	}
	ABT_mutex_unlock(mutex);
	return (NULL);
}

static int
print_entry(void *e, size_t s, void *u)
{
	char *c = e;

	printf("%s\n", c);
	return (0);
}

static void *
flush_thread(void *a)
{
	struct entry *e;

	while (1) {
		e = fs_inode_flush_deq();
		if (e == NULL)
			break;
		if (fs_server_get_rpc_last_interval() >= 0)
			fs_server_rpc_wait();
		if (fs_inode_flush_retry(e, fs_inode_flush(e->key, e->size)))
			continue;
		free(e->key);
		free(e);
	}
	flush_thread_term();
	return (NULL);
}

void
fs_inode_flush_thread_start(int nthreads)
{
	pthread_t th;

	set_num_threads(nthreads);
	if (nthreads > 0) {
		pthread_create(&th, NULL, retry_thread, NULL);
		pthread_detach(th);
	}
	for (; nthreads > 0; --nthreads) {
		pthread_create(&th, NULL, flush_thread, NULL);
		pthread_detach(th);
	}
}

void
fs_inode_flush_list_display()
{
	fs_inode_flush_traverse(print_entry, NULL);
}
