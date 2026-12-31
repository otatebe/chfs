#define _GNU_SOURCE
#include <sys/stat.h>
#include <sys/mman.h>
#include <stdlib.h>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <pthread.h>
#include <margo.h>
#include "config.h"
#include "ring_types.h"
#include "ring_list.h"
#include "ring_list_rpc.h"
#include "kv_types.h"
#include "kv_err.h"
#include "fs_types.h"
#include "fs_rpc.h"
#include "path.h"
#include "backend.h"
#include "log.h"
#include "chfs.h"
#include "chfs_err.h"

static char chfs_client[PATH_MAX];
static uint32_t chfs_uid, chfs_gid;
static int chfs_chunk_size = 65536;
static size_t chfs_rdma_thresh = 32768;
static int chfs_rpc_timeout_msec = 30000;	/* 30 seconds */
static int chfs_node_list_cache_timeout = 120;	/* 120 seconds */
static int chfs_async_access = 0;
static int chfs_buf_size = -1;	/* if not set, set this to the chunk size */
static int initialized = 0;

/*
 * The file position of a regular file is kept in a slot of a shared memory
 * so that it is shared by the parent and the child after fork as other file
 * systems.  A slot is allocated by open and create, and is released when the
 * last process closes it.  chfs_fork_prepare() increments the reference
 * count of every slot in use before fork.
 *
 * The shared memory is a memfd so that it is also shared by a new program
 * after exec, or an anonymous shared memory when memfd is not available,
 * which is not shared after exec.  The file descriptor of the memfd is
 * passed by chfs_exec_shared_fd() and chfs_exec_set_shared_fd(), and the
 * state of a file descriptor by chfs_fd_export() and chfs_fd_import().
 * The process releases the slots before exec, and the new program attaches
 * to the slot again if it is still used by others.  Otherwise, the file
 * position is copied.  This does not leak the slot when the new program does
 * not attach to it, for example, when it is not hooked.  The generation
 * number of the slot detects the slot that is released and reused by another
 * file.
 */
static struct fd_shared {
	unsigned long ref;	/* generation << 32 | reference count */
	off_t pos;
} *fd_shared;
#define FD_SHARED_COUNT(r)	((r) & 0xffffffffUL)
#define FD_SHARED_GEN(r)	((unsigned int)((r) >> 32))
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS	MAP_ANON
#endif
#ifndef FD_SHARED_NUM
#define FD_SHARED_NUM	4096
#endif
#define FD_SHARED_SIZE	(sizeof(*fd_shared) * FD_SHARED_NUM)
static int fd_shared_fd = -1;		/* memfd of fd_shared */
static dev_t fd_shared_dev;
static ino_t fd_shared_ino;
static int fd_shared_exec_fd = -1;	/* memfd passed by exec */
static int fd_shared_from_exec;		/* fd_shared is passed by exec */

static ABT_mutex fd_mutex;
static int fd_table_size;
static struct fd_table {
	char *path;
	mode_t mode;
	int cache_flags;
	int chunk_size;
	off_t pos;	/* private file position, or of a directory */
	struct fd_shared *shared;	/* NULL if the position is private */
	unsigned int gen;		/* generation of the slot */
	struct fd_shared *detached;	/* slot released before exec */
	char *buf;
	int buf_size;
	off_t buf_off, buf_pos;
	int buf_dirty;
	int buf_err;	/* deferred write-back error reported by fsync/close */
	ABT_mutex mutex;
} **fd_table;	/* entries are not moved when the table is expanded */

void
chfs_set_chunk_size(int chunk_size)
{
	if (chunk_size <= 0)
		return;
	log_info("chfs_set_chunk_size: %d", chunk_size);
	chfs_chunk_size = chunk_size;
}

void
chfs_set_async_access(int enable)
{
	log_info("chfs_set_async_access: %d", enable);
	chfs_async_access = enable;
}

void
chfs_set_buf_size(int buf_size)
{
	log_info("chfs_set_buf_size: %d", buf_size);
	chfs_buf_size = buf_size;
}

void
chfs_set_rdma_thresh(size_t thresh)
{
	log_info("chfs_set_rdma_thresh: %lu", thresh);
	chfs_rdma_thresh = thresh;
}

void
chfs_set_rpc_timeout_msec(int timeout)
{
	log_info("chfs_set_rpc_timeout_msec: %d", timeout);
	chfs_rpc_timeout_msec = timeout;
}

void
chfs_set_node_list_cache_timeout(int timeout)
{
	log_info("chfs_set_node_list_cache_timeout: %d", timeout);
	chfs_node_list_cache_timeout = timeout;
}

static int
fd_table_entry_init(int start, int end)
{
	int i;

	for (i = start; i < end; ++i) {
		fd_table[i] = malloc(sizeof(*fd_table[i]));
		if (fd_table[i] == NULL)
			return (-1);
		fd_table[i]->path = NULL;
		fd_table[i]->buf = NULL;
		fd_table[i]->shared = NULL;
		ABT_mutex_create(&fd_table[i]->mutex);
	}
	return (0);
}

static int
fd_shared_map(int fd)
{
	struct stat sb;
	void *p;

	if (fstat(fd, &sb) == -1 || sb.st_size < FD_SHARED_SIZE)
		return (-1);
	p = mmap(NULL, FD_SHARED_SIZE, PROT_READ|PROT_WRITE, MAP_SHARED, fd,
		0);
	if (p == MAP_FAILED)
		return (-1);
	fd_shared = p;
	fd_shared_fd = fd;
	fd_shared_dev = sb.st_dev;
	fd_shared_ino = sb.st_ino;
	return (0);
}

static void
fd_shared_init(void)
{
	static const char diag[] = "fd_shared_init";
	int fd;

	if (fd_shared_exec_fd >= 0) {
		fd = fd_shared_exec_fd;
		fd_shared_exec_fd = -1;
		fcntl(fd, F_SETFD, FD_CLOEXEC);
		if (fd_shared_map(fd) == 0) {
			fd_shared_from_exec = 1;
			return;
		}
		log_error("%s: %d: cannot map the shared memory passed by "
			"exec", diag, fd);
		close(fd);
	}
#ifdef HAVE_MEMFD_CREATE
	fd = memfd_create("chfs_fd_shared", MFD_CLOEXEC);
	if (fd >= 0) {
		if (ftruncate(fd, FD_SHARED_SIZE) == 0 &&
			fd_shared_map(fd) == 0)
			return;
		close(fd);
	}
	log_notice("%s: memfd: %s, the file position is not shared after "
		"exec", diag, strerror(errno));
#endif
	/* the file position is shared after fork, but not after exec */
	fd_shared = mmap(NULL, FD_SHARED_SIZE, PROT_READ|PROT_WRITE,
		MAP_SHARED|MAP_ANONYMOUS, -1, 0);
	if (fd_shared == MAP_FAILED) {
		log_error("%s: %s, the file position is not shared after fork",
			diag, strerror(errno));
		fd_shared = NULL;
	}
}

static void
fd_table_init()
{
	fd_table_size = 100;
	fd_table = malloc(sizeof(*fd_table) * fd_table_size);
	if (fd_table == NULL)
		log_fatal("fd_table_init: no memory");
	if (fd_table_entry_init(0, fd_table_size))
		log_fatal("fd_table_init: no memory");
	ABT_mutex_create(&fd_mutex);

	fd_shared_init();
}

static struct fd_shared *
fd_shared_alloc(unsigned int *genp)
{
	static int logged = 0;
	unsigned long r;
	int i;

	if (fd_shared == NULL)
		return (NULL);
	for (i = 0; i < FD_SHARED_NUM; ++i) {
		r = __atomic_load_n(&fd_shared[i].ref, __ATOMIC_RELAXED);
		if (FD_SHARED_COUNT(r) != 0)
			continue;
		*genp = FD_SHARED_GEN(r) + 1;
		if (__atomic_compare_exchange_n(&fd_shared[i].ref, &r,
			((unsigned long)*genp << 32) | 1, 0, __ATOMIC_ACQ_REL,
			__ATOMIC_RELAXED)) {
			__atomic_store_n(&fd_shared[i].pos, 0,
				__ATOMIC_RELAXED);
			return (&fd_shared[i]);
		}
	}
	/* logged once since it may be logged at every open */
	if (!__atomic_exchange_n(&logged, 1, __ATOMIC_RELAXED))
		log_notice("fd_shared_alloc: no slot, the file position is "
			"not shared after fork (logged once)");
	return (NULL);
}

/* increments the reference count if the slot is in use by the generation */
static int
fd_shared_attach(struct fd_shared *shared, unsigned int gen)
{
	unsigned long r = __atomic_load_n(&shared->ref, __ATOMIC_RELAXED);

	do {
		if (FD_SHARED_COUNT(r) == 0 || FD_SHARED_GEN(r) != gen)
			return (-1);
	} while (!__atomic_compare_exchange_n(&shared->ref, &r, r + 1, 0,
		__ATOMIC_ACQ_REL, __ATOMIC_RELAXED));
	return (0);
}

static void
fd_shared_release(struct fd_table *tab)
{
	if (tab->shared == NULL)
		return;
	__atomic_sub_fetch(&tab->shared->ref, 1, __ATOMIC_ACQ_REL);
	tab->shared = NULL;
}

static void
fd_table_term()
{
	struct stat sb;
	int i;

	for (i = 0; i < fd_table_size; ++i) {
		fd_shared_release(fd_table[i]);
		free(fd_table[i]->path);
		free(fd_table[i]->buf);
		ABT_mutex_free(&fd_table[i]->mutex);
		free(fd_table[i]);
		fd_table[i] = NULL;
	}
	fd_table_size = 0;
	free(fd_table);
	fd_table = NULL;

	ABT_mutex_free(&fd_mutex);

	/* the slots are not released since they may be used by others */
	if (fd_shared != NULL)
		munmap(fd_shared, FD_SHARED_SIZE);
	fd_shared = NULL;
	/* it may be closed and reused by the application */
	if (fd_shared_fd >= 0 && fstat(fd_shared_fd, &sb) == 0 &&
		sb.st_dev == fd_shared_dev && sb.st_ino == fd_shared_ino)
		close(fd_shared_fd);
	fd_shared_fd = -1;
	fd_shared_from_exec = 0;
}

static char *
margo_protocol(const char *server)
{
	int s = 0;
	char *proto;

	server = ring_list_net_address(server);
	while (server[s] && server[s] != ':')
		++s;
	if (server[s] != ':')
		return (NULL);
	proto = malloc(s + 1);
	if (proto == NULL)
		return (NULL);
	strncpy(proto, server, s);
	proto[s] = '\0';
	return (proto);
}

static margo_instance_id
client_margo_init(const char *server, const char *proto)
{
	struct margo_init_info info = { 0 };

	/* enable auto_sm when the server enables it */
	if (ring_list_net_address(server) == server)
		return (margo_init(proto, MARGO_CLIENT_MODE, 1, 0));
	info.json_config =
		"{\"use_progress_thread\":true,\"mercury\":{\"auto_sm\":true}}";
	return (margo_init_ext(proto, MARGO_CLIENT_MODE, &info));
}

static time_t node_list_cache_time;

/*
 * margo of the child of fork is initialized by chfs_init_margo(), or at the
 * first RPC when it is not called or deferred, see margo_init_hook().
 */
static int margo_pending = 0;
static pthread_mutex_t margo_mutex = PTHREAD_MUTEX_INITIALIZER;

static void
set_client_addr(margo_instance_id mid)
{
	hg_addr_t client_addr;
	size_t client_size = sizeof(chfs_client);

	margo_addr_self(mid, &client_addr);
	margo_addr_to_string(mid, chfs_client, &client_size, client_addr);
	margo_addr_free(mid, client_addr);
	ring_list_set_client(chfs_client);
}

static int margo_init_hook(void);

static int
parse_servers(char *arg, char ***servers)
{
	char **s, **s1, *t, *savep = NULL, *delim = ",";
	int n = 10, i = 0;

	s = malloc(sizeof(*s) * n);
	if (s == NULL)
		return (-1);
	t = strtok_r(arg, delim, &savep);
	while (t != NULL) {
		if (i >= n) {
			n *= 2;
			s1 = realloc(s, sizeof(*s) * n);
			if (s1 == NULL) {
				free(s);
				return (-1);
			}
			s = s1;
		}
		s[i++] = t;
		t = strtok_r(NULL, delim, &savep);
	}
	*servers = s;
	return (i);
}

#define IS_NULL_STRING(str) (str == NULL || str[0] == '\0')

static char *
get_server(int next)
{
	static char *servs = NULL, **servers = NULL;
	static int index = -1, init_index, nservs = -1, err = 0;

	if (err)
		return (NULL);

	if (servs == NULL)
		servs = getenv("CHFS_SERVER");
	if (IS_NULL_STRING(servs))
		goto err;

	if (servers == NULL)
		nservs = parse_servers(servs, &servers);
	if (nservs <= 0)
		goto err;

	if (index == -1)
		init_index = index = random() % nservs;
	else if (next) {
		index = (index + 1) % nservs;
		if (index == init_index)
			goto err;
	}
	return (servers[index]);
 err:
	err = 1;
	return (NULL);
}

int
chfs_initialized()
{
	return (initialized);
}

/*
 * When the standard input, output or error is closed, for example after exec
 * from a process whose standard output is redirected to a file of CHFS by
 * CHFS-zpoline, it would be used by a file descriptor of Mercury such as a
 * socket.  Then, the output to it would be sent to the socket.  To avoid
 * this, closed ones are opened to /dev/null until chfs_term().  The standard
 * input is opened write-only, and the standard output and error are opened
 * read-only, so that the access fails by EBADF as if it is closed.
 */
static int stdio_reserved;
static dev_t stdio_dev;
static ino_t stdio_ino;

static void
stdio_reserve(void)
{
	struct stat sb;
	int fd, nfd;

	for (fd = 0; fd <= 2; ++fd) {
		if (fcntl(fd, F_GETFD) != -1 || errno != EBADF)
			continue;
		nfd = open("/dev/null", (fd == 0 ? O_WRONLY : O_RDONLY) |
			O_CLOEXEC);
		if (nfd == -1)
			break;
		if (nfd != fd || fstat(nfd, &sb) == -1) {
			/* should not happen since nfd is the lowest */
			close(nfd);
			break;
		}
		stdio_dev = sb.st_dev;
		stdio_ino = sb.st_ino;
		stdio_reserved |= 1 << fd;
	}
}

/* the reserved one may be replaced by the application, e.g., by dup2 */
static int
stdio_is_reserved(int fd)
{
	struct stat sb;
	int flags;

	if (!(stdio_reserved & (1 << fd)))
		return (0);
	if (fstat(fd, &sb) == -1 || sb.st_dev != stdio_dev ||
		sb.st_ino != stdio_ino)
		return (0);
	flags = fcntl(fd, F_GETFL);
	if (flags == -1 || (flags & O_ACCMODE) != (fd == 0 ? O_WRONLY :
		O_RDONLY))
		return (0);
	/* dup2 clears FD_CLOEXEC */
	flags = fcntl(fd, F_GETFD);
	return (flags != -1 && (flags & FD_CLOEXEC));
}

static void
stdio_release(void)
{
	int fd;

	for (fd = 0; fd <= 2; ++fd)
		if (stdio_is_reserved(fd))
			close(fd);
	stdio_reserved = 0;
}

int
chfs_init(const char *server)
{
	margo_instance_id mid;
	char *size, *enable, *rdma_thresh, *timeout, *proto, *bpath;
	char *log_priority;
	int max_log_level, g;
	hg_return_t ret;

	if (chfs_initialized())
		return (0);

	if (FLAGS_FROM_MODE(CHFS_O_CACHE) != CHFS_FS_CACHE)
		log_fatal("chfs_init: configuration error, flags mismatch");

	log_priority = getenv("CHFS_LOG_PRIORITY");
	if (!IS_NULL_STRING(log_priority)) {
		max_log_level = log_priority_from_name(log_priority);
		if (max_log_level == -1)
			log_error("%s: invalid log priority", log_priority);
		else
			log_set_priority_max_level(max_log_level);
	}

	srandom(getpid());
	if (IS_NULL_STRING(server))
		server = get_server(0);
	if (IS_NULL_STRING(server))
		log_fatal("chfs_init: no server");
	log_info("chfs_init: server %s", server);

	size = getenv("CHFS_CHUNK_SIZE");
	if (!IS_NULL_STRING(size))
		chfs_set_chunk_size(atoi(size));

	enable = getenv("CHFS_ASYNC_ACCESS");
	if (!IS_NULL_STRING(enable))
		chfs_set_async_access(atoi(enable));

	size = getenv("CHFS_BUF_SIZE");
	if (!IS_NULL_STRING(size))
		chfs_set_buf_size(atoi(size));

	rdma_thresh = getenv("CHFS_RDMA_THRESH");
	if (!IS_NULL_STRING(rdma_thresh))
		chfs_set_rdma_thresh(atol(rdma_thresh));

	timeout = getenv("CHFS_RPC_TIMEOUT_MSEC");
	if (!IS_NULL_STRING(timeout))
		chfs_set_rpc_timeout_msec(atoi(timeout));

	timeout = getenv("CHFS_NODE_LIST_CACHE_TIMEOUT");
	if (!IS_NULL_STRING(timeout))
		chfs_set_node_list_cache_timeout(atoi(timeout));

	bpath = getenv("CHFS_SUBDIR_PATH");
	if (!IS_NULL_STRING(bpath)) {
		path_set_subdir_path(bpath);
		path_set_cwd(bpath, "chfs_init");
	} else if ((bpath = get_current_dir_name()) != NULL) {
		path_set_cwd(bpath, "chfs_init");
		free(bpath);
	}

	bpath = getenv("CHFS_BACKEND_PATH");
	if (!IS_NULL_STRING(bpath))
		path_set_backend_path(bpath);

	enable = getenv("CHFS_LOOKUP_LOCAL");
	if (!IS_NULL_STRING(enable))
		ring_list_set_lookup_local(atoi(enable));

	size = getenv("CHFS_LOOKUP_RELAY_GROUP");
	if (!IS_NULL_STRING(size))
		ring_list_set_lookup_relay_group(atoi(size));

	enable = getenv("CHFS_LOOKUP_RELAY_GROUP_AUTO");
	if (!IS_NULL_STRING(enable))
		ring_list_set_lookup_relay_group_auto(atoi(enable));

	while (server != NULL) {
		proto = margo_protocol(server);
		if (proto != NULL)
			break;
		log_notice("%s: no protocol", server);
		server = get_server(1);
	}
	if (server == NULL)
		log_fatal("chfs_init: no protocol");

	stdio_reserve();
	mid = client_margo_init(server, proto);
	free(proto);
	if (mid == MARGO_INSTANCE_NULL)
		log_fatal("margo_init failed, abort");
	ring_list_init(NULL, NULL);
	ring_list_rpc_init(mid, chfs_rpc_timeout_msec);
	fs_client_init(mid, chfs_rpc_timeout_msec);
	ring_list_rpc_set_init_hook(margo_init_hook);
	fs_client_set_init_hook(margo_init_hook);
	set_client_addr(mid);
	fd_table_init();
	chfs_uid = getuid();
	chfs_gid = getgid();

	while (server != NULL) {
		ret = ring_list_rpc_node_list(server);
		if (ret == HG_SUCCESS)
			break;
		log_notice("%s: %s", server, HG_Error_to_string(ret));
		server = get_server(1);
	}
	if (server == NULL)
		log_fatal("chfs_init: no server");
	node_list_cache_time = time(NULL);

	if (ring_list_does_lookup_direct())
		chfs_sync(); /* set up all connections */

	initialized = 1;

	log_info("chunk_size %d byte, buf_size %d byte, async_mode %s",
		chfs_chunk_size, chfs_buf_size,
		chfs_async_access ? "enable" : "disable");
	log_info("rdma_thresh %ld byte", chfs_rdma_thresh);
	log_info("rpc_timeout %d msec, node_list_cache_timeout %d sec",
		chfs_rpc_timeout_msec, chfs_node_list_cache_timeout);
	log_info("lookup: %s", ring_list_does_lookup_direct() ? "direct" :
		 ring_list_does_lookup_local() ? "local" :
		 ring_list_get_lookup_relay_group() ? "relay_group" :
		 "unknown");
	if ((g = ring_list_get_lookup_relay_group()))
		log_info("relay_group: %d", g);

	return (0);
}

/*
 * initializes margo in the child of fork.  margo uses the execution stream
 * (ES) of Argobots of the calling thread as the primary one, since Argobots
 * is initialized in the parent.  The thread that called chfs_init() is an
 * ES, but other threads are not, and the threads of the parent are not
 * running in the child.  When the calling thread is not an ES, it fails
 * with -1, and margo is not initialized.  margo_mutex should be locked.
 */
static int
margo_init_child_unlocked(void)
{
	margo_instance_id mid;
	ABT_xstream xstream;
	char *server, *proto;
	static const char diag[] = "chfs_init_margo";

	if (ABT_self_get_xstream(&xstream) != ABT_SUCCESS)
		return (-1);

	server = get_server(0);
	if (IS_NULL_STRING(server))
		log_fatal("%s: no server", diag);
	log_info("%s: server %s", diag, server);

	while (server != NULL) {
		proto = margo_protocol(server);
		if (proto != NULL)
			break;
		log_notice("%s: %s: no protocol", diag, server);
		server = get_server(1);
	}
	if (server == NULL)
		log_fatal("%s: no protocol", diag);

	stdio_reserve();
	mid = client_margo_init(server, proto);
	free(proto);
	if (mid == MARGO_INSTANCE_NULL)
		log_fatal("%s: margo_init failed, abort", diag);
	ring_list_rpc_init(mid, chfs_rpc_timeout_msec);
	fs_client_init(mid, chfs_rpc_timeout_msec);
	/* the address of the parent is inherited */
	set_client_addr(mid);
	/* RPCs below do not initialize margo again */
	__atomic_store_n(&margo_pending, 0, __ATOMIC_RELEASE);

	if (ring_list_does_lookup_direct())
		chfs_sync(); /* set up all connections */

	return (0);
}

/*
 * initializes margo when it is pending, before an RPC.  It fails with -1
 * when margo cannot be initialized by this thread.
 */
static int
margo_init_hook(void)
{
	static int logged = 0;
	int r = 0;

	if (__atomic_load_n(&margo_pending, __ATOMIC_ACQUIRE) == 0)
		return (0);
	pthread_mutex_lock(&margo_mutex);
	if (margo_pending && margo_init_child_unlocked() == -1) {
		if (!logged)
			log_error("chfs_init_margo: CHFS cannot be accessed "
				"in the child of fork by a thread that is not "
				"an execution stream of Argobots, e.g., other "
				"than the one that called chfs_init()");
		logged = 1;
		r = -1;
	}
	pthread_mutex_unlock(&margo_mutex);
	return (r);
}

/*
 * returns -1 with EIO when CHFS cannot be accessed in the child of fork.
 * It is called before an access that does not need an RPC immediately,
 * such as a buffered write, so that it does not succeed and is lost.
 */
static int
margo_check(void)
{
	if (margo_init_hook() == 0)
		return (0);
	errno = EIO;
	return (-1);
}

/*
 * should be called by the child after fork.  When the thread that forked is
 * not the one that called chfs_init(), the initialization is deferred to
 * the first RPC, so that the child can call exec without accessing CHFS.
 */
int
chfs_init_margo()
{
	pthread_mutex_lock(&margo_mutex);
	/* nothing to do when margo is already initialized by an RPC */
	if (margo_pending && margo_init_child_unlocked() == -1)
		log_info("chfs_init_margo: deferred to the first RPC");
	pthread_mutex_unlock(&margo_mutex);
	return (0);
}

int
chfs_term_without_sync()
{
	fd_table_term();
	/* margo_finalize() may finalize Argobots, which ABT_mutex_free needs */
	ring_list_term();
	/* margo of the parent is not running in the child */
	if (!margo_pending)
		fs_client_term();

	initialized = 0;
	stdio_release();

	log_info("chfs_term");
	return (0);
}

int
chfs_term()
{
	/* nothing is written when margo is pending */
	if (!margo_pending)
		chfs_sync();
	return (chfs_term_without_sync());
}

int
chfs_size(void)
{
	return (ring_list_size());
}

const char *
chfs_version(void)
{
	return (VERSION);
}

static int
create_fd_unlocked(const char *path, uint32_t mode, int chunk_size)
{
	struct fd_table **tmp, *tab;
	int fd, i, buf_size;

	for (fd = 0; fd < fd_table_size; ++fd)
		if (fd_table[fd]->path == NULL)
			break;
	if (fd == fd_table_size) {
		tmp = realloc(fd_table,
			sizeof(*fd_table) * fd_table_size * 2);
		if (tmp == NULL)
			return (-1);
		fd_table = tmp;
		if (fd_table_entry_init(fd, fd_table_size * 2)) {
			for (i = fd; i < fd_table_size * 2 && fd_table[i]; ++i) {
				ABT_mutex_free(&fd_table[i]->mutex);
				free(fd_table[i]);
			}
			log_error("create_fd: %s, no memory", path);
			return (-1);
		}
		fd_table_size *= 2;
	}
	tab = fd_table[fd];
	tab->path = strdup(path);
	if (tab->path == NULL) {
		log_error("create_fd: %s, no memory", path);
		return (-1);
	}
	buf_size = chunk_size > chfs_buf_size ? chunk_size : chfs_buf_size;
	tab->buf_size = buf_size;
	tab->buf = malloc(buf_size);
	if (tab->buf == NULL) {
		free(tab->path);
		tab->path = NULL;
		log_error("create_fd: %s, no memory", path);
		return (-1);
	}
	tab->mode = MODE_MASK(mode);
	tab->cache_flags = FLAGS_FROM_MODE(mode);
	tab->chunk_size = chunk_size;
	tab->pos = 0;
	tab->shared = NULL;
	tab->detached = NULL;
	tab->buf_pos = 0;
	tab->buf_dirty = 0;
	tab->buf_err = 0;
	return (fd);
}

static int
create_fd(const char *path, uint32_t mode, int chunk_size)
{
	int fd;

	ABT_mutex_lock(fd_mutex);
	fd = create_fd_unlocked(path, mode, chunk_size);
	if (fd >= 0 && !S_ISDIR(fd_table[fd]->mode))
		fd_table[fd]->shared = fd_shared_alloc(&fd_table[fd]->gen);
	ABT_mutex_unlock(fd_mutex);
	return (fd);
}

static void
clear_fd_table(struct fd_table *tab)
{
	fd_shared_release(tab);
	tab->detached = NULL;
	free(tab->path);
	tab->path = NULL;
	free(tab->buf);
	tab->buf = NULL;
}

static int
check_fd_unlocked(int fd)
{
	if (fd < 0 || fd >= fd_table_size) {
		errno = EBADF;
		return (-1);
	}
	if (fd_table[fd]->path == NULL) {
		errno = EBADF;
		return (-1);
	}
	return (0);
}

static int
clear_fd_unlocked(int fd)
{
	if (check_fd_unlocked(fd))
		return (-1);
	clear_fd_table(fd_table[fd]);
	return (0);
}

static struct fd_table *get_fd_table(int fd);

/* tab->mutex is locked not to be cleared during fd_lock_all() */
static int
clear_fd(int fd)
{
	struct fd_table *tab = get_fd_table(fd);
	int r;

	if (tab == NULL)
		return (-1); /* EBADF */
	ABT_mutex_lock(tab->mutex);
	ABT_mutex_lock(fd_mutex);
	r = clear_fd_unlocked(fd);
	ABT_mutex_unlock(fd_mutex);
	ABT_mutex_unlock(tab->mutex);
	return (r);
}

/* the entry is valid until chfs_term() even if the table is expanded */
static struct fd_table *
get_fd_table(int fd)
{
	struct fd_table *tab = NULL;

	ABT_mutex_lock(fd_mutex);
	if (check_fd_unlocked(fd) == 0)
		tab = fd_table[fd];
	ABT_mutex_unlock(fd_mutex);
	return (tab);
}

static off_t
fd_pos_set(int fd, off_t pos)
{
	struct fd_table *tab = get_fd_table(fd);
	struct fd_shared *shared;

	if (tab == NULL)
		return (-1); /* EBADF */
	if (pos < 0) {
		errno = EINVAL;
		return (-1);
	}
	ABT_mutex_lock(tab->mutex);
	shared = tab->shared;
	if (shared)
		__atomic_store_n(&shared->pos, pos, __ATOMIC_RELAXED);
	else
		tab->pos = pos;
	ABT_mutex_unlock(tab->mutex);
	return (pos);
}

static off_t
fd_pos_get(int fd)
{
	struct fd_table *tab = get_fd_table(fd);
	struct fd_shared *shared;
	off_t pos;

	if (tab == NULL)
		return (-1); /* EBADF */
	ABT_mutex_lock(tab->mutex);
	shared = tab->shared;
	if (shared)
		pos = __atomic_load_n(&shared->pos, __ATOMIC_RELAXED);
	else
		pos = tab->pos;
	ABT_mutex_unlock(tab->mutex);
	return (pos);
}

static off_t
fd_pos_fetch_and_add(int fd, off_t size)
{
	struct fd_table *tab = get_fd_table(fd);
	struct fd_shared *shared;
	off_t pos;

	if (tab == NULL)
		return (-1); /* EBADF */
	ABT_mutex_lock(tab->mutex);
	/* tab->shared is changed with tab->mutex locked */
	shared = tab->shared;
	if (shared) {
		/* the position may be updated by other processes */
		pos = __atomic_load_n(&shared->pos, __ATOMIC_RELAXED);
		do {
			if (pos + size < 0) {
				errno = EINVAL;
				pos = -1;
				break;
			}
		} while (!__atomic_compare_exchange_n(&shared->pos, &pos,
			pos + size, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
	} else {
		pos = tab->pos;
		if (pos + size >= 0)
			tab->pos = pos + size;
		else {
			errno = EINVAL;
			pos = -1;
		}
	}
	ABT_mutex_unlock(tab->mutex);
	return (pos);
}

static ssize_t
chfs_pwrite_internal(int fd, const void *buf, size_t size, off_t offset);

/*
 * writes back dirty data and invalidates the buffer.  When it fails, the
 * data is discarded and ENOSPC or EIO is kept in buf_err to be reported later
 * as other file systems.  The cause is logged when the RPC fails.
 */
static int
fd_flush_unlocked(int fd)
{
	struct fd_table *tab = get_fd_table(fd);
	ssize_t s;
	int r = 0;

	/* fd_lock_all() may see an fd being created, which fails */
	if (tab == NULL)
		return (-1); /* EBADF */
	if (tab->buf_pos > 0 && tab->buf_dirty == 1) {
		s = chfs_pwrite_internal(fd, tab->buf, tab->buf_pos,
			tab->buf_off);
		if (s != tab->buf_pos) {
			if (tab->buf_err == 0)
				tab->buf_err = s == -1 && errno == ENOSPC ?
					ENOSPC : EIO;
			r = -1;
		}
	}
	tab->buf_pos = tab->buf_dirty = 0;
	return (r);
}

/* returns -1 with errno if the error is reported */
static int
fd_report_error_unlocked(struct fd_table *tab)
{
	int err = tab->buf_err;

	if (err == 0)
		return (0);
	tab->buf_err = 0;
	errno = err;
	return (-1);
}

/* the write-back error is not reported, but kept */
static int
fd_flush(int fd)
{
	struct fd_table *tab = get_fd_table(fd);

	if (tab == NULL)
		return (-1); /* EBADF */
	ABT_mutex_lock(tab->mutex);
	fd_flush_unlocked(fd);
	ABT_mutex_unlock(tab->mutex);
	return (0);
}

/* the write-back error is reported, for fsync and close */
static int
fd_sync(int fd)
{
	struct fd_table *tab = get_fd_table(fd);
	int r;

	if (tab == NULL)
		return (-1); /* EBADF */
	ABT_mutex_lock(tab->mutex);
	fd_flush_unlocked(fd);
	r = fd_report_error_unlocked(tab);
	ABT_mutex_unlock(tab->mutex);
	return (r);
}

/* returns the buffered size, 0 if not buffered, or -1 if an error occurs */
static int
fd_write(int fd, const char *buf, size_t size, off_t offset)
{
	struct fd_table *tab = get_fd_table(fd);
	size_t ss = 0, s;
	ssize_t buf_off;

	if (tab == NULL || tab->buf == NULL)
		return (0);
	if (S_ISDIR(tab->mode))
		return (0);
	if (size > tab->buf_size) {
		/* large message, skip buffering */
		fd_flush(fd);
		return (0);
	}
	ABT_mutex_lock(tab->mutex);
	while (size > ss) {
		if (tab->buf_pos == 0)
			tab->buf_off = offset;
		buf_off = offset - tab->buf_off;
		if (buf_off >= 0 && buf_off <= tab->buf_pos) {
			s = tab->buf_size - buf_off;
			if (s > size - ss)
				s = size - ss;
			if (s > 0) {
				memcpy(&tab->buf[buf_off], buf + ss, s);
				tab->buf_dirty = 1;
				offset += s;
				if (tab->buf_pos < buf_off + s)
					tab->buf_pos = buf_off + s;
				ss += s;
			}
			if (tab->buf_pos == tab->buf_size &&
				fd_flush_unlocked(fd))
				goto err;
		} else if (fd_flush_unlocked(fd))
			goto err;
	}
	ABT_mutex_unlock(tab->mutex);
	return (ss);
 err:
	fd_report_error_unlocked(tab);
	ABT_mutex_unlock(tab->mutex);
	return (-1);
}

static ssize_t
chfs_pread_internal(int fd, void *buf, size_t size, off_t offset);

static ssize_t
fd_read(int fd, char *buf, size_t size, off_t offset)
{
	struct fd_table *tab = get_fd_table(fd);
	size_t ss = 0;
	ssize_t s, buf_off;

	if (tab == NULL)
		return (0); /* EBADF */
	if (S_ISDIR(tab->mode))
		return (0);
	if (tab->buf == NULL)
		return (0);
	if (size > tab->buf_size) {
		/* large message, skip buffering after flushing dirty data */
		fd_flush(fd);
		return (0);
	}
	ABT_mutex_lock(tab->mutex);
	while (size > ss) {
		if (tab->buf_pos == 0) {
			tab->buf_off = offset;
			s = chfs_pread_internal(fd, tab->buf, tab->buf_size,
				tab->buf_off);
			if (s > 0)
				tab->buf_pos = s;
			else
				break;
		}
		buf_off = offset - tab->buf_off;
		if (buf_off >= 0 && buf_off < tab->buf_pos) {
			s = tab->buf_pos - buf_off;
			if (s > size - ss)
				s = size - ss;
			memcpy(buf + ss, &tab->buf[buf_off], s);
			offset += s;
			ss += s;
		} else
			fd_flush_unlocked(fd);
	}
	ABT_mutex_unlock(tab->mutex);
	return (ss);
}

static hg_return_t
chfs_rpc_inode_create_data(void *key, size_t key_size, uint32_t mode,
	int chunk_size, const void *buf, size_t size, int *errp)
{
	char *target;
	hg_return_t ret;
	static const char diag[] = "rpc_inode_create_data";

	while (1) {
		target = ring_list_lookup(key, key_size);
		if (target == NULL) {
			log_error("%s: no server", diag);
			return (HG_PROTOCOL_ERROR);
		}
		ret = fs_rpc_inode_create(target, key, key_size, chfs_uid,
			chfs_gid, mode, chunk_size, buf, size, errp);
		if (ret == HG_SUCCESS)
			break;

		log_notice("%s: remove %s due to %s", diag, target,
			HG_Error_to_string(ret));
		ring_list_remove(target);
		free(target);
	}
	free(target);
	return (ret);
}

static hg_return_t
chfs_rpc_inode_create(void *key, size_t key_size, uint32_t mode, int chunk_size,
	int *errp)
{
	return (chfs_rpc_inode_create_data(key, key_size, mode, chunk_size,
			NULL, 0, errp));
}

static hg_return_t
chfs_async_rpc_inode_write(void *key, size_t key_size, const void *buf,
	size_t size, size_t offset, uint32_t mode, size_t chunk_size,
	fs_request_t *rp)
{
	char *target;
	hg_return_t ret;
	static const char diag[] = "async_rpc_inode_write";

	/* a local error such as a registration failure is not a server error */
	if (size > chfs_rdma_thresh) {
		ret = fs_rpc_bulk_create(buf, size, HG_BULK_READ_ONLY, &rp->b);
		if (ret != HG_SUCCESS)
			return (ret);
	}
	while (1) {
		target = ring_list_lookup(key, key_size);
		if (target == NULL) {
			log_error("%s: no server", diag);
			if (size > chfs_rdma_thresh)
				fs_rpc_bulk_free(rp->b);
			return (HG_PROTOCOL_ERROR);
		}
		if (size <= chfs_rdma_thresh)
			ret = fs_async_rpc_inode_write(target, key, key_size,
				buf, size, offset, mode, chunk_size, rp);
		else
			ret = fs_async_rpc_inode_write_rdma_bulk(target, key,
				key_size, chfs_client, rp->b, size, offset,
				mode, chunk_size, rp);
		if (ret == HG_SUCCESS)
			break;

		log_notice("%s: remove %s due to %s", diag, target,
			HG_Error_to_string(ret));
		ring_list_remove(target);
		free(target);
	}
	free(target);
	return (ret);
}

static hg_return_t
chfs_async_rpc_inode_write_wait(size_t *size, int *errp, fs_request_t *rp)
{
	if (*size <= chfs_rdma_thresh)
		return (fs_async_rpc_inode_write_wait(size, errp, rp));
	else
		return (fs_async_rpc_inode_write_rdma_wait(size, errp, rp));
}

static hg_return_t
chfs_rpc_inode_write(void *key, size_t key_size, const void *buf, size_t *size,
	size_t offset, uint32_t mode, size_t chunk_size, int *errp)
{
	hg_return_t ret;
	fs_request_t req;
	static const char diag[] = "rpc_inode_write";

	ret = chfs_async_rpc_inode_write(key, key_size, buf, *size, offset,
		mode, chunk_size, &req);
	if (ret != HG_SUCCESS) {
		log_error("%s (async_rpc): %s", diag, HG_Error_to_string(ret));
		return (ret);
	}
	return (chfs_async_rpc_inode_write_wait(size, errp, &req));
}

static hg_return_t
chfs_async_rpc_inode_read(void *key, size_t key_size, void *buf, size_t size,
	size_t offset, size_t chunk_size, fs_request_t *rp)
{
	char *target;
	hg_return_t ret;
	static const char diag[] = "rpc_async_inode_read";

	/* a local error such as a registration failure is not a server error */
	if (size > chfs_rdma_thresh) {
		ret = fs_rpc_bulk_create(buf, size, HG_BULK_WRITE_ONLY, &rp->b);
		if (ret != HG_SUCCESS)
			return (ret);
	}
	while (1) {
		target = ring_list_lookup(key, key_size);
		if (target == NULL) {
			log_error("%s: no server", diag);
			if (size > chfs_rdma_thresh)
				fs_rpc_bulk_free(rp->b);
			return (HG_PROTOCOL_ERROR);
		}
		if (size <= chfs_rdma_thresh)
			ret = fs_async_rpc_inode_read(target, key, key_size,
				size, offset, chunk_size, rp);
		else
			ret = fs_async_rpc_inode_read_rdma_bulk(target, key,
				key_size, chfs_client, rp->b, size, offset,
				chunk_size, rp);
		if (ret == HG_SUCCESS)
			break;

		log_notice("%s: remove %s due to %s", diag, target,
			HG_Error_to_string(ret));
		ring_list_remove(target);
		free(target);
	}
	free(target);
	return (ret);
}

static hg_return_t
chfs_async_rpc_inode_read_wait(void *buf, size_t *size, int *errp,
	fs_request_t *rp)
{
	if (*size <= chfs_rdma_thresh)
		return (fs_async_rpc_inode_read_wait(buf, size, errp, rp));
	else
		return (fs_async_rpc_inode_read_rdma_wait(size, errp, rp));
}

static hg_return_t
chfs_rpc_inode_read(void *key, size_t key_size, void *buf, size_t *size,
	size_t offset, size_t chunk_size, int *errp)
{
	hg_return_t ret;
	fs_request_t req;
	static const char diag[] = "rpc_inode_read";

	ret = chfs_async_rpc_inode_read(key, key_size, buf, *size, offset,
		chunk_size, &req);
	if (ret != HG_SUCCESS) {
		log_error("%s (async_rpc): %s", diag, HG_Error_to_string(ret));
		return (ret);
	}
	return (chfs_async_rpc_inode_read_wait(buf, size, errp, &req));
}

static hg_return_t
chfs_rpc_truncate(void *key, size_t key_size, off_t len, int *errp)
{
	char *target;
	hg_return_t ret;
	static const char diag[] = "rpc_inode_truncate";

	while (1) {
		target = ring_list_lookup(key, key_size);
		if (target == NULL) {
			log_error("%s: no server", diag);
			return (HG_PROTOCOL_ERROR);
		}
		ret = fs_rpc_inode_truncate(target, key, key_size, len, errp);
		if (ret == HG_SUCCESS)
			break;

		log_notice("%s: remove %s due to %s", diag, target,
			HG_Error_to_string(ret));
		ring_list_remove(target);
		free(target);
	}
	free(target);
	return (ret);
}

static hg_return_t
chfs_rpc_remove(void *key, size_t key_size, int *errp)
{
	char *target;
	hg_return_t ret;
	static const char diag[] = "rpc_inode_remove";

	while (1) {
		target = ring_list_lookup(key, key_size);
		if (target == NULL) {
			log_error("%s: no server", diag);
			return (HG_PROTOCOL_ERROR);
		}
		ret = fs_rpc_inode_remove(target, key, key_size, errp);
		if (ret == HG_SUCCESS)
			break;

		log_notice("%s: remove %s due to %s", diag, target,
			HG_Error_to_string(ret));
		ring_list_remove(target);
		free(target);
	}
	free(target);
	return (ret);
}

static hg_return_t
chfs_rpc_inode_stat(void *key, size_t key_size, size_t chunk_size,
	uint32_t flag, struct fs_stat *st, int *errp)
{
	char *target;
	hg_return_t ret;
	static const char diag[] = "rpc_inode_stat";

	while (1) {
		target = ring_list_lookup(key, key_size);
		if (target == NULL) {
			log_error("%s: no server", diag);
			return (HG_PROTOCOL_ERROR);
		}
		ret = fs_rpc_inode_stat(target, key, key_size, chunk_size,
				flag, st, errp);
		if (ret == HG_SUCCESS)
			break;

		log_notice("%s: remove %s due to %s", diag, target,
			HG_Error_to_string(ret));
		ring_list_remove(target);
		free(target);
	}
	free(target);
	return (ret);
}

static int
create_chunk_size(const char *path, int32_t flags, mode_t mode,
	int chunk_size, int excl)
{
	char *p = canonical_fullpath(path);
	hg_return_t ret;
	int16_t cache_flags = FLAGS_FROM_MODE(flags);
	uint32_t emode = MODE_FLAGS(mode, cache_flags);
	int fd, err;
	static const char diag[] = "chfs_create_chunk_size";

	if (p == NULL)
		return (-1);
	if (p[0] == '\0' || chunk_size <= 0) {
		free(p);
		errno = EINVAL;
		return (-1);
	}
	emode |= S_IFREG;
	fd = create_fd(p, emode, chunk_size);
	if (fd < 0) {
		free(p);
		errno = ENOMEM;
		return (-1);
	}
	ret = chfs_rpc_inode_create(p, strlen(p) + 1,
		emode | (excl ? CHFS_S_EXCL : 0), chunk_size, &err);
	log_info("%s: path=%s fd=%d", diag, p, fd);
	free(p);
	if (ret == HG_SUCCESS && (err == KV_SUCCESS || err == KV_ERR_NO_SPACE))
		return (fd);

	clear_fd(fd);
	chfs_set_errno(ret, err, diag);
	return (-1);
}

static int
open_chunk_size(const char *path, int32_t flags, int chunk_size);

#define CREATE_RETRY_MAX	10

/*
 * An existing file is truncated without O_CREAT for compatibility, and with
 * O_CREAT|O_TRUNC.  With O_CREAT only, it is opened as it is.  With
 * O_CREAT|O_EXCL, it fails by EEXIST.
 *
 * It is always created exclusively to know whether all chunks of an existing
 * file should be removed.  chstagein with CHFS_O_CACHE is an exception, since
 * the file exists in the backend
 */
int
chfs_create_chunk_size(const char *path, int32_t flags, mode_t mode,
	int chunk_size)
{
	int excl, fd, i;

	if (!(flags & O_CREAT))
		flags = (flags & ~O_EXCL) | O_TRUNC;
	excl = (flags & O_CREAT) || !(flags & CHFS_O_CACHE);
	for (i = 0;; ++i) {
		fd = create_chunk_size(path, flags, mode, chunk_size, excl);
		if (fd >= 0 || !excl || (flags & O_EXCL) || errno != EEXIST)
			return (fd);
		fd = open_chunk_size(path, flags, chunk_size);
		/* it may be removed after the create failed */
		if (fd >= 0 || errno != ENOENT || i >= CREATE_RETRY_MAX)
			return (fd);
	}
}

int
chfs_create(const char *path, int32_t flags, mode_t mode)
{
	return (chfs_create_chunk_size(path, flags, mode, chfs_chunk_size));
}

#ifdef CLIENT_CACHING
static void
backend_cache(char *path, size_t psize, char *buf, size_t *sizep,
	mode_t mode, size_t chunk_size)
{
	int err;
	hg_return_t ret;
	static const char diag[] = "backend_cache";

	ret = chfs_rpc_inode_write(path, psize, buf, sizep, 0,
		mode | CHFS_O_CACHE, chunk_size, &err);
	if (ret != HG_SUCCESS)
		log_error("%s: %s: %s", diag, path, HG_Error_to_string(ret));
	else if (err != KV_SUCCESS) {
		if (err == KV_ERR_NO_SPACE)
			log_notice("%s: %s: %s", diag, path,
					kv_err_string(err));
		else
			log_error("%s: %s: %s", diag, path, kv_err_string(err));
	}
}

static char *
backend_read_cache(char *path, size_t psize, size_t chunk_size,
	struct fs_stat *stp, size_t *size)
{
	size_t s;
	struct fs_stat st;
	char *buf = backend_read(path, psize, chunk_size, &st, &s);

	if (buf != NULL) {
		backend_cache(path, psize, buf, &s, st.mode, chunk_size);
		if (size)
			*size = s;
		if (stp)
			*stp = st;
	}
	return (buf);
}
#endif

static void root_stat(struct stat *st);

#ifndef O_PATH
#define O_PATH 0
#endif

static int
chfs_unlink_chunk_all(char *path, int index);

/*
 * removes all data of an existing file, whose mode is not changed.  The
 * backend file is truncated here, not by the flush, so that it is before any
 * new data is flushed.  An old chunk being flushed may be written after that
 */
static hg_return_t
truncate_all(char *path, struct fs_stat *st, int chunk_size, int *errp)
{
	hg_return_t ret;
	char *dst;

	if (st->size >= st->chunk_size)
		chfs_unlink_chunk_all(path, 1);
	dst = path_backend(path);
	if (dst != NULL) {
		*errp = backend_truncate(dst);
		free(dst);
		if (*errp != KV_SUCCESS)
			return (HG_SUCCESS);
	}
	/* chunk 0 may be only in the backend */
	ret = chfs_rpc_inode_create(path, strlen(path) + 1, MODE_MASK(st->mode),
		chunk_size, errp);
	if (ret == HG_SUCCESS && *errp == KV_SUCCESS)
		st->chunk_size = chunk_size;
	else if (ret == HG_SUCCESS && *errp == KV_ERR_NO_SPACE) {
		/* the chunk size is not changed */
		ret = chfs_rpc_truncate(path, strlen(path) + 1, 0, errp);
		/* data is written to the backend when there is no space */
		if (ret == HG_SUCCESS && *errp == KV_ERR_NO_ENTRY)
			*errp = KV_SUCCESS;
	}
	return (ret);
}

/*
 * returns 1 if the owner does not have the write permission.  Other users are
 * not checked, since a file in chfsd belongs to the user of chfsd
 */
static int
is_write_denied(const struct fs_stat *st)
{
	mode_t mode = MODE_MASK(st->mode);

	return (S_ISREG(mode) && !(mode & S_IWUSR) && chfs_uid != 0 &&
		st->uid == chfs_uid);
}

/*
 * With O_TRUNC, chunk_size is the new chunk size, or 0 not to change it.
 *
 * With O_APPEND, the file position is set to the end of the file only at
 * open.  Appends by the file descriptors opened separately are not atomic
 */
static int
open_chunk_size(const char *path, int32_t flags, int chunk_size)
{
	char *p = canonical_fullpath(path);
	struct fs_stat st;
	hg_return_t ret;
	int fd = -1, err, save_errno;
	size_t psize;
#ifdef CLIENT_CACHING
	char *buf;
#endif
	static const char diag[] = "chfs_open";

	if (p == NULL)
		return (-1);
	if (p[0] == '\0') {
		struct stat sb;

		if ((flags & (O_PATH|O_DIRECTORY)) == 0) {
			free(p);
			errno = EISDIR;
			return (-1);
		}
		root_stat(&sb);
		fd = create_fd(p, sb.st_mode, 0);
		log_info("%s: path=/ fd=%d", diag, fd);
		free(p);
		return (fd);
	}
	psize = strlen(p) + 1;
	ret = chfs_rpc_inode_stat(p, psize, chfs_chunk_size, 0, &st, &err);
#ifdef CLIENT_CACHING
	if (ret == HG_SUCCESS && err == KV_ERR_NO_ENTRY) {
		st.chunk_size = chfs_chunk_size;
		if ((buf = backend_read_cache(p, psize, st.chunk_size,
				&st, NULL)) != NULL) {
			free(buf);
			err = KV_SUCCESS;
		}
	}
#endif
	if (ret == HG_SUCCESS && err == KV_SUCCESS) {
		if (S_ISDIR(MODE_MASK(st.mode)) &&
			((flags & (O_PATH|O_DIRECTORY)) == 0)) {
			free(p);
			errno = EISDIR;
			return (-1);
		}
		if (S_ISREG(MODE_MASK(st.mode)) &&
			((flags & O_DIRECTORY) != 0)) {
			free(p);
			errno = ENOTDIR;
			return (-1);
		}
		if (((flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC)) &&
			!(flags & O_PATH) && is_write_denied(&st)) {
			log_info("%s: path=%s: read only", diag, p);
			free(p);
			errno = EACCES;
			return (-1);
		}
		if (S_ISREG(MODE_MASK(st.mode)) && (flags & O_TRUNC) &&
			!(flags & O_PATH)) {
			if (chunk_size <= 0)
				chunk_size = st.chunk_size;
			/* it may be just created by another process */
			if (st.size > 0 || st.chunk_size != chunk_size)
				ret = truncate_all(p, &st, chunk_size, &err);
		}
	}
	if (ret == HG_SUCCESS && err == KV_SUCCESS) {
		fd = create_fd(p, MODE_MASK(st.mode), st.chunk_size);
		if (fd >= 0 && (flags & O_APPEND) &&
			S_ISREG(MODE_MASK(st.mode)) &&
			chfs_seek(fd, 0, SEEK_END) < 0) {
			save_errno = errno;
			clear_fd(fd);
			errno = save_errno;
			fd = -1;
		}
	}
	else
		chfs_set_errno(ret, err, diag);
	log_info("%s: path=%s fd=%d", diag, p, fd);
	free(p);
	return (fd);
}

int
chfs_open(const char *path, int32_t flags)
{
	return (open_chunk_size(path, flags, 0));
}

#define MAX_INT_SIZE 11

static char *
path_index(const char *path, int index, size_t *size)
{
	char *path_index;
	int path_len;

	if (path == NULL)
		return (NULL);
	path_len = strlen(path) + 1;
	path_index = malloc(path_len + MAX_INT_SIZE);
	if (path_index == NULL) {
		errno = ENOMEM;
		return (NULL);
	}
	strcpy(path_index, path);
	if (index == 0) {
		*size = path_len;
		return (path_index);
	}
	sprintf(path_index + path_len, "%d", index);
	*size = path_len + strlen(path_index + path_len) + 1;
	return (path_index);
}

int
chfs_fsync(int fd)
{
	int r = fd_sync(fd);

	log_info("chfs_fsync: fd=%d%s", fd, r ? " (error)" : "");
	return (r);
}

int
chfs_close(int fd)
{
	int r, save_errno;

	r = fd_sync(fd);
	save_errno = errno;
	log_info("chfs_close: fd=%d%s", fd, r ? " (error)" : "");
	/* the fd is closed even if the write-back fails */
	if (clear_fd(fd))
		return (-1); /* EBADF */
	if (r)
		errno = save_errno;
	return (r);
}

/*
 * calls func for each file descriptor of a regular file.  It should be
 * called after fd_lock_all(), which keeps the file descriptors from being
 * opened, closed and accessed by other threads.
 */
static void
fd_foreach_locked(void (*func)(struct fd_table *))
{
	struct fd_table *tab;
	int fd;

	for (fd = 0; fd < fd_table_size; ++fd) {
		tab = fd_table[fd];
		if (tab->path != NULL && !S_ISDIR(tab->mode))
			func(tab);
	}
}

static void
fd_shared_ref(struct fd_table *tab)
{
	if (tab->shared)
		__atomic_add_fetch(&tab->shared->ref, 1, __ATOMIC_ACQ_REL);
}

static void
fd_shared_unref(struct fd_table *tab)
{
	if (tab->shared)
		__atomic_sub_fetch(&tab->shared->ref, 1, __ATOMIC_ACQ_REL);
}

static void
fd_shared_detach(struct fd_table *tab)
{
	if (tab->shared == NULL)
		return;
	tab->pos = __atomic_load_n(&tab->shared->pos, __ATOMIC_RELAXED);
	tab->detached = tab->shared;
	fd_shared_release(tab);
}

static void
fd_shared_reattach(struct fd_table *tab)
{
	if (tab->detached == NULL)
		return;
	if (tab->shared == NULL) {
		if (fd_shared_attach(tab->detached, tab->gen) == 0)
			tab->shared = tab->detached;
		/* released by all others.  The position is kept by tab->pos */
		else if ((tab->shared = fd_shared_alloc(&tab->gen)) != NULL)
			__atomic_store_n(&tab->shared->pos, tab->pos,
				__ATOMIC_RELAXED);
	}
	tab->detached = NULL;
}

/*
 * locks every file descriptor in order of the file descriptor, and writes
 * back the buffer.  fd_mutex is also locked at last.  The file descriptors
 * opened by other threads meanwhile are also locked.
 */
static void
fd_lock_all(void)
{
	struct fd_table *tab;
	int fd = 0;

	ABT_mutex_lock(fd_mutex);
	while (fd < fd_table_size) {
		tab = fd_table[fd];
		ABT_mutex_unlock(fd_mutex);
		ABT_mutex_lock(tab->mutex);
		/* fd_flush_unlocked() locks fd_mutex */
		if (tab->path != NULL && !S_ISDIR(tab->mode))
			fd_flush_unlocked(fd);
		++fd;
		ABT_mutex_lock(fd_mutex);
	}
}

static void
fd_unlock_all(void)
{
	int fd;

	for (fd = 0; fd < fd_table_size; ++fd)
		ABT_mutex_unlock(fd_table[fd]->mutex);
	ABT_mutex_unlock(fd_mutex);
}

/*
 * should be called just before fork.  The buffers are written back not to be
 * written twice by the parent and the child, and the file positions are
 * shared by the child.  Every file descriptor and fd_mutex are kept locked
 * until chfs_fork_parent(), chfs_fork_child() or chfs_fork_cancel() is
 * called, so that other threads neither change the file descriptors nor
 * write to the buffers during fork, and the child does not inherit the locks
 * held by other threads.  Accesses to the file descriptors in other threads
 * are blocked meanwhile.  The child needs to call chfs_fork_child().  Then,
 * margo of the child is initialized by chfs_init_margo(), or at the first
 * RPC when it is not called.
 */
void
chfs_fork_prepare(void)
{
	if (!initialized)
		return;
	fd_lock_all();
	fd_foreach_locked(fd_shared_ref);
}

/* should be called by the parent after fork */
void
chfs_fork_parent(void)
{
	if (!initialized)
		return;
	fd_unlock_all();
}

/*
 * should be called by the child after fork.  The locks are created again
 * since they may have waiters in the parent.  margo is initialized at the
 * first RPC unless chfs_init_margo() is called.
 */
void
chfs_fork_child(void)
{
	int fd;

	if (!initialized)
		return;
	for (fd = 0; fd < fd_table_size; ++fd)
		ABT_mutex_create(&fd_table[fd]->mutex);
	ABT_mutex_create(&fd_mutex);
	pthread_mutex_init(&margo_mutex, NULL);
	margo_pending = 1;
}

/* should be called by the parent when fork fails */
void
chfs_fork_cancel(void)
{
	if (!initialized)
		return;
	fd_foreach_locked(fd_shared_unref);
	fd_unlock_all();
}

/*
 * should be called just before exec, and exit without close.  The buffers are
 * written back, and the slots of the file positions are released.  A new
 * program attaches to the slot again by chfs_fd_import() if it is still used
 * by others.  Every file descriptor and fd_mutex are kept locked until
 * chfs_exec_cancel() is called, so that other threads neither open a file,
 * whose slot would not be released, nor write to the buffers, which would
 * not be written back, before exec or exit.  Accesses to the file
 * descriptors in other threads are blocked meanwhile.  If exec fails,
 * chfs_exec_cancel() should be called.
 */
void
chfs_exec_prepare(void)
{
	if (!initialized)
		return;
	fd_lock_all();
	fd_foreach_locked(fd_shared_detach);
}

/*
 * should be called when exec fails.  The file positions are shared again if
 * the slots are still used by others.  Otherwise, new slots are allocated,
 * so that the file positions are shared by the next fork.
 */
void
chfs_exec_cancel(void)
{
	if (!initialized)
		return;
	/* locked by chfs_exec_prepare() */
	fd_foreach_locked(fd_shared_reattach);
	fd_unlock_all();
}

/*
 * returns the file descriptor of the shared memory of the file positions to
 * be passed to a new program by exec, or -1 if it is not available, for
 * example, when it is closed by the application.  FD_CLOEXEC of it should be
 * cleared just before exec.  The new program should call
 * chfs_exec_set_shared_fd() before chfs_init().
 */
int
chfs_exec_shared_fd(void)
{
	struct stat sb;

	if (!initialized || fd_shared_fd < 0)
		return (-1);
	if (fstat(fd_shared_fd, &sb) == -1 || sb.st_dev != fd_shared_dev ||
		sb.st_ino != fd_shared_ino)
		return (-1);
	return (fd_shared_fd);
}

void
chfs_exec_set_shared_fd(int fd)
{
	fd_shared_exec_fd = fd;
}

/*
 * returns the state of a file descriptor of a regular file or a directory to
 * be passed to chfs_fd_import() in a new program after exec, or NULL.  It
 * should be freed.  When share is set, the file position of a regular file is
 * shared by the new program, which requires the shared memory passed by
 * chfs_exec_shared_fd().  The position of getdents of a directory is not
 * inherited.  The buffer is written back by chfs_exec_prepare(), which should
 * be called after this.
 */
char *
chfs_fd_export(int fd, int share)
{
	struct fd_table *tab = get_fd_table(fd);
	char *s;
	int slot = -1, r;
	unsigned int gen = 0;
	off_t pos;

	if (tab == NULL)
		return (NULL); /* EBADF */
	if (!S_ISREG(tab->mode) && !S_ISDIR(tab->mode)) {
		errno = EINVAL;
		return (NULL);
	}
	ABT_mutex_lock(tab->mutex);
	if (S_ISDIR(tab->mode))
		pos = 0;	/* the position of getdents is not inherited */
	else if (tab->shared) {
		pos = __atomic_load_n(&tab->shared->pos, __ATOMIC_RELAXED);
		if (share) {
			slot = tab->shared - fd_shared;
			gen = tab->gen;
		}
	} else
		pos = tab->pos;
	r = asprintf(&s, "%d %u %u %d %lld %s", slot, gen,
		MODE_FLAGS(tab->mode, tab->cache_flags), tab->chunk_size,
		(long long)pos, tab->path);
	ABT_mutex_unlock(tab->mutex);
	if (r == -1) {
		errno = ENOMEM;
		return (NULL);
	}
	return (s);
}

/* returns a file descriptor from the state by chfs_fd_export(), or -1 */
int
chfs_fd_import(const char *s)
{
	struct fd_table *tab;
	unsigned int mode, gen;
	long long pos;
	int slot, chunk_size, n = 0, fd, attached = 0;
	const char *path;

	if (!initialized) {
		errno = EINVAL;
		return (-1);
	}
	/*
	 * no space before %n not to skip the spaces of the path.  The path of
	 * the root directory is empty.
	 */
	if (sscanf(s, "%d %u %u %d %lld%n", &slot, &gen, &mode, &chunk_size,
		&pos, &n) != 5 || n == 0 || s[n] != ' ' || pos < 0 ||
		(!(S_ISREG(MODE_MASK(mode)) && s[n + 1] != '\0' &&
			chunk_size > 0) &&
		!(S_ISDIR(MODE_MASK(mode)) && chunk_size >= 0))) {
		log_error("chfs_fd_import: %s: invalid state", s);
		errno = EINVAL;
		return (-1);
	}
	path = &s[n + 1];
	ABT_mutex_lock(fd_mutex);
	fd = create_fd_unlocked(path, mode, chunk_size);
	if (fd < 0) {
		ABT_mutex_unlock(fd_mutex);
		errno = ENOMEM;
		return (-1);
	}
	tab = fd_table[fd];
	if (S_ISDIR(tab->mode))
		;	/* no file position */
	else if (slot >= 0 && slot < FD_SHARED_NUM && fd_shared_from_exec &&
		fd_shared_attach(&fd_shared[slot], gen) == 0) {
		/* the slot is still used by others */
		tab->shared = &fd_shared[slot];
		tab->gen = gen;
		attached = 1;
	} else if ((tab->shared = fd_shared_alloc(&tab->gen)) != NULL)
		__atomic_store_n(&tab->shared->pos, pos, __ATOMIC_RELAXED);
	else
		tab->pos = pos;
	ABT_mutex_unlock(fd_mutex);
	log_info("chfs_fd_import: path=%s fd=%d slot=%d%s", path, fd, slot,
		attached ? " attached" : "");
	return (fd);
}

static char *
cat_path(const char *dir, const char *path)
{
	char *p = canonical_path(path), *pp;

	if (p == NULL) {
		errno = EINVAL;
		return (NULL);
	}
	pp = malloc(1 + strlen(dir) + 1 + strlen(p) + 1);
	if (pp == NULL) {
		free(p);
		return (NULL);
	}
	strcpy(pp, "/");
	strcat(pp, dir);
	if (dir[0] != '\0' && p[0] != '\0')
		strcat(pp, "/");
	if (p[0] != '\0')
		strcat(pp, p);
	free(p);
	return (pp);
}

/* returned string should be free'ed */
char *
chfs_path_at(int fd, const char *path)
{
	struct fd_table *tab;

	if (path == NULL) {
		errno = EINVAL;
		return (NULL);
	}
	if (path[0] == '/')
		return (strdup(path));

	if (fd == AT_FDCWD) {
		if (path_get_cwd() == NULL)
			return (strdup(path));
		return (cat_path(path_get_cwd(), path));
	}
	tab = get_fd_table(fd);
	if (tab == NULL) {
		errno = EBADF;
		return (NULL);
	}
	return (cat_path(tab->path, path));
}

int
chfs_chdir(const char *path)
{
	char *pp = canonical_fullpath(path);
	size_t psize;
	struct fs_stat st;
	hg_return_t ret;
	int err, save_errno;
	static const char diag[] = "chfs_chdir";

	if (pp == NULL) {
		errno = ENOENT;
		return (-1);
	}
	psize = strlen(pp) + 1;
	ret = chfs_rpc_inode_stat(pp, psize, chfs_chunk_size, 0, &st, &err);
	if (ret != HG_SUCCESS || err != KV_SUCCESS) {
		free(pp);
		chfs_set_errno(ret, err, diag);
		save_errno = errno;
		log_info("%s: path=%s: %s", diag, path, strerror(errno));
		errno = save_errno;
		return (-1);
	} else if (!S_ISDIR(MODE_MASK(st.mode))) {
		free(pp);
		log_info("%s: path=%s: %s", diag, path, strerror(ENOTDIR));
		errno = ENOTDIR;
		return (-1);
	}
	path_set_cwd(pp, diag);
	free(pp);
	return (0);
}

int
chfs_fchdir(int fd)
{
	struct fd_table *tab = get_fd_table(fd);
	static const char diag[] = "chfs_fchdir";

	if (tab == NULL)
		return (-1);
	if (!S_ISDIR(tab->mode)) {
		log_info("%s: fd=%d path=%s: %s", diag, fd, tab->path,
			strerror(ENOTDIR));
		errno = ENOTDIR;
		return (-1);
	}
	path_set_cwd(tab->path, diag);
	if (path_get_cwd() == NULL)
		return (-1);
	return (0);
}

static ssize_t
chfs_pwrite_internal_sync(int fd, const char *buf, size_t size, off_t offset)
{
	struct fd_table *tab = get_fd_table(fd);
	void *path;
	int index, local_pos, chunk_size, err;
	uint32_t emode;
	size_t s = size, psize;
	ssize_t ss = 0;
	hg_return_t ret;
	static const char diag[] = "chfs_pwrite_internal_sync";

	if (tab == NULL)
		return (-1);
	if (S_ISDIR(tab->mode)) {
		errno = EISDIR;
		return (-1);
	}
	if (size == 0)
		return (0);

	chunk_size = tab->chunk_size;
	emode = MODE_FLAGS(tab->mode, tab->cache_flags);
	index = offset / chunk_size;
	local_pos = offset % chunk_size;

	if (local_pos + s > chunk_size)
		s = chunk_size - local_pos;

	path = path_index(tab->path, index, &psize);
	if (path == NULL)
		return (-1);
	ret = chfs_rpc_inode_write(path, psize, (void *)buf, &s, local_pos,
		emode, chunk_size, &err);
	free(path);
	if (ret != HG_SUCCESS ||
		(err != KV_SUCCESS && err != KV_ERR_NO_SPACE)) {
		chfs_set_errno(ret, err, diag);
		return (-1);
	} else if (err == KV_ERR_NO_SPACE) {
		err = backend_write_key(tab->path, tab->mode, buf, s, offset);
		if (err != KV_SUCCESS) {
			chfs_set_errno(ret, err, diag);
			return (-1);
		}
	}
	if (size - s > 0) {
		ss = chfs_pwrite_internal_sync(fd, buf + s, size - s,
			offset + s);
		if (ss < 0)
			return (-1);
	}
	return (s + ss);
}

static ssize_t
chfs_pwrite_internal_async(int fd, const char *buf, size_t size, off_t offset)
{
	struct fd_table *tab = get_fd_table(fd);
	void *path, *p;
	int index, local_pos, pos, chunk_size, nchunks, i, err, save_errno = 0;
	int contiguous;
	uint32_t emode;
	size_t psize, ss = 0, off, s;
	struct {
		size_t s;
		fs_request_t r;
	} *req;
	hg_return_t ret = HG_SUCCESS;
	static const char diag[] = "chfs_pwrite_internal_async";

	if (tab == NULL)
		return (-1);
	if (S_ISDIR(tab->mode)) {
		errno = EISDIR;
		return (-1);
	}
	chunk_size = tab->chunk_size;
	emode = MODE_FLAGS(tab->mode, tab->cache_flags);
	p = strdup(tab->path);
	if (p == NULL)
		return (-1);

	if (size == 0) {
		free(p);
		return (0);
	}
	index = offset / chunk_size;
	local_pos = offset % chunk_size;

	nchunks = (size + local_pos + chunk_size - 1) / chunk_size;
	req = malloc(sizeof(*req) * nchunks);
	if (req == NULL) {
		free(p);
		errno = ENOMEM;
		return (-1);
	}

	req[0].s = size;
	if (local_pos + req[0].s > chunk_size)
		req[0].s = chunk_size - local_pos;
	pos = local_pos;
	for (i = 0; i < nchunks; ++i) {
		path = path_index(p, index + i, &psize);
		if (path == NULL)
			break;
		ret = chfs_async_rpc_inode_write(path, psize, buf + ss,
			req[i].s, pos, emode, chunk_size, &req[i].r);
		free(path);
		if (ret != HG_SUCCESS)
			break;
		ss += req[i].s;
		if (i < nchunks - 1) {
			req[i + 1].s = size - ss;
			if (req[i + 1].s > chunk_size)
				req[i + 1].s = chunk_size;
		}
		pos = 0;
	}
	free(p);
	if (i < nchunks) {
		for (--i; i >= 0; --i)
			chfs_async_rpc_inode_write_wait(&req[i].s, &err,
				&req[i].r);
		free(req);
		if (ret != HG_SUCCESS)
			chfs_set_errno(ret, KV_SUCCESS, diag);
		return (-1);
	}

	/*
	 * ss is the written size, off is the position of the i-th chunk.
	 * ss is not increased after a short write since the written data
	 * should be contiguous.
	 */
	ss = off = 0;
	contiguous = 1;
	for (i = 0; i < nchunks; off += s, ++i) {
		s = req[i].s;
		ret = chfs_async_rpc_inode_write_wait(&req[i].s, &err,
			&req[i].r);
		if (ret != HG_SUCCESS ||
			(err != KV_SUCCESS && err != KV_ERR_NO_SPACE)) {
			chfs_set_errno(ret, err, diag);
			if (save_errno == 0)
				save_errno = errno;
		} else if (err == KV_ERR_NO_SPACE) {
			err = backend_write_key(tab->path, tab->mode, buf + off,
				s, offset + off);
			if (save_errno == 0) {
				chfs_set_errno(ret, err, diag);
				save_errno = errno;
			}
			if (contiguous &&
				(err == KV_SUCCESS ||
				err == KV_ERR_PARTIAL_WRITE))
				ss += s;
		} else if (contiguous) {
			ss += req[i].s;
			if (req[i].s < s)
				contiguous = 0;
		}
	}
	free(req);
	if (save_errno) {
		errno = save_errno;
		return (-1);
	}
	return (ss);
}

ssize_t
chfs_pwrite_internal(int fd, const void *buf, size_t size, off_t offset)
{
	ssize_t s, ss = 0;

	log_info("chfs_pwrite%s: fd=%d size=%ld off=%ld",
			chfs_async_access ? "_async" : "", fd, size, offset);
	if (!chfs_async_access)
		return (chfs_pwrite_internal_sync(fd, buf, size, offset));

	/* the rest is written after a short write to report the error */
	do {
		s = chfs_pwrite_internal_async(fd, buf + ss, size - ss,
			offset + ss);
		if (s < 0)
			return (-1);
		ss += s;
	} while (s > 0 && ss < size);
	return (ss);
}

ssize_t
chfs_pwrite(int fd, const void *buf, size_t size, off_t offset)
{
	ssize_t s;

	if (margo_check())
		return (-1);
	s = fd_write(fd, buf, size, offset);
	if (s != 0)
		return (s);
	return (chfs_pwrite_internal(fd, buf, size, offset));
}

ssize_t
chfs_write(int fd, const void *buf, size_t size)
{
	off_t pos;

	/* the file position is not changed */
	if (margo_check())
		return (-1);
	pos = fd_pos_fetch_and_add(fd, size);
	/* dont care even if EBADF */
	return (chfs_pwrite(fd, buf, size, pos));
}

static ssize_t
chfs_pread_internal_sync(int fd, char *buf, size_t size, off_t offset)
{
	struct fd_table *tab = get_fd_table(fd);
	char *path;
	hg_return_t ret;
	int index, local_pos, chunk_size, err;
	size_t s = size, psize;
	ssize_t ss = 0;
#ifdef CLIENT_CACHING
	char *bdata;
	size_t cs;
#endif
	static const char diag[] = "chfs_pread_internal_sync";

	if (tab == NULL)
		return (-1);
	if (S_ISDIR(tab->mode)) {
		errno = EISDIR;
		return (-1);
	}

	chunk_size = tab->chunk_size;
	index = offset / chunk_size;
	local_pos = offset % chunk_size;

	path = path_index(tab->path, index, &psize);
	if (path == NULL)
		return (-1);
	ret = chfs_rpc_inode_read(path, psize, buf, &s, local_pos,
			chunk_size, &err);
#ifdef CLIENT_CACHING
	if (ret == HG_SUCCESS && err == KV_ERR_NO_ENTRY &&
		(bdata = backend_read_cache(path, psize, chunk_size,
			NULL, &cs)) != NULL) {
		if (cs > local_pos) {
			if (local_pos + s > cs)
				s = cs - local_pos;
			memcpy(buf, bdata + local_pos, s);
		} else
			s = 0;
		free(bdata);
		err = KV_SUCCESS;
	}
#endif
	free(path);
	if (ret != HG_SUCCESS ||
		(err != KV_SUCCESS && err != KV_ERR_NO_ENTRY)) {
		chfs_set_errno(ret, err, diag);
		return (-1);
	} else if (err == KV_ERR_NO_ENTRY)
		s = 0;

	if (s == 0)
		return (0);

	if (local_pos + s < chunk_size)
		return (s);
	if (size - s > 0) {
		ss = chfs_pread_internal_sync(fd, buf + s, size - s,
			offset + s);
		if (ss < 0)
			ss = 0;
	}
	return (s + ss);
}

static ssize_t
chfs_pread_internal_async(int fd, char *buf, size_t size, off_t offset)
{
	struct fd_table *tab = get_fd_table(fd);
	char *path, *p;
	int index, local_pos, pos, chunk_size, nchunks, i, err;
	int save_err = KV_SUCCESS;
	size_t psize, s, ss = 0, sss, may_hole;
	struct {
		size_t s;
		fs_request_t r;
	} *req;
	hg_return_t ret = HG_SUCCESS, save_ret = HG_SUCCESS;
#ifdef CLIENT_CACHING
	char *bdata;
	size_t ssss;
#endif
	static const char diag[] = "chfs_pread_internal_async";

	if (tab == NULL)
		return (-1);
	if (S_ISDIR(tab->mode)) {
		errno = EISDIR;
		return (-1);
	}

	chunk_size = tab->chunk_size;
	p = strdup(tab->path);
	if (p == NULL)
		return (-1);

	if (size == 0) {
		free(p);
		return (0);
	}
	index = offset / chunk_size;
	local_pos = offset % chunk_size;

	nchunks = (size + local_pos + chunk_size - 1) / chunk_size;
	req = malloc(sizeof(*req) * nchunks);
	if (req == NULL) {
		free(p);
		errno = ENOMEM;
		return (-1);
	}

	req[0].s = size;
	if (local_pos + req[0].s > chunk_size)
		req[0].s = chunk_size - local_pos;
	pos = local_pos;
	for (i = 0; i < nchunks; ++i) {
		path = path_index(p, index + i, &psize);
		if (path == NULL)
			break;
		ret = chfs_async_rpc_inode_read(path, psize, buf + ss, req[i].s,
			pos, chunk_size, &req[i].r);
		free(path);
		if (ret != HG_SUCCESS)
			break;
		ss += req[i].s;
		if (i < nchunks - 1) {
			req[i + 1].s = size - ss;
			if (req[i + 1].s > chunk_size)
				req[i + 1].s = chunk_size;
		}
		pos = 0;
	}
	if (i < nchunks) {
		for (--i; i >= 0; --i)
			chfs_async_rpc_inode_read_wait(NULL, &req[i].s, &err,
				&req[i].r);
		free(req);
		free(p);
		if (ret != HG_SUCCESS)
			chfs_set_errno(ret, KV_SUCCESS, diag);
		return (-1);
	}

	pos = local_pos;
	ss = sss = may_hole = 0;
	for (i = 0; i < nchunks; ++i, pos = 0) {
		s = req[i].s;
		ret = chfs_async_rpc_inode_read_wait(buf + ss, &s, &err,
			&req[i].r);
		if (ret != HG_SUCCESS) {
			if (save_ret == HG_SUCCESS)
				save_ret = ret;
#ifdef CLIENT_CACHING
		} else if (err == KV_ERR_NO_ENTRY) {
			path = path_index(p, index + i, &psize);
			if (path == NULL)
				break;
			bdata = backend_read_cache(path, psize, chunk_size,
					NULL, &ssss);
			free(path);
			if (bdata) {
				if (ssss > pos) {
					if (req[i].s > ssss - pos)
						req[i].s = ssss - pos;
					memcpy(buf + ss, bdata + pos, req[i].s);
					sss += req[i].s;
				} else
					req[i].s = 0;
				free(bdata);
			} else
				may_hole += req[i].s;
#endif
		} else if (err == KV_SUCCESS) {
			if (may_hole > 0) {
				memset(buf + ss - may_hole, 0, may_hole);
				sss += may_hole;
			}
			sss += s;
			may_hole = req[i].s - s;
		} else if (err != KV_ERR_NO_ENTRY && save_err == KV_SUCCESS)
			save_err = err;
		ss += req[i].s;
	}
	free(req);
	free(p);
	if (save_ret != HG_SUCCESS || save_err != KV_SUCCESS) {
		chfs_set_errno(save_ret, save_err, diag);
		return (-1);
	}
	return (sss);
}

ssize_t
chfs_pread_internal(int fd, void *buf, size_t size, off_t offset)
{
	log_info("chfs_pread%s: fd=%d size=%ld off=%ld",
			chfs_async_access ? "_async" : "", fd, size, offset);
	if (chfs_async_access)
		return (chfs_pread_internal_async(fd, buf, size, offset));
	return (chfs_pread_internal_sync(fd, buf, size, offset));
}

ssize_t
chfs_pread(int fd, void *buf, size_t size, off_t offset)
{
	ssize_t s;

	s = fd_read(fd, buf, size, offset);
	if (s > 0)
		return (s);
	return (chfs_pread_internal(fd, buf, size, offset));
}

ssize_t
chfs_read(int fd, void *buf, size_t size)
{
	off_t pos, pos1;
	ssize_t s;

	pos = fd_pos_get(fd);
	/* dont care even if EBADF */
	s = chfs_pread(fd, buf, size, pos);
	if (s > 0) {
		pos1 = fd_pos_fetch_and_add(fd, s);
		if (pos != pos1) {
			struct fd_table *tab = get_fd_table(fd);

			log_notice("chfs_read: %s: read conflict "
				"(offset %ld size %ld)",
				tab->path, pos, size);
		}
	}
	return (s);
}

static int
chfs_stat_internal(char *p, uint32_t flag, struct stat *st);

off_t
chfs_seek(int fd, off_t off, int whence)
{
	struct fd_table *tab = get_fd_table(fd);
	off_t pos = -1;
	struct stat sb;

	if (tab == NULL)
		return (-1);
	if (S_ISDIR(tab->mode)) {
		errno = EISDIR;
		return (-1);
	}
	switch (whence) {
	case SEEK_SET:
		pos = fd_pos_set(fd, off);
		break;
	case SEEK_CUR:
		pos = fd_pos_fetch_and_add(fd, off);
		if (pos >= 0)
			pos = fd_pos_get(fd);
		break;
	case SEEK_END:
		/* the size includes the data written by this fd */
		fd_flush(fd);
		if (chfs_stat_internal(tab->path, 0, &sb))
			return (-1);
		pos = fd_pos_set(fd, sb.st_size + off);
		break;
	default:
		break;
	}
	if (pos < 0)
		errno = EINVAL;
	log_info("chfs_seek: fd=%d off=%ld whence=%d pos=%ld", fd, off, whence,
			pos);
	return (pos);
}

static int
chfs_unlink_chunk_all(char *path, int index);

#define UNLINK_CHUNK_SIZE	10

int
chfs_unlink(const char *path)
{
	char *p = canonical_fullpath(path);
	hg_return_t ret;
	int err, i;
	size_t psize;
	void *pi;
	static const char diag[] = "chfs_unlink";

	if (p == NULL)
		return (-1);
	if (p[0] == '\0') {
		free(p);
		errno = EINVAL;
		return (-1);
	}
	ret = chfs_rpc_remove(p, strlen(p) + 1, &err);
	if (ret != HG_SUCCESS || err != KV_SUCCESS) {
		free(p);
		chfs_set_errno(ret, err, diag);
		return (-1);
	}
	for (i = 1; i < UNLINK_CHUNK_SIZE; ++i) {
		pi = path_index(p, i, &psize);
		if (pi == NULL)
			break;
		ret = chfs_rpc_remove(pi, psize, &err);
		free(pi);
		if (ret != HG_SUCCESS || err != KV_SUCCESS)
			break;
	}
	if (i == UNLINK_CHUNK_SIZE)
		chfs_unlink_chunk_all(p, UNLINK_CHUNK_SIZE);
	log_info("%s: path=%s", diag, p);
	free(p);
	return (0);
}

int
chfs_mkdir(const char *path, mode_t mode)
{
	char *p = canonical_fullpath(path);
	hg_return_t ret;
	int err;
	static const char diag[] = "chfs_mkdir";

	if (p == NULL)
		return (-1);
	if (p[0] == '\0') {
		free(p);
		errno = EEXIST;
		log_info("%s: path=/ mode=%o: %s", diag, mode, strerror(errno));
		return (-1);
	}
	mode |= S_IFDIR;
	ret = chfs_rpc_inode_create(p, strlen(p) + 1, mode, 0, &err);
	if (ret != HG_SUCCESS || err != KV_SUCCESS) {
		free(p);
		chfs_set_errno(ret, err, diag);
		log_info("%s: path=%s mode=%o: %s", diag, path, mode,
				strerror(errno));
		return (-1);
	}
	log_info("%s: path=%s mode=%o", diag, p, mode);
	free(p);
	return (0);
}

int
chfs_rmdir(const char *path)
{
	char *p = canonical_fullpath(path);
	hg_return_t ret;
	int err;
	static const char diag[] = "chfs_rmdir";

	if (p == NULL)
		return (-1);
	if (p[0] == '\0') {
		free(p);
		errno = EINVAL;
		return (-1);
	}
	/* XXX check child entries */
	ret = chfs_rpc_remove(p, strlen(p) + 1, &err);
	if (ret != HG_SUCCESS || err != KV_SUCCESS) {
		free(p);
		chfs_set_errno(ret, err, diag);
		return (-1);
	}
	log_info("%s: path=%s", diag, p);
	free(p);
	return (0);
}

int
chfs_symlink(const char *target, const char *path)
{
	char *p;
	mode_t mode;
	hg_return_t ret;
	int err, len;
	static const char diag[] = "chfs_symlink";

	if (target == NULL) {
		errno = ENOENT;
		return (-1);
	}
	p = canonical_fullpath(path);
	if (p == NULL)
		return (-1);
	if (p[0] == '\0') {
		free(p);
		errno = EINVAL;
		return (-1);
	}
	mode = 0777 | S_IFLNK;
	len = strlen(target);
	ret = chfs_rpc_inode_create_data(p, strlen(p) + 1, mode, len + 1,
		target, len + 1, &err);
	if (ret != HG_SUCCESS || err != KV_SUCCESS) {
		free(p);
		chfs_set_errno(ret, err, diag);
		return (-1);
	}
	log_info("%s: target=%s path=%s", diag, target, p);
	free(p);
	return (0);
}

int
chfs_readlink(const char *path, char *buf, size_t size)
{
	char *p = canonical_fullpath(path), *bp;
	size_t s = size, psize;
	struct fs_stat st;
	hg_return_t ret;
	int err, save_errno;
	static const char diag[] = "chfs_readlink";

	if (p == NULL)
		return (-1);
	if (p[0] == '\0') {
		free(p);
		errno = EINVAL;
		return (-1);
	}
	psize = strlen(p) + 1;
	ret = chfs_rpc_inode_stat(p, psize, chfs_chunk_size, 1, &st, &err);
	if (ret != HG_SUCCESS || err != KV_SUCCESS) {
		free(p);
		chfs_set_errno(ret, err, diag);
		save_errno = errno;
		log_info("%s: path=%s: %s", diag, path, strerror(errno));
		errno = save_errno;
		return (-1);
	} else if (!S_ISLNK(MODE_MASK(st.mode))) {
		free(p);
		log_info("%s: path=%s: %s", diag, path, strerror(EINVAL));
		errno = EINVAL;
		return (-1);
	}
	ret = chfs_rpc_inode_read(p, psize, buf, &s, 0, CHUNK_SIZE_READLINK,
		&err);
	if (ret == HG_SUCCESS && err == KV_ERR_NO_ENTRY &&
		((bp = path_backend(p)) != NULL)) {
		s = readlink(bp, buf, size);
		free(bp);
		free(p);
		return (s);
	}
	if (ret != HG_SUCCESS || err != KV_SUCCESS) {
		free(p);
		chfs_set_errno(ret, err, diag);
		return (-1);
	}
	if (s > 1 && buf[s - 1] == '\0')
		--s;
	log_info("%s: path=%s", diag, p);
	free(p);
	return (s);
}

/*
 * st_dev of all files, "CHFS" in ASCII.  It should be the same at each stat,
 * since a program such as cp identifies a file by st_dev and st_ino
 */
#define CHFS_ST_DEV	0x43484653

static void
root_stat(struct stat *st)
{
	memset(st, 0, sizeof(*st));
	st->st_dev = CHFS_ST_DEV;
	st->st_mode = S_IFDIR | 0755;
	st->st_ino = 2;
}

/* Number of 512B blocks */
#define NUM_BLOCKS(size) ((size + 511) / 512)

#include "murmur3.h"

/* p should be canonical path */
static int
chfs_stat_internal(char *p, uint32_t flag, struct stat *st)
{
	struct fs_stat sb;
	size_t psize;
	void *pi;
	hg_return_t ret;
	int err, i, j, save_errno;
	uint32_t ino;
	static const char diag[] = "chfs_stat";

	if (p == NULL)
		return (-1);
	if (p[0] == '\0') {
		root_stat(st);
		log_info("%s: path=/", diag);
		return (0);
	}
	ret = chfs_rpc_inode_stat(p, strlen(p) + 1, chfs_chunk_size, flag,
		&sb, &err);
	if (ret != HG_SUCCESS || err != KV_SUCCESS) {
		chfs_set_errno(ret, err, diag);
		save_errno = errno;
		log_info("%s: path=%s: %s", diag, p, strerror(errno));
		errno = save_errno;
		return (-1);
	}
	memset(st, 0, sizeof(*st));
	st->st_dev = CHFS_ST_DEV;
	st->st_mode = MODE_MASK(sb.mode);
	st->st_uid = sb.uid;
	st->st_gid = sb.gid;
	st->st_size = sb.size;
	st->st_mtim = sb.mtime;
	st->st_ctim = sb.ctime;
	st->st_nlink = 1;
	st->st_blksize = sb.chunk_size;
	st->st_blocks = NUM_BLOCKS(st->st_size);
	MurmurHash3_x86_32(p, strlen(p) + 1, 1234, &ino);
	st->st_ino = ino;
	if (!S_ISREG(st->st_mode) || sb.size != sb.chunk_size) {
		log_info("%s (1): path=%s", diag, p);
		return (0);
	}
	for (j = 0, i = 1;;) {
		pi = path_index(p, j + i, &psize);
		if (pi == NULL)
			break;
		ret = chfs_rpc_inode_stat(pi, psize, sb.chunk_size, 0,
			&sb, &err);
		free(pi);
		if (ret != HG_SUCCESS)
			break;
		if (err != KV_SUCCESS) {
			if (i == 1)
				break;
			i /= 2;
			st->st_size += sb.chunk_size * i;
			j += i;
			i = 1;
			continue;
		}
		if (sb.size == 0 || sb.size < sb.chunk_size) {
			st->st_size += sb.chunk_size * (i - 1) + sb.size;
			break;
		}
		i *= 2;
	}
	st->st_blocks = NUM_BLOCKS(st->st_size);
	log_info("%s (2): path=%s", diag, p);
	return (0);
}

int
chfs_stat(const char *path, struct stat *st)
{
	char *p = canonical_fullpath(path);
	int ret = chfs_stat_internal(p, 0, st);

	free(p);
	return (ret);
}

int
chfs_lstat(const char *path, struct stat *st)
{
	char *p = canonical_fullpath(path);
	int ret = chfs_stat_internal(p, 1, st);

	free(p);
	return (ret);
}

int
chfs_fstat(int fd, struct stat *st)
{
	struct fd_table *tab = get_fd_table(fd);

	if (tab == NULL)
		return (-1);
	fd_flush(fd);
	return (chfs_stat_internal(tab->path, 0, st));
}

int
chfs_access(const char *path, int mode)
{
	char *p = canonical_fullpath(path);
	struct fs_stat sb;
	hg_return_t ret;
	int err;
	static const char diag[] = "chfs_access";

	if (p == NULL)
		return (-1);
	if (p[0]) {
		ret = chfs_rpc_inode_stat(p, strlen(p) + 1, chfs_chunk_size, 0,
			&sb, &err);
		if (ret != HG_SUCCESS || err != KV_SUCCESS) {
			free(p);
			chfs_set_errno(ret, err, diag);
			return (-1);
		}
	}
	log_info("%s: path=%s", diag, p);
	free(p);
	return (0);
}

static int
chfs_truncate_internal(char *p, off_t len, int check)
{
	struct fs_stat sb;
	size_t psize, index, local_len;
	void *pi;
	hg_return_t ret;
	mode_t mode;
	int err, i;
	static const char diag[] = "chfs_truncate";

	if (len < 0) {
		errno = EINVAL;
		return (-1);
	}
	if (p == NULL)
		return (-1);
	if (p[0] == '\0') {
		errno = EINVAL;
		return (-1);
	}
	ret = chfs_rpc_inode_stat(p, strlen(p) + 1, chfs_chunk_size, 0,
		&sb, &err);
	mode = MODE_MASK(sb.mode);
	if (ret != HG_SUCCESS || err != KV_SUCCESS || !S_ISREG(mode)) {
		chfs_set_errno(ret, err, diag);
		if (errno == 0 && !S_ISREG(sb.mode))
			errno = EINVAL;
		return (-1);
	}
	if (check && is_write_denied(&sb)) {
		errno = EACCES;
		return (-1);
	}
	index = len / sb.chunk_size;
	local_len = len % sb.chunk_size;

	pi = path_index(p, index, &psize);
	ret = chfs_rpc_truncate(pi, psize, local_len, &err);
	free(pi);
	if (ret != HG_SUCCESS || err != KV_SUCCESS) {
		chfs_set_errno(ret, err, diag);
		return (-1);
	}
	for (i = index + 1;; ++i) {
		pi = path_index(p, i, &psize);
		if (pi == NULL)
			break;
		ret = chfs_rpc_remove(pi, psize, &err);
		free(pi);
		if (ret != HG_SUCCESS || err != KV_SUCCESS)
			break;
	}
	log_info("%s: path=%s len=%ld", diag, p, len);
	return (0);
}

int
chfs_truncate(const char *path, off_t len)
{
	char *p = canonical_fullpath(path);
	int ret = chfs_truncate_internal(p, len, 1);

	free(p);
	return (ret);
}

int
chfs_ftruncate(int fd, off_t len)
{
	struct fd_table *tab = get_fd_table(fd);

	if (tab == NULL)
		return (-1);
	if (S_ISDIR(tab->mode)) {
		errno = EISDIR;
		return (-1);
	}
	/* flush dirty data and invalidate the buffer before truncation */
	fd_flush(fd);
	return (chfs_truncate_internal(tab->path, len, 0));
}

static int
chfs_node_list_cache_is_timeout()
{
	return (chfs_node_list_cache_timeout > 0 &&
	    time(NULL) - node_list_cache_time > chfs_node_list_cache_timeout);
}

static ABT_mutex_memory rl_mutex_mem = ABT_MUTEX_INITIALIZER;
static ABT_cond_memory rl_cond_mem = ABT_COND_INITIALIZER;
static int rl_count = 0;

static void
update_node_list(void)
{
	node_list_t node_list;
	int i, ii, di;
	hg_return_t ret;

	if (chfs_node_list_cache_is_timeout()) {
		log_debug("chfs_ring_list_copy: node_list cache timeout");
		ring_list_copy(&node_list);
		di = random() % node_list.n;
		for (i = 0; i < node_list.n; ++i) {
			ii = (i + di) % node_list.n;
			if (node_list.s[ii].address == NULL)
				continue;
			ret = ring_list_rpc_node_list(node_list.s[ii].address);
			if (ret == HG_SUCCESS)
				break;
			log_notice("%s: %s", node_list.s[ii].address,
				HG_Error_to_string(ret));
		}
		if (i == node_list.n)
			log_fatal("chfs_ring_list_copy: no server");
		ring_list_copy_free(&node_list);
		node_list_cache_time = time(NULL);
	}
}

static void
chfs_ring_list_copy(node_list_t *node_list)
{
	ABT_mutex mutex = ABT_MUTEX_MEMORY_GET_HANDLE(&rl_mutex_mem);
	ABT_cond cond = ABT_COND_MEMORY_GET_HANDLE(&rl_cond_mem);

	ABT_mutex_lock(mutex);
	++rl_count;
	if (rl_count == 1) {
		ABT_mutex_unlock(mutex);
		update_node_list();
		ABT_mutex_lock(mutex);
		rl_count = 0;
		ABT_cond_broadcast(cond);
	} else
		ABT_cond_wait(cond, mutex);
	ABT_mutex_unlock(mutex);
	ring_list_copy(node_list);
}

static int
backend_readdir(const char *path, void *buf,
	int (*filler)(void *, const char *, const struct stat *, off_t))
{
	DIR *dp;
	struct dirent *dent;
	struct stat sb;

	dp = opendir(path);
	if (dp == NULL)
		return (-1);
	while ((dent = readdir(dp)) != NULL) {
		memset(&sb, 0, sizeof(sb));
		sb.st_ino = dent->d_ino;
		sb.st_mode = dent->d_type << 12;
		if (filler(buf, dent->d_name, &sb, 0))
			break;
	}
	closedir(dp);
	return (0);
}

static int
chfs_readdir_internal(const char *p, void *buf,
	int (*filler)(void *, const char *, const struct stat *, off_t))
{
	char *bp;
	node_list_t node_list;
	hg_return_t ret;
	int err, i, ii, di;

	if (p == NULL)
		return (-1);

	bp = path_backend(p);
	if (bp != NULL) {
		backend_readdir(bp, buf, filler);
		free(bp);
	}
	chfs_ring_list_copy(&node_list);
	di = random() % node_list.n;
	for (i = 0; i < node_list.n; ++i) {
		ii = (i + di) % node_list.n;
		if (node_list.s[ii].address == NULL)
			continue;
		ret = fs_rpc_readdir(node_list.s[ii].address, p, buf, filler,
			&err);
		if (ret != HG_SUCCESS || err != KV_SUCCESS)
			continue;
	}
	ring_list_copy_free(&node_list);
	log_info("chfs_readdir: path=%s", p);
	return (0);
}

int
chfs_readdir(const char *path, void *buf,
	int (*filler)(void *, const char *, const struct stat *, off_t))
{
	char *p = canonical_fullpath(path);
	int ret = chfs_readdir_internal(p, buf, filler);

	free(p);
	return (ret);
}

int
chfs_readdir_index(const char *path, int index, void *buf,
	int (*filler)(void *, const char *, const struct stat *, off_t))
{
	char *p = canonical_fullpath(path), *target;
	int err;

	if (p == NULL)
		return (-1);
	target = ring_list_lookup_index(index);
	if (target && filler)
		fs_rpc_readdir_replica(target, p, buf, filler, &err);
	free(target);
	log_info("chfs_readdir_index: path=%s index=%d", p, index);
	free(p);
	return (0);
}

struct linux_dirent64 {
	uint64_t	d_ino;		/* 64-bit inode number */
	int64_t		d_off;		/* Not an offset; see getdents() */
	unsigned short	d_reclen;	/* Size of this dirent */
	unsigned char	d_type;		/* File type */
	char		d_name[];	/* Filename (null-terminated) */
};

#define MIN_GETDENTS_SIZE	4096
#define DIRENT_ALIGN		(8 - 1)

static int
getdents_filler(void *buf, const char *name, const struct stat *st, off_t off)
{
	struct fd_table *tab = buf;
	struct linux_dirent64 *d;
	unsigned short reclen = offsetof(struct linux_dirent64, d_name);
	uint32_t ino;

	reclen = (reclen + strlen(name) + 2 + DIRENT_ALIGN) & ~DIRENT_ALIGN;
	if (tab->buf_size < tab->pos + reclen) {
		char *tmp;
		int bsize = 2 * tab->buf_size;

		if (bsize < MIN_GETDENTS_SIZE)
			bsize = MIN_GETDENTS_SIZE;
		tmp = realloc(tab->buf, sizeof(tab->buf[0]) * bsize);
		if (tmp == NULL)
			return (-1);
		tab->buf = tmp;
		tab->buf_size = bsize;
	}
	d = (struct linux_dirent64 *)&tab->buf[tab->pos];
	MurmurHash3_x86_32(name, strlen(name) + 1, 1234, &ino);
	d->d_ino = ino;
	d->d_off = 0;
	d->d_reclen = reclen;
	d->d_type = st->st_mode >> 12;
	strcpy(d->d_name, name);
	tab->pos += reclen;
	return (0);
}

int
chfs_linux_getdents64(int fd, char dirp[], size_t count)
{
	struct fd_table *tab = get_fd_table(fd);
	struct linux_dirent64 *d;
	int size = 0;
	static const char diag[] = "chfs_linux_getdents64";

	if (tab == NULL)
		return (-1);
	if (!S_ISDIR(tab->mode)) {
		errno = EBADF;
		return (-1);
	}
	ABT_mutex_lock(tab->mutex);
	if (tab->pos == 0) {
		chfs_readdir_internal(tab->path, tab, getdents_filler);
		tab->buf_size = tab->pos;
		tab->pos = 0;
	}
	if (tab->pos + count > tab->buf_size)
		count = tab->buf_size - tab->pos;
	while (size < count) {
		d = (struct linux_dirent64 *) (&tab->buf[tab->pos] + size);
		if (size + d->d_reclen > count)
			break;
		size += d->d_reclen;
	}
	if (size == 0 && count > 0) {
		/* result buffer is too small */
		ABT_mutex_unlock(tab->mutex);
		errno = EINVAL;
		return (-1);
	}
	memcpy(dirp, &tab->buf[tab->pos], size);
	tab->pos += size;
	ABT_mutex_unlock(tab->mutex);
	log_info("%s: fd=%d size=%d", diag, fd, size);
	return (size);
}

static int
chfs_unlink_chunk_all(char *p, int index)
{
	node_list_t nlist;
	hg_return_t ret;
	int i, ii, di, rv = 0, rv2;
	struct {
		fs_request_t r;
		hg_return_t e;
	} *req;
	static const char diag[] = "chfs_unlink_chunk_all";

	chfs_ring_list_copy(&nlist);
	if (nlist.n == 0) {
		log_notice("%s: no server", diag);
		goto list_free;
	}
	req = malloc(sizeof(*req) * nlist.n);
	if (req == NULL) {
		log_error("%s (malloc): no memory for %ld bytes", diag,
			sizeof(*req) * nlist.n);
		rv = 1;
		errno = ENOMEM;
		goto list_free;
	}
	di = random() % nlist.n;
	for (i = 0; i < nlist.n; ++i) {
		ii = (i + di) % nlist.n;
		if (nlist.s[ii].address == NULL)
			continue;
		req[i].e = fs_async_rpc_inode_unlink_chunk_all_request(
				nlist.s[ii].address, p, index, &req[i].r);
		if (req[i].e != HG_SUCCESS)
			log_notice("%s (request): %s at %s: %s", diag, p,
				nlist.s[ii].address,
				HG_Error_to_string(req[i].e));
	}
	for (i = 0; i < nlist.n; ++i) {
		ii = (i + di) % nlist.n;
		if (nlist.s[ii].address == NULL || req[i].e != HG_SUCCESS)
			continue;
		ret = fs_async_rpc_inode_unlink_chunk_all_wait(&rv2, &req[i].r);
		if (ret == HG_SUCCESS) {
			if (rv == 0)
				rv = rv2;
		} else
			log_notice("%s (wait): %s: %s", diag, p,
				HG_Error_to_string(ret));
	}
	free(req);
list_free:
	ring_list_copy_free(&nlist);
	return (rv);
}

void
chfs_sync()
{
	node_list_t nlist;
	hg_return_t ret;
	int i, ii, di;
	struct {
		fs_request_t r;
		hg_return_t e;
	} *req;
	static const char diag[] = "chfs_sync";

	chfs_ring_list_copy(&nlist);
	if (nlist.n == 0) {
		log_notice("%s: no server", diag);
		goto ring_list_free;
	}
	req = malloc(sizeof(*req) * nlist.n);
	if (req == NULL) {
		log_error("%s (malloc): no memory for %ld bytes", diag,
			sizeof(*req) * nlist.n);
		goto ring_list_free;
	}
	di = random() % nlist.n;
	for (i = 0; i < nlist.n; ++i) {
		ii = (i + di) % nlist.n;
		if (nlist.s[ii].address == NULL)
			continue;
		req[i].e = fs_async_rpc_inode_sync_request(nlist.s[ii].address,
			&req[i].r);
		if (req[i].e != HG_SUCCESS)
			log_notice("%s (sync_request): %s, %s", diag,
				nlist.s[ii].address,
				HG_Error_to_string(req[i].e));
	}
	for (i = 0; i < nlist.n; ++i) {
		ii = (i + di) % nlist.n;
		if (nlist.s[ii].address == NULL || req[i].e != HG_SUCCESS)
			continue;
		ret = fs_async_rpc_inode_sync_wait(&req[i].r);
		if (ret != HG_SUCCESS)
			log_notice("%s (sync_wait): %s, %s", diag,
				nlist.s[ii].address, HG_Error_to_string(ret));
	}
	free(req);
ring_list_free:
	ring_list_copy_free(&nlist);
	log_info("%s", diag);
}

static int stagein_bufsize = 1024 * 1024;

void
chfs_set_stagein_buf_size(int buf_size)
{
	log_info("chfs_set_stagein_buf_size: %d", buf_size);
	stagein_bufsize = buf_size;
}

static int
stagein_reg(const char *path, mode_t mode)
{
	int s, d, r, rr, st = -1, save_errno;
	char *buf;
	static const char diag[] = "chfs_stagein";

	buf = malloc(stagein_bufsize);
	if (buf == NULL) {
		log_error("%s: no memory (%d bytes)", diag, stagein_bufsize);
		errno = ENOMEM;
		return (-1);
	}
	if ((s = open(path, O_RDONLY)) == -1)
		goto free_buf;

	d = chfs_create(path, O_WRONLY | CHFS_O_CACHE, mode);
	if (d < 0)
		goto close_s;

	r = read(s, buf, stagein_bufsize);
	while (r > 0) {
		rr = chfs_write(d, buf, r);
		if (rr < 0 || r != rr)
			break;
		r = read(s, buf, stagein_bufsize);
	}
	if (r == 0)
		st = 0;

	/* write-back errors of the buffered data are reported at close */
	save_errno = errno;
	if (chfs_close(d) && st == 0)
		st = -1;
	else
		errno = save_errno;
close_s:
	close(s);
free_buf:
	free(buf);

	return (st);
}

int
chfs_stagein(const char *path)
{
	char sym_buf[PATH_MAX];
	struct stat sb;
	int st = -1;

	if (path == NULL)
		return (-1);

	if (lstat(path, &sb) == -1)
		return (-1);
	if (S_ISREG(sb.st_mode))
		st = stagein_reg(path, sb.st_mode);
	else if (S_ISDIR(sb.st_mode)) {
		st = chfs_mkdir(path, sb.st_mode | 0700 | CHFS_O_CACHE);
		if (st == -1 && errno == EEXIST)
			st = 0;
	} else if (S_ISLNK(sb.st_mode)) {
		st = readlink(path, sym_buf, sizeof sym_buf);
		if (st > 0) {
			sym_buf[st] = '\0';
			st = chfs_symlink(sym_buf, path);
		}
	} else
		errno = ENOTSUP;

	log_info("chfs_stagein: path=%s", path);
	return (st);
}
