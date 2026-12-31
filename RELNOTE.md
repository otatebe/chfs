# Release note for CHFS/Cache 3.3.0 (2026/12/31)

This release fixes several problems that lose or break data.  Updating is recommended.

## Notes on updating
- update libchfs and chfsd together
- clean the scratch directory when updating chfsd without pmemkv if it has files with ':' in the name.  Otherwise, those files are not found.  Flush the data to the backend directory before cleaning
- the -s option was ignored without pmemkv.  If it is already specified, it is now the limit of the data in the scratch directory

## New features
- chfsd, chfsctl - -s option limits the data in the scratch directory without pmemkv.  With the backend directory, chunks over the limit are written to the backend directory, and only their metadata is kept in the scratch directory.  Default is no limit
- chfsd - with pmemkv and the backend directory, chunks are evicted in the same way when the data exceeds 70% of the pool except 32 MiB
- chfsd, chfsctl - a size of the -s option can have a suffix, like 100GiB
- chfsd - when the scratch directory is full, files are created and written in the backend directory
- chfsd - a failed flush is retried, and dirty data left by the previous execution is flushed at start
- O_APPEND is supported.  The file position is set to the end of the file only at open.  See README.md for the limitations
- O_EXCL is supported

## Updated features
- (libchfs) chfs_create() with O_CREAT and without O_TRUNC does not truncate an existing file
- (libchfs) an existing file without the write permission of the owner cannot be opened to write or truncated.  It fails by EACCES
- (libchfs) no space is reported by ENOSPC instead of EPERM and EIO
- (libchfs) asynchronous reads report errors of the server
- (chfuse) symbolic links are resolved by the kernel.  An absolute target refers to the path of the host, not to the path in CHFS

## Bug fixes
- (libchfs) old data remains after a file is opened by O_TRUNC and shorter data is written
- (libchfs) an asynchronous write without space returns success, or does not write a part of the data to the backend directory
- (libchfs) cp of a file fails with CHFS-zpoline since st_dev is not set
- (chfsd) a partial write at the start of a chunk only in the backend directory hides the rest of the chunk
- (chfsd) data in the backend directory is broken or hidden when the scratch directory is full
- (chfsd) a partial write of a file without the read permission overwrites the data in the backend directory with zero
- (chfsd) a file created with a read-only mode is empty, or only its first chunk is flushed with pmemkv
- (chfsd) metadata is lost when the pool of pmemkv is full
- (chfsd) a file such as log:1 and a chunk of log are the same file in the scratch directory without pmemkv
- (chfsd) chfs_sync() may return before the data is flushed
- (chfsd) crash when an RPC is received before the initialization finishes
- (chfsd) readlink of a symbolic link only in the backend directory returns the data of the file that it refers to
- (chfuse) symbolic links do not work

## Known problems
- a client may rarely crash in margo_iforward_timed() by a bug of Mochi-margo up to 0.24.5.  It is already fixed in the main branch of Mochi-margo, and is expected in the next release (https://github.com/otatebe/chfs/issues/62)
- data cached first is not replaced after the limit is reached.  New data is read from and written to the backend directory (https://github.com/otatebe/chfs/issues/69)
- truncate(2) and ftruncate(2) do not truncate the file in the backend directory.  Only O_TRUNC does

# Release note for CHFS/Cache 3.2.0 (2026/12/25)

## New API
- chfs_fork_prepare(), chfs_fork_parent(), chfs_fork_child() and chfs_fork_cancel() - support fork
- chfs_exec_prepare() and chfs_exec_cancel() - support exec
- chfs_exec_shared_fd(), chfs_exec_set_shared_fd(), chfs_fd_export() and chfs_fd_import() - inherit file descriptors of CHFS by exec

## Updated features
- the file position of a regular file is shared by the parent and the child after fork
- the child of fork by a thread other than the one that called chfs_init() can call exec.  Its access to CHFS fails, e.g., chfs_write() fails by EIO
- write-back errors of the buffered data are reported by EIO at chfs_fsync(), chfs_close() and chfs_write().  chfuse and chstagein also report them
- chfsd - -a option to use shared memory within a node (Mercury auto_sm)
- chfsd, chfsctl - the default protocol is tcp instead of sockets
- local errors are not reported as ENOTCONN.  A memory registration failure is reported as EIO, and no memory as ENOMEM
- the standard input, output and error closed at chfs_init() are opened to /dev/null so that they are not reused by Mercury
- install-chfs.sh shows the configuration of CHFS

## Bug fixes
- (chfsd) data written during the flush may not be flushed to the backend
- (chfsd) double free of the margo instance at shutdown
- (chfsd) a CPU core is consumed while waiting for the heartbeat
- (libchfs) use-after-free when the file descriptor table is expanded
- (libchfs) chfs_linux_getdents64() returns wrong entries
- (libchfs) chfs_close() and chfs_fsync() crash with an invalid file descriptor
- (libchfs) buffered data is not visible to large reads, chfs_fstat(), chfs_seek() with SEEK_END and chfs_ftruncate()
- (libchfs) chfs_seek() with SEEK_END is wrong when the file position is beyond the end of the file
- (libchfs) all servers are removed one by one when a bulk handle cannot be created
- (libchfs) crash when kv_byte_t cannot be allocated in decoding, and in chfs_sync() when there is no server
- (libchfs) the RPC handle leaks when margo_iforward() fails

# Release note for CHFS/Cache 3.1.2 (2026/10/23)

## Updated features
- chfuse - migrate to FUSE 3.  libfuse3-dev and fuse3 are required instead of libfuse-dev and fuse
- chfsctl - -o option to specify mount options for chfuse
- ROMIO ADIO for CHFS - support Open MPI 5.0.x (ad_chfs-5.0.patch).  ad_chfs.patch is renamed to ad_chfs-4.1.patch for Open MPI 4.1.x
- ROMIO ADIO for CHFS (Open MPI 5.0.x) - shared file pointer operations return MPI_ERR_UNSUPPORTED_OPERATION, and MPI_File_set_atomicity() returns MPI_ERR_ARG, since CHFS does not support file locking

# Release note for CHFS/Cache 3.1.1 (2026/9/9)

## Updated features
- chfsctl - -wrapper option to specify an execution wrapper of chfsd.  chfsd-sirius is an example for the SIRIUS (PACS12.0) Supercomputer at University of Tsukuba
- change the default value of CHFS_BUF_SIZE to the file's chunk size to improve performance
- keep mtime of cached data
- support writing unaligned data without reading it first

# Release note for CHFS/Cache 3.1.0 (2025/7/14)

## New API
- chfs_lstat()
- chfs_chdir()
- chfs_fchdir()
- chfs_path_at()
- chfs_linux_getdents64()

## Updated features
- relative path support.  When CHFS_SUBDIR_PATH is specified, current working directory in CHFS is changed to $CHFS_SUBDIR_PATH.
- chfsctl - execute chfsd in parallel
- chfsctl - -ssh option to specify a remote shell
- chfsctl - -D option deprecated
- chfsctl - -P option to enable profiling for pmemkv backend
- chfs_open() - support O_DIRECTORY and O_PATH flags
- chfs_stat() - fake ino
- chfs_readlink() - check file type
- readonly files can be cached

# Release note for CHFS/Cache 3.0.3 (2024/10/16)

## New API
- chfs_access()
- chfs_fstat()
- chfs_ftruncate()

## Updated features
- Server-initiated caching
- Default is number-aware hashing, a.k.a. Koyama hashing.
- chfs_unlink() - wait for removing all chunks
- Log open, close, read and write in info level

## Bug fixes
- (chfsd) fix incorrect KV_ERR_NO_BACKEND_PATH error
- (chfsd) plug memory leak when flushing

# Release note for CHFS/Cache 3.0.2 (2024/3/2)

## New documents
- chfind

## New environment variables
- CHFS_LOOKUP_RELAY_GROUP - specify the number of groups for relayed connections to chfsd
- CHFS_LOOKUP_RELAY_GROUP_AUTO - use relayed connections to chfsd.  The number of groups is automatically specified.

## Updated features
- chfind - MPI size check
- chstagein - build without mpi if mpi is not found

## Bug fixes
- chfind - size should be rounding up
- chstagein - fix -b and -c options

# Release note for CHFS/Cache 3.0.1 (2023/12/13)

## Updated features
- configure - --with-fuse option to specify the prefix

# Release note for CHFS/Cache 3.0.0 (2023/9/11)

CHFS/Cache is a parallel caching file system for node-local storage based on CHFS ad hoc parallel file system.  It provides a caching mechanism against a backend parallel file system.  Files in the backend parallel file system are automatically cached.  Output files are automatically flushed.

## How to create file system

    % eval `chfsctl [-h hostfile] [-p verbs] [-D] [-c /dev/dax0.0] [-b /back/end/path] [-m /mount/point] start`

The backend directory typically in a parallel file system can be specified by the -b option.  Files in the backend directory can be transparently accessed by CHFS.  For efficient access, files can be staged-in by `chstagein` command beforehand.  The output files will be flushed automatically to the backend directory.  It is possible to ensure flushing all dirty files by `chfs_sync()` or `chfsctl stop`.

## Technical details

Osamu Tatebe, Hiroki Ohtsuji, "[Caching Support for CHFS Node-local Persistent Memory File System](https://ieeexplore.ieee.org/document/9835238)", Proceedings of 3rd Workshop on Extreme-Scale Storage and Analysis (ESSA 2022), pp.1103-1110, 2022

# Release note for CHFS 2.1.2 (2023/9/11)

## New API
- chfs_initialized() - check whether chfs_init() is called or not

## Updated features
- chfs_init() - display parameters in info level

## Bug fixes
- chfs_open() - return EISDIR when opening a directory

# Release note for CHFS 2.1.1 (2023/7/6)

## Updated features
- chfsctl - -NUMACTL option to specify options for numactl

## Bug fixes
- fix chfs_pread may return no such file or directory

# Release note for CHFS 2.1.0 (2023/5/11)

## New environment variables
- CHFS_LOOKUP_LOCAL - connect to a local chfsd only

## New features
- chfsctl - -x option to export environment variable
- chfsctl - -i option to specify an interval in seconds to execute chfsd

## Updated features
- libchfs - randomize order for RPCs for all servers
- chfsctl - warn if less number of servers running

## Bug fixes
- fix compilation error in gcc 9.4.0
- chfsd - chfsd does not terminate
- chfsd - chfs_symlink may fail

# Release note for CHFS 2.0.0 (2022/10/21)

## New commands
- chfind - parallel find

## New environment variables
- CHFS_ASYNC_ACCESS - enable asynchronous read and write
- CHFS_BUF_SIZE - specify client buffer size.  Default is zero.

## New APIs
- chfs_seek - reposition read/write file offset
- chfs_readdir_index - read a directory in a specified server

## New features
- support pkgconfig
- support rpath
- Docker containers for developers

## Updated features
- chfs_unlink - improve performance
- change defaults.  Default chunk size is 64 KiB.

## Bug fixes
- libchfs - chfs_init returns no server when it is called more than the number of servers
- chfsd - fix memory leak when margo_get_input fails
- chfsd - fix election sometimes failing
- chfsd - introduce lock in KV backend
- chfsd - fix segfaults when shutting down

# Release note for CHFS 1.0.0 (2022/3/29)

CHFS is a parallel consistent hashing file system created instantly using node-local storage such as persistent memory and NVMe SSD.  It exploits the performance of persistent memory using persistent in-memory key-value store pmemkv.  For NVMe SSD, it uses the POSIX backend.  It supports InfiniBand verbs for high performance data access.

## How to create file system

    % eval `chfsctl [-h hostfile] [-p verbs] [-D] [-c /dev/dax0.0] [-m /mount/point] start`

This executes chfsd servers and mounts the CHFS at /mount/point on hosts specified by the hostfile.  The -p option specifies a communication protocol.  The -c option specifies a devdax device or a scratch directory on each host.

For the devdax device, -D option is required.  A pmem obj pool should be created with the layout pmemkv by `pmempool create -l pmemkv obj /dev/dax0.0`.  For user-level access, the permission of the device is modified; bad block check is disabled by `pmempool feature --disable CHECK_BAD_BLOCKS /dev/dax0.0`.

chfsctl outputs the setting of CHFS_SERVER environment variable, which is used to execute chfuse and CHFS commands.

For details, see [manual page of chfsctl](doc/chfsctl.1.md).

## Technical details

Osamu Tatebe, Kazuki Obata, Kohei Hiraga, Hiroki Ohtsuji, "[CHFS: Parallel Consistent Hashing File System for Node-local Persistent Memory](https://dl.acm.org/doi/fullHtml/10.1145/3492805.3492807)", Proceedings of the ACM International Conference on High Performance Computing in Asia-Pacific Region (HPC Asia 2022), pp.115-124, 2022
