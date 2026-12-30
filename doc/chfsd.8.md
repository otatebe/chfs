% chfsd(8) CHFS
%
% December 18, 2020

# NAME
chfsd - CHFS server

# SYNOPSIS
**chfsd** [_options_] [_server_]

# DESCRIPTION
**chfsd** is a file server for CHFS parallel consistent hashing file system.  When _server_ is specified, it joins the server pool.  The server address is written to a server info file specified by the -S option.

# OPTIONS
-c db_dir
: specifies a database directory or a DAX device.  If the directory does not exist, it will be created.

-d
: enables debug mode.  In the debug mode, the server is executed in the foreground.

-f
: executes in the foreground.

-s db_size
: specifies a database size in bytes.  A suffix of KiB, MiB, GiB, TiB (powers of 1024), or KB, MB, GB, TB (powers of 1000) can be used, like 100GiB.  K, M, G and T are the same as KiB, MiB, GiB and TiB.  When using the pmemkv and fsdax, it is the size of the pool including metadata.  Default is 1 GiB.  With the -b option, the limit of the data is 70% of the pool except 32 MiB, so the pool should be sufficiently larger than 32 MiB.  Otherwise, it is the limit of the data in db_dir, not including metadata.  Default is 0, which means no limit.  While the data exceeds the limit, a write waits until the data is written to the backend directory, and the data is removed from db_dir.  Data read from the backend directory is not cached when it exceeds the limit.  A write of a file that does not correspond to the backend directory, or without the -b option, fails by ENOSPC.  When a write to the backend directory fails, for example by no space or quota, the write also fails, and the data stays in db_dir and is retried.  The data may exceed the limit temporarily by concurrent writes.  At start, all files in db_dir are looked up to count the data.  When chfsd is executed without the -b option after data is removed from db_dir, reading the data fails by EIO.

-p protocol
: specifies a protocol like sm, sockets, tcp, and verbs.  Default is tcp.

-a
: uses shared memory for communication within a node in addition to the protocol specified by the -p option (Mercury auto_sm).  Clients detect it from the server address and use it automatically.  The server and clients on the same node need to be executed by the same user, and cross-memory attach needs to be permitted for both of them, for example, by setting kernel.yama.ptrace_scope to 0.  Otherwise, transfers larger than several KiB within a node fail.  With chfsctl, specify it by -O -a.

-h host
: specify hostname, IP address or interface name and the port number.  Before the port number, ':' is required.

-b backend_dir
: specify a backend directory to flush.

-B subdir
: specify a subdir that is considered to be a root directory in CHFS for the backend directory.  This option is effective with -b option.

-F num_flush_threads
: specify the number of flush threads.  Default is 1.  0 means no flush.  This option is effective with -b option.  A failed flush is retried after 1 second, and the interval is doubled up to 60 seconds.  It is tried once more at stop, and is left dirty if it fails.  Dirty data left in db_dir by the previous execution is flushed at start, when db_dir is not cleaned.  When chfsd does not use pmemkv, directories and symbolic links in db_dir that are not in the backend directory are also created at start.

-U flush_interval
: specify the flush interval in seconds.  If it is negative, dirty files are flushed immediately.  If it is zero or larger, dirty files are flushed after the interval from the last I/O activity.  Default is 1.  This option is effective with -b option.

-l log_file
: specifies a log file.

-P pid_file
: specifies a pid file.

-n vname
: specifies a vname which is used to construct a virtual name such as server_address:vname.

-N virtual_name
: specifies a virtual name.

-S server_info_file
: specifies a server info file where the server address will be written.

-t RPC_timeout_msec
: specifies a timeout for RPC in milliseconds.  Zero means no timeout.  Default is 30000 milliseconds (30 seconds).

-T nthreads
: specifies the number of threads of the chfsd.  Default is 4.

-I niothreads
: specifies the number of I/O threads of the chfsd.  This option is effective with ABT-IO.  Default is 2.

-H heartbeat_interval
: specifies the interval of heartbeat in second.  Default is 60 seconds.

-L log_priority
: specifies the maximum log priority to report.  Default is notice.

-Z
: enables profiling
