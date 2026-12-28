% chfsctl(1) CHFS
%
% December 21, 2020

# NAME
chfsctl - manage CHFS servers

# SYNOPSIS
**chfsctl** [_options_] _mode_

# DESCRIPTION
**chfsctl** manages CHFS file servers for CHFS parallel consistent hashing file system.  The _mode_ should be start, stop, status, kill or clean.  When the _mode_ is start, it executes CHFS servers and displays an environment variable to access the CHFS.  When the _mode_ is clean, it removes all files and directories in *scratch_dir* specified by the -c option.

# OPTIONS
-A
: adds chfsd servers to an existing server pool.  CHFS_SERVER should be defined.

-c scratch_dir
: specifies a scratch directory or a devdax device.  If the directory does not exist, it will be created.  When a devdax device is specified, the pmem obj pool should be created with the layout pmemkv in advance.  Default is /tmp/$USER.

-h hostfile
: specifies a hostfile.

-m mount_directory
: specifies a mount directory.  When chfsctl start is executed multiple times with -A option, -m and -M options should be specified at every execution except the last execution of chfsctl start.  For the last execution, only -m option is specified without -M option.

-M
: do not mount

-b backend_directory
: specifies a backend directory to cache.

-f num_flush_threads
: specifies the number of flush threads.  Default is 1.

-p protocol
: specifies a protocol like sm, sockets, tcp, and verbs.  Default is tcp.

-s db_size
: specifies a database size in bytes for each server.  A suffix of KiB, MiB, GiB, TiB (powers of 1024), or KB, MB, GB, TB (powers of 1000) can be used, like 100GiB.  K, M, G and T are the same as KiB, MiB, GiB and TiB.  When using the pmemkv and fsdax, it is the size of the pool.  Default is 1 GiB.  Otherwise, it is the limit of the data in the scratch directory.  Default is no limit.  See chfsd(8) for details.

-C
: specifies CPU socket number to execute.

-N virtual_name
: specifies a virtual name of servers.  Each server name consists of server address and virtual name.  Virtual name is useful to balance the load among servers when using consistent hashing.

-i interval
: specifies an interval to execute chfsd in seconds.  Default is 0.

-I interface
: specifies an interface to execute chfsd when there are multiple interfaces such as mlx5_0 and mlx5_1.

-L log_dir
: specifies a log directory.  If the directory does not exist, it will be created.  If not specified, log messages are sent to the system logger.

-n num_servers
: specifies the maximum number of first contact servers.  Default is 32.

-P
: enables profiling

-x environment_variable[=value]
: exports the specified environment variable.  This option can be specified multiple times.

-O chfsd_options
: specifies options for chfsd.  Multiple options should be specified in a single argument such as -O "-L debug -T 8".  When this option is specified multiple times, only the last one is effective.  The following chfsd options are not specified by chfsctl and are often used.  See chfsd(8) for details.

        -a                    uses shared memory within a node (Mercury auto_sm)
        -L log_priority       maximum log priority to report.  Default is notice.
        -H heartbeat_interval interval of heartbeat in seconds.  Default is 60.
        -T nthreads           number of threads.  Default is 4.
        -t RPC_timeout_msec   timeout for RPC in milliseconds.  Default is 30000.
        -U flush_interval     flush interval in seconds.  Default is 1.
        -I niothreads         number of I/O threads for ABT-IO.  Default is 2.

-o fuse_options
: specifies comma-separated mount options for chfuse such as allow_root and allow_other.  This option can be specified multiple times.

-ssh ssh_cmd
: specifies a remote shell command.  Default is ssh.

-NUMACTL options
: specifies options for numactl.

-wrapper chfsd_wrapper
: executes chfsd_wrapper in the directory of chfsd instead of chfsd.  It is a script that executes chfsd with the arguments given by chfsctl, e.g., chfsd-sirius for the SIRIUS (PACS12.0) Supercomputer at University of Tsukuba.

# EXAMPLES
Here is an example to execute chfsd on host listed in hostfile, which utilizes the devdax device /dev/dax0.0.  /back/end/dir is a target directory to be cached from and flushed to automatically on the backend file system.  It is mounted at /tmp/chfs on every node.

    % eval `chfsctl -h hostfile -p verbs -c /dev/dax0.0 -b /back/end/dir -m /tmp/chfs start`

The following example shows how to execute two chfsds on the hosts listed in the hostfile.  One is executed on CPU 0 and utilizes the devdax device /dev/dax0.0 and InfiniBand interface mlx5_0, the other is executed on CPU 1 and utilizes /dev/dax0.1 and mlx5_1.  The -M option is required for all executions except the final one.  Second or subsequent executions of chfsctl require the -A option.

    % eval `chfsctl -h hostfile -p verbs -c /dev/dax0.0 -C 0 -I mlx5_0 -b /back/end/dir -m /tmp/chfs -M start`
    % eval `chfsctl -h hostfile -p verbs -c /dev/dax1.0 -C 1 -I mlx5_1 -b /back/end/dir -m /tmp/chfs -A start`
