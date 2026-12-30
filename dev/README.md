# Docker containers for developers

## Prerequisite

- install `docker compose` ([Ubuntu](https://docs.docker.com/engine/install/ubuntu/) | [CentOS](https://docs.docker.com/engine/install/centos/)) and `make`.

- to allow docker compose to run with user privileges, add $USER to the docker group by `sudo usermod -aG docker $USER`

## How to use

- build image

      $ make build

  This creates a docker image to build CHFS.  For details, see Dockerfile.

- execute containers

      $ make up

  This executes four containers using the docker image.  You can login to all containers by ssh.  For details, see docker-compose.yml.

- login to a container

      $ make

- install CHFS, MPI and IOR (in a container)

      c1$ sh install.sh

- execute a test script (in a container)

      c1$ sh test.sh

  It accesses CHFS by chfuse.  `sh test.sh 2` accesses it by CHFS-zpoline with the backend directory /.

  This also executes test-auto-sm.sh, which tests shared memory within a node (chfsd -a).  When kernel.yama.ptrace_scope is not 0, it executes chfsd with the CAP_SYS_PTRACE capability and CHFS_RDMA_THRESH=0, and the transfer of large inline replies is not tested.  To test it, set ptrace_scope to 0 on the host, which is the WSL distribution when using Docker on WSL2.

      $ sudo sysctl kernel.yama.ptrace_scope=0

- execute a test with AddressSanitizer (in a container)

      c1$ SANITIZE=address sh install-chfs.sh
      c1$ sh test-asan.sh

  This builds CHFS with AddressSanitizer in ~/chfs/build-address and installs it in ~/local.  test-asan.sh fails when AddressSanitizer reports an error including a memory leak, which is stored in log/asan.  Leaks in libraries such as libfuse3 are suppressed by lsan.supp.  MPI, IOR and zpoline are not tested.  To install CHFS without AddressSanitizer again, execute `sh install-chfs.sh`.

- explore CHFS (in a container)

      c1$ eval $(chfsctl -h hosts -m /tmp/a -b $PWD/backend -L log start)
      c1$ chlist

- execute IOR (in a container)

      c1$ mpirun -hostfile hosts -x PATH -x CHFS_SERVER -x CHFS_BACKEND_PATH -x CHFS_SUBDIR_PATH ior -a CHFS --chfs.chunk_size=1048576 -o /tmp/a/testfile

- stop CHFS (in a container)

      c1$ chfsctl -h hosts -m /tmp/a stop

- shutdown containers (in a host)

      $ make down

- shutdown containers and remove volumes (in a host)

      $ make down-volume

  This removes the volume for `~/local`.  Next time, install everything again by `sh install.sh`.

- shutdown containers and remove volumes and the docker image (in a host)

      $ make clean

  Next time, start from `make build`.
