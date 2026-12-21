if USE_PMEMKV
bin_PROGRAMS = chkvdump
endif
sbin_PROGRAMS = chfsd
sbin_SCRIPTS = chfsd-sirius
noinst_HEADERS = ring.h ring_rpc.h fs.h kv.h host.h fs_kv.h fs_hook.h \
		backend_local.h flush.h lock.h profile.h

chfsd_SOURCES = chfsd.c ring.c ring_rpc.c fs_server.c host.c fs_hook.c \
		backend_local.c flush.c
if USE_PMEMKV
chfsd_SOURCES += fs_server_kv.c lock.c fs_kv.c pmemkv.c profile.c
chkvdump_SOURCES = chkvdump.c lock.c fs_kv.c fs_hook.c flush.c pmemkv.c \
		profile.c backend_local.c
else
chfsd_SOURCES += fs_server_posix.c lock.c fs_posix.c profile.c
endif

AM_CPPFLAGS = -Wall -pthread -I$(top_srcdir)/lib @MARGO_CFLAGS@
AM_LDFLAGS = -pthread @MARGO_RPATH@
LDADD = $(top_builddir)/lib/libchfs.la @MARGO_LIBS@
if USE_PMEMKV
AM_CPPFLAGS += @LIBPMEM_CFLAGS@ @LIBPMEMKV_CFLAGS@
LDADD += @LIBPMEM_LIBS@ @LIBPMEMKV_LIBS@
endif
if USE_ABT_IO
AM_CPPFLAGS += @ABT_IO_CFLAGS@
AM_LDFLAGS += @ABT_IO_RPATH@
LDADD += @ABT_IO_LIBS@
endif
