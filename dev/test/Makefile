# SANFLAGS, e.g. -fsanitize=address, is for a sanitizer
CFLAGS=$(shell pkg-config --cflags chfs) $(SANFLAGS)
LIBS=$(shell pkg-config --libs chfs) $(SANFLAGS)

all: test flush_error flush_race no_space_nobackend create_race trunc trunc_parallel trunc_restart cache_limit read_only no_space no_inode no_space_both

test: test.c
	cc -O -Wall test.c -o test $(CFLAGS) $(LIBS)

flush_error: flush_error.c
	cc -O -Wall flush_error.c -o flush_error $(CFLAGS) $(LIBS)

flush_race: flush_race.c
	cc -O -Wall -pthread -I../../lib flush_race.c -o flush_race $(CFLAGS) $(LIBS)

no_space_nobackend: no_space_nobackend.c
	cc -O -Wall no_space_nobackend.c -o no_space_nobackend $(CFLAGS) $(LIBS)

create_race: create_race.c
	cc -O -Wall create_race.c -o create_race $(CFLAGS) $(LIBS)

trunc: trunc.c
	cc -O -Wall trunc.c -o trunc $(CFLAGS) $(LIBS)

trunc_parallel: trunc_parallel.c
	cc -O -Wall -pthread trunc_parallel.c -o trunc_parallel $(CFLAGS) $(LIBS)

trunc_restart: trunc_restart.c
	cc -O -Wall trunc_restart.c -o trunc_restart $(CFLAGS) $(LIBS)

cache_limit: cache_limit.c
	cc -O -Wall cache_limit.c -o cache_limit $(CFLAGS) $(LIBS)

no_space: no_space.c
	cc -O -Wall no_space.c -o no_space $(CFLAGS) $(LIBS)

no_inode: no_inode.c
	cc -O -Wall no_inode.c -o no_inode $(CFLAGS) $(LIBS)

no_space_both: no_space_both.c
	cc -O -Wall no_space_both.c -o no_space_both $(CFLAGS) $(LIBS)

read_only: read_only.c
	cc -O -Wall read_only.c -o read_only $(CFLAGS) $(LIBS)

clean:;
	rm -f test flush_error flush_race no_space_nobackend create_race trunc trunc_parallel trunc_restart cache_limit read_only no_space no_inode no_space_both
