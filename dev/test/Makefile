# SANFLAGS, e.g. -fsanitize=address, is for a sanitizer
CFLAGS=$(shell pkg-config --cflags chfs) $(SANFLAGS)
LIBS=$(shell pkg-config --libs chfs) $(SANFLAGS)

all: test flush_error flush_race truncate_backend

test: test.c
	cc -O -Wall test.c -o test $(CFLAGS) $(LIBS)

flush_error: flush_error.c
	cc -O -Wall flush_error.c -o flush_error $(CFLAGS) $(LIBS)

flush_race: flush_race.c
	cc -O -Wall -pthread -I../../lib flush_race.c -o flush_race $(CFLAGS) $(LIBS)

truncate_backend: truncate_backend.c
	cc -O -Wall truncate_backend.c -o truncate_backend $(CFLAGS) $(LIBS)

clean:;
	rm -f test flush_error flush_race truncate_backend
