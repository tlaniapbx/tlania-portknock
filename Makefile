# Packaging passes the distribution flags on the command line, e.g.
#   make CFLAGS="%{optflags}" LDFLAGS="%{build_ldflags}" LDLIBS=-lpcap
CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra
LDLIBS ?= -lpcap

all: udp-portknock

udp-portknock: udp-portknock.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

check: test
test:
	tests/run-tests.sh

clean:
	rm -f udp-portknock

.PHONY: all check test clean
