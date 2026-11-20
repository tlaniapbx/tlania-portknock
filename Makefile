# El empaquetado pasa las banderas de la distribución en la línea de comandos, p. ej.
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
