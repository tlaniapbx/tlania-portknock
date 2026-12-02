#!/bin/bash
# Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
#
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-3.0-or-later
# shellcheck disable=SC2016,SC2034  # check() evalúa el texto de su condición más tarde, con eval (ahí se leen las variables)
# .deb construido de tlania-portknock: campos de control, contenido y el
# endurecimiento de udp-portknock, leídos con dpkg-deb desde el propio paquete (sin analizar el spec),
# además del contrato del Makefile del que depende dh_auto_build (banderas tomadas del entorno).
# Paquetes: $TLANIA_DEB_DIR (exportado por .github/ci/deb13.sh). Falla, nunca omite, cuando no está definido.
# Requiere: dpkg-dev, binutils (readelf/nm), make.
set -u
top=$(cd "$(dirname "$0")/.." && pwd)
pass=0; fail=0
ok()  { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
finish() { echo "tests: pass=$pass fail=$fail"; [ "$fail" -eq 0 ]; exit $?; }

# --- Makefile: las banderas que entrega dh_auto_build llegan al compilador ---
out=$(make -s -n -C "$top" -B udp-portknock CC=cc CPPFLAGS=-DCHECK_CPPFLAGS CFLAGS=-DCHECK_CFLAGS LDFLAGS=-DCHECK_LDFLAGS LDLIBS=-lcheck_ldlibs)
check "Makefile passes CPPFLAGS" 'grep -q -- -DCHECK_CPPFLAGS <<<"$out"'
check "Makefile passes CFLAGS" 'grep -q -- -DCHECK_CFLAGS <<<"$out"'
check "Makefile passes LDFLAGS" 'grep -q -- -DCHECK_LDFLAGS <<<"$out"'
check "Makefile passes LDLIBS after the source" 'grep -q -- "udp-portknock.c -lcheck_ldlibs" <<<"$out"'
check "Makefile links libpcap by default" 'grep -qx "LDLIBS ?= -lpcap" "$top/Makefile"'
check "no mcrypt sample client" '! grep -rqs mcrypt_ "$top/client"'
check "LICENSE is the GPLv3 text" 'sed -n 2p "$top/LICENSE" | grep -q "Version 3, 29 June 2007"'
check "debian/rules runs tests/run-tests.sh in dh_auto_test (old %check)" \
    'sed -n "/^override_dh_auto_test:/,/^endif/p" "$top/debian/rules" | grep -q "tests/run-tests.sh"'

# --- el paquete construido ---
P=tlania-portknock
[ -n "${TLANIA_DEB_DIR:-}" ] || { bad "TLANIA_DEB_DIR names the directory of the built packages"; finish; }
ver=$(dpkg-parsechangelog -l "$top/debian/changelog" -S Version 2>/dev/null)
deb=$TLANIA_DEB_DIR/${P}_${ver}_amd64.deb
[ -n "$ver" ] && [ -f "$deb" ] || { bad "built package ${P}_${ver}_amd64.deb in $TLANIA_DEB_DIR"; finish; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
dpkg-deb -c "$deb" | awk '{ print $1, $2, $6 }' | sed 's| \./| /|; s|/$||' > "$T/list"
dpkg-deb -e "$deb" "$T/ctl"
dpkg-deb -x "$deb" "$T/root"
has()   { awk '{ print $3 }' "$T/list" | grep -qx "$1"; }
mode()  { awk -v p="$1" '$3 == p { print $1 }' "$T/list"; }
field() { dpkg-deb -f "$deb" "$1"; }
bin=/usr/sbin/udp-portknock

# campos de control
check "version continues the RPM line (5.0.0-5 -> 5.0.0.6 or later)" 'dpkg --compare-versions "$ver" ge 5.0.0.6'
check "changelog distribution trixie" '[ "$(dpkg-parsechangelog -l "$top/debian/changelog" -S Distribution)" = trixie ]'
check "source format 3.0 (native)" '[ "$(cat "$top/debian/source/format")" = "3.0 (native)" ]'
check "Architecture: amd64" '[ "$(field Architecture)" = amd64 ]'
check "Section: admin" '[ "$(field Section)" = admin ]'
check "Depends on libpcap (shlibs)" 'field Depends | grep -q "libpcap0.8"'
check "Build-Depends libpcap-dev" 'grep -q "libpcap-dev" "$top/debian/control"'
check "R3: no Provides/Replaces/Breaks/Conflicts" '[ -z "$(for f in Provides Replaces Breaks Conflicts; do field $f; done)" ]'
check "R3: no relation names issabel or elastix" '! { field Depends; field Recommends; field Suggests; } | grep -qiE "issabel|elastix"'

# contenido
check "installs $bin 0755" '[ "$(mode $bin)" = "-rwxr-xr-x" ]'
check "manual page udp-portknock(8)" 'has /usr/share/man/man8/udp-portknock.8.gz'
check "license text in copyright (GPL-3.0-or-later)" 'grep -q "^License: GPL-3.0-or-later" "$T/root/usr/share/doc/$P/copyright"'
check "R9: nothing under /usr/local, /tftpboot or /etc/init.d" '! awk "{print \$3}" "$T/list" | grep -qE "^/(usr/local|tftpboot|etc/init\.d)(/|$)"'
check "every file root:root in the archive (R7)" '! awk "\$2 != \"root/root\"" "$T/list" | grep -q .'
check "no maintainer scripts of its own (nothing to configure)" '[ ! -e "$T/ctl/postinst" ] && [ ! -e "$T/ctl/postrm" ]'

# endurecimiento (dpkg-buildflags hardening=+all) y línea base x86-64
check "binary: PIE" 'readelf -h "$T/root$bin" | grep -q "Type:.*DYN"'
check "binary: full RELRO (BIND_NOW)" 'readelf -d "$T/root$bin" | grep -Eq "BIND_NOW|FLAGS_1.*NOW"'
check "binary: stack protector" 'nm -D "$T/root$bin" | grep -q __stack_chk_fail'
check "binary: fortified calls" 'nm -D "$T/root$bin" | grep -q "_chk@"'
check "binary: linked with libpcap" 'readelf -d "$T/root$bin" | grep -q "NEEDED.*libpcap"'
check "build log: no -march=native" '[ ! -f "$TLANIA_DEB_DIR/build.log" ] || ! grep -q -- "-march=native" "$TLANIA_DEB_DIR/build.log"'
finish
