#!/bin/sh
# Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
#
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-3.0-or-later
# Ejecuta las pruebas unitarias del analizador de udp-portknock (bajo ASan/UBSan cuando
# el compilador puede enlazarlas); debian/rules las corre en dh_auto_test. La salida de la compilación va a un
# directorio temporal fuera del árbol de fuentes.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
CC=${CC:-gcc}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

warn="-Wall -Wextra -Werror"
san="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
echo 'int main(void){return 0;}' > "$work/probe.c"
if $CC $san -o "$work/probe" "$work/probe.c" >/dev/null 2>&1; then
    flags="-O1 -g $san"
    echo "test_parse: building with AddressSanitizer and UndefinedBehaviorSanitizer"
else
    flags="-O2 -g"
    echo "test_parse: sanitizers unavailable, plain build"
fi

$CC $warn $flags -o "$work/test_parse" "$here/test_parse.c"
"$work/test_parse"

# tests/check-packaging.sh inspecciona el .deb construido: se ejecuta en CI después de la construcción, no aquí
