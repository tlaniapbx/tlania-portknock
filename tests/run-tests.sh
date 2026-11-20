#!/bin/sh
# Ejecuta las pruebas de udp-portknock: las pruebas unitarias del analizador (bajo ASan/UBSan cuando
# el compilador puede enlazarlas) y las verificaciones de empaquetado. La salida de la compilación va a un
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

"$here/check-packaging.sh"
