#!/bin/sh
# Verificaciones estáticas del spec RPM y del Makefile: las banderas de endurecimiento llegan al
# compilador, las dependencias de compilación están declaradas, sin dependencias de archivos.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
spec="$root/tlania-portknock.spec"
fail=0

check() {
    if eval "$2"; then echo "ok: $1"; else echo "FAIL: $1"; fail=1; fi
}

check "spec builds with %make_build and the distribution flags" \
    "grep -Eq '^%make_build CFLAGS=\"%\{optflags\}\" LDFLAGS=\"%\{build_ldflags\}\" LDLIBS=-lpcap\$' '$spec'"
for dep in gcc make libpcap-devel; do
    check "BuildRequires $dep" "grep -Eq '^BuildRequires:[[:space:]]*$dep\$' '$spec'"
done
check "no file requires" "! grep -Eq '^(Requires|Requires\\(.*\\)|BuildRequires):[[:space:]]*/' '$spec'"
check "no BuildRoot/defattr leftovers" "! grep -Eq '^(BuildRoot:|%defattr)' '$spec'"
check "installs /usr/sbin/udp-portknock" "grep -Eq '^%\{_sbindir\}/udp-portknock\$' '$spec'"
check "version and changelog agree" \
    "v=\$(sed -n 's/^Version:[[:space:]]*//p' '$spec'); r=\$(sed -n 's/^Release:[[:space:]]*\\([0-9]*\\).*/\\1/p' '$spec'); grep -A1 '^%changelog' '$spec' | grep -q -- \"- \$v-\$r\$\""
if ls "$root"/LICENSE* "$root"/COPYING* >/dev/null 2>&1; then
    check "license file shipped with %license" "grep -Eq '^%license ' '$spec'"
fi
# D5: ruta de actualización desde el paquete con el nombre anterior
check "Obsoletes issabel-portknock < %{version}-%{release}" "grep -Eqx 'Obsoletes:[[:space:]]*issabel-portknock < %\\{version\\}-%\\{release\\}' '$spec'"
check "Provides issabel-portknock = %{version}-%{release}" "grep -Eqx 'Provides:[[:space:]]*issabel-portknock = %\\{version\\}-%\\{release\\}' '$spec'"
check "keeps Obsoletes elastix-portknock" "grep -Eqx 'Obsoletes:[[:space:]]*elastix-portknock' '$spec'"
check "Release 5" "grep -Eqx 'Release:[[:space:]]*5%\\{\\?dist\\}' '$spec'"
check "rename changelog entry" "grep -Eqx -- '- Renamed from [a-z]+-portknock; part of Tlania 0\\.1\\.0 alpha\\.' '$spec'"
check "URL is the Tlania repository" "grep -qx 'URL: https://github.com/tlaniapbx/tlania-distro' '$spec'"
check "no Packager field (Tlania builds it)" "! grep -q '^Packager:' '$spec'"
check "no mcrypt sample client" "! grep -rqs mcrypt_ '$root/client'"

# El Makefile debe respetar las banderas dadas en la línea de comandos
out=$(make -s -n -C "$root" -B udp-portknock CC=cc CFLAGS=-DCHECK_CFLAGS LDFLAGS=-DCHECK_LDFLAGS LDLIBS=-lcheck_ldlibs)
check "Makefile passes CFLAGS" "echo '$out' | grep -q -- -DCHECK_CFLAGS"
check "Makefile passes LDFLAGS" "echo '$out' | grep -q -- -DCHECK_LDFLAGS"
check "Makefile passes LDLIBS after the source" "echo '$out' | grep -q -- 'udp-portknock.c -lcheck_ldlibs'"

# License: GPL-3.0-or-later with its text shipped
check "spec: License GPL-3.0-or-later" "grep -qx 'License: GPL-3.0-or-later' '$spec'"
check "LICENSE is the GPLv3 text" "sed -n 2p '$root/LICENSE' | grep -q 'Version 3, 29 June 2007'"
check "spec ships LICENSE with %license" "grep -qx '%license LICENSE' '$spec'"

exit $fail
