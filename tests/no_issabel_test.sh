#!/bin/bash
# Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
#
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-3.0-or-later
# Compuerta de código fuente del renombrado de Tlania: falla cuando el nombre o el contenido de un archivo rastreado
# contiene `issabel` (en cualquier capitalización) fuera de la lista de excepciones keep.txt.
#
# Uso: bash no_issabel_test.sh [DIR_DEL_REPOSITORIO]   (por omisión, el repositorio git donde reside este script)
#
# Estructura: el verificador y la lista de excepciones viajan con el script, de modo que la compuerta se ejecuta en la CI de cada repositorio de componente
# sin necesidad de tener descargado el repositorio general tlania-distro:
#   component repos  tests/no_issabel_test.sh + tests/no_issabel/{keep.txt,no_issabel_check.py}
#   tlania-distro    rename/gate/no_issabel_test.sh + rename/gate/{keep.txt,no_issabel_check.py}
# keep.txt y no_issabel_check.py son copias generadas de rename/keep.txt y rename/tlania-rename
# (`tlania-rename --export-gate DIR`); nunca edite las copias.
# Salida: 0 limpio, 1 se encontraron coincidencias, 2 error de configuración. Requiere bash, git y python3 (solo biblioteca estándar).
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
data=$here/no_issabel
[ -f "$data/no_issabel_check.py" ] || data=$here
repo=${1:-$(git -C "$here" rev-parse --show-toplevel 2>/dev/null)}
if [ -z "$repo" ] || [ ! -f "$data/no_issabel_check.py" ] || [ ! -f "$data/keep.txt" ]; then
    echo "no_issabel_test: cannot find the repository or $data/{no_issabel_check.py,keep.txt}" >&2
    exit 2
fi
python3 -I "$data/no_issabel_check.py" --check --keep "$data/keep.txt" --show "${NO_ISSABEL_SHOW:-40}" "$repo"
