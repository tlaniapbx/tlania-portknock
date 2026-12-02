<!--
SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Procedencia - tlania-portknock

Este documento no constituye asesoría legal. Registra de dónde proviene `tlania-portknock` para poder
rastrear la cadena de licencias. Los valores desconocidos se escriben `NOASSERTION`; ninguno se
supone.

| Dato | Valor | Evidencia |
|---|---|---|
| Repositorio de Tlania | https://github.com/tlaniapbx/tlania-portknock | `git remote -v`: remoto `official` |
| Proyecto original (upstream) | https://github.com/IssabelFoundation/portknock | Convención de nombres y `docs/legal/PROVENANCE.md` de tlania-distro; aquí no hay ningún remoto upstream configurado, por lo que no se puede comprobar con los remotos locales |
| Rama del upstream | NOASSERTION | No se puede obtener sin conexión; no hay referencias `upstream/*` |
| Commit del punto de bifurcación | NOASSERTION | El historial de git se reescribió una vez con filter-repo; no se puede obtener sin conexión |
| Primer commit local | NOASSERTION | No se puede calcular sin conexión |
| Licencia original (por evidencia) | udp-portknock.c no lleva cabecera de licencia. El programa original declaraba solo «GPL» sin versión (README); `NOTICE` declara GPL-3.0-or-later y LICENSE es la GPLv3. Licencia original por archivo de los archivos sin cabecera: NOASSERTION. | Cabeceras de los archivos; `NOTICE`; `REUSE.toml` |

## Cambios de Tlania

Modificaciones de udp-portknock.c para EL10/Debian (análisis seguro, captura inmediata, cabecera IPv4 después de la cabecera PPP; commits del 2026-11-16 al 2026-11-19), pruebas unitarias, empaquetado de Debian, CI y documentación, confirmados por Evert Daniel Romero Garrido; el primer commit del repositorio (2017) es de Nicolas Gudino.

## Notas

La cadena de origen es Elastix (PaloSanto Solutions S.A.), luego Issabel y luego Tlania PBX. Las
licencias sin determinar se registran en `reports/license-audit/unresolved-licenses.csv` del
repositorio [tlania-distro](https://github.com/tlaniapbx/tlania-distro); los archivos asignados a
`LicenseRef-Tlania-Unresolved` en `REUSE.toml` forman parte de ese registro. Evidencia y puntos
abiertos: `COPYRIGHT.md`, `REUSE.toml`, `NOTICE` y `THIRD_PARTY.md`.
