<!--
SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Copyright - tlania-portknock

Este documento no constituye asesoría legal ni una certificación de cumplimiento legal. Los datos
provienen de las cabeceras de los archivos, de `NOTICE`, de `THIRD_PARTY.md` y del historial de git;
los valores desconocidos se escriben `NOASSERTION`.

Tlania PBX es un proyecto independiente de código abierto basado en Issabel 5. Los avisos de
copyright originales se conservan sin cambios en cada archivo (el origen de este repositorio está
descrito en `docs/legal/PROVENANCE.md`). El titular del crédito de Tlania es Evert Daniel Romero
Garrido <tlaniapbx@gmail.com>; se registra solo para modificaciones propias verificadas o para
archivos originales, nunca para código de origen externo (*upstream*).

## Titulares por componente

| Componente | Titulares | Original o modificado | Licencia |
|---|---|---|---|
| udp-portknock.c, Makefile, debian/udp-portknock.8 | Issabel Foundation and contributors; PaloSanto Solutions S.A. (nombres colectivos de `NOTICE`; sin titular por archivo) | Heredados; modificados por Tlania según git | Sin cabecera: licencia no determinada |
| tests/ (archivos con etiqueta SPDX) | 2026 Evert Daniel Romero Garrido | Original de Tlania | GPL-3.0-or-later (etiqueta SPDX) |

## Original y trabajo de Tlania

- **Original:** udp-portknock.c no lleva cabecera de licencia. El programa original declaraba solo «GPL» sin versión (README); `NOTICE` declara GPL-3.0-or-later y LICENSE es la GPLv3. Licencia original por archivo de los archivos sin cabecera: NOASSERTION.
- **Modificaciones de Tlania:** modificaciones de udp-portknock.c para EL10/Debian (análisis seguro, captura inmediata, cabecera IPv4 después de la cabecera PPP; commits del 2026-11-16 al 2026-11-19), pruebas unitarias, empaquetado de Debian, CI y documentación, confirmados por Evert Daniel Romero Garrido; el primer commit del repositorio (2017) es de Nicolas Gudino.
- Los avisos de copyright, los autores, los titulares y los avisos de licencia originales se conservan sin cambios; no se quitó ni se reemplazó ninguno.
- El crédito de Tlania se añade solo para modificaciones verificadas o archivos originales, nunca para código heredado.
- El texto de la cabecera de cada archivo determina su licencia; las etiquetas de `LICENSE`, `NOTICE`, `README.md` y `debian/copyright` no la sustituyen.
- Los componentes de terceros conservan sus propios titulares y licencias (ver `THIRD_PARTY.md`).

## Archivos sin licencia determinada

Los archivos sin cabecera de licencia se asignan en `REUSE.toml` a `LicenseRef-Tlania-Unresolved`:
la licencia no está determinada y ese marcador no concede ninguna licencia. El registro de casos
pendientes está en `reports/license-audit/unresolved-licenses.csv`, en el repositorio
[tlania-distro](https://github.com/tlaniapbx/tlania-distro).

El logotipo y el arte de `docs/images/` no tienen licencia ni autor documentados: el titular
declarado es Evert Daniel Romero Garrido y la licencia no está determinada.

La distribución Tlania deriva de Issabel (Issabel Foundation and contributors), que a su vez deriva
de Elastix (PaloSanto Solutions S.A.); issabelPBX deriva de FreePBX 2.x. El linaje se conserva en
`NOTICE`. El nombre y el logotipo de Tlania, como marca, no están licenciados por la concesión de
derechos de autor.
