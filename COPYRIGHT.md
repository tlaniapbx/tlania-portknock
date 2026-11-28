<!--
SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Copyright - tlania-portknock

Not legal advice and not a legal certification of compliance. Facts below come from file headers,
`NOTICE`, `THIRD_PARTY.md` and git history; unknown values are `NOASSERTION`.

Tlania PBX is an independent open source project based on Issabel 5. Original copyright notices
are kept verbatim in every file (see `docs/legal/PROVENANCE.md` for the origin of this repository).
The Tlania credit holder is Evert Daniel Romero Garrido <tlaniapbx@gmail.com>; it is recorded only for
verified own modifications or original files, never for upstream code.

## Holders per component

| Component | Holders | Original or modified | License |
|---|---|---|---|
| udp-portknock.c, Makefile, debian/udp-portknock.8 | Issabel Foundation and contributors; PaloSanto Solutions S.A. (collective names from NOTICE; no per-file holder) | Inherited; modified by Tlania per git | No header: license not determined |
| tests/ (files tagged with SPDX) | 2026 Evert Daniel Romero Garrido | Original Tlania | GPL-3.0-or-later (SPDX tag) |

## Original and Tlania work

- Original: udp-portknock.c carries no license header. The original program declared only "GPL" without a version (README); NOTICE declares GPL-3.0-or-later and LICENSE is GPLv3. Per-file original license of header-less files: NOASSERTION.
- Tlania modifications: Modifications of udp-portknock.c for EL10/Debian (safe parsing, immediate capture, IPv4 header after the PPP header; commits 2026-11-16 to 2026-11-19), unit tests, Debian packaging, CI and documentation, committed by Evert Daniel Romero Garrido; the first commit of the repository (2017) is by Nicolas Gudino.

## Pending

- Files without a license header are mapped in `REUSE.toml` to `LicenseRef-Tlania-Unresolved` (license not
  determined, no license granted by the placeholder). Incident register: `tlania-distro/reports/license-audit/unresolved-licenses.csv` (UL-010).
- Logo and art under `docs/images/` have no documented license or author (media incident MED-01).
