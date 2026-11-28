<!--
SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Provenance - tlania-portknock

Not legal advice. Unknown values are `NOASSERTION`; none is guessed.

| Item | Value |
|---|---|
| Tlania repository | https://github.com/tlaniapbx/tlania-portknock (git remote `official`) |
| Upstream project | https://github.com/IssabelFoundation/portknock (naming convention and `tlania-distro/docs/legal/PROVENANCE.md`; no upstream remote is configured here, so it is not verifiable from the local remotes) |
| Upstream branch | NOASSERTION (not derivable offline; no `upstream/*` refs) |
| Fork-point commit | NOASSERTION (git history was rewritten once with filter-repo; not derivable offline) |
| Original license (by evidence) | udp-portknock.c carries no license header. The original program declared only "GPL" without a version (README); NOTICE declares GPL-3.0-or-later and LICENSE is GPLv3. Per-file original license of header-less files: NOASSERTION. |
| Current branch | `chore/license-compliance` (from `debian13`) |

## Tlania changes

Modifications of udp-portknock.c for EL10/Debian (safe parsing, immediate capture, IPv4 header after the PPP header; commits 2026-11-16 to 2026-11-19), unit tests, Debian packaging, CI and documentation, committed by Evert Daniel Romero Garrido; the first commit of the repository (2017) is by Nicolas Gudino.

## Notes

The upstream chain is Elastix (PaloSanto Solutions S.A.) to Issabel to Tlania PBX. The incident for this
repository is UL-010 in `tlania-distro/reports/license-audit/unresolved-licenses.csv`.
