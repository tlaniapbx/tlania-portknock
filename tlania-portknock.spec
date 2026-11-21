%define modname portknock

Summary: Single-packet port-knocking utility for Tlania
Name: tlania-portknock
Version: 5.0.0
Release: 5%{?dist}
License: GPL-3.0-or-later
URL: https://github.com/tlaniapbx/tlania-distro
Source0: tlania-%{modname}-%{version}.tar.gz
BuildRequires: gcc
BuildRequires: make
BuildRequires: libpcap-devel
Obsoletes: elastix-portknock
# D5: ruta de actualización desde el paquete con el nombre anterior
Obsoletes: issabel-portknock < %{version}-%{release}
Provides: issabel-portknock = %{version}-%{release}

%description
This is a simple program to implement a single-packet authentication system for
Tlania on selected network interfaces. This program only verifies that the 
payload is a well-formed port knocking packet. The actual decryption is 
delegated to the helper program specified in the command line.

%prep
%setup -q -n %{name}-%{version}

%build
%make_build CFLAGS="%{optflags}" LDFLAGS="%{build_ldflags}" LDLIBS=-lpcap

%check
tests/run-tests.sh

%install
install -D -m 0755 udp-portknock %{buildroot}%{_sbindir}/udp-portknock

%files
%license LICENSE
%doc README.md
%{_sbindir}/udp-portknock

%changelog
* Sat Nov 21 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-5
- Renamed from issabel-portknock; part of Tlania 0.1.0 alpha.

* Sat Nov 21 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-4
- License tag in SPDX form (GPL-3.0-or-later), matching the license texts and source headers.

* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-3
- License: GPL-3.0-or-later, like the other Issabel modules; LICENSE shipped.

* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-2
- PPP links (DLT_PPP): the IPv4 header is found after the 4-byte (HDLC
  framing) or 2-byte PPP header of each frame; the fixed offset of 12 never
  matched a knock.

* Mon Nov 16 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-1
- Build on AlmaLinux 10 with the distribution hardening flags.
- Packet parsing reads every header field only within the captured length
  (IHL, IP and UDP lengths in network byte order); only unfragmented IPv4
  is accepted and the payload is checked against the validator limits.
- Knocks are rate limited per source (1 s) and at most 8 validator
  processes run at once; the capture socket is not inherited by them.
- sigaction() instead of signal()/siginterrupt(); startup errors are
  reported before daemonizing; PID file in /run (one per interface, -P to
  override).
- The mcrypt sample client is gone: issabel-security ships a working one
  in /usr/src/portknock-client-sample.
