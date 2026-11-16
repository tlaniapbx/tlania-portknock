```
  ___               _          _ 
 |_ _|___ ___  __ _| |__   ___| |
  | |/ __/ __|/ _` | '_ \ / _ \ |
  | |\__ \__ \ (_| | |_) |  __/ |
 |___|___/___/\__,_|_.__/ \___|_|
```

Issabel is an open source distribution and GUI for Unified Communications systems forked from Elastix&copy;

It uses the [Asterisk©](http://www.asterisk.org/ "Asterisk Home Page") open source PBX software as its core.

Port Knock
----

Port Knock Daemon for Issabel (`/usr/sbin/udp-portknock`, package
`issabel-portknock`).

    udp-portknock -i interface -p udp-port -s /path/to/validator [-P pidfile]

It listens with libpcap for IPv4 UDP packets to `udp-port` on `interface`,
checks that the payload has the form `username:base64payload` (username up to
64 characters of `A-Z a-z 0-9 _ @ .`, 4 to 4096 base64 characters plus at most
two `=`) and runs the validator, without a shell, as

    validator interface source-ipv4 username base64payload

Decryption and authorization are the validator's job. In Issabel the
`issabel-portknock.service` unit of `issabel-security` starts one listener per
protected interface with `/usr/bin/issabel-portknock-validate`.

- Every header field is read only within the captured length; IP options,
  fragments, IPv6 and inconsistent IP/UDP lengths are handled or rejected.
- A source can knock once per second and at most 8 validators run at once;
  dropped knocks are summarized in the log every minute.
- Startup errors go to stderr with a non-zero exit status, then the program
  daemonizes, logs to `/var/log/udp-portknock.log` (SIGHUP reopens it) and
  writes its PID to `/run/udp-portknock-<interface>.pid` (or `-P`).

A sample client lives in `issabel-security`
(`/usr/src/portknock-client-sample/portknock-client.go`); the old PHP client
needed the removed mcrypt extension and is gone.

Build and tests
----

    make                 # honours CC, CFLAGS, LDFLAGS and LDLIBS
    make test            # parser unit tests (ASan/UBSan when available) and packaging checks


License
----

GPLv2 or Later

>This program is free software; you can redistribute it and/or
>modify it under the terms of the GNU General Public License
>as published by the Free Software Foundation; either version 2
>of the License, or (at your option) any later version.

>This program is distributed in the hope that it will be useful,
>but WITHOUT ANY WARRANTY; without even the implied warranty of
>MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
>GNU General Public License for more details.

>You should have received a copy of the GNU General Public License
>along with this program; if not, write to the Free Software
>Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
