```
  ___               _          _ 
 |_ _|___ ___  __ _| |__   ___| |
  | |/ __/ __|/ _` | '_ \ / _ \ |
  | |\__ \__ \ (_| | |_) |  __/ |
 |___|___/___/\__,_|_.__/ \___|_|
```

Tlania es una distribución y una interfaz gráfica de código abierto para sistemas de comunicaciones unificadas, basada en [Issabel](https://www.issabel.org/ "Sitio de Issabel").

Usa como núcleo el software de PBX de código abierto [Asterisk©](http://www.asterisk.org/ "Página de Asterisk").

Port Knock
----

Demonio de port knocking de Tlania (`/usr/sbin/udp-portknock`, paquete `tlania-portknock`).

    udp-portknock -i interfaz -p puerto-udp -s /ruta/al/validador [-P archivo-pid]

Escucha con libpcap los paquetes UDP IPv4 dirigidos a `puerto-udp` en `interfaz`, comprueba
que el contenido tenga la forma `usuario:cargabase64` (usuario de hasta 64 caracteres
`A-Z a-z 0-9 _ @ .`, de 4 a 4096 caracteres base64 más dos `=` como máximo) y ejecuta el
validador, sin shell, así:

    validador interfaz ipv4-origen usuario cargabase64

Descifrar y autorizar es tarea del validador. En Tlania, la unidad `tlania-portknock.service`
de `tlania-security` arranca un proceso por cada interfaz protegida con
`/usr/bin/tlania-portknock-validate`. El cliente de ejemplo está en `tlania-security`
(`/usr/src/portknock-client-sample/portknock-client.go`).

Modernización (rama `modernization`)
----

Este fork porta el demonio a **AlmaLinux 10**, junto con los forks `security` (que lo
recomienda e incluye la unidad systemd y el validador) y `packetbl`.

- **Empaquetado:** spec modernizado; compila en EL10 (gcc 14, `libpcap-devel` de CRB) con las
  opciones de endurecimiento de RPM. `make` respeta `CC`, `CFLAGS`, `LDFLAGS` y `LDLIBS`, y el
  `%check` del RPM ejecuta las pruebas. Se eliminó el cliente PHP de ejemplo, que necesitaba
  la extensión mcrypt (ya no existe en PHP 8).
- **Captura:** usa captura en modo inmediato; antes el demonio no recibía los toques.
- **Seguridad:** cada campo de cabecera se lee solo dentro de la longitud capturada; se manejan
  o rechazan opciones IP, fragmentos, IPv6 y longitudes IP/UDP inconsistentes. Un origen puede
  tocar una vez por segundo y corren como máximo 8 validadores a la vez; los toques descartados
  se resumen en el log cada minuto.
- **Proceso:** los errores de arranque van a stderr con código de salida distinto de cero;
  después el programa pasa a segundo plano, escribe en `/var/log/udp-portknock.log` (SIGHUP lo
  reabre) y guarda su PID en `/run/udp-portknock-<interfaz>.pid` (o en `-P`).

**Pruebas:** `make test` (equivale a `tests/run-tests.sh`): pruebas unitarias del analizador
(con ASan/UBSan cuando están disponibles). La capa de docker
`securitymodule` compila e instala este RPM junto con `security` para probar un toque real.

Paquete Debian (rama `debian13`)
----

En Debian 13 el componente se publica como el paquete `tlania-portknock` (`amd64`, versión
`5.0.0.6`, que continúa la numeración del RPM 5.0.0-5). El directorio `debian/` vive junto al
código (formato `3.0 (native)`). `dh_auto_build` usa el `Makefile` con las banderas de
endurecimiento de `dpkg-buildflags`, sin código específico de CPU (base x86-64), y
`dh_auto_test` ejecuta `tests/run-tests.sh` (las pruebas del antiguo `%check`). Incluye la página
de manual `udp-portknock(8)`. La unidad `tlania-portknock.service` y el validador vienen en
`tlania-security`.

Construcción e instalación:

    sudo apt-get build-dep ./
    dpkg-buildpackage -us -uc -b
    sudo apt-get install ../tlania-portknock_5.0.0.6_amd64.deb

**Pruebas de empaquetado:** `TLANIA_DEB_DIR=.. bash tests/check-packaging.sh` revisa el `.deb`
construido (campos de control, contenido, endurecimiento del binario) y que el `Makefile` respete
las banderas. La CI (`.github/workflows/deb13.yml`) construye, pasa lintian, instala y corre las
pruebas en `debian:13`.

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
- Enlaces PPP (`DLT_PPP`): la cabecera IPv4 se busca después de la cabecera PPP de cada paquete (4 bytes con encuadre HDLC, 2 sin él); el desplazamiento fijo de 12 nunca reconocía un golpe.
- Licencia: GPL-3.0-or-later, como el resto de los módulos de Tlania (upstream solo declaraba "GPL" sin versión); el paquete instala `LICENSE`.

Créditos y licencia
----

Tlania está basada en [Issabel](https://www.issabel.org/) y es software de código abierto. Este repositorio conserva las licencias y los avisos de copyright del software original (ver el archivo `LICENSE`, la etiqueta `License` del paquete y las cabeceras de cada archivo).

La modernización de esta versión (AlmaLinux 10, PHP 8.5, Asterisk 24 y MariaDB 11.8) fue realizada por **Evert Daniel Romero Garrido** ([taniapbx@gmail.com](mailto:taniapbx@gmail.com)).
