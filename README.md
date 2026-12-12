<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-horizontal-fondo-oscuro-640.png">
    <img src="docs/images/logo-horizontal-640.png" alt="Logotipo de Tlania PBX: emblema de la T con greca y el nombre TLANIA PBX" width="420">
  </picture>
</p>

<h1 align="center">Port Knock de Tlania</h1>

<p align="center">
  <strong>Abre el acceso a la central solo a quien sabe "tocar la puerta".</strong><br>
  Parte de <strong>Tlania</strong> · Basado en <strong>Issabel 5</strong> · Software libre<br>
  <strong>Versión 0.1.0-beta.2 (beta)</strong>
</p>

> **Versión beta.** Tlania funciona de punta a punta y las funciones de la versión 0.1.0 ya están
> definidas, pero sigue en pruebas y corrección de errores: todavía puede cambiar y tener errores.
> Recomendamos probarla en equipos de prueba y no en una central que esté dando servicio. Los
> comentarios y reportes de errores son bienvenidos.

<p align="center">
  <img src="docs/images/greca_escalonada_piramide.png" alt="" width="820">
</p>

## ¿Qué es?

**Port Knock** permite mantener cerrados los servicios de la central y abrirlos solo a usuarios
autorizados: el usuario envía un "toque" cifrado desde su equipo y, si es válido, el firewall
le abre paso a su dirección.

## ¿Qué permite hacer?

- **Esconder servicios** detrás del firewall hasta que un usuario autorizado los pida.
- **Acceso por usuario:** cada toque lleva el usuario y una clave cifrada.
- **Protección contra abusos:** limita la frecuencia de toques y registra los descartados.

## Dentro de Tlania

Se configura desde el módulo de seguridad de Tlania (menú Seguridad → Port Knocking), que
incluye el servicio y un cliente de ejemplo.

Como todo Tlania, habla español de México de serie: los mensajes de voz que escuchan quienes
llaman los pone **Tania**, la mascota del proyecto (ver [tlania-sounds-es-mx](https://github.com/tlaniapbx/tlania-sounds-es-mx)).

## Cómo obtenerlo

Viene incluido en Tlania. Se instala con la **imagen de instalación (ISO)** o con la
**instalación por red** sobre un Debian 13 recién instalado; las instrucciones, descargas y el
manual del usuario están en [tlania-distro](https://github.com/tlaniapbx/tlania-distro). Una vez instalado se administra desde el
navegador y se mantiene al día con las actualizaciones del sistema.

## Sobre qué funciona

Tlania usa una base moderna y con soporte a largo plazo: **Debian 13**, **Asterisk 24 LTS**,
**PHP 8.4** y **MariaDB**.

Tlania sigue [Versionado Semántico](https://semver.org/lang/es/): la versión actual es una
versión beta y **1.0.0** será la primera versión estable. Los detalles están en el README de
[tlania-distro](https://github.com/tlaniapbx/tlania-distro#versiones).

## Basado en Issabel 5

Este componente continúa el trabajo de **Issabel 5**. Se conservan las licencias y los avisos
de autoría del software original; el proyecto se renovó para una plataforma actual y lleva
ahora el nombre de Tlania.

## El proyecto Tlania

Port Knock de Tlania es una de las piezas del proyecto, que vive en
[github.com/tlaniapbx](https://github.com/tlaniapbx): la consola web
([tlaniaPBX](https://github.com/tlaniapbx/tlaniaPBX)), los módulos (reportes, seguridad, correo,
sistema y más), el motor de telefonía, las voces de Tania y la distribución completa con su
instalador y su manual ([tlania-distro](https://github.com/tlaniapbx/tlania-distro)).

**Para desarrolladores:** la guía para contribuir está en [CONTRIBUTING.md](CONTRIBUTING.md).

## Sobre este repositorio

Este repositorio contiene el servicio en C (`udp-portknock.c`), su `Makefile`, `debian/` y `tests/`.

Produce un único paquete Debian, `tlania-portknock` (`Architecture: amd64`).

Las pruebas están en `tests/` (`bash tests/run-tests.sh` compila y prueba el análisis de los toques); `tests/check-packaging.sh`
revisa el empaquetado y la integración continua (`.github/ci/deb13.sh`) construye el paquete en Debian 13.

Si encuentra un problema, repórtelo en los Issues de [github.com/tlaniapbx/tlania-portknock](https://github.com/tlaniapbx/tlania-portknock/issues).

## Licencia

Ningún archivo fuente lleva una cabecera con versión de licencia; el programa original solo declaraba
"GPL", sin versión, y `NOTICE` declara GPL-3.0 o posterior para la distribución (ver `LICENSE`,
`NOTICE`, `COPYRIGHT.md` y `docs/legal/PROVENANCE.md`). Los archivos sin cabecera tienen licencia sin
determinar. Aviso de licencia que conservaba este repositorio (GPLv2 o posterior):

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

Tlania se distribuye con paquetes de Debian 13; Tlania no es Debian ni está respaldada por el
proyecto Debian.

## Aviso sobre terceros

Todos los nombres de productos y empresas son marcas comerciales™ o marcas registradas® de sus
respectivos titulares; su uso no implica afiliación ni respaldo. ASTERISK y DAHDI son marcas
registradas de Digium, Inc.

## Créditos

Tlania está basada en [Issabel 5](https://www.issabel.org/) y es software de código abierto.
Este repositorio conserva las licencias y los avisos de copyright del software original.

Tlania es desarrollada por **Evert Daniel Romero Garrido**
([tlaniapbx@gmail.com](mailto:tlaniapbx@gmail.com)).
