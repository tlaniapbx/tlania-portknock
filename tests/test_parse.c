/*
 * Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 *
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
/*
 * Pruebas unitarias del analizador de paquetes y del limitador de tasa de udp-portknock. El código
 * fuente del demonio se incluye con UNIT_TEST definido, lo que deja fuera main() y el
 * código de libpcap. Cada trama se copia en un búfer de exactamente su longitud capturada
 * para que AddressSanitizer detecte cualquier lectura más allá de caplen.
 */
#define UNIT_TEST
#include "../udp-portknock.c"

#define PORT 12343
#define ETH 14

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg) do { \
	checks++; \
	if (!(cond)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

/* Construye Ethernet + IPv4 (ihl_words * 4 bytes) + UDP + carga en buf.
 * Devuelve la longitud de la trama. */
static size_t build_frame(unsigned char *buf, size_t bufsize, unsigned ihl_words,
	unsigned char proto, uint16_t dport, const char *payload, size_t padding)
{
	size_t plen = strlen(payload);
	size_t ihl = ihl_words * 4;
	size_t ip_len = ihl + UDP_HEADER + plen;
	size_t total = ETH + ip_len + padding;
	unsigned char *ip = buf + ETH, *udp = ip + ihl;

	if (total > bufsize) abort();
	memset(buf, 0, total);
	buf[12] = 0x08; buf[13] = 0x00;
	ip[0] = (unsigned char)(0x40 | (ihl_words & 0x0f));
	ip[2] = (unsigned char)(ip_len >> 8); ip[3] = (unsigned char)ip_len;
	ip[8] = 64; ip[9] = proto;
	ip[12] = 192; ip[13] = 0; ip[14] = 2; ip[15] = 10;
	ip[16] = 192; ip[17] = 0; ip[18] = 2; ip[19] = 1;
	udp[0] = 0x9c; udp[1] = 0x40;
	udp[2] = (unsigned char)(dport >> 8); udp[3] = (unsigned char)dport;
	udp[4] = (unsigned char)((UDP_HEADER + plen) >> 8); udp[5] = (unsigned char)(UDP_HEADER + plen);
	memcpy(udp + UDP_HEADER, payload, plen);
	return total;
}

/* Ejecuta el analizador sobre una copia en el heap de exactamente caplen bytes */
static int parse(const unsigned char *frame, size_t caplen, PortKnockKnock *k)
{
	unsigned char *copy = malloc(caplen ? caplen : 1);
	int r;

	memcpy(copy, frame, caplen);
	r = PortKnock_parse_packet(copy, caplen, ETH, PORT, k);
	free(copy);
	return r;
}

static void test_packets(void)
{
	static unsigned char f[ETH + 60 + UDP_HEADER + 8192 + 64];
	static char big[8192];
	PortKnockKnock k;
	size_t n;
	char ip[INET_ADDRSTRLEN];

	/* knock válido */
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QUJDREVGR0g=", 0);
	memset(&k, 0, sizeof(k));
	CHECK(parse(f, n, &k) == PK_ACCEPT, "valid knock accepted");
	CHECK(strcmp(k.user, "admin") == 0, "username extracted");
	CHECK(strcmp(k.encoded, "QUJDREVGR0g=") == 0, "payload extracted");
	inet_ntop(AF_INET, &k.src, ip, sizeof(ip));
	CHECK(strcmp(ip, "192.0.2.10") == 0, "source address extracted");

	/* knock válido con relleno Ethernet tras el datagrama IP */
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QUJD", 18);
	CHECK(parse(f, n, &k) == PK_ACCEPT, "link-layer padding ignored (lengths in network order)");

	/* knock válido con opciones IP (IHL 6) */
	n = build_frame(f, sizeof(f), 6, IPPROTO_UDP, PORT, "a.b@c_d:QUJD", 0);
	CHECK(parse(f, n, &k) == PK_ACCEPT, "IP options honoured through IHL");
	CHECK(strcmp(k.user, "a.b@c_d") == 0, "username after IP options");

	/* capturas truncadas: todo prefijo de una trama válida se rechaza */
	n = build_frame(f, sizeof(f), 6, IPPROTO_UDP, PORT, "admin:QUJDREVGR0g=", 0);
	{
		size_t cut;
		int all_rejected = 1;

		for (cut = 0; cut < n; cut++)
			if (parse(f, cut, &k) == PK_ACCEPT) all_rejected = 0;
		CHECK(all_rejected, "every truncated prefix rejected");
	}
	CHECK(parse(f, 4, &k) == PK_TRUNCATED, "caplen shorter than link header");
	CHECK(parse(f, ETH + 19, &k) == PK_TRUNCATED, "caplen shorter than IPv4 header");
	CHECK(parse(f, ETH + 24 + 4, &k) == PK_TRUNCATED, "caplen shorter than UDP header");

	/* IPv6 */
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QUJD", 0);
	f[ETH] = 0x60;
	CHECK(parse(f, n, &k) == PK_NOT_IPV4, "IPv6 rejected");

	/* IHL incorrecto */
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QUJD", 0);
	f[ETH] = 0x44;
	CHECK(parse(f, n, &k) == PK_BAD_IHL, "IHL below 5 rejected");
	f[ETH] = 0x4f;
	CHECK(parse(f, n, &k) == PK_TRUNCATED, "IHL beyond the captured data rejected");

	/* longitud total IP mayor que la captura, o menor que las cabeceras */
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QUJD", 0);
	f[ETH + 2] = 0xff; f[ETH + 3] = 0xff;
	CHECK(parse(f, n, &k) == PK_TRUNCATED, "IP length beyond capture rejected");
	f[ETH + 2] = 0; f[ETH + 3] = 20;
	CHECK(parse(f, n, &k) == PK_BAD_LENGTH, "IP length without UDP header rejected");

	/* longitud UDP inconsistente */
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QUJD", 0);
	f[ETH + 20 + 4] = 0; f[ETH + 20 + 5] = 4;
	CHECK(parse(f, n, &k) == PK_BAD_LENGTH, "UDP length below 8 rejected");
	f[ETH + 20 + 4] = 0x10; f[ETH + 20 + 5] = 0;
	CHECK(parse(f, n, &k) == PK_BAD_LENGTH, "UDP length beyond IP datagram rejected");

	/* fragmentos */
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QUJD", 0);
	f[ETH + 6] = 0x20;
	CHECK(parse(f, n, &k) == PK_FRAGMENT, "first fragment (MF) rejected");
	f[ETH + 6] = 0x00; f[ETH + 7] = 0x10;
	CHECK(parse(f, n, &k) == PK_FRAGMENT, "non-first fragment rejected");
	f[ETH + 6] = 0x40; f[ETH + 7] = 0x00;
	CHECK(parse(f, n, &k) == PK_ACCEPT, "DF flag allowed");

	/* protocolo y puerto */
	n = build_frame(f, sizeof(f), 5, IPPROTO_TCP, PORT, "admin:QUJD", 0);
	CHECK(parse(f, n, &k) == PK_NOT_UDP, "TCP rejected");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT + 1, "admin:QUJD", 0);
	CHECK(parse(f, n, &k) == PK_WRONG_PORT, "other UDP port rejected");

	/* cargas */
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "", 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "empty payload rejected");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin", 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "payload without colon rejected");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, ":QUJD", 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "empty username rejected");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "ad min:QUJD", 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "invalid username character rejected");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QUJ", 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "base64 shorter than 4 rejected");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QUJD===", 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "three padding characters rejected");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QUJD=x", 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "data after padding rejected");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, "admin:QU;D", 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "invalid base64 character rejected");

	/* límite de longitud del nombre de usuario */
	memset(big, 'u', 64); strcpy(big + 64, ":QUJD");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, big, 0);
	CHECK(parse(f, n, &k) == PK_ACCEPT, "64-character username accepted");
	memset(big, 'u', 65); strcpy(big + 65, ":QUJD");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, big, 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "65-character username rejected");

	/* carga base64 de tamaño excesivo */
	strcpy(big, "admin:"); memset(big + 6, 'A', 4096); strcpy(big + 6 + 4096, "==");
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, big, 0);
	CHECK(parse(f, n, &k) == PK_ACCEPT, "4096 base64 characters plus padding accepted");
	CHECK(strlen(k.encoded) == 4098, "maximum payload copied whole");
	strcpy(big, "admin:"); memset(big + 6, 'A', 4097); big[6 + 4097] = '\0';
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, big, 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "4097 base64 characters rejected");
	strcpy(big, "admin:"); memset(big + 6, 'A', 8000); big[6 + 8000] = '\0';
	n = build_frame(f, sizeof(f), 5, IPPROTO_UDP, PORT, big, 0);
	CHECK(parse(f, n, &k) == PK_BAD_PAYLOAD, "oversized payload rejected");

	/* desplazamiento no Ethernet mayor que la captura */
	CHECK(PortKnock_parse_packet(f, 10, 22, PORT, &k) == PK_TRUNCATED, "IP offset beyond capture rejected");
}

static void test_rate_limit(void)
{
	PortKnockRateSlot t[4];
	uint32_t a = htonl(0xc000020a), b = htonl(0xc000020b);
	uint32_t i;

	memset(t, 0, sizeof(t));
	CHECK(PortKnock_rate_allow(t, 4, a, 10000) == 1, "first knock allowed");
	CHECK(PortKnock_rate_allow(t, 4, a, 10500) == 0, "second knock within 1 s dropped");
	CHECK(PortKnock_rate_allow(t, 4, b, 10500) == 1, "other source allowed");
	CHECK(PortKnock_rate_allow(t, 4, a, 10999) == 0, "dropped knock does not extend the interval");
	CHECK(PortKnock_rate_allow(t, 4, a, 11000) == 1, "knock after 1 s allowed");

	/* tabla llena: el origen menos reciente se desaloja, nunca un fallo */
	for (i = 0; i < 10; i++)
		CHECK(PortKnock_rate_allow(t, 4, htonl(0x0a000000 + i), 20000 + i) == 1, "new sources allowed when table is full");
	CHECK(PortKnock_rate_allow(t, 4, htonl(0x0a000009), 20500) == 0, "recent source still limited");
}

/* DLT_PPP: la cabecera IPv4 sigue a una cabecera PPP de 4 bytes con encuadre HDLC
 * (ff 03 00 21) o a una de 2 bytes (00 21); udp-portknock usaba 12 */
static void test_ppp(void)
{
	unsigned char eth[256], ppp[256];
	size_t n = build_frame(eth, sizeof(eth), 5, IPPROTO_UDP, PORT, "admin:QUJDREVGR0g=", 0);
	size_t iplen = n - ETH;
	PortKnockKnock k;

	ppp[0] = 0xff; ppp[1] = 0x03; ppp[2] = 0x00; ppp[3] = 0x21;
	memcpy(ppp + 4, eth + ETH, iplen);
	CHECK(PortKnock_ppp_offset(ppp, 4 + iplen) == 4, "PPP with HDLC framing: IPv4 at offset 4");
	CHECK(PortKnock_parse_packet(ppp, 4 + iplen, PortKnock_ppp_offset(ppp, 4 + iplen), PORT, &k) == PK_ACCEPT,
		"knock over PPP (HDLC framing) accepted");

	ppp[0] = 0x00; ppp[1] = 0x21;
	memcpy(ppp + 2, eth + ETH, iplen);
	CHECK(PortKnock_ppp_offset(ppp, 2 + iplen) == 2, "PPP without framing: IPv4 at offset 2");
	CHECK(PortKnock_parse_packet(ppp, 2 + iplen, PortKnock_ppp_offset(ppp, 2 + iplen), PORT, &k) == PK_ACCEPT,
		"knock over PPP (no framing) accepted");

	ppp[0] = 0xff; ppp[1] = 0x03; ppp[2] = 0x80; ppp[3] = 0x21;	/* IPCP, no IPv4 */
	CHECK(PortKnock_ppp_offset(ppp, 4 + iplen) == PK_NO_OFFSET, "PPP control protocol frame ignored");
	CHECK(PortKnock_ppp_offset(ppp, 1) == PK_NO_OFFSET, "truncated PPP header ignored");
}

int main(void)
{
	test_packets();
	test_ppp();
	test_rate_limit();
	if (failures) {
		fprintf(stderr, "%d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("ok: %d checks passed\n", checks);
	return 0;
}
