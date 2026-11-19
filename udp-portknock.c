/*
 * udp-portknock: single-packet port knocking listener for Issabel.
 *
 * Captures UDP packets sent to one port on one interface (libpcap), checks
 * that the payload is a well-formed knock ("username:base64payload") and runs
 * the validator program given with -s as
 *
 *     command interface source-ipv4 username base64payload
 *
 * with execv() (no shell). Decryption and authorization belong to the
 * validator. Every packet field is bounds-checked against the captured
 * length before it is read; only IPv4 is accepted. Knocks are rate limited
 * per source address and the number of concurrent validator children is
 * capped.
 *
 * Usage: udp-portknock -i interface -p udp-port -s /path/to/validator [-P pidfile]
 */

#define _DEFAULT_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <signal.h>
#include <unistd.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <limits.h>
#include <time.h>

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <fcntl.h>

#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>

#include <pcap.h>

#define LOGFILE_PATH        "/var/log/udp-portknock.log"
#define PIDFILE_DIR         "/run"

/* Payload limits, the same ones the validator enforces */
#define PK_USER_MAX         64
#define PK_ENCODED_MIN      4
#define PK_ENCODED_MAX      4096
#define PK_PADDING_MAX      2

/* Abuse limits */
#define PK_RATE_SLOTS       64      /* sources remembered by the rate limiter */
#define PK_RATE_INTERVAL_MS 1000    /* minimum interval between knocks of one source */
#define PK_MAX_CHILDREN     8       /* concurrent validator processes */
#define PK_DROP_REPORT_SECS 60      /* how often dropped knocks are summarized */

#define IPV4_MIN_HEADER     20
#define UDP_HEADER          8

/* Result of PortKnock_parse_packet() */
enum {
	PK_ACCEPT = 0,
	PK_TRUNCATED,       /* captured data shorter than the headers or the IP length */
	PK_NOT_IPV4,
	PK_BAD_IHL,
	PK_BAD_LENGTH,      /* inconsistent IP or UDP length fields */
	PK_FRAGMENT,
	PK_NOT_UDP,
	PK_WRONG_PORT,
	PK_BAD_PAYLOAD
};

typedef struct {
	struct in_addr src;
	char user[PK_USER_MAX + 1];
	char encoded[PK_ENCODED_MAX + PK_PADDING_MAX + 1];
} PortKnockKnock;

typedef struct {
	uint32_t addr;
	uint64_t last_ms;
	int used;
} PortKnockRateSlot;

int PortKnock_parse_payload(const unsigned char *, size_t, PortKnockKnock *);
int PortKnock_parse_packet(const unsigned char *, size_t, size_t, uint16_t, PortKnockKnock *);
size_t PortKnock_ppp_offset(const unsigned char *, size_t);
#define PK_NO_OFFSET ((size_t)-1)
int PortKnock_rate_allow(PortKnockRateSlot *, size_t, uint32_t, uint64_t);

static uint16_t get_be16(const unsigned char *p)
{
	uint16_t v;

	memcpy(&v, p, sizeof(v));
	return ntohs(v);
}

static int is_user_char(unsigned char c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') || c == '_' || c == '@' || c == '.';
}

static int is_base64_char(unsigned char c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') || c == '+' || c == '/';
}

/* A valid payload is a nonempty username (A-Z a-z 0-9 _ @ .), a colon and a
 * base64 string (A-Z a-z 0-9 + /, then at most two '='), nothing else.
 * Returns 1 and fills user/encoded on success, 0 otherwise. */
int PortKnock_parse_payload(const unsigned char *data, size_t length, PortKnockKnock *k)
{
	size_t i = 0, user_len, start, b64_len, pad_len;

	while (i < length && i <= PK_USER_MAX && is_user_char(data[i])) i++;
	user_len = i;
	if (user_len == 0 || user_len > PK_USER_MAX) return 0;
	if (i >= length || data[i] != ':') return 0;
	i++;

	start = i;
	while (i < length && i - start <= PK_ENCODED_MAX && is_base64_char(data[i])) i++;
	b64_len = i - start;
	if (b64_len < PK_ENCODED_MIN || b64_len > PK_ENCODED_MAX) return 0;
	while (i < length && i - start - b64_len <= PK_PADDING_MAX && data[i] == '=') i++;
	pad_len = i - start - b64_len;
	if (pad_len > PK_PADDING_MAX) return 0;
	if (i != length) return 0;

	memcpy(k->user, data, user_len);
	k->user[user_len] = '\0';
	memcpy(k->encoded, data + start, b64_len + pad_len);
	k->encoded[b64_len + pad_len] = '\0';
	return 1;
}

/* DLT_PPP: offset of the IPv4 header after the PPP header, which is 4 bytes
 * with HDLC-like framing (ff 03 00 21) and 2 without it (00 21), or
 * PK_NO_OFFSET when the frame does not carry IPv4. */
size_t PortKnock_ppp_offset(const unsigned char *pkt, size_t caplen)
{
	if (caplen >= 4 && pkt[0] == 0xff && pkt[1] == 0x03)
		return (pkt[2] == 0x00 && pkt[3] == 0x21) ? 4 : PK_NO_OFFSET;
	if (caplen >= 2 && pkt[0] == 0x00 && pkt[1] == 0x21) return 2;
	return PK_NO_OFFSET;
}

/* Parses one captured frame whose IPv4 header starts at ip_offset. Every
 * header field is read only after checking that it lies within caplen.
 * Returns PK_ACCEPT and fills *k for a well-formed knock to udp_port. */
int PortKnock_parse_packet(const unsigned char *pkt, size_t caplen,
	size_t ip_offset, uint16_t udp_port, PortKnockKnock *k)
{
	const unsigned char *ip, *udp;
	size_t avail, ihl, ip_len, udp_len;

	if (caplen < ip_offset || caplen - ip_offset < IPV4_MIN_HEADER) return PK_TRUNCATED;
	ip = pkt + ip_offset;
	avail = caplen - ip_offset;

	if ((ip[0] >> 4) != 4) return PK_NOT_IPV4;
	ihl = (size_t)(ip[0] & 0x0f) * 4;
	if (ihl < IPV4_MIN_HEADER) return PK_BAD_IHL;
	if (avail < ihl + UDP_HEADER) return PK_TRUNCATED;

	/* The frame may carry link-layer padding: trust the IP total length,
	 * but only when it lies within the captured data */
	ip_len = get_be16(ip + 2);
	if (ip_len < ihl + UDP_HEADER) return PK_BAD_LENGTH;
	if (ip_len > avail) return PK_TRUNCATED;
	if (get_be16(ip + 6) & 0x3fff) return PK_FRAGMENT;	/* MF flag or fragment offset */
	if (ip[9] != IPPROTO_UDP) return PK_NOT_UDP;

	udp = ip + ihl;
	if (get_be16(udp + 2) != udp_port) return PK_WRONG_PORT;
	udp_len = get_be16(udp + 4);
	if (udp_len < UDP_HEADER || udp_len > ip_len - ihl) return PK_BAD_LENGTH;

	memcpy(&k->src, ip + 12, sizeof(k->src));
	if (!PortKnock_parse_payload(udp + UDP_HEADER, udp_len - UDP_HEADER, k))
		return PK_BAD_PAYLOAD;
	return PK_ACCEPT;
}

/* Per-source rate limit over a small fixed table. Returns 1 when a knock
 * from addr (network order) at now_ms may be processed, 0 when the same
 * source knocked less than PK_RATE_INTERVAL_MS ago. A dropped knock does not
 * extend the interval. When the table is full the least recent source is
 * forgotten. */
int PortKnock_rate_allow(PortKnockRateSlot *table, size_t slots, uint32_t addr, uint64_t now_ms)
{
	size_t i, victim = 0;

	for (i = 0; i < slots; i++) {
		if (table[i].used && table[i].addr == addr) {
			if (now_ms - table[i].last_ms < PK_RATE_INTERVAL_MS) return 0;
			table[i].last_ms = now_ms;
			return 1;
		}
	}
	for (i = 0; i < slots; i++) {
		if (!table[i].used) {
			victim = i;
			break;
		}
		if (table[i].last_ms < table[victim].last_ms) victim = i;
	}
	table[victim].used = 1;
	table[victim].addr = addr;
	table[victim].last_ms = now_ms;
	return 1;
}

#ifndef UNIT_TEST

typedef struct
{
	/* Command-line options */
	char * net_interface;
	char * command;
	char * pidfile;
	unsigned short udp_port;

	FILE * logfile;
	pcap_t * pcap_handle;
	unsigned int ip_offset;
	int ppp;		/* DLT_PPP: the offset depends on the framing of each frame */
	int pidfile_written;

	PortKnockRateSlot rate[PK_RATE_SLOTS];
	unsigned int children;
	unsigned long dropped_rate;
	unsigned long dropped_children;
	unsigned long dropped_fork;
} PortKnock;

static volatile sig_atomic_t got_signal = 0;

static int logprintf(FILE *, const char *, ...) __attribute__((format(printf, 2, 3)));

static void signal_handler(int sig)
{
	got_signal = sig;
}

static void install_signal(int sig, void (*handler)(int))
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;	/* no SA_RESTART: select() must return on signals */
	sigaction(sig, &sa, NULL);
}

static uint64_t monotonic_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int logprintf(FILE * hLog, const char * s, ...)
{
	time_t now;
	struct tm fields;
	va_list ap;
	int result;

	if (hLog == NULL) return 0;
	now = time(NULL);
	localtime_r(&now, &fields);
	fprintf(hLog, "%04d-%02d-%02d %02d:%02d:%02d (PID=%ld) : ",
		fields.tm_year + 1900, fields.tm_mon + 1, fields.tm_mday,
		fields.tm_hour, fields.tm_min, fields.tm_sec, (long)getpid());

	va_start(ap, s);
	result = vfprintf(hLog, s, ap);
	va_end(ap);
	fflush(hLog);
	return result;
}

static PortKnock * PortKnock_new(void)
{
	PortKnock * pk = calloc(1, sizeof(PortKnock));

	if (pk == NULL) {
		perror("udp-portknock: calloc");
		exit(1);
	}
	return pk;
}

static void PortKnock_delete(PortKnock * pk)
{
	if (pk->pcap_handle != NULL) pcap_close(pk->pcap_handle);
	if (pk->pidfile_written) unlink(pk->pidfile);
	if (pk->logfile != NULL) fclose(pk->logfile);
	free(pk->command);
	free(pk->net_interface);
	free(pk->pidfile);
	free(pk);
}

static int parse_port(const char * s, unsigned short * port)
{
	char * end;
	unsigned long v;

	errno = 0;
	v = strtoul(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0' || s[0] == '-' || v < 1 || v > 65535) return 0;
	*port = (unsigned short)v;
	return 1;
}

static int valid_interface(const char * s)
{
	size_t len = strlen(s);

	return len > 0 && len < IFNAMSIZ && strchr(s, '/') == NULL && s[0] != '.' && s[0] != '-';
}

/*
 -i interface to listen on
 -s program to run on a valid knock (absolute path)
 -p UDP port to listen on
 -P PID file (default /run/udp-portknock-<interface>.pid)
*/
static int PortKnock_fill_parameters(PortKnock * pk, int argc, char * const argv[])
{
	int option;

	while ((option = getopt(argc, argv, "i:s:p:P:")) != -1) {
		switch (option) {
		case 'i':
			free(pk->net_interface);
			pk->net_interface = strdup(optarg);
			break;
		case 's':
			free(pk->command);
			pk->command = strdup(optarg);
			break;
		case 'p':
			if (!parse_port(optarg, &pk->udp_port)) {
				fprintf(stderr, "%s: invalid UDP port '%s'.\n", argv[0], optarg);
				return 0;
			}
			break;
		case 'P':
			free(pk->pidfile);
			pk->pidfile = strdup(optarg);
			break;
		default:
			return 0;
		}
	}
	return 1;
}

static int PortKnock_open_log(PortKnock * pk)
{
	int handle = open(LOGFILE_PATH, O_CREAT | O_APPEND | O_WRONLY | O_CLOEXEC | O_NOFOLLOW,
		S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);

	if (handle < 0) return 0;
	pk->logfile = fdopen(handle, "a");
	if (pk->logfile == NULL) {
		close(handle);
		return 0;
	}
	return 1;
}

/* Sends stdout/stderr (and so the validator output) to the log file */
static void PortKnock_redirect_output(PortKnock * pk)
{
	int handle = fileno(pk->logfile);

	dup2(handle, 1);
	dup2(handle, 2);
}

static void PortKnock_write_pidfile(PortKnock * pk)
{
	char buf[32];
	int fd, len;

	fd = open(pk->pidfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
		S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	if (fd < 0) {
		logprintf(pk->logfile, "WARN: unable to write PID file %s - %s\n", pk->pidfile, strerror(errno));
		return;
	}
	len = snprintf(buf, sizeof(buf), "%ld\n", (long)getpid());
	if (write(fd, buf, (size_t)len) == len) pk->pidfile_written = 1;
	close(fd);
}

static int PortKnock_setup(PortKnock * pk)
{
	char filter_source[64];
	char errbuf[PCAP_ERRBUF_SIZE];
	struct bpf_program filter_compiled;
	int datalink, fd, ret;

	errbuf[0] = '\0';
	if (NULL == (pk->pcap_handle = pcap_create(pk->net_interface, errbuf))) {
		fprintf(stderr, "FATAL: unable to listen to interface %s - %s\n", pk->net_interface, errbuf);
		return 0;
	}
	/* Immediate mode: with TPACKET_V3 and no timeout, libpcap would hold
	 * single knock packets until a whole buffer block fills up */
	if (pcap_set_snaplen(pk->pcap_handle, 65535) != 0 ||
		pcap_set_promisc(pk->pcap_handle, 0) != 0 ||
		pcap_set_immediate_mode(pk->pcap_handle, 1) != 0) {
		fprintf(stderr, "FATAL: unable to configure capture on %s\n", pk->net_interface);
		return 0;
	}
	if ((ret = pcap_activate(pk->pcap_handle)) < 0) {
		fprintf(stderr, "FATAL: unable to listen to interface %s - %s\n",
			pk->net_interface, pcap_geterr(pk->pcap_handle));
		return 0;
	}
	snprintf(filter_source, sizeof(filter_source), "ip and udp port %u", pk->udp_port);
	if (pcap_compile(pk->pcap_handle, &filter_compiled, filter_source, 1, PCAP_NETMASK_UNKNOWN) < 0) {
		fprintf(stderr, "FATAL: unable to prepare filter '%s' on interface %s - %s\n",
			filter_source, pk->net_interface, pcap_geterr(pk->pcap_handle));
		return 0;
	}
	if (pcap_setfilter(pk->pcap_handle, &filter_compiled) < 0) {
		fprintf(stderr, "FATAL: unable to apply filter '%s' on interface %s - %s\n",
			filter_source, pk->net_interface, pcap_geterr(pk->pcap_handle));
		pcap_freecode(&filter_compiled);
		return 0;
	}
	pcap_freecode(&filter_compiled);
	if (pcap_setnonblock(pk->pcap_handle, 1, errbuf) < 0) {
		fprintf(stderr, "FATAL: unable to set nonblocking mode on %s - %s\n", pk->net_interface, errbuf);
		return 0;
	}
	fd = pcap_get_selectable_fd(pk->pcap_handle);
	if (fd < 0) {
		fprintf(stderr, "FATAL: interface %s has no selectable descriptor\n", pk->net_interface);
		return 0;
	}
	/* The validator must not inherit the capture socket */
	fcntl(fd, F_SETFD, fcntl(fd, F_GETFD) | FD_CLOEXEC);

	/* Offset at which the IP header starts */
	switch ((datalink = pcap_datalink(pk->pcap_handle))) {
	case DLT_EN10MB:
		pk->ip_offset = 14;
		break;
	case DLT_IEEE802:
		pk->ip_offset = 22;
		break;
	case DLT_FDDI:
		pk->ip_offset = 21;
		break;
	case DLT_PPP:
		pk->ip_offset = 4;
		pk->ppp = 1;
		break;
	case DLT_NULL:
		pk->ip_offset = 4;
		break;
	case DLT_RAW:
		pk->ip_offset = 0;
		break;
	case DLT_LINUX_SLL:
		pk->ip_offset = 16;
		break;
	default:
		fprintf(stderr, "WARN: unknown datalink type %d, using IP offset 0\n", datalink);
		pk->ip_offset = 0;
	}
	return 1;
}

static void PortKnock_reap(PortKnock * pk)
{
	int status;

	while (waitpid(-1, &status, WNOHANG) > 0) {
		if (pk->children > 0) pk->children--;
	}
}

static void PortKnock_spawn(PortKnock * pk, const PortKnockKnock * k)
{
	char source[INET_ADDRSTRLEN];
	char * child_argv[6];
	pid_t child_pid;

	if (!PortKnock_rate_allow(pk->rate, PK_RATE_SLOTS, k->src.s_addr, monotonic_ms())) {
		pk->dropped_rate++;
		return;
	}
	PortKnock_reap(pk);
	if (pk->children >= PK_MAX_CHILDREN) {
		pk->dropped_children++;
		return;
	}
	if (inet_ntop(AF_INET, &k->src, source, sizeof(source)) == NULL) return;

	child_argv[0] = pk->command;
	child_argv[1] = pk->net_interface;
	child_argv[2] = source;
	child_argv[3] = (char *)k->user;
	child_argv[4] = (char *)k->encoded;
	child_argv[5] = NULL;

	child_pid = fork();
	if (child_pid < 0) {
		pk->dropped_fork++;
		logprintf(pk->logfile, "ERR: failed to fork() for handler command - %s\n", strerror(errno));
	} else if (child_pid == 0) {
		/* Handlers revert to default on exec; restore them before it anyway */
		install_signal(SIGTERM, SIG_DFL);
		install_signal(SIGQUIT, SIG_DFL);
		install_signal(SIGINT,  SIG_DFL);
		install_signal(SIGHUP,  SIG_DFL);

		execv(pk->command, child_argv);
		logprintf(pk->logfile, "ERR: failed to execv() command %s - %s\n", pk->command, strerror(errno));
		_exit(127);
	} else {
		pk->children++;
	}
}

static void PortKnock_packet(u_char * data, const struct pcap_pkthdr * packet_info, const u_char * packet_data)
{
	PortKnock * pk = (PortKnock *)data;
	PortKnockKnock k;

	size_t offset = pk->ip_offset;

	if (pk->ppp) {
		offset = PortKnock_ppp_offset(packet_data, packet_info->caplen);
		if (offset == PK_NO_OFFSET) return;
	}
	if (PortKnock_parse_packet(packet_data, packet_info->caplen, offset,
			pk->udp_port, &k) != PK_ACCEPT)
		return;
	PortKnock_spawn(pk, &k);
}

static void PortKnock_report_drops(PortKnock * pk)
{
	if (pk->dropped_rate + pk->dropped_children + pk->dropped_fork == 0) return;
	logprintf(pk->logfile, "WARN: dropped knocks in the last period: %lu rate limited, "
		"%lu over the %d concurrent handlers, %lu fork failures\n",
		pk->dropped_rate, pk->dropped_children, PK_MAX_CHILDREN, pk->dropped_fork);
	pk->dropped_rate = pk->dropped_children = pk->dropped_fork = 0;
}

static int PortKnock_run(PortKnock * pk)
{
	int pcap_socket = pcap_get_selectable_fd(pk->pcap_handle);
	uint64_t last_report = monotonic_ms();
	fd_set fdset;
	struct timeval tv;
	int status = 0;

	logprintf(pk->logfile, "Starting UDP port listening...\n");
	while (got_signal == 0 || got_signal == SIGHUP) {
		int ret;

		if (got_signal == SIGHUP) {
			/* logrotate asks to close and reopen the log file */
			logprintf(pk->logfile, "SIGHUP received, closing and reopening logfile...\n");
			fclose(pk->logfile);
			pk->logfile = NULL;
			if (!PortKnock_open_log(pk)) {
				status = 1;
				break;
			}
			PortKnock_redirect_output(pk);
			if (got_signal == SIGHUP) got_signal = 0;
			logprintf(pk->logfile, "SIGHUP received, logfile reopening successful...\n");
			continue;
		}

		tv.tv_sec = 0;
		tv.tv_usec = 250000;
		FD_ZERO(&fdset);
		FD_SET(pcap_socket, &fdset);
		ret = select(pcap_socket + 1, &fdset, NULL, NULL, &tv);
		if (ret > 0) {
			int n = 0;

			while (got_signal == 0 &&
				(n = pcap_dispatch(pk->pcap_handle, -1, PortKnock_packet, (u_char *)pk)) > 0);
			if (got_signal == 0 && n == PCAP_ERROR) {
				logprintf(pk->logfile, "FATAL: capture failed on %s - %s\n",
					pk->net_interface, pcap_geterr(pk->pcap_handle));
				status = 1;
				break;
			}
		} else if (ret < 0 && errno != EINTR) {
			logprintf(pk->logfile, "FATAL: select() failed - %s\n", strerror(errno));
			status = 1;
			break;
		}
		PortKnock_reap(pk);
		if (monotonic_ms() - last_report >= PK_DROP_REPORT_SECS * 1000u) {
			PortKnock_report_drops(pk);
			last_report = monotonic_ms();
		}
	}
	PortKnock_report_drops(pk);
	if (got_signal != 0)
		logprintf(pk->logfile, "Stopping UDP port listening due to signal %d...\n", (int)got_signal);
	return status;
}

int main(int argc, char * argv[])
{
	PortKnock * pk;
	int status;

	/* Check that program runs as root, required for libpcap */
	if (getuid() != 0) {
		fprintf(stderr, "%s: interface listening requires root privileges.\n", argv[0]);
		return 1;
	}

	pk = PortKnock_new();
	if (!PortKnock_fill_parameters(pk, argc, argv)) {
		fprintf(stderr, "usage: %s -i interface -p udp-port -s /path/to/command [-P pidfile]\n", argv[0]);
		PortKnock_delete(pk);
		return 1;
	}
	if (pk->net_interface == NULL || !valid_interface(pk->net_interface)) {
		fprintf(stderr, "%s: must supply a valid network interface to listen to.\n", argv[0]);
		PortKnock_delete(pk);
		return 1;
	}
	if (pk->command == NULL || pk->command[0] != '/' || access(pk->command, X_OK) != 0) {
		fprintf(stderr, "%s: must supply the absolute path of an executable command to run on packet match.\n", argv[0]);
		PortKnock_delete(pk);
		return 1;
	}
	if (pk->udp_port == 0) {
		fprintf(stderr, "%s: must supply an UDP port to listen to.\n", argv[0]);
		PortKnock_delete(pk);
		return 1;
	}
	if (pk->pidfile == NULL) {
		size_t len = strlen(PIDFILE_DIR "/udp-portknock-.pid") + strlen(pk->net_interface) + 1;

		pk->pidfile = malloc(len);
		if (pk->pidfile == NULL) {
			PortKnock_delete(pk);
			return 1;
		}
		snprintf(pk->pidfile, len, PIDFILE_DIR "/udp-portknock-%s.pid", pk->net_interface);
	}

	/* Errors up to here reach the caller's stderr and exit status */
	if (!PortKnock_open_log(pk)) {
		fprintf(stderr, "%s: unable to open %s - %s\n", argv[0], LOGFILE_PATH, strerror(errno));
		PortKnock_delete(pk);
		return 1;
	}
	if (!PortKnock_setup(pk)) {
		PortKnock_delete(pk);
		return 1;
	}

	/* Become a daemon */
	if (daemon(0, 0) < 0) {
		fprintf(stderr, "%s: failed to daemonize.\n", argv[0]);
		PortKnock_delete(pk);
		return 1;
	}
	PortKnock_redirect_output(pk);
	PortKnock_write_pidfile(pk);
	logprintf(pk->logfile, "Listening on %s UDP port %u, will run %s on valid port knock.\n",
		pk->net_interface, pk->udp_port, pk->command);

	install_signal(SIGTERM, signal_handler);
	install_signal(SIGQUIT, signal_handler);
	install_signal(SIGINT,  signal_handler);
	install_signal(SIGHUP,  signal_handler);

	status = PortKnock_run(pk);

	logprintf(pk->logfile, "Shutting down...\n");
	install_signal(SIGTERM, SIG_DFL);
	install_signal(SIGQUIT, SIG_DFL);
	install_signal(SIGINT,  SIG_DFL);
	install_signal(SIGHUP,  SIG_DFL);

	PortKnock_delete(pk);
	return status;
}

#endif /* UNIT_TEST */
