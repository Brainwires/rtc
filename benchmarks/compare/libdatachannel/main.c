// bench-libdatachannel: the libdatachannel driver of the comparison harness
// (benchmarks/compare/README.md), on libdatachannel's C API (rtc/rtc.h).
//
// One rtcPeerConnection per side, bound to 127.0.0.1 (libjuice), negotiation by hand
// (disableAutoNegotiation) with descriptions exchanged once gathering is complete. Callbacks run
// on libdatachannel's thread pool. Throughput: fill while rtcGetBufferedAmount is under the high
// watermark, again on the buffered-amount-low callback. Media: raw RTP written with
// rtcSendMessage on a send-only VP8 track that chains the RTCP SR reporter and the NACK
// responder; the receiving track chains the RTCP receiving session (as libdatachannel's
// media-sender and media-receiver examples do). The forwarder rewrites SSRC and payload type
// and writes each packet to every subscriber's track. No allocation counting (no allocator
// hook here): `--count-allocs` reports n/a.
//
// Command line, JSON and metrics: the same as the Rust drivers (benchmarks/compare/common).

#include <rtc/rtc.h>

#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#define STACK "libdatachannel"
#define VERSION "v0.25.0"
#define HIGH_WATER (1024 * 1024)
#define LOW_WATER (512 * 1024)
#define PACING_TICK_NS 10000000LL
#define RTT_WARMUP 100
#define CONCURRENCY 50
#define VP8_PT 96
#define SDP_MAX 65536

// ---- arguments ----

static struct {
	const char *scenario;
	int size, conns, count, pps, receivers, participants;
	bool unordered, count_allocs;
	double seconds, warmup, timeout;
} A;

static double started;
static uint64_t started_ns;

static uint64_t raw_mono_ns(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t now_ns(void) {
	uint64_t cur = raw_mono_ns();
	return cur > started_ns ? cur - started_ns : 1ULL;
}

static double now_s(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void sleep_s(double s) {
	if (s <= 0)
		return;
	struct timespec ts = {(time_t)s, (long)((s - (double)(time_t)s) * 1e9)};
	while (nanosleep(&ts, &ts) != 0) {
	}
}

static double cpu_seconds(void) {
	struct rusage ru;
	if (getrusage(RUSAGE_SELF, &ru) != 0)
		return 0;
	return (double)ru.ru_utime.tv_sec + (double)ru.ru_utime.tv_usec / 1e6 +
	       (double)ru.ru_stime.tv_sec + (double)ru.ru_stime.tv_usec / 1e6;
}

// A KiB field of a /proc file, or -1.
static long long status_field(const char *file, const char *field) {
	FILE *f = fopen(file, "r");
	if (!f)
		return -1;
	char line[256];
	long long v = -1;
	size_t n = strlen(field);
	while (fgets(line, sizeof line, f)) {
		if (strncmp(line, field, n) == 0) {
			v = atoll(line + n);
			break;
		}
	}
	fclose(f);
	return v;
}

static long long rss_kib(void) { return status_field("/proc/self/status", "VmRSS:"); }
static long long pss_kib(void) { return status_field("/proc/self/smaps_rollup", "Pss:"); }

// ---- the JSON line ----

static char metrics[4096];
static size_t metrics_len;

static void put(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void put(const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	metrics_len += (size_t)vsnprintf(metrics + metrics_len, sizeof metrics - metrics_len, fmt, ap);
	va_end(ap);
}

static void put_num(const char *key, double v) {
	if (isnan(v) || isinf(v))
		put("%s\"%s\":null", metrics_len ? "," : "", key);
	else
		put("%s\"%s\":%.12g", metrics_len ? "," : "", key, v);
}

static void put_kib(const char *key, long long v) {
	if (v < 0)
		put("%s\"%s\":null", metrics_len ? "," : "", key);
	else
		put("%s\"%s\":%lld", metrics_len ? "," : "", key, v);
}

static void print_params(void) {
	const char *s = A.scenario ? A.scenario : "";
	printf("\"params\":{\"count_allocs\":%s", A.count_allocs ? "true" : "false");
	if (!strcmp(s, "throughput"))
		printf(",\"size\":%d,\"conns\":%d,\"ordered\":%s,\"seconds\":%g", A.size, A.conns,
		       A.unordered ? "false" : "true", A.seconds);
	else if (!strcmp(s, "rtt"))
		printf(",\"size\":%d,\"count\":%d", A.size, A.count);
	else if (!strcmp(s, "media"))
		printf(",\"size\":%d,\"conns\":%d,\"pps\":%d,\"seconds\":%g", A.size, A.conns, A.pps,
		       A.seconds);
	else if (!strcmp(s, "forward"))
		printf(",\"size\":%d,\"receivers\":%d,\"pps\":%d,\"seconds\":%g", A.size, A.receivers,
		       A.pps, A.seconds);
	else if (!strcmp(s, "room"))
		printf(",\"participants\":%d,\"size\":%d,\"pps\":%d,\"seconds\":%g", A.participants, A.size,
		       A.pps, A.seconds);
	else if (!strcmp(s, "setup") || !strcmp(s, "failover"))
		printf(",\"count\":%d", A.count);
	else if (!strcmp(s, "idle"))
		printf(",\"conns\":%d,\"seconds\":%g", A.conns, A.seconds);
	printf("}");
}

// Prints the run's JSON and exits: status "ok" (0), "na" (3) or "error" (1).
static void emit(const char *status, const char *reason) {
	printf("{\"stack\":\"%s\",\"version\":\"%s\",\"scenario\":\"%s\",", STACK, VERSION,
	       A.scenario ? A.scenario : "");
	print_params();
	printf(",\"status\":\"%s\",\"reason\":", status);
	if (reason)
		printf("\"%s\"", reason);
	else
		printf("null");
	printf(",\"metrics\":");
	if (!strcmp(status, "ok"))
		printf("{%s}", metrics);
	else
		printf("null");
	long long rss = rss_kib(), pss = pss_kib(), peak = status_field("/proc/self/status", "VmHWM:"),
	          threads = status_field("/proc/self/status", "Threads:");
	printf(",\"process\":{\"wall_s\":%.3f,\"cpu_s\":%.3f", now_s() - started, cpu_seconds());
	printf(rss < 0 ? ",\"rss_kib\":null" : ",\"rss_kib\":%lld", rss);
	printf(pss < 0 ? ",\"pss_kib\":null" : ",\"pss_kib\":%lld", pss);
	printf(peak < 0 ? ",\"peak_rss_kib\":null" : ",\"peak_rss_kib\":%lld", peak);
	printf(threads < 0 ? ",\"threads\":null" : ",\"threads\":%lld", threads);
	printf("}}\n");
	fflush(stdout);
	_exit(!strcmp(status, "ok") ? 0 : !strcmp(status, "na") ? 3 : 1);
}

static int parse_args(int argc, char **argv) {
	if (argc < 2)
		return -1;
	A.scenario = argv[1];
	const char *known[] = {"throughput", "rtt", "media", "forward", "room", "setup", "failover",
	                       "idle"};
	bool ok = false;
	for (size_t i = 0; i < sizeof known / sizeof *known; i++)
		ok |= !strcmp(A.scenario, known[i]);
	if (!ok)
		return -1;
	A.size = 1024, A.conns = 1;
	A.count = (!strcmp(A.scenario, "setup") || !strcmp(A.scenario, "failover")) ? 20 : 1000;
	A.pps = 1000, A.receivers = 1, A.participants = 10, A.seconds = 10, A.warmup = 2,
	A.timeout = 60;
	for (int i = 2; i < argc; i++) {
		const char *f = argv[i];
		if (!strcmp(f, "--unordered")) {
			A.unordered = true;
			continue;
		}
		if (!strcmp(f, "--count-allocs")) {
			A.count_allocs = true;
			continue;
		}
		if (i + 1 >= argc)
			return -1;
		const char *v = argv[++i];
		if (!strcmp(f, "--size"))
			A.size = atoi(v);
		else if (!strcmp(f, "--conns"))
			A.conns = atoi(v);
		else if (!strcmp(f, "--count"))
			A.count = atoi(v);
		else if (!strcmp(f, "--pps"))
			A.pps = atoi(v);
		else if (!strcmp(f, "--receivers"))
			A.receivers = atoi(v);
		else if (!strcmp(f, "--participants"))
			A.participants = atoi(v);
		else if (!strcmp(f, "--seconds"))
			A.seconds = atof(v);
		else if (!strcmp(f, "--warmup"))
			A.warmup = atof(v);
		else if (!strcmp(f, "--timeout"))
			A.timeout = atof(v);
		else
			return -1;
	}
	if (A.size < 8 || A.conns < 1 || A.count < 1 || A.pps < 1 || A.receivers < 1)
		return -1;
	if ((!strcmp(A.scenario, "forward") || !strcmp(A.scenario, "room")) && A.size < 16)
		return -1;
	if (!strcmp(A.scenario, "room") && A.participants < 2)
		return -1;
	return 0;
}

// ---- peers ----

enum role { PLAIN, BULK, SINK, ECHO, PINGER, FORWARDER };

struct lat_rec {
	pthread_mutex_t lock;
	uint32_t *samples;
	int len, cap;
	unsigned long long seen, stride;
	int64_t prev_transit;
	double jitter_ns;
	unsigned long long jitter_count;
};

struct peer {
	int pc, dc, tr;
	enum role role;
	atomic_int connected, open, gathered, failed;
	struct lat_rec *lat;
};

struct out {
	int tr;
	uint32_t ssrc;
};

static atomic_ullong g_bytes, g_msgs, g_sent;
static atomic_int g_collect_lat;
static bool g_stamp_payload;
static char *g_message;
static struct out *g_outs;
static int g_nouts;

static int recommended_cap(int num_receivers) {
	if (num_receivers < 1)
		num_receivers = 1;
	int c = 200000 / num_receivers;
	if (c < 256)
		return 256;
	if (c > 50000)
		return 50000;
	return c;
}

static struct lat_rec *lat_rec_new(unsigned long long expected, int max_samples) {
	struct lat_rec *r = calloc(1, sizeof *r);
	pthread_mutex_init(&r->lock, NULL);
	int cap = max_samples > 0 ? max_samples : 1;
	if (expected > 0 && expected < (unsigned long long)cap)
		cap = (int)expected;
	r->samples = malloc((size_t)cap * sizeof(uint32_t));
	r->cap = cap;
	r->stride = expected > (unsigned long long)cap ? expected / (unsigned long long)cap : 1ULL;
	if (r->stride < 1)
		r->stride = 1;
	return r;
}

static void lat_rec_record(struct lat_rec *r, const char *message, int size) {
	if (!r || size < 12)
		return;
	int hdr_len = 12 + ((uint8_t)message[0] & 0x0f) * 4;
	if ((uint8_t)message[0] & 0x10) {
		if (hdr_len + 4 > size)
			return;
		uint16_t ext_words = (uint16_t)(((uint8_t)message[hdr_len + 2] << 8) |
		                                (uint8_t)message[hdr_len + 3]);
		hdr_len += 4 + (int)ext_words * 4;
	}
	if (hdr_len + 8 > size)
		return;
	uint64_t send_ns = 0;
	for (int i = 0; i < 8; i++)
		send_ns |= ((uint64_t)(uint8_t)message[hdr_len + i]) << (8 * i);
	if (send_ns == 0)
		return;
	uint64_t recv_ns = now_ns();
	int64_t transit = (int64_t)recv_ns - (int64_t)send_ns;
	pthread_mutex_lock(&r->lock);
	if (r->jitter_count > 0) {
		double d = fabs((double)(transit - r->prev_transit));
		r->jitter_ns += (d - r->jitter_ns) / 16.0;
	}
	r->prev_transit = transit;
	r->jitter_count++;
	unsigned long long idx = r->seen++;
	if (idx % r->stride == 0 && r->len < r->cap) {
		uint64_t lat_ns = recv_ns > send_ns ? recv_ns - send_ns : 0;
		uint64_t tenths = (lat_ns + 50) / 100;
		if (tenths > UINT32_MAX)
			tenths = UINT32_MAX;
		r->samples[r->len++] = (uint32_t)tenths;
	}
	pthread_mutex_unlock(&r->lock);
}

static int cmp_u32(const void *x, const void *y) {
	uint32_t a = *(const uint32_t *)x, b = *(const uint32_t *)y;
	return (a > b) - (a < b);
}

static void emit_fwd_latency_metrics(struct lat_rec **recs, int nrecs, bool jitter_only) {
	size_t total = 0;
	double jsum = 0;
	int jcnt = 0;
	for (int i = 0; i < nrecs; i++) {
		if (!recs[i])
			continue;
		pthread_mutex_lock(&recs[i]->lock);
		total += (size_t)recs[i]->len;
		if (recs[i]->jitter_count >= 2) {
			jsum += recs[i]->jitter_ns / 1000.0;
			jcnt++;
		}
		pthread_mutex_unlock(&recs[i]->lock);
	}
	if (!jitter_only && total > 0) {
		uint32_t *all = malloc(total * sizeof(uint32_t));
		size_t off = 0;
		for (int i = 0; i < nrecs; i++) {
			if (!recs[i])
				continue;
			pthread_mutex_lock(&recs[i]->lock);
			size_t n = (size_t)recs[i]->len;
			if (n > 0 && off + n <= total) {
				memcpy(all + off, recs[i]->samples, n * sizeof(uint32_t));
				off += n;
			}
			pthread_mutex_unlock(&recs[i]->lock);
		}
		total = off;
		if (total > 0) {
			qsort(all, total, sizeof(uint32_t), cmp_u32);
			const double qs[] = {0.50, 0.95, 0.99, 0.999};
			const char *keys[] = {"fwd_p50_us", "fwd_p95_us", "fwd_p99_us", "fwd_p999_us"};
			for (int k = 0; k < 4; k++) {
				size_t rank = (size_t)ceil(qs[k] * (double)total);
				if (rank < 1)
					rank = 1;
				if (rank > total)
					rank = total;
				put_num(keys[k], round((double)all[rank - 1]) / 10.0);
			}
		}
		free(all);
	}
	if (jcnt > 0)
		put_num(jitter_only ? "jitter_us" : "fwd_jitter_us",
		        round((jsum / (double)jcnt) * 100.0) / 100.0);
}

// The echo the pinger is waiting for.
static pthread_mutex_t g_echo_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_echo_cond = PTHREAD_COND_INITIALIZER;
static unsigned long long g_echo_seq = ~0ULL;
static double g_echo_at;

static uint64_t seq_of(const char *data) {
	uint64_t v = 0;
	for (int i = 0; i < 8; i++)
		v = (v << 8) | (uint8_t)data[i];
	return v;
}

static void make_payload(char *buf, int size, uint64_t seq) {
	for (int i = 0; i < size; i++)
		buf[i] = (char)(uint8_t)((uint8_t)i * 31);
	for (int i = 0; i < 8; i++)
		buf[i] = (char)(uint8_t)(seq >> (56 - 8 * i));
}

static void fill(int dc) {
	while (rtcGetBufferedAmount(dc) < HIGH_WATER)
		if (rtcSendMessage(dc, g_message, A.size) < 0)
			return;
}

static void on_state(int pc, rtcState state, void *ptr) {
	(void)pc;
	struct peer *p = ptr;
	if (state == RTC_CONNECTED)
		atomic_store(&p->connected, 1);
	else if (state == RTC_FAILED)
		atomic_store(&p->failed, 1);
}

static void on_gathering(int pc, rtcGatheringState state, void *ptr) {
	(void)pc;
	if (state == RTC_GATHERING_COMPLETE)
		atomic_store(&((struct peer *)ptr)->gathered, 1);
}

static void on_open(int id, void *ptr) {
	struct peer *p = ptr;
	atomic_store(&p->open, 1);
	if (p->role == BULK) {
		rtcSetBufferedAmountLowThreshold(id, LOW_WATER);
		fill(id);
	}
}

static void on_low(int id, void *ptr) {
	if (((struct peer *)ptr)->role == BULK)
		fill(id);
}

static void on_message(int id, const char *message, int size, void *ptr) {
	struct peer *p = ptr;
	int n = size < 0 ? (int)strlen(message) : size;
	switch (p->role) {
	case SINK:
		atomic_fetch_add_explicit(&g_bytes, (unsigned long long)n, memory_order_relaxed);
		atomic_fetch_add_explicit(&g_msgs, 1, memory_order_relaxed);
		break;
	case ECHO:
		rtcSendMessage(id, message, size);
		break;
	case PINGER:
		if (n >= 8) {
			double at = now_s();
			pthread_mutex_lock(&g_echo_lock);
			g_echo_seq = seq_of(message);
			g_echo_at = at;
			pthread_cond_signal(&g_echo_cond);
			pthread_mutex_unlock(&g_echo_lock);
		}
		break;
	default:
		break;
	}
}

static void on_data_channel(int pc, int dc, void *ptr) {
	(void)pc;
	struct peer *p = ptr;
	p->dc = dc;
	rtcSetUserPointer(dc, p);
	rtcSetMessageCallback(dc, on_message);
	atomic_store(&p->open, 1); // announced open
}

static void on_track_message(int tr, const char *message, int size, void *ptr) {
	(void)tr;
	struct peer *p = ptr;
	if (size < 12)
		return;
	uint8_t pt = (uint8_t)message[1] & 0x7f;
	if (pt >= 64 && pt <= 95)
		return; // RTCP (RFC 5761 section 4)
	if (p->role == SINK) {
		atomic_fetch_add_explicit(&g_bytes, (unsigned long long)size, memory_order_relaxed);
		atomic_fetch_add_explicit(&g_msgs, 1, memory_order_relaxed);
		if (p->lat && atomic_load_explicit(&g_collect_lat, memory_order_relaxed))
			lat_rec_record(p->lat, message, size);
	} else if (p->role == FORWARDER) {
		char buf[2048];
		if (size > (int)sizeof buf)
			return;
		memcpy(buf, message, (size_t)size);
		for (int i = 0; i < g_nouts; i++) {
			uint32_t s = g_outs[i].ssrc;
			buf[1] = (char)(((uint8_t)message[1] & 0x80) | VP8_PT);
			buf[8] = (char)(s >> 24), buf[9] = (char)(s >> 16), buf[10] = (char)(s >> 8),
			buf[11] = (char)s;
			rtcSendMessage(g_outs[i].tr, buf, size);
		}
	}
}

static void on_track(int pc, int tr, void *ptr) {
	(void)pc;
	struct peer *p = ptr;
	p->tr = tr;
	rtcSetUserPointer(tr, p);
	rtcChainRtcpReceivingSession(tr);
	rtcSetMessageCallback(tr, on_track_message);
}

static struct peer *new_peer(enum role role) {
	struct peer *p = calloc(1, sizeof *p);
	p->role = role;
	p->dc = p->tr = -1;
	rtcConfiguration c;
	memset(&c, 0, sizeof c);
	c.bindAddress = "127.0.0.1";
	c.disableAutoNegotiation = true;
	p->pc = rtcCreatePeerConnection(&c);
	if (p->pc < 0) {
		free(p);
		return NULL;
	}
	rtcSetUserPointer(p->pc, p);
	rtcSetStateChangeCallback(p->pc, on_state);
	rtcSetGatheringStateChangeCallback(p->pc, on_gathering);
	rtcSetDataChannelCallback(p->pc, on_data_channel);
	rtcSetTrackCallback(p->pc, on_track);
	return p;
}

static bool wait_flag(atomic_int *flag, atomic_int *failed, double until) {
	while (!atomic_load(flag)) {
		if ((failed && atomic_load(failed)) || now_s() > until)
			return false;
		usleep(100);
	}
	return true;
}

struct pair {
	struct peer *a, *b;
	uint32_t ssrc;
	uint16_t seq;
	unsigned long long done;
};

static char g_sdp[SDP_MAX];

// Connects a pair; 0 or -1.
static int connect_pair(struct pair *out, bool channel, bool ordered, bool video, enum role ra,
                        enum role rb, uint32_t ssrc) {
	double until = now_s() + A.timeout;
	struct peer *a = new_peer(ra), *b = new_peer(rb);
	if (!a || !b)
		return -1;
	if (video) {
		rtcTrackInit t;
		memset(&t, 0, sizeof t);
		t.direction = RTC_DIRECTION_SENDONLY;
		t.codec = RTC_CODEC_VP8;
		t.payloadType = VP8_PT;
		t.ssrc = ssrc;
		t.mid = "video";
		t.name = "video";
		t.msid = "bench";
		t.trackId = "video";
		a->tr = rtcAddTrackEx(a->pc, &t);
		if (a->tr < 0)
			return -1;
		rtcChainRtcpSrReporter(a->tr);
		rtcChainRtcpNackResponder(a->tr, 512);
	}
	if (channel) {
		rtcDataChannelInit d;
		memset(&d, 0, sizeof d);
		d.reliability.unordered = !ordered;
		a->dc = rtcCreateDataChannelEx(a->pc, "bench", &d);
		if (a->dc < 0)
			return -1;
		rtcSetUserPointer(a->dc, a);
		rtcSetOpenCallback(a->dc, on_open);
		rtcSetMessageCallback(a->dc, on_message);
		rtcSetBufferedAmountLowCallback(a->dc, on_low);
	}
	if (rtcSetLocalDescription(a->pc, "offer") < 0 || !wait_flag(&a->gathered, NULL, until) ||
	    rtcGetLocalDescription(a->pc, g_sdp, SDP_MAX) < 0 ||
	    rtcSetRemoteDescription(b->pc, g_sdp, "offer") < 0 ||
	    rtcSetLocalDescription(b->pc, "answer") < 0 || !wait_flag(&b->gathered, NULL, until) ||
	    rtcGetLocalDescription(b->pc, g_sdp, SDP_MAX) < 0 ||
	    rtcSetRemoteDescription(a->pc, g_sdp, "answer") < 0)
		return -1;
	if (!wait_flag(&a->connected, &a->failed, until) || !wait_flag(&b->connected, &b->failed, until))
		return -1;
	if (channel && (!wait_flag(&a->open, &a->failed, until) || !wait_flag(&b->open, &b->failed, until)))
		return -1;
	out->a = a, out->b = b, out->ssrc = ssrc, out->seq = 0, out->done = 0;
	return 0;
}

static void close_pair(struct pair *p) {
	rtcDeletePeerConnection(p->a->pc);
	rtcDeletePeerConnection(p->b->pc);
}

// ---- media pacing: one thread for every sender ----

static struct pair **g_senders;
static int g_nsenders;

static void *pacer(void *arg) {
	(void)arg;
	int len = 12 + A.size;
	char *pkt = malloc((size_t)len);
	make_payload(pkt + 12, A.size, 0);
	double start = now_s();
	for (;;) {
		struct timespec tick = {0, PACING_TICK_NS};
		nanosleep(&tick, NULL);
		unsigned long long owed = (unsigned long long)((now_s() - start) * A.pps);
		for (int i = 0; i < g_nsenders; i++) {
			struct pair *p = g_senders[i];
			for (; p->done < owed; p->done++) {
				p->seq++;
				uint32_t ts = (uint32_t)p->seq * 3000u;
				pkt[0] = (char)0x80;
				pkt[1] = (char)(0x80 | VP8_PT);
				pkt[2] = (char)(p->seq >> 8), pkt[3] = (char)p->seq;
				pkt[4] = (char)(ts >> 24), pkt[5] = (char)(ts >> 16), pkt[6] = (char)(ts >> 8),
				pkt[7] = (char)ts;
				pkt[8] = (char)(p->ssrc >> 24), pkt[9] = (char)(p->ssrc >> 16),
				pkt[10] = (char)(p->ssrc >> 8), pkt[11] = (char)p->ssrc;
				if (g_stamp_payload) {
					uint64_t ns = now_ns();
					for (int b = 0; b < 8; b++)
						pkt[12 + b] = (char)(uint8_t)(ns >> (8 * b));
				}
				if (rtcSendMessage(p->a->tr, pkt, len) >= 0)
					atomic_fetch_add_explicit(&g_sent, 1, memory_order_relaxed);
			}
		}
	}
	return NULL;
}

// ---- windows and metrics ----

struct snap {
	double at, cpu;
	unsigned long long bytes, msgs, sent;
};

static struct snap take(void) {
	struct snap s = {now_s(), cpu_seconds(), atomic_load(&g_bytes), atomic_load(&g_msgs),
	                 atomic_load(&g_sent)};
	return s;
}

static void window_metrics(struct snap a, struct snap b) {
	double wall = b.at - a.at, cpu = b.cpu - a.cpu;
	put_num("window_s", wall);
	put_num("cpu_s", cpu);
	put_num("cpu_cores", cpu / wall);
}

static void packet_metrics(struct snap a, struct snap b, unsigned long long receivers) {
	unsigned long long packets = b.msgs - a.msgs, expected = (b.sent - a.sent) * receivers;
	double wall = b.at - a.at, cpu = b.cpu - a.cpu;
	window_metrics(a, b);
	put_num("packets", (double)packets);
	put_num("expected", (double)expected);
	put_num("pps", (double)packets / wall);
	if (expected)
		put_num("delivered", (double)packets / (double)expected);
	if (packets)
		put_num("cpu_us_per_packet", cpu / (double)packets * 1e6);
	if (cpu > 0)
		put_num("packets_per_cpu_s", (double)packets / cpu);
}

static int cmp_double(const void *x, const void *y) {
	double a = *(const double *)x, b = *(const double *)y;
	return (a > b) - (a < b);
}

static void latency_metrics(double *s, int n, const char *unit) {
	put_num("samples", n);
	if (!n)
		return;
	qsort(s, (size_t)n, sizeof *s, cmp_double);
	double scale = strcmp(unit, "ms") ? 1e6 : 1e3, sum = 0;
	for (int i = 0; i < n; i++)
		sum += s[i];
	const double qs[] = {0.5, 0.9, 0.99, 0, 1};
	const char *names[] = {"p50", "p90", "p99", "min", "max"};
	char key[32];
	for (int i = 0; i < 5; i++) {
		int rank = (int)ceil(qs[i] * n);
		rank = rank < 1 ? 1 : rank > n ? n : rank;
		snprintf(key, sizeof key, "%s_%s", names[i], unit);
		put_num(key, s[rank - 1] * scale);
	}
	snprintf(key, sizeof key, "mean_%s", unit);
	put_num(key, sum / n * scale);
}

// ---- scenarios ----

static void throughput(void) {
	g_message = malloc((size_t)A.size);
	make_payload(g_message, A.size, 0);
	struct pair *pairs = calloc((size_t)A.conns, sizeof *pairs);
	for (int i = 0; i < A.conns; i++)
		if (connect_pair(&pairs[i], true, !A.unordered, false, BULK, SINK, 0) < 0)
			emit("error", "a pair did not connect");
	sleep_s(A.warmup);
	struct snap a = take();
	sleep_s(A.seconds);
	struct snap b = take();
	unsigned long long msgs = b.msgs - a.msgs, bytes = b.bytes - a.bytes;
	double wall = b.at - a.at, cpu = b.cpu - a.cpu, mbit = (double)bytes * 8 / 1e6;
	window_metrics(a, b);
	put_num("bytes", (double)bytes);
	put_num("msgs", (double)msgs);
	put_num("mbit_s", mbit / wall);
	put_num("msgs_per_s", (double)msgs / wall);
	if (mbit > 0)
		put_num("cpu_s_per_gbit", cpu / mbit * 1000);
	emit("ok", NULL);
}

static void rtt(void) {
	struct pair p;
	if (connect_pair(&p, true, true, false, PINGER, ECHO, 0) < 0)
		emit("error", "the pair did not connect");
	double *samples = calloc((size_t)A.count, sizeof *samples);
	char *msg = malloc((size_t)A.size);
	int n = 0;
	for (unsigned long long seq = 0; seq < (unsigned long long)(RTT_WARMUP + A.count); seq++) {
		make_payload(msg, A.size, seq);
		double start = now_s();
		pthread_mutex_lock(&g_echo_lock);
		if (rtcSendMessage(p.a->dc, msg, A.size) < 0) {
			pthread_mutex_unlock(&g_echo_lock);
			emit("error", "send failed");
		}
		double until = start + 5;
		while (g_echo_seq != seq) {
			struct timespec deadline;
			clock_gettime(CLOCK_REALTIME, &deadline);
			deadline.tv_nsec += 1000000;
			if (deadline.tv_nsec >= 1000000000L)
				deadline.tv_sec++, deadline.tv_nsec -= 1000000000L;
			pthread_cond_timedwait(&g_echo_cond, &g_echo_lock, &deadline);
			if (now_s() > until) {
				pthread_mutex_unlock(&g_echo_lock);
				emit("error", "no echo");
			}
		}
		double at = g_echo_at;
		pthread_mutex_unlock(&g_echo_lock);
		if (seq >= RTT_WARMUP)
			samples[n++] = at - start;
	}
	latency_metrics(samples, n, "us");
	emit("ok", NULL);
}

static void start_pacer(void) {
	pthread_t t;
	pthread_create(&t, NULL, pacer, NULL);
}

static void measure_packets(unsigned long long receivers) {
	sleep_s(A.warmup);
	atomic_store_explicit(&g_collect_lat, 1, memory_order_release);
	struct snap a = take();
	sleep_s(A.seconds);
	struct snap b = take();
	atomic_store_explicit(&g_collect_lat, 0, memory_order_release);
	packet_metrics(a, b, receivers);
}

static void media(void) {
	bool measure_jitter = A.conns <= 10 && A.size >= 16;
	g_stamp_payload = measure_jitter;
	struct pair *pairs = calloc((size_t)A.conns, sizeof *pairs);
	struct lat_rec **recs = calloc((size_t)A.conns, sizeof *recs);
	g_senders = calloc((size_t)A.conns, sizeof *g_senders);
	unsigned long long exp_per_rx = (unsigned long long)ceil((double)A.pps * A.seconds);
	int cap = recommended_cap(A.conns);
	for (int i = 0; i < A.conns; i++) {
		if (connect_pair(&pairs[i], false, true, true, PLAIN, SINK, 1000u + (uint32_t)i) < 0)
			emit("error", "a pair did not connect");
		if (measure_jitter) {
			recs[i] = lat_rec_new(exp_per_rx, cap);
			pairs[i].b->lat = recs[i];
		}
		g_senders[g_nsenders++] = &pairs[i];
	}
	start_pacer();
	measure_packets(1);
	if (measure_jitter)
		emit_fwd_latency_metrics(recs, A.conns, true);
	emit("ok", NULL);
}

static void forward(void) {
	g_stamp_payload = true;
	struct pair *subs = calloc((size_t)A.receivers, sizeof *subs);
	struct lat_rec **recs = calloc((size_t)A.receivers, sizeof *recs);
	g_outs = calloc((size_t)A.receivers, sizeof *g_outs);
	unsigned long long exp_per_rx = (unsigned long long)ceil((double)A.pps * A.seconds);
	int cap = recommended_cap(A.receivers);
	for (int i = 0; i < A.receivers; i++) {
		if (connect_pair(&subs[i], false, true, true, PLAIN, SINK, 2000u + (uint32_t)i) < 0)
			emit("error", "a subscriber did not connect");
		recs[i] = lat_rec_new(exp_per_rx, cap);
		subs[i].b->lat = recs[i];
		g_outs[i].tr = subs[i].a->tr;
		g_outs[i].ssrc = subs[i].ssrc;
	}
	g_nouts = A.receivers;
	static struct pair publisher;
	if (connect_pair(&publisher, false, true, true, PLAIN, FORWARDER, 1000u) < 0)
		emit("error", "the publisher did not connect");
	g_senders = calloc(1, sizeof *g_senders);
	g_senders[g_nsenders++] = &publisher;
	start_pacer();
	measure_packets((unsigned long long)A.receivers);
	put_num("receivers", A.receivers);
	emit_fwd_latency_metrics(recs, A.receivers, false);
	emit("ok", NULL);
}

static void setup(void) {
	double *samples = calloc((size_t)A.count, sizeof *samples);
	int n = 0, failures = 0;
	for (int i = 0; i < A.count; i++) {
		struct pair p;
		double start = now_s();
		if (connect_pair(&p, true, true, false, PLAIN, PLAIN, 0) < 0) {
			failures++;
			continue;
		}
		samples[n++] = now_s() - start;
		close_pair(&p);
	}
	latency_metrics(samples, n, "ms");
	put_num("failures", failures);
	emit("ok", NULL);
}

static void idle(void) {
	long long rss_before = rss_kib(), pss_before = pss_kib();
	double start = now_s();
	struct pair *pairs = calloc((size_t)A.conns, sizeof *pairs);
	int connected = 0;
	// Connected one at a time (the C API's calls block on gathering): the batch size of the
	// other drivers does not apply.
	for (int i = 0; i < A.conns; i++)
		if (connect_pair(&pairs[connected], true, true, false, PLAIN, PLAIN, 0) == 0)
			connected++;
	double connect_s = now_s() - start;
	sleep_s(A.warmup);
	struct snap a = take();
	sleep_s(A.seconds);
	struct snap b = take();
	window_metrics(a, b);
	put_num("pairs", A.conns);
	put_num("connected_pairs", connected);
	put_num("connect_s", connect_s);
	long long rss = rss_kib(), pss = pss_kib();
	put_kib("rss_before_kib", rss_before);
	put_kib("rss_after_kib", rss);
	put_kib("pss_before_kib", pss_before);
	put_kib("pss_after_kib", pss);
	double pcs = 2.0 * connected;
	if (pcs > 0) {
		if (rss_before >= 0 && rss >= 0)
			put_num("rss_bytes_per_pc", round((double)(rss - rss_before) * 1024 / pcs));
		if (pss_before >= 0 && pss >= 0)
			put_num("pss_bytes_per_pc", round((double)(pss - pss_before) * 1024 / pcs));
		put_num("cpu_us_per_pc_s", (b.cpu - a.cpu) / (b.at - a.at) / pcs * 1e6);
	}
	emit("ok", NULL);
}

int main(int argc, char **argv) {
	started = now_s();
	started_ns = raw_mono_ns();
	if (parse_args(argc, argv) < 0)
		emit("error", "usage: bench-libdatachannel throughput|rtt|media|forward|room|setup|failover|idle "
		              "[--size N] [--conns N] [--unordered] [--seconds S] [--warmup S] "
		              "[--count N] [--pps N] [--receivers N] [--participants N] [--timeout S] [--count-allocs]");
	if (!strcmp(A.scenario, "room"))
		emit("na", "room scenario not implemented");
	if (!strcmp(A.scenario, "failover"))
		emit("na", "ICE restart failover not implemented in libdatachannel driver");
	if (A.count_allocs)
		emit("na", "no allocator hook in the C driver");
	rtcInitLogger(RTC_LOG_ERROR, NULL);
	rtcPreload();
	if (!strcmp(A.scenario, "throughput"))
		throughput();
	else if (!strcmp(A.scenario, "rtt"))
		rtt();
	else if (!strcmp(A.scenario, "media"))
		media();
	else if (!strcmp(A.scenario, "forward"))
		forward();
	else if (!strcmp(A.scenario, "setup"))
		setup();
	else
		idle();
	return 0;
}
