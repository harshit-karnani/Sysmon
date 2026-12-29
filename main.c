#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef __has_embed
static const unsigned char embedded_index_html[] = {
#embed "index.html"
};
#endif

#define ALERTS_LOG_PATH    "alerts.log"
#define ALERT_COOLDOWN_SEC 5.0
#define MAX_HISTORY        60
#define MAX_ALERTS_MEM     50
#define TERM_ALERT_SHOW    4

typedef struct { uint64_t idle, total; int running, blocked; } CPUSample;
typedef struct { int64_t ts_ms; char label[12]; double cpu, mem; } MetricPoint;
typedef struct { char ts[32], metric[8], msg[192], raw[320]; double val, thr; } AlertEntry;
typedef struct { char *data; size_t len, cap; bool fixed; } Buf;

typedef struct {
    pthread_mutex_t mu;
    CPUSample prev_cpu;
    bool has_prev, has_last_alert, pending_bell, cpu_alert, mem_alert, alert_active;
    struct timespec last_alert;
    int64_t ts_ms;
    double cpu_thr, mem_thr, cpu, mem_pct, mem_used_mb, mem_total_mb, uptime_sec;
    int running, blocked, wake_fd;
    char uptime[48], alert_msg[192];
    MetricPoint history[MAX_HISTORY];
    AlertEntry alerts[MAX_ALERTS_MEM];
    size_t hist_head, hist_len, alert_head, alert_len;
} Monitor;

static volatile sig_atomic_t g_running = 1;
static int g_sig_fd = -1;

static void on_signal(int sig) {
    (void)sig;
    g_running = 0;
    if (g_sig_fd >= 0) { ssize_t r = write(g_sig_fd, "q", 1); (void)r; }
}

static void write_all(int fd, const void *ptr, size_t len) {
    for (const char *p = ptr; len > 0; ) {
        ssize_t n = write(fd, p, len);
        if (n < 0) { if (errno == EINTR) continue; break; }
        p += n; len -= (size_t)n;
    }
}

static void buf_printf(Buf *b, const char *fmt, ...) {
    if (!b->data && !(b->data = malloc((b->cap = 4096)))) return;
    for (;;) {
        va_list ap;
        va_start(ap, fmt);
        int n = vsnprintf(b->data + b->len, b->cap - b->len, fmt, ap);
        va_end(ap);
        if (n < 0) return;
        if ((size_t)n < b->cap - b->len) { b->len += (size_t)n; return; }
        if (b->fixed) { if (b->cap > b->len) b->len = b->cap - 1; return; }
        size_t next = b->cap * 2;
        while (next <= b->len + (size_t)n) next *= 2;
        char *p = realloc(b->data, next);
        if (!p) return;
        b->data = p; b->cap = next;
    }
}

static void buf_json_str(Buf *b, const char *s) {
    buf_printf(b, "\"");
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        if (*p == '"' || *p == '\\') buf_printf(b, "\\%c", *p);
        else if (*p == '\n') buf_printf(b, "\\n");
        else if (*p == '\r') buf_printf(b, "\\r");
        else if (*p == '\t') buf_printf(b, "\\t");
        else if (*p < 0x20) buf_printf(b, "\\u%04x", *p);
        else buf_printf(b, "%c", *p);
    }
    buf_printf(b, "\"");
}

static bool read_file_buf(const char *path, char *buf, size_t sz) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    size_t tot = 0;
    while (tot < sz - 1) {
        ssize_t n = read(fd, buf + tot, sz - 1 - tot);
        if (n < 0) { if (errno == EINTR) continue; close(fd); return false; }
        if (n == 0) break;
        tot += (size_t)n;
    }
    close(fd);
    buf[tot] = '\0';
    return tot > 0;
}

/* ---------- Direct /proc Parsers ---------- */

static bool read_proc_stat(CPUSample *out) {
    char buf[8192];
    if (!read_file_buf("/proc/stat", buf, sizeof(buf)) || strncmp(buf, "cpu ", 4) != 0) return false;
    memset(out, 0, sizeof(*out));
    uint64_t cols[10] = {0};
    int n = 0;
    for (char *p = buf + 4, *end; *p && *p != '\n' && n < 10; p = end) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\n') break;
        cols[n++] = strtoull(p, &end, 10);
        if (end == p) return false;
    }
    if (n < 4) return false;
    for (int i = 0; i < (n < 8 ? n : 8); i++) out->total += cols[i];
    out->idle = cols[3] + (n > 4 ? cols[4] : 0);
    char *pr = strstr(buf, "\nprocs_running "), *pb = strstr(buf, "\nprocs_blocked ");
    if (pr) out->running = (int)strtol(pr + 15, NULL, 10);
    if (pb) out->blocked = (int)strtol(pb + 15, NULL, 10);
    return true;
}

static bool read_proc_meminfo(double *pct, double *used_mb, double *total_mb) {
    char buf[4096];
    if (!read_file_buf("/proc/meminfo", buf, sizeof(buf))) return false;
    unsigned long long total = 0, avail = 0, mfree = 0;
    char *pt = strstr(buf, "MemTotal:"), *pa = strstr(buf, "MemAvailable:"), *pf = strstr(buf, "MemFree:");
    if (!pt || sscanf(pt, "MemTotal: %llu", &total) != 1 || total == 0) return false;
    if (pa && sscanf(pa, "MemAvailable: %llu", &avail) == 1) { /* got MemAvailable */ }
    else if (pf && sscanf(pf, "MemFree: %llu", &mfree) == 1) avail = mfree;
    else return false;
    uint64_t used = total > avail ? total - avail : 0;
    *used_mb = (double)used / 1024.0;
    *total_mb = (double)total / 1024.0;
    *pct = ((double)used / (double)total) * 100.0;
    return true;
}

/* ---------- Ring Buffers, Alerting & Sampling ---------- */

static void push_alert(Monitor *m, const AlertEntry *e) {
    m->alerts[m->alert_head] = *e;
    m->alert_head = (m->alert_head + 1) % MAX_ALERTS_MEM;
    if (m->alert_len < MAX_ALERTS_MEM) m->alert_len++;
}

static void load_existing_alerts(Monitor *m) {
    FILE *f = fopen(ALERTS_LOG_PATH, "r");
    if (!f) return;
    char line[384];
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        while (len && isspace((unsigned char)line[len - 1])) line[--len] = '\0';
        if (!len) continue;
        AlertEntry e = {0};
        snprintf(e.raw, sizeof(e.raw), "%.319s", line);
        char *p1 = strstr(line, " | "), *p2 = p1 ? strstr(p1 + 3, " | ") : NULL;
        char *p3 = p2 ? strstr(p2 + 3, " | ") : NULL, *p4 = p3 ? strstr(p3 + 3, " | ") : NULL;
        if (p1 && p2 && p3 && p4) {
            snprintf(e.ts, sizeof(e.ts), "%.*s", (int)(p1 - line), line);
            snprintf(e.metric, sizeof(e.metric), "%.*s", (int)(p2 - (p1 + 3)), p1 + 3);
            e.val = strtod(p2 + 3, NULL);
            e.thr = strtod(p3 + 3, NULL);
            snprintf(e.msg, sizeof(e.msg), "%.191s", p4 + 3);
        } else {
            snprintf(e.metric, sizeof(e.metric), "ALERT");
            snprintf(e.msg, sizeof(e.msg), "%.191s", line);
        }
        push_alert(m, &e);
    }
    fclose(f);
}

static void log_metric_alert(Monitor *m, FILE *f, const char *ts, const char *metric,
                             const char *name, double val, double thr) {
    AlertEntry e = { .val = val, .thr = thr };
    snprintf(e.ts, sizeof(e.ts), "%s", ts);
    snprintf(e.metric, sizeof(e.metric), "%s", metric);
    snprintf(e.msg, sizeof(e.msg), "%s %.1f%% exceeded threshold %.1f%%", name, val, thr);
    snprintf(e.raw, sizeof(e.raw), "%s | %s | %.1f%% | %.1f%% | %s %.1f%% exceeded threshold %.1f%%",
             ts, metric, val, thr, name, val, thr);
    if (f) fprintf(f, "%s\n", e.raw);
    push_alert(m, &e);
}

static void evaluate_alerts_locked(Monitor *m, struct timespec mono, time_t wall) {
    m->cpu_alert = m->cpu > m->cpu_thr;
    m->mem_alert = m->mem_pct > m->mem_thr;
    m->alert_active = m->cpu_alert || m->mem_alert;
    if (m->cpu_alert && m->mem_alert)
        snprintf(m->alert_msg, sizeof(m->alert_msg), "CPU %.1f%% > %.1f%% | MEM %.1f%% > %.1f%%",
                 m->cpu, m->cpu_thr, m->mem_pct, m->mem_thr);
    else if (m->cpu_alert)
        snprintf(m->alert_msg, sizeof(m->alert_msg), "CPU %.1f%% > %.1f%%", m->cpu, m->cpu_thr);
    else if (m->mem_alert)
        snprintf(m->alert_msg, sizeof(m->alert_msg), "MEM %.1f%% > %.1f%%", m->mem_pct, m->mem_thr);
    else { m->alert_msg[0] = '\0'; return; }

    double elapsed = m->has_last_alert
        ? (double)(mono.tv_sec - m->last_alert.tv_sec) + (double)(mono.tv_nsec - m->last_alert.tv_nsec) / 1e9
        : ALERT_COOLDOWN_SEC;
    if (elapsed < ALERT_COOLDOWN_SEC) return;

    struct tm t;
    localtime_r(&wall, &t);
    char base[24], tz[8], ts[32];
    strftime(base, sizeof(base), "%Y-%m-%dT%H:%M:%S", &t);
    if (strftime(tz, sizeof(tz), "%z", &t) == 5 && strcmp(tz, "+0000") && strcmp(tz, "-0000"))
        snprintf(ts, sizeof(ts), "%s%.3s:%.2s", base, tz, tz + 3);
    else
        snprintf(ts, sizeof(ts), "%sZ", base);

    FILE *f = fopen(ALERTS_LOG_PATH, "a");
    if (m->cpu_alert) log_metric_alert(m, f, ts, "CPU", "CPU", m->cpu, m->cpu_thr);
    if (m->mem_alert) log_metric_alert(m, f, ts, "MEM", "Memory", m->mem_pct, m->mem_thr);
    if (f) fclose(f);

    m->last_alert = mono;
    m->has_last_alert = true;
    m->pending_bell = true;
}

static bool collect_sample(Monitor *m) {
    CPUSample st;
    double mem_pct = 0, used_mb = 0, total_mb = 0, up = 0;
    char upbuf[128];
    if (!read_proc_stat(&st) || !read_proc_meminfo(&mem_pct, &used_mb, &total_mb) ||
        !read_file_buf("/proc/uptime", upbuf, sizeof(upbuf)) || sscanf(upbuf, "%lf", &up) != 1)
        return false;

    struct timespec real_ts, mono_ts;
    clock_gettime(CLOCK_REALTIME, &real_ts);
    clock_gettime(CLOCK_MONOTONIC, &mono_ts);
    int64_t ms = (int64_t)real_ts.tv_sec * 1000LL + real_ts.tv_nsec / 1000000LL;

    pthread_mutex_lock(&m->mu);
    double cpu = 0.0;
    if (m->has_prev && st.total > m->prev_cpu.total) {
        uint64_t dt = st.total - m->prev_cpu.total;
        uint64_t di = st.idle >= m->prev_cpu.idle ? st.idle - m->prev_cpu.idle : 0;
        cpu = ((double)(dt - (di > dt ? dt : di)) / (double)dt) * 100.0;
    }
    m->prev_cpu = st;
    m->has_prev = true;

    MetricPoint pt = { .ts_ms = ms, .cpu = round(cpu * 10.0) / 10.0, .mem = round(mem_pct * 10.0) / 10.0 };
    struct tm lt;
    localtime_r(&real_ts.tv_sec, &lt);
    strftime(pt.label, sizeof(pt.label), "%H:%M:%S", &lt);
    m->history[m->hist_head] = pt;
    m->hist_head = (m->hist_head + 1) % MAX_HISTORY;
    if (m->hist_len < MAX_HISTORY) m->hist_len++;

    m->ts_ms = ms;
    m->uptime_sec = up;
    long long s = up > 0 ? (long long)up : 0;
    if (s >= 86400)
        snprintf(m->uptime, sizeof(m->uptime), "%lldd %02lldh %02lldm %02llds",
                 s / 86400, (s % 86400) / 3600, (s % 3600) / 60, s % 60);
    else
        snprintf(m->uptime, sizeof(m->uptime), "%02lldh %02lldm %02llds", s / 3600, (s % 3600) / 60, s % 60);

    m->cpu = cpu;
    m->mem_pct = mem_pct;
    m->mem_used_mb = used_mb;
    m->mem_total_mb = total_mb;
    m->running = st.running;
    m->blocked = st.blocked;
    evaluate_alerts_locked(m, mono_ts, real_ts.tv_sec);
    pthread_mutex_unlock(&m->mu);
    return true;
}

/* ---------- Terminal ANSI Dashboard ---------- */

static const char *bar_color(double pct, double thr) {
    return pct > thr ? "\x1b[91m" : (pct >= thr * 0.7 ? "\x1b[93m" : "\x1b[92m");
}

static void append_bar(Buf *b, double pct, double thr) {
    int filled = (int)llround(((pct < 0 ? 0 : (pct > 100 ? 100 : pct)) / 100.0) * 32);
    buf_printf(b, "%s", bar_color(pct, thr));
    for (int i = 0; i < filled; i++) buf_printf(b, "█");
    buf_printf(b, "\x1b[90m");
    for (int i = filled; i < 32; i++) buf_printf(b, "░");
    buf_printf(b, "\x1b[0m");
}

static void render_terminal(Monitor *m, int port, int interval) {
    static char frame[8192];
    Buf b = { .data = frame, .cap = sizeof(frame), .fixed = true };

    pthread_mutex_lock(&m->mu);
    bool bell = m->pending_bell;
    m->pending_bell = false;
    time_t sec = (time_t)(m->ts_ms / 1000LL);
    struct tm lt;
    char hms[12];
    localtime_r(&sec, &lt);
    strftime(hms, sizeof(hms), "%H:%M:%S", &lt);

    buf_printf(&b, "\x1b[H\x1b[1;96m OS-SYSMON \x1b[0m \x1b[90m| WSL2 Kernel Monitor | Web: http://localhost:%d\x1b[0m\x1b[K\n"
               "\x1b[90m----------------------------------------------------------------------------\x1b[0m\x1b[K\n"
               " Uptime : \x1b[1m%-18s\x1b[0m   Interval: %ds   Sampled: %s\x1b[K\n\x1b[K\n",
               port, m->uptime, interval, hms);
    if (m->alert_active)
        buf_printf(&b, "\x1b[41;97;1m  ⚠ ALERT ACTIVE: %-58s \x1b[0m\x1b[K\n\x1b[K\n", m->alert_msg);
    else
        buf_printf(&b, "\x1b[42;30;1m  ● STATUS NOMINAL %-57s \x1b[0m\x1b[K\n\x1b[K\n", "All metrics within configured thresholds");

    buf_printf(&b, " CPU Usage : ["); append_bar(&b, m->cpu, m->cpu_thr);
    buf_printf(&b, "] %s%5.1f%%\x1b[0m  \x1b[90m(Threshold: %5.1f%%)\x1b[0m\x1b[K\n", bar_color(m->cpu, m->cpu_thr), m->cpu, m->cpu_thr);
    buf_printf(&b, " RAM Usage : ["); append_bar(&b, m->mem_pct, m->mem_thr);
    buf_printf(&b, "] %s%5.1f%%\x1b[0m  \x1b[90m(%.0f / %.0f MB | Thr: %5.1f%%)\x1b[0m\x1b[K\n\x1b[K\n",
               bar_color(m->mem_pct, m->mem_thr), m->mem_pct, m->mem_used_mb, m->mem_total_mb, m->mem_thr);
    buf_printf(&b, " Processes : \x1b[92mReady/Running: %-4d\x1b[0m   |   %sBlocked (I/O): %-4d\x1b[0m\x1b[K\n\x1b[K\n"
               "\x1b[1m Recent Alerts (Last %d from %s):\x1b[0m\x1b[K\n"
               "\x1b[90m----------------------------------------------------------------------------\x1b[0m\x1b[K\n",
               m->running, m->blocked > 0 ? "\x1b[93m" : "\x1b[92m", m->blocked, TERM_ALERT_SHOW, ALERTS_LOG_PATH);

    if (m->alert_len == 0) {
        buf_printf(&b, " \x1b[90m(No threshold breaches logged yet)\x1b[0m\x1b[K\n");
    } else {
        size_t show = m->alert_len < TERM_ALERT_SHOW ? m->alert_len : TERM_ALERT_SHOW;
        for (size_t i = 0; i < show; i++) {
            const AlertEntry *a = &m->alerts[(m->alert_head + MAX_ALERTS_MEM - 1 - i) % MAX_ALERTS_MEM];
            buf_printf(&b, " \x1b[91m•\x1b[0m \x1b[90m%-19.19s\x1b[0m  %-3s  %s\x1b[K\n", a->ts, a->metric, a->msg);
        }
    }
    buf_printf(&b, "\x1b[K\n\x1b[90m Press Ctrl+C to exit\x1b[0m\x1b[K\n\x1b[J%s", bell ? "\a" : "");
    pthread_mutex_unlock(&m->mu);
    write_all(STDOUT_FILENO, b.data, b.len);
}

/* ---------- HTTP Server & JSON ---------- */

static void build_metrics_json(Monitor *m, Buf *b) {
    pthread_mutex_lock(&m->mu);
    buf_printf(b, "{\"timestamp\":%lld,\"uptime_seconds\":%.2f,\"uptime\":", (long long)m->ts_ms, m->uptime_sec);
    buf_json_str(b, m->uptime);
    buf_printf(b, ",\"cpu\":%.4f,\"mem_percent\":%.4f,\"mem_used_mb\":%.4f,\"mem_total_mb\":%.4f,"
               "\"procs_running\":%d,\"procs_blocked\":%d,\"cpu_threshold\":%.6g,\"mem_threshold\":%.6g,"
               "\"cpu_alert\":%s,\"mem_alert\":%s,\"alert_active\":%s,\"alert_message\":",
               m->cpu, m->mem_pct, m->mem_used_mb, m->mem_total_mb, m->running, m->blocked,
               m->cpu_thr, m->mem_thr, m->cpu_alert ? "true" : "false",
               m->mem_alert ? "true" : "false", m->alert_active ? "true" : "false");
    buf_json_str(b, m->alert_msg);

    buf_printf(b, ",\"history\":[");
    size_t hs = (m->hist_head + MAX_HISTORY - m->hist_len) % MAX_HISTORY;
    for (size_t i = 0; i < m->hist_len; i++) {
        const MetricPoint *pt = &m->history[(hs + i) % MAX_HISTORY];
        buf_printf(b, "%s{\"timestamp\":%lld,\"label\":", i ? "," : "", (long long)pt->ts_ms);
        buf_json_str(b, pt->label);
        buf_printf(b, ",\"cpu\":%.1f,\"mem\":%.1f}", pt->cpu, pt->mem);
    }

    buf_printf(b, "],\"alerts\":[");
    size_t as = (m->alert_head + MAX_ALERTS_MEM - m->alert_len) % MAX_ALERTS_MEM;
    for (size_t i = 0; i < m->alert_len; i++) {
        const AlertEntry *a = &m->alerts[(as + i) % MAX_ALERTS_MEM];
        buf_printf(b, "%s{\"timestamp\":", i ? "," : ""); buf_json_str(b, a->ts);
        buf_printf(b, ",\"metric\":"); buf_json_str(b, a->metric);
        buf_printf(b, ",\"value\":%.4f,\"threshold\":%.6g,\"message\":", a->val, a->thr);
        buf_json_str(b, a->msg);
        buf_printf(b, ",\"raw\":"); buf_json_str(b, a->raw);
        buf_printf(b, "}");
    }
    buf_printf(b, "]}");
    pthread_mutex_unlock(&m->mu);
}

static bool parse_thresholds_json(const char *s, bool *hc, double *cpu, bool *hm, double *mem) {
    *hc = *hm = false;
    while (*s && isspace((unsigned char)*s)) s++;
    if (*s++ != '{') return false;
    while (*s && isspace((unsigned char)*s)) s++;
    if (*s == '}') return false;
    while (*s) {
        if (*s++ != '"') return false;
        char key[16];
        size_t k = 0;
        while (*s && *s != '"') { if (*s == '\\' && !*++s) return false; if (k < 15) key[k++] = *s; s++; }
        if (*s++ != '"') return false;
        key[k] = '\0';
        while (*s && isspace((unsigned char)*s)) s++;
        if (*s++ != ':') return false;
        while (*s && isspace((unsigned char)*s)) s++;
        char *end = NULL;
        errno = 0;
        double v = strtod(s, &end);
        if (end == s || errno == ERANGE) return false;
        s = end;
        if (!strcmp(key, "cpu")) { *hc = true; *cpu = v; }
        else if (!strcmp(key, "mem")) { *hm = true; *mem = v; }
        while (*s && isspace((unsigned char)*s)) s++;
        if (*s == ',') { s++; while (*s && isspace((unsigned char)*s)) s++; continue; }
        if (*s == '}') { while (*++s && isspace((unsigned char)*s)) {} return *s == '\0'; }
        return false;
    }
    return false;
}

static void send_http(int fd, int code, const char *status, const char *ctype, const void *body, size_t len) {
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                     "Cache-Control: no-store\r\nConnection: close\r\n\r\n", code, status, ctype, len);
    if (n > 0) write_all(fd, hdr, (size_t)n);
    if (body && len) write_all(fd, body, len);
}

static void handle_client(Monitor *m, int fd) {
    struct timeval tv = { .tv_sec = 2 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char buf[8192], *hdr_end = NULL;
    size_t tot = 0;
    while (tot < sizeof(buf) - 1) {
        ssize_t n = recv(fd, buf + tot, sizeof(buf) - 1 - tot, 0);
        if (n <= 0) { if (n < 0 && errno == EINTR) continue; break; }
        buf[(tot += (size_t)n)] = '\0';
        if ((hdr_end = strstr(buf, "\r\n\r\n"))) { hdr_end += 4; break; }
    }
    if (!hdr_end) { close(fd); return; }

    char method[16] = {0}, path[256] = {0};
    if (sscanf(buf, "%15s %255s", method, path) != 2) {
        send_http(fd, 400, "Bad Request", "text/plain", "bad request", 11); close(fd); return;
    }
    char *q = strchr(path, '?');
    if (q) *q = '\0';

    long clen = 0;
    for (char *p = buf; p < hdr_end; ) {
        if (!strncasecmp(p, "Content-Length:", 15)) { clen = strtol(p + 15, NULL, 10); break; }
        char *nl = memchr(p, '\n', (size_t)(hdr_end - p));
        p = nl ? nl + 1 : hdr_end;
    }
    size_t boff = (size_t)(hdr_end - buf);
    if (clen < 0 || clen > 4096) { send_http(fd, 400, "Bad Request", "text/plain", "bad length", 10); close(fd); return; }
    while (tot - boff < (size_t)clen && tot < sizeof(buf) - 1) {
        ssize_t n = recv(fd, buf + tot, sizeof(buf) - 1 - tot, 0);
        if (n <= 0) { if (n < 0 && errno == EINTR) continue; break; }
        tot += (size_t)n;
    }
    buf[tot] = '\0';

    if (!strcmp(path, "/") && !strcmp(method, "GET")) {
#ifdef __has_embed
        send_http(fd, 200, "OK", "text/html; charset=utf-8", embedded_index_html, sizeof(embedded_index_html));
#else
        FILE *f = fopen("index.html", "rb");
        long sz = f ? (fseek(f, 0, SEEK_END), ftell(f)) : -1;
        char *html = (f && sz > 0) ? (fseek(f, 0, SEEK_SET), malloc((size_t)sz)) : NULL;
        size_t nr = html ? fread(html, 1, (size_t)sz, f) : 0;
        if (f) fclose(f);
        if (html) { send_http(fd, 200, "OK", "text/html; charset=utf-8", html, nr); free(html); }
        else send_http(fd, 500, "Internal Server Error", "text/plain", "missing index.html", 18);
#endif
    } else if (!strcmp(path, "/api/metrics") && !strcmp(method, "GET")) {
        Buf jb = {0};
        build_metrics_json(m, &jb);
        send_http(fd, 200, "OK", "application/json", jb.data, jb.len);
        free(jb.data);
    } else if (!strcmp(path, "/api/thresholds") && (!strcmp(method, "GET") || !strcmp(method, "POST"))) {
        double cv = 0, mv = 0;
        if (!strcmp(method, "POST")) {
            bool hc = false, hm = false;
            if (tot - boff < (size_t)clen ||
                !parse_thresholds_json(buf + boff, &hc, &cv, &hm, &mv) || (!hc && !hm) ||
                (hc && (isnan(cv) || isinf(cv) || cv < 1 || cv > 100)) ||
                (hm && (isnan(mv) || isinf(mv) || mv < 1 || mv > 100))) {
                send_http(fd, 400, "Bad Request", "text/plain", "invalid thresholds", 18);
                close(fd);
                return;
            }
            struct timespec mono;
            clock_gettime(CLOCK_MONOTONIC, &mono);
            pthread_mutex_lock(&m->mu);
            if (hc) m->cpu_thr = cv;
            if (hm) m->mem_thr = mv;
            if (m->has_prev) evaluate_alerts_locked(m, mono, time(NULL));
            pthread_mutex_unlock(&m->mu);
            if (m->wake_fd >= 0) { ssize_t r = write(m->wake_fd, "r", 1); (void)r; }
        }
        pthread_mutex_lock(&m->mu);
        cv = m->cpu_thr; mv = m->mem_thr;
        pthread_mutex_unlock(&m->mu);
        char resp[96];
        int n = snprintf(resp, sizeof(resp), "{\"cpu\":%.6g,\"mem\":%.6g}", cv, mv);
        send_http(fd, 200, "OK", "application/json", resp, (size_t)n);
    } else {
        send_http(fd, 404, "Not Found", "text/plain", "not found", 9);
    }
    close(fd);
}

typedef struct { Monitor *m; int lfd; } SrvCtx;
static void *server_loop(void *arg) {
    SrvCtx *c = arg;
    while (g_running) {
        int cfd = accept(c->lfd, NULL, NULL);
        if (cfd < 0) { if (errno == EINTR) continue; break; }
        handle_client(c->m, cfd);
    }
    return NULL;
}

static bool parse_args(int argc, char **argv, double *cpu, double *mem, int *interval, int *port) {
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            fprintf(stderr, "Usage: %s [--cpu N] [--mem N] [--interval SEC] [--port PORT]\n", argv[0]);
            exit(0);
        }
        if (a[0] != '-') return false;
        const char *k = a + (a[1] == '-' ? 2 : 1), *eq = strchr(k, '='), *v = eq ? eq + 1 : (++i < argc ? argv[i] : NULL);
        char kbuf[16], *end = NULL;
        if (!v) return false;
        if (eq) { snprintf(kbuf, sizeof(kbuf), "%.*s", (int)(eq - k), k); k = kbuf; }
        if (!strcmp(k, "cpu")) *cpu = strtod(v, &end);
        else if (!strcmp(k, "mem")) *mem = strtod(v, &end);
        else if (!strcmp(k, "interval")) *interval = (int)strtol(v, &end, 10);
        else if (!strcmp(k, "port")) *port = (int)strtol(v, &end, 10);
        else return false;
        if (!end || end == v || *end != '\0') return false;
    }
    return !isnan(*cpu) && *cpu >= 1 && *cpu <= 100 && !isnan(*mem) && *mem >= 1 && *mem <= 100 &&
           *interval >= 1 && *port >= 1 && *port <= 65535;
}

int main(int argc, char **argv) {
    double cpu_thr = 75.0, mem_thr = 75.0;
    int interval = 1, port = 8080, wake[2];
    if (!parse_args(argc, argv, &cpu_thr, &mem_thr, &interval, &port)) {
        fprintf(stderr, "error: invalid arguments (--cpu/--mem 1-100, --interval >= 1, --port 1-65535)\n");
        return 1;
    }
    if (pipe(wake) != 0) { perror("pipe"); return 1; }
    fcntl(wake[0], F_SETFL, O_NONBLOCK);
    fcntl(wake[1], F_SETFL, O_NONBLOCK);
    g_sig_fd = wake[1];

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa = { .sa_handler = on_signal };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    Monitor mon = { .cpu_thr = cpu_thr, .mem_thr = mem_thr, .wake_fd = wake[1] };
    pthread_mutex_init(&mon.mu, NULL);
    load_existing_alerts(&mon);
    if (read_proc_stat(&mon.prev_cpu)) {
        mon.has_prev = true;
        nanosleep(&(struct timespec){ .tv_nsec = 150000000L }, NULL);
    }
    if (!collect_sample(&mon)) { fprintf(stderr, "error reading /proc metrics\n"); return 1; }

    int lfd = socket(AF_INET, SOCK_STREAM, 0), opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY), .sin_port = htons((uint16_t)port) };
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(lfd, 64) < 0) {
        fprintf(stderr, "error starting web server on port %d: %s\n", port, strerror(errno));
        return 1;
    }

    pthread_t srv_tid;
    SrvCtx sctx = { .m = &mon, .lfd = lfd };
    if (pthread_create(&srv_tid, NULL, server_loop, &sctx) != 0) return 1;

    bool tty = isatty(STDOUT_FILENO) != 0;
    if (tty) write_all(STDOUT_FILENO, "\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H", 22);
    render_terminal(&mon, port, interval);

    struct timespec next_tick, now;
    clock_gettime(CLOCK_MONOTONIC, &next_tick);
    next_tick.tv_sec += interval;

    while (g_running) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long long wait_ms = (long long)(next_tick.tv_sec - now.tv_sec) * 1000LL + (next_tick.tv_nsec - now.tv_nsec) / 1000000LL;
        struct pollfd pfd = { .fd = wake[0], .events = POLLIN };
        if (poll(&pfd, 1, wait_ms > 0 ? (int)wait_ms : 0) > 0 && (pfd.revents & POLLIN) && g_running) {
            char d[64];
            while (read(wake[0], d, sizeof(d)) > 0) {}
            render_terminal(&mon, port, interval);
        }
        if (!g_running) break;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec > next_tick.tv_sec || (now.tv_sec == next_tick.tv_sec && now.tv_nsec >= next_tick.tv_nsec)) {
            if (collect_sample(&mon)) render_terminal(&mon, port, interval);
            do { next_tick.tv_sec += interval; } while (next_tick.tv_sec < now.tv_sec);
        }
    }

    if (tty) write_all(STDOUT_FILENO, "\x1b[?25h\x1b[?1049l", 14);
    shutdown(lfd, SHUT_RDWR);
    close(lfd);
    pthread_join(srv_tid, NULL);
    pthread_mutex_destroy(&mon.mu);
    close(wake[0]);
    close(wake[1]);
    return 0;
}
