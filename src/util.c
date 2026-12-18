/* Time, keys, URL encoding, and the "C" locale numbers are read and written in. */
#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <xlocale.h>
#endif

/* The "C" locale, made once: JSON and HTTP dates are read and written in it on the calling thread only. */
static locale_t c_locale;
static pthread_once_t c_locale_once = PTHREAD_ONCE_INIT;
static void make_c_locale(void) { c_locale = newlocale(LC_ALL_MASK, "C", (locale_t)0); }

void *redu__c_locale_enter(void) {
    pthread_once(&c_locale_once, make_c_locale);
    return c_locale ? (void *)uselocale(c_locale) : NULL;
}

void redu__c_locale_leave(void *old) {
    if (old) uselocale((locale_t)old);
}

int64_t redu__now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void redu__sleep_ms(int64_t ms) {
    if (ms <= 0) return;
    struct timespec ts = {(time_t)(ms / 1000), (long)(ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
    }
}

static void random_bytes(unsigned char *p, size_t n) {
    size_t got = 0;
    if (n <= 256 && getentropy(p, n) == 0) got = n;
    if (got < n) {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            while (got < n) {
                ssize_t r = read(fd, p + got, n - got);
                if (r <= 0) break;
                got += (size_t)r;
            }
            close(fd);
        }
    }
    if (got < n) { /* no randomness at all: a unique name, not a secret */
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        uint64_t x = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 20) ^ (uint64_t)getpid() << 40;
        for (size_t i = got; i < n; i++) { x = x * 6364136223846793005ULL + 1442695040888963407ULL; p[i] = (unsigned char)(x >> 56); }
    }
}

char *redu__new_key(void) {
    unsigned char u[16];
    random_bytes(u, sizeof u);
    u[6] = (unsigned char)((u[6] & 0x0F) | 0x40);
    u[8] = (unsigned char)((u[8] & 0x3F) | 0x80);
    char *k = malloc(48);
    if (!k) abort();
    snprintf(k, 48, "sdk-%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", u[0], u[1], u[2], u[3],
             u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return k;
}

void redu__buf_encode(redu__buf *b, const char *s) {
    static const char hex[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')') {
            redu__buf_put(b, (const char *)&c, 1);
        } else {
            char e[3] = {'%', hex[c >> 4], hex[c & 15]};
            redu__buf_put(b, e, 3);
        }
    }
}

redu_error *redu__check_seg(const char *v, const char *what) {
    if (!v || !*v) return redu__invalid("%s must be a non-empty string.", what);
    return NULL;
}

/* A path from a format where every %s is one segment, percent-encoded. */
char *redu__path(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    redu__buf b;
    redu__buf_init(&b);
    for (const char *p = fmt; *p; p++) {
        if (p[0] == '%' && p[1] == 's') {
            redu__buf_encode(&b, va_arg(ap, const char *));
            p++;
        } else {
            redu__buf_put(&b, p, 1);
        }
    }
    va_end(ap);
    return redu__buf_take(&b);
}
