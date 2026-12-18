/* The test harness (t.h): registration, the fake's process and its control channel, and main. */
#define _GNU_SOURCE
#include "t.h"

#include <curl/curl.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef REDU_FAKE_SERVE
#error "REDU_FAKE_SERVE must name tests/fake/serve.mjs"
#endif

extern char **environ;

typedef struct reg {
    const char *name;
    t_fn fn;
} reg;

static reg tests[512];
static int n_tests;
static jmp_buf jump;
static char control[256];
static char url[256];
static pid_t node_pid;
static FILE *node_in;
static redu_client *clients[64];
static int n_clients;

void t_register(const char *name, t_fn fn) {
    if (n_tests < (int)(sizeof tests / sizeof *tests)) tests[n_tests++] = (reg){name, fn};
}

void t_fail(const char *file, int line, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "    %s:%d: ", file, line);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    longjmp(jump, 1);
}

const char *t_url(void) { return url; }

static size_t on_body(char *p, size_t s, size_t n, void *user) {
    size_t len = s * n;
    char **buf = user;
    size_t old = *buf ? strlen(*buf) : 0;
    char *nb = realloc(*buf, old + len + 1);
    if (!nb) abort();
    memcpy(nb + old, p, len);
    nb[old + len] = 0;
    *buf = nb;
    return len;
}

/* One POST to the control server: its body (malloc'd). */
static char *post(const char *route, const char *text) {
    CURL *h = curl_easy_init();
    char u[256];
    snprintf(u, sizeof u, "%s%s", control, route);
    char *out = NULL;
    curl_easy_setopt(h, CURLOPT_URL, u);
    curl_easy_setopt(h, CURLOPT_POSTFIELDS, text ? text : "");
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, on_body);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &out);
    curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, 60000L);
    CURLcode rc = curl_easy_perform(h);
    curl_easy_cleanup(h);
    if (rc != CURLE_OK) {
        fprintf(stderr, "fake control %s: %s\n", route, curl_easy_strerror(rc));
        exit(2);
    }
    return out ? out : strdup("");
}

static char *vformat(const char *fmt, va_list ap) {
    char *s = NULL;
    if (vasprintf(&s, fmt, ap) < 0) abort();
    return s;
}

/* The control answer's value as JSON text; a JS error fails the test. */
static char *eval_value(const char *js) {
    char *ans = post("/eval", js);
    redu_client *dummy = NULL;
    (void)dummy;
    /* parse with the SDK's own JSON reader through a response-free path: small manual extraction */
    if (strncmp(ans, "{\"ok\":true,\"value\":", 19) == 0) {
        size_t n = strlen(ans);
        char *v = strndup(ans + 19, n - 20); /* drop the closing brace */
        free(ans);
        return v;
    }
    fprintf(stderr, "    fake eval failed: %s\n    js: %s\n", ans, js);
    free(ans);
    longjmp(jump, 1);
}

static char *last_eval;

const char *t_eval(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *js = vformat(fmt, ap);
    va_end(ap);
    char *v = eval_value(js);
    free(js);
    free(last_eval);
    last_eval = v;
    return v;
}

/* A JSON string's text, unescaped well enough for the tests' values. */
static char *unjson_str(const char *v) {
    if (!v || v[0] != '"') return NULL;
    size_t n = strlen(v);
    char *o = malloc(n + 1);
    size_t k = 0;
    for (size_t i = 1; i + 1 < n; i++) {
        if (v[i] == '\\' && i + 2 < n) {
            i++;
            switch (v[i]) {
            case 'n': o[k++] = '\n'; break;
            case 't': o[k++] = '\t'; break;
            case 'r': o[k++] = '\r'; break;
            case 'u': {
                unsigned cp = (unsigned)strtoul((char[]){v[i + 1], v[i + 2], v[i + 3], v[i + 4], 0}, NULL, 16);
                if (cp < 0x80) o[k++] = (char)cp;
                else if (cp < 0x800) { o[k++] = (char)(0xC0 | (cp >> 6)); o[k++] = (char)(0x80 | (cp & 0x3F)); }
                else { o[k++] = (char)(0xE0 | (cp >> 12)); o[k++] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[k++] = (char)(0x80 | (cp & 0x3F)); }
                i += 4;
                break;
            }
            default: o[k++] = v[i]; break;
            }
        } else {
            o[k++] = v[i];
        }
    }
    o[k] = 0;
    return o;
}

char *t_eval_str(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *js = vformat(fmt, ap);
    va_end(ap);
    char *v = eval_value(js);
    free(js);
    char *s = unjson_str(v);
    free(v);
    return s;
}

long long t_eval_int(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *js = vformat(fmt, ap);
    va_end(ap);
    char *v = eval_value(js);
    free(js);
    long long n = strtoll(v, NULL, 10);
    free(v);
    return n;
}

int t_eval_bool(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *js = vformat(fmt, ap);
    va_end(ap);
    char *v = eval_value(js);
    free(js);
    int b = strcmp(v, "true") == 0;
    free(v);
    return b;
}

char *t_js_str(const char *s) {
    size_t n = strlen(s);
    char *o = malloc(n * 6 + 3);
    size_t k = 0;
    o[k++] = '"';
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') { o[k++] = '\\'; o[k++] = (char)c; }
        else if (c < 0x20) k += (size_t)sprintf(o + k, "\\u%04x", c);
        else o[k++] = (char)c;
    }
    o[k++] = '"';
    o[k] = 0;
    return o;
}

redu_client *t_client(const redu_client_options *o) {
    redu_client_options opts;
    memset(&opts, 0, sizeof opts);
    if (o) opts = *o;
    if (!opts.base_url) opts.base_url = url;
    if (!opts.api_key && !opts.token && !opts.token_fn) opts.api_key = "key-ok";
    if (!opts.poll_interval_ms.set) opts.poll_interval_ms = REDU_INT(5);
    if (!opts.request_timeout_ms.set) opts.request_timeout_ms = REDU_INT(3000);
    redu_client *c = NULL;
    redu_error *e = redu_client_new(&opts, &c);
    if (e) t_fail(__FILE__, __LINE__, "redu_client_new: %s %s", e->code, e->message);
    if (n_clients < (int)(sizeof clients / sizeof *clients)) clients[n_clients++] = c;
    return c;
}

static void start_fake(void) {
    int in[2], out[2];
    if (pipe(in) || pipe(out)) abort();
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, in[0], 0);
    posix_spawn_file_actions_adddup2(&fa, out[1], 1);
    posix_spawn_file_actions_addclose(&fa, in[1]);
    posix_spawn_file_actions_addclose(&fa, out[0]);
    char *argv[] = {"node", "--no-warnings", REDU_FAKE_SERVE, NULL};
    if (posix_spawnp(&node_pid, "node", &fa, NULL, argv, environ) != 0) {
        fprintf(stderr, "cannot start node (Node.js 22.6 or later runs the fake API)\n");
        exit(2);
    }
    posix_spawn_file_actions_destroy(&fa);
    close(in[0]);
    close(out[1]);
    node_in = fdopen(in[1], "w");
    FILE *from = fdopen(out[0], "r");
    char line[256];
    if (!fgets(line, sizeof line, from) || strncmp(line, "CONTROL ", 8) != 0) {
        fprintf(stderr, "the fake API did not start\n");
        exit(2);
    }
    line[strcspn(line, "\r\n")] = 0;
    snprintf(control, sizeof control, "%s", line + 8);
}

static void stop_fake(void) {
    if (!node_pid) return;
    char *a = post("/stop", "");
    free(a);
    if (node_in) fclose(node_in);
    int st;
    waitpid(node_pid, &st, 0);
    node_pid = 0;
}

int main(int argc, char **argv) {
    const char *only = argc > 1 ? argv[1] : NULL;
    curl_global_init(CURL_GLOBAL_DEFAULT);
    unsetenv("REDU_API_KEY");
    unsetenv("REDU_API_BASE");
    unsetenv("REDU_DIRECT");
    start_fake();
    int failed = 0, ran = 0;
    for (int i = 0; i < n_tests; i++) {
        if (only && !strstr(tests[i].name, only)) continue;
        char *r = post("/reset", "");
        const char *u = strstr(r, "\"url\":\"");
        if (!u) { fprintf(stderr, "reset: %s\n", r); exit(2); }
        u += 7;
        snprintf(url, sizeof url, "%.*s", (int)strcspn(u, "\""), u);
        free(r);
        ran++;
        if (setjmp(jump) == 0) {
            tests[i].fn();
            printf("ok %d - %s\n", ran, tests[i].name);
        } else {
            printf("not ok %d - %s\n", ran, tests[i].name);
            failed++;
        }
        fflush(stdout);
        for (int k = 0; k < n_clients; k++) redu_client_free(clients[k]);
        n_clients = 0;
    }
    stop_fake();
    free(last_eval);
    curl_global_cleanup();
    printf("1..%d\n# %d passed, %d failed\n", ran, ran - failed, failed);
    return failed ? 1 : 0;
}
