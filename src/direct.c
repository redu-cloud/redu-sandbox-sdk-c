/* Direct commands: a sandbox created on one of your private networks takes commands straight from your other sandboxes
 * on that network, at its own endpoint, instead of through the API.
 *
 * Its create answers direct { address, token, ops } (once, in that answer only, and only to an API key that may run
 * commands). This client keeps that endpoint per sandbox id, in memory only, from the create until the delete: the
 * token is never logged and never sent to the API, and it is wiped when the endpoint is forgotten and when the client
 * is freed. redu_sandboxes_exec sends a command there first, as POST http://{address}/exec with Authorization: Bearer
 * {token}; the command's body and its result are the API's, field for field. Such a command has no audit row of the
 * platform's, no rate limit and no API key scope check (the sandbox keeps it in its own event log).
 *
 * When the endpoint cannot be used, the command goes to the API instead, which is safe whenever nothing ran:
 *  - no connection (refused, unreachable, or not made within REDU_DIRECT_CONNECT_TIMEOUT_MS: nothing was sent): this
 *    command goes to the API, and the endpoint is tried again on a later command after a backoff
 *    (REDU_DIRECT_RETRY_FIRST_MS, doubled each time it fails again, at most REDU_DIRECT_RETRY_MAX_MS; a command that
 *    reaches it starts it over). Inside the backoff nothing is tried;
 *  - 409 (paused, asleep with no way to wake it from there, not running or suspended), 429 busy, 503 sandbox_saved or
 *    another 5xx: the endpoint ran nothing; this command goes to the API and the endpoint stays in use;
 *  - 401 (a wrong, replaced or revoked token) and any other answer (404, 405, 411, 413, 431: a request this client
 *    should never make): this command goes to the API, and the endpoint is not used again for that sandbox.
 * 400 invalid_request and 403 denied_by_rule are errors, as the API would answer them (ran NO). A connection that
 * breaks after the command was sent (its answer lost or cut, or none within the command's timeout and
 * REDU_DIRECT_ANSWER_MARGIN_MS) is never sent again to the API, which would run it a second time: it is a network_error
 * with ran UNKNOWN. The one exception is a kept connection that the sandbox closed as the request went out (no byte of
 * an answer yet): the request goes once more, on a new connection.
 *
 * Pause and resume: when the create's direct.ops holds "pause" or "resume", POST http://{address}/pause or /resume (no
 * body) is tried first. Its 200 is the API's result with via "direct" and the expires_at this client last saw; any other
 * answer, no connection, or a connection that broke sends the same call to the API (both are safe to repeat). 401
 * retires the endpoint for everything; 404 (an endpoint from before pause and resume) turns those two off for that
 * sandbox, and its commands keep going to it.
 *
 * Kept connections: at most REDU_DIRECT_MAX_SOCKETS to one endpoint at once (more commands wait for one), and an idle
 * one is not used after REDU_DIRECT_IDLE_MS. The endpoint itself closes a connection idle for 30 s, so this client
 * stops using it first. */
#include "internal.h"
#include "redu/sandbox/direct.h"

#include <curl/curl.h>
#include <math.h>

/* stdout and stderr are cut at this many bytes each, as the API cuts them. */
#define OUTPUT_CAP_BYTES (64 * 1024)
/* A command's timeout when it gives none (the API's and the endpoint's). */
#define DEFAULT_COMMAND_TIMEOUT_MS 30000
/* Kept connections over all endpoints, per transfer handle. */
#define KEPT_CONNECTIONS 64

/* For the tests only, not part of the API: the clock the backoff reads (NULL: the real one), whether a sandbox's
 * endpoint is kept, its backoff, and which answers keep an endpoint for commands. */
void redu__direct_test_clock(int64_t (*now_ms)(void));
int redu__direct_known(redu_client *c, const char *id);
int redu__direct_backoff_of(redu_client *c, const char *id, int64_t *until, int64_t *wait_ms);
int redu__direct_keeps_endpoint(int status);

enum { OP_EXEC = 0, OP_PAUSE = 1, OP_RESUME = 2 };

typedef struct endpoint {
    struct endpoint *next;
    char *id;
    char host[16];                     /* a dotted IPv4 address */
    long port;
    char *token;                       /* a credential */
    int may_pause, may_resume;
    char *expires_at;                  /* as this client last saw it; NULL: no end, or not seen */
    int backing_off;
    int64_t until, wait_ms;
} endpoint;

/* Requests under way to one endpoint's address. */
typedef struct slot {
    struct slot *next;
    char host[16];
    long port;
    int n;
} slot;

struct redu__direct_table {
    pthread_mutex_t lock;
    pthread_cond_t freed;              /* a slot was given back */
    endpoint *endpoints;
    slot *slots;
    CURL *idle[REDU_DIRECT_MAX_SOCKETS]; /* transfer handles, each with its kept connections */
    int idle_n;
};

/* ---- the table --------------------------------------------------------------------------------------------------- */

static int64_t (*test_clock)(void);

void redu__direct_test_clock(int64_t (*now_ms)(void)) { __atomic_store_n(&test_clock, now_ms, __ATOMIC_RELEASE); }

static int64_t now(void) {
    int64_t (*f)(void) = __atomic_load_n(&test_clock, __ATOMIC_ACQUIRE);
    return f ? f() : redu__now_ms();
}

static void wipe_free(char *s) {
    if (!s) return;
    explicit_bzero(s, strlen(s));
    free(s);
}

static char *xstrdup(const char *s) {
    char *p = strdup(s);
    if (!p) abort();
    return p;
}

/* The client's table, made at its first endpoint when `make` is set (a client is used from many threads). */
static redu__direct_table *table_of(redu_client *c, int make) {
    redu__direct_table *t = __atomic_load_n(&c->direct, __ATOMIC_ACQUIRE);
    if (t || !make) return t;
    redu__direct_table *n = calloc(1, sizeof *n);
    if (!n) abort();
    pthread_mutex_init(&n->lock, NULL);
    pthread_cond_init(&n->freed, NULL);
    if (__atomic_compare_exchange_n(&c->direct, &t, n, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return n;
    pthread_cond_destroy(&n->freed);
    pthread_mutex_destroy(&n->lock);
    free(n);
    return t;
}

static endpoint *find(redu__direct_table *t, const char *id) {
    for (endpoint *e = t->endpoints; e; e = e->next)
        if (!strcmp(e->id, id)) return e;
    return NULL;
}

static void drop(endpoint *e) {
    free(e->id);
    wipe_free(e->token);
    free(e->expires_at);
    free(e);
}

/* Takes the sandbox's endpoint out of the table (the lock held). */
static void remove_locked(redu__direct_table *t, const char *id) {
    for (endpoint **pp = &t->endpoints; *pp; pp = &(*pp)->next) {
        if (!strcmp((*pp)->id, id)) {
            endpoint *e = *pp;
            *pp = e->next;
            drop(e);
            return;
        }
    }
}

static void forget_in(redu__direct_table *t, const char *id) {
    pthread_mutex_lock(&t->lock);
    remove_locked(t, id);
    pthread_mutex_unlock(&t->lock);
}

/* The endpoint answered: no backoff left. */
static void reached(redu__direct_table *t, const char *id) {
    pthread_mutex_lock(&t->lock);
    endpoint *e = find(t, id);
    if (e) e->backing_off = 0;
    pthread_mutex_unlock(&t->lock);
}

/* A connection that could not be made: the next try after twice the last backoff (the first: RETRY_FIRST). */
static void back_off(redu__direct_table *t, const char *id) {
    pthread_mutex_lock(&t->lock);
    endpoint *e = find(t, id);
    if (e) {
        int64_t wait = REDU_DIRECT_RETRY_FIRST_MS;
        if (e->backing_off) wait = e->wait_ms * 2 < REDU_DIRECT_RETRY_MAX_MS ? e->wait_ms * 2 : REDU_DIRECT_RETRY_MAX_MS;
        e->backing_off = 1;
        e->wait_ms = wait;
        e->until = now() + wait;
    }
    pthread_mutex_unlock(&t->lock);
}

/* A copy of what a request to the sandbox's endpoint needs, when it may be tried now for `op`; 0 otherwise. The token
 * copy is the caller's to wipe. */
static int use(redu__direct_table *t, const char *id, int op, char host[16], long *port, char **token) {
    int ok = 0;
    pthread_mutex_lock(&t->lock);
    endpoint *e = find(t, id);
    if (e && (op != OP_PAUSE || e->may_pause) && (op != OP_RESUME || e->may_resume) &&
        !(e->backing_off && now() < e->until)) {
        memcpy(host, e->host, 16);
        *port = e->port;
        *token = xstrdup(e->token);
        ok = 1;
    }
    pthread_mutex_unlock(&t->lock);
    return ok;
}

/* ---- the create's answer ------------------------------------------------------------------------------------------ */

static int is_digit(char ch) { return ch >= '0' && ch <= '9'; }

/* Plain decimal from 0 to max, with no leading zero (n characters). */
static int decimal(const char *s, size_t n, long max, long *out) {
    if (n == 0 || n > 5 || (n > 1 && s[0] == '0')) return 0;
    long v = 0;
    for (size_t i = 0; i < n; i++) {
        if (!is_digit(s[i])) return 0;
        v = v * 10 + (s[i] - '0');
    }
    if (v > max) return 0;
    *out = v;
    return 1;
}

/* "<IPv4>:<port>" in plain decimal, nothing else (no name: the token goes to that address and nowhere else). */
static int parse_address(const char *s, size_t n, char host[16], long *port) {
    const char *colon = memchr(s, ':', n);
    if (!colon || (size_t)(colon - s) > 15) return 0;
    size_t hn = (size_t)(colon - s);
    const char *p = s;
    for (int part = 0; part < 4; part++) {
        const char *end = part < 3 ? memchr(p, '.', (size_t)(colon - p)) : colon;
        long octet;
        if (!end || end - p > 3 || !decimal(p, (size_t)(end - p), 255, &octet)) return 0;
        p = end + 1;
    }
    if (!decimal(colon + 1, n - hn - 1, 65535, port) || *port < 1) return 0;
    memcpy(host, s, hn);
    host[hn] = 0;
    return 1;
}

/* 32 to 256 url-safe characters. */
static int valid_token(const char *s, size_t n) {
    if (n < 32 || n > 256) return 0;
    for (size_t i = 0; i < n; i++) {
        char ch = s[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || is_digit(ch) || ch == '_' || ch == '-')) return 0;
    }
    return 1;
}

int redu__direct_learn(redu_client *c, const char *sandbox_id, const redu_json *direct) {
    if (!c || !sandbox_id || !redu__json_is_obj(direct)) return 0;
    size_t alen = 0, tlen = 0;
    const char *address = redu_json_string(redu_json_get(direct, "address"), &alen);
    const char *token = redu_json_string(redu_json_get(direct, "token"), &tlen);
    char host[16];
    long port = 0;
    /* an answer that is not an endpoint is dropped */
    if (!address || !token || !valid_token(token, tlen) || !parse_address(address, alen, host, &port)) return 0;
    /* a good endpoint, kept for commands only while direct commands are on */
    if (!c->direct_on) return 1;
    endpoint *n = calloc(1, sizeof *n);
    if (!n) abort();
    n->id = xstrdup(sandbox_id);
    memcpy(n->host, host, sizeof host);
    n->port = port;
    n->token = xstrdup(token);
    /* its operations, known names only (absent, or not a list: commands only) */
    const redu_json *ops = redu_json_get(direct, "ops");
    for (size_t i = 0; redu__json_is_arr(ops) && i < redu_json_size(ops); i++) {
        const char *op = redu_json_string(redu_json_at(ops, i), NULL);
        if (op && !strcmp(op, "pause")) n->may_pause = 1;
        if (op && !strcmp(op, "resume")) n->may_resume = 1;
    }
    redu__direct_table *t = table_of(c, 1);
    pthread_mutex_lock(&t->lock);
    remove_locked(t, sandbox_id);
    n->next = t->endpoints;
    t->endpoints = n;
    pthread_mutex_unlock(&t->lock);
    return 1;
}

void redu__direct_saw_expires_at(redu_client *c, const char *id, const char *expires_at) {
    redu__direct_table *t = c && id ? table_of(c, 0) : NULL;
    if (!t) return;
    pthread_mutex_lock(&t->lock);
    endpoint *e = find(t, id);
    if (e) {
        free(e->expires_at);
        e->expires_at = expires_at ? xstrdup(expires_at) : NULL;
    }
    pthread_mutex_unlock(&t->lock);
}

void redu__direct_forget(redu_client *c, const char *sandbox_id) {
    redu__direct_table *t = c && sandbox_id ? table_of(c, 0) : NULL;
    if (t) forget_in(t, sandbox_id);
}

void redu__direct_free(redu_client *c) {
    redu__direct_table *t = c ? c->direct : NULL;
    if (!t) return;
    c->direct = NULL;
    while (t->endpoints) {
        endpoint *e = t->endpoints;
        t->endpoints = e->next;
        drop(e);
    }
    while (t->slots) {
        slot *s = t->slots;
        t->slots = s->next;
        free(s);
    }
    for (int i = 0; i < t->idle_n; i++) curl_easy_cleanup(t->idle[i]);
    pthread_cond_destroy(&t->freed);
    pthread_mutex_destroy(&t->lock);
    free(t);
}

/* ---- one request to an endpoint ----------------------------------------------------------------------------------- */

/* Waits until fewer than MAX_SOCKETS requests to this address are under way, and counts this one. */
static void slot_take(redu__direct_table *t, const char *host, long port) {
    pthread_mutex_lock(&t->lock);
    for (;;) {
        slot *s = t->slots;
        while (s && !(s->port == port && !strcmp(s->host, host))) s = s->next;
        if (!s) {
            s = calloc(1, sizeof *s);
            if (!s) abort();
            memcpy(s->host, host, sizeof s->host);
            s->port = port;
            s->next = t->slots;
            t->slots = s;
        }
        if (s->n < REDU_DIRECT_MAX_SOCKETS) {
            s->n++;
            break;
        }
        pthread_cond_wait(&t->freed, &t->lock);
    }
    pthread_mutex_unlock(&t->lock);
}

static void slot_give(redu__direct_table *t, const char *host, long port) {
    pthread_mutex_lock(&t->lock);
    for (slot **pp = &t->slots; *pp; pp = &(*pp)->next) {
        slot *s = *pp;
        if (s->port == port && !strcmp(s->host, host)) {
            if (--s->n == 0) {
                *pp = s->next;
                free(s);
            }
            break;
        }
    }
    pthread_cond_broadcast(&t->freed);
    pthread_mutex_unlock(&t->lock);
}

static CURL *take_handle(redu__direct_table *t) {
    CURL *h = NULL;
    pthread_mutex_lock(&t->lock);
    if (t->idle_n > 0) h = t->idle[--t->idle_n];
    pthread_mutex_unlock(&t->lock);
    if (h) {
        curl_easy_reset(h); /* its kept connections stay */
    } else {
        h = curl_easy_init();
        if (!h) abort();
    }
    return h;
}

static void give_handle(redu__direct_table *t, CURL *h) {
    pthread_mutex_lock(&t->lock);
    if (t->idle_n < REDU_DIRECT_MAX_SOCKETS) {
        t->idle[t->idle_n++] = h;
        h = NULL;
    }
    pthread_mutex_unlock(&t->lock);
    if (h) curl_easy_cleanup(h);
}

/* How one request ended: a whole answer, or a failure with what is known of how far it got. */
typedef struct exchange {
    int answered;
    long status;
    redu__buf body;
    int sends;                         /* times the request went out on a connection */
    int connected;                     /* the last try had a connection, new or kept */
    int timed_out;
} exchange;

static size_t on_body(char *p, size_t size, size_t n, void *user) {
    redu__buf_put(user, p, size * n);
    return size * n;
}

/* A new connection is being made: not connected until it is. */
static int on_socket(void *user, curl_socket_t fd, curlsocktype purpose) {
    (void)fd;
    if (purpose == CURLSOCKTYPE_IPCXN) ((exchange *)user)->connected = 0;
    return CURL_SOCKOPT_OK;
}

/* Connected, new or kept, and the request about to go out. A kept connection that the endpoint closed before any
 * answer is tried once more on a new one; never a third time. */
static int on_send(void *user, char *ip, char *local_ip, int port, int local_port) {
    (void)ip;
    (void)local_ip;
    (void)port;
    (void)local_port;
    exchange *x = user;
    x->connected = 1;
    if (x->sends >= 2) return CURL_PREREQFUNC_ABORT;
    x->sends++;
    return CURL_PREREQFUNC_OK;
}

/* POST http://{host}:{port}{route} with the token, `len` bytes of JSON body (none for 0). Never puts the token into
 * anything it hands back. */
static void send_to(redu__direct_table *t, const char *host, long port, const char *token, const char *route,
                    const char *body, size_t len, int64_t timeout_ms, exchange *x) {
    memset(x, 0, sizeof *x);
    redu__buf_init(&x->body);
    char url[64];
    snprintf(url, sizeof url, "http://%s:%ld%s", host, port, route);
    redu__buf auth;
    redu__buf_init(&auth);
    redu__buf_printf(&auth, "authorization: Bearer %s", token);
    struct curl_slist *hl = curl_slist_append(NULL, auth.data);
    explicit_bzero(auth.data, auth.len);
    redu__buf_free(&auth);
    hl = curl_slist_append(hl, "accept: application/json");
    hl = curl_slist_append(hl, len ? "content-type: application/json" : "content-type:");
    hl = curl_slist_append(hl, "expect:");

    slot_take(t, host, port);
    CURL *h = take_handle(t);
    curl_easy_setopt(h, CURLOPT_URL, url);
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, hl);
    curl_easy_setopt(h, CURLOPT_POST, 1L);
    curl_easy_setopt(h, CURLOPT_POSTFIELDS, len ? body : "");
    curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)len);
    /* to that address only: no proxy, no redirect */
    curl_easy_setopt(h, CURLOPT_PROXY, "");
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(h, CURLOPT_TCP_NODELAY, 1L);
    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, (long)REDU_DIRECT_CONNECT_TIMEOUT_MS);
    curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, (long)timeout_ms);
    curl_easy_setopt(h, CURLOPT_MAXAGE_CONN, (long)(REDU_DIRECT_IDLE_MS / 1000));
    curl_easy_setopt(h, CURLOPT_MAXCONNECTS, (long)KEPT_CONNECTIONS);
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, on_body);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &x->body);
    curl_easy_setopt(h, CURLOPT_SOCKOPTFUNCTION, on_socket);
    curl_easy_setopt(h, CURLOPT_SOCKOPTDATA, x);
    curl_easy_setopt(h, CURLOPT_PREREQFUNCTION, on_send);
    curl_easy_setopt(h, CURLOPT_PREREQDATA, x);
    CURLcode rc = curl_easy_perform(h);
    if (rc == CURLE_OK) {
        curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &x->status);
        x->answered = x->status >= 100;
    }
    x->timed_out = rc == CURLE_OPERATION_TIMEDOUT;
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, NULL);
    give_handle(t, h);
    slot_give(t, host, port);
    for (struct curl_slist *s = hl; s; s = s->next) explicit_bzero(s->data, strlen(s->data));
    curl_slist_free_all(hl);
}

/* ---- commands ----------------------------------------------------------------------------------------------------- */

int redu__direct_keeps_endpoint(int status) { return status == 409 || status == 429 || (status >= 500 && status <= 599); }

/* A number as a whole number, cut toward zero; 0 when it is not a number. */
static int whole(const redu_json *v, int64_t *out) {
    if (redu_json_type_of(v) != REDU_JSON_NUMBER) return 0;
    double d = trunc(redu_json_number(v));
    if (!isfinite(d) || d < -9.2e18 || d > 9.2e18) return 0;
    *out = (int64_t)d;
    return 1;
}

/* A text cut at OUTPUT_CAP_BYTES of UTF-8, on a character's boundary (the API's own cut). */
static int capped(redu__arena *a, const redu_json *v, const char **text, size_t *len) {
    size_t n = 0;
    const char *s = redu_json_string(v, &n);
    *text = s ? s : "";
    *len = n;
    if (n <= OUTPUT_CAP_BYTES) return 0;
    size_t end = OUTPUT_CAP_BYTES;
    while (end > 0 && ((unsigned char)s[end] & 0xC0) == 0x80) end--;
    *text = redu__strndup(a, s, end);
    *len = end;
    return 1;
}

/* The endpoint's 200 as the API answers a command, read the same way; NULL when it is not one. */
static redu_exec_result *result_of(const exchange *x) {
    redu__arena *a;
    redu_exec_result *r = redu__result_new(sizeof *r, &a);
    const char *text = redu__strndup(a, x->body.data ? x->body.data : "", x->body.len);
    const redu_json *v = redu__json_parse(a, text, x->body.len);
    if (!redu__json_is_obj(v) || !redu__json_has(v, "exit_code")) {
        redu_free(r);
        return NULL;
    }
    r->has_exit_code = whole(redu_json_get(v, "exit_code"), &r->exit_code);
    r->has_signal = whole(redu_json_get(v, "signal"), &r->signal);
    int cut = capped(a, redu_json_get(v, "stdout"), &r->stdout_text, &r->stdout_len);
    r->stdout_truncated = redu__get_bool(v, "stdout_truncated") || cut;
    cut = capped(a, redu_json_get(v, "stderr"), &r->stderr_text, &r->stderr_len);
    r->stderr_truncated = redu__get_bool(v, "stderr_truncated") || cut;
    r->has_duration_ms = redu__get_num(v, "duration_ms", &r->duration_ms);
    r->idempotency_key = ""; /* the endpoint takes no key */
    r->attempts = x->sends;
    r->direct = 1;
    r->json = v;
    return r;
}

/* Its length in UTF-16 units, as the other redu clients count a message. */
static size_t utf16_len(const char *s, size_t n) {
    size_t units = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char b = (unsigned char)s[i];
        if ((b & 0xC0) != 0x80) units += b >= 0xF0 ? 2 : 1;
    }
    return units;
}

/* A 400 or 403 of the endpoint, as the API answers the same command: its code and message (never the token). */
static redu_error *refusal(const exchange *x, const char *path) {
    int st = (int)x->status;
    const char *code = st == 400 ? "invalid_request" : "denied_by_rule";
    const char *message = st == 400 ? "The sandbox refused the command's body." : "The sandbox's rules refuse this command.";
    redu__arena *a = redu__arena_new();
    const redu_json *e = redu_json_get(redu__json_parse(a, x->body.data ? x->body.data : "", x->body.len), "error");
    size_t n = 0;
    const char *c = redu_json_string(redu_json_get(e, "code"), &n);
    int ok = c && n >= 1 && n <= 64;
    for (size_t i = 0; ok && i < n; i++) ok = (c[i] >= 'a' && c[i] <= 'z') || c[i] == '_';
    if (ok) code = c;
    const char *m = redu_json_string(redu_json_get(e, "message"), &n);
    if (m && n > 0 && strlen(m) == n && utf16_len(m, n) <= 500) message = m;
    redu_error *err = redu__error_new(st, code, message, NULL);
    redu__arena_free(a);
    redu__error_set_where(err, "POST", path);
    redu__error_set_ran(err, REDU_RAN_NO, NULL);
    return err;
}

int redu__direct_exec(redu_client *c, const char *id, const char *body, const redu_exec_input *in,
                      redu_exec_result **out, redu_error **err) {
    *out = NULL;
    *err = NULL;
    redu__direct_table *t = c && c->direct_on && id && body ? table_of(c, 0) : NULL;
    char host[16];
    long port = 0;
    char *token = NULL;
    /* not known, or inside its backoff after a connection that could not be made: the API, and nothing tried */
    if (!t || !use(t, id, OP_EXEC, host, &port, &token)) return 0;
    int64_t command_ms = in && in->timeout_ms.set ? in->timeout_ms.value : DEFAULT_COMMAND_TIMEOUT_MS;
    int64_t answer_ms = command_ms > INT64_MAX - REDU_DIRECT_ANSWER_MARGIN_MS ? INT64_MAX
                                                                              : command_ms + REDU_DIRECT_ANSWER_MARGIN_MS;
    if (c->request_timeout_ms > 0 && c->request_timeout_ms < answer_ms) answer_ms = c->request_timeout_ms;
    if (answer_ms < 1) answer_ms = 1;
    exchange x;
    send_to(t, host, port, token, "/exec", body, strlen(body), answer_ms, &x);
    wipe_free(token);
    char *path = redu__path("/v1/sandboxes/%s/exec", id);
    int handled = 0;
    if (x.answered) {
        reached(t, id);
        if (x.status == 200) {
            handled = 1;
            *out = result_of(&x);
            if (!*out) {
                /* it ran (200), and its result cannot be read: the API would run it again */
                forget_in(t, id);
                *err = redu__error_new(200, "unexpected_answer",
                                       "The command ran in the sandbox, sent straight to it, and its answer could not "
                                       "be read.",
                                       "Check its effects with another command before running it again.");
                redu__error_set_where(*err, "POST", path);
                redu__error_set_ran(*err, REDU_RAN_YES, NULL);
            }
        } else if (x.status == 400 || x.status == 403) {
            handled = 1;
            *err = refusal(&x, path);
        } else if (!redu__direct_keeps_endpoint((int)x.status)) {
            /* every other answer ran nothing: this command goes to the API. 401 and the unexpected retire it */
            forget_in(t, id);
        }
    } else if (!x.connected) {
        /* nothing reached the sandbox: the API runs this command, and the endpoint is tried again after a backoff */
        back_off(t, id);
    } else {
        /* sent, and no whole answer: it may have run, so never to the API */
        handled = 1;
        forget_in(t, id);
        *err = x.timed_out
            ? redu__errorf(0, "network_error",
                           "The command was sent straight to the sandbox and no answer came back within %lld s.",
                           (long long)((answer_ms + 500) / 1000))
            : redu__error_new(0, "network_error",
                              "The command was sent straight to the sandbox and the connection broke before its "
                              "answer came back.", NULL);
        redu__error_set_hint(*err, "It may have run: check its effects with another command before running it again. "
                                   "This sandbox's next commands go through the API.");
        redu__error_set_where(*err, "POST", path);
        redu__error_set_ran(*err, REDU_RAN_UNKNOWN, NULL);
    }
    free(path);
    redu__buf_free(&x.body);
    return handled;
}

/* ---- pause and resume ------------------------------------------------------------------------------------------- */

/* The endpoint's 200 as the API's result, when it is in the asked state; NULL otherwise. */
static redu_state_result *state_of(redu__direct_table *t, const char *id, const char *action, int op,
                                   const exchange *x) {
    redu__arena *tmp = redu__arena_new();
    const redu_json *v = redu__json_parse(tmp, x->body.data ? x->body.data : "", x->body.len);
    const char *state = redu_json_string(redu_json_get(v, "state"), NULL);
    const char *want = op == OP_PAUSE ? "paused" : "running";
    int already = redu_json_bool(redu_json_get(v, "already"));
    int ok = state && !strcmp(state, want);
    redu__arena_free(tmp);
    if (!ok) return NULL;
    redu__arena *a;
    redu_state_result *r = redu__result_new(sizeof *r, &a);
    pthread_mutex_lock(&t->lock);
    endpoint *e = find(t, id);
    r->expires_at = redu__strdup(a, e ? e->expires_at : NULL);
    pthread_mutex_unlock(&t->lock);
    r->id = redu__strdup(a, id);
    r->action = redu__strdup(a, action);
    r->status = redu__strdup(a, want);
    r->already = already;
    r->via = redu__strdup(a, "direct");
    /* its JSON as the API's answer reads */
    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    redu__jw_kstr(&b, "id", r->id);
    redu__jw_kstr(&b, "action", r->action);
    redu__jw_kstr(&b, "status", r->status);
    if (already) redu__jw_kbool(&b, "already", REDU_BOOL(1));
    redu__jw_key(&b, "expires_at");
    if (r->expires_at) redu__jw_str(&b, r->expires_at);
    else redu__jw_null(&b);
    redu__jw_kstr(&b, "via", r->via);
    redu__jw_end_obj(&b);
    r->json = redu__json_parse(a, b.data, b.len);
    redu__buf_free(&b);
    return r;
}

int redu__direct_state(redu_client *c, const char *id, const char *action, redu_state_result **out, redu_error **err) {
    *out = NULL;
    *err = NULL; /* never an error: the API answers whatever the endpoint could not */
    int op = !action ? OP_EXEC : !strcmp(action, "pause") ? OP_PAUSE : !strcmp(action, "resume") ? OP_RESUME : OP_EXEC;
    redu__direct_table *t = c && c->direct_on && id && op != OP_EXEC ? table_of(c, 0) : NULL;
    char host[16];
    long port = 0;
    char *token = NULL;
    if (!t || !use(t, id, op, host, &port, &token)) return 0;
    exchange x;
    send_to(t, host, port, token, op == OP_PAUSE ? "/pause" : "/resume", NULL, 0, REDU_DIRECT_STATE_ANSWER_MS, &x);
    wipe_free(token);
    if (x.answered) {
        reached(t, id);
        if (x.status == 200) {
            *out = state_of(t, id, action, op, &x);
        } else if (x.status == 401) {
            forget_in(t, id); /* its token no longer stands: for everything */
        } else if (x.status == 404) {
            /* an endpoint from before pause and resume: its commands keep going to it */
            pthread_mutex_lock(&t->lock);
            endpoint *e = find(t, id);
            if (e) e->may_pause = e->may_resume = 0;
            pthread_mutex_unlock(&t->lock);
        }
    } else if (!x.connected) {
        back_off(t, id);
    }
    /* broken after it went out, or no answer in time: the API (a pause or resume is safe to repeat) */
    redu__buf_free(&x.body);
    return *out != NULL;
}

/* ---- for the tests ------------------------------------------------------------------------------------------------- */

int redu__direct_known(redu_client *c, const char *id) {
    redu__direct_table *t = c && id ? table_of(c, 0) : NULL;
    if (!t) return 0;
    pthread_mutex_lock(&t->lock);
    int known = find(t, id) != NULL;
    pthread_mutex_unlock(&t->lock);
    return known;
}

int redu__direct_backoff_of(redu_client *c, const char *id, int64_t *until, int64_t *wait_ms) {
    redu__direct_table *t = c && id ? table_of(c, 0) : NULL;
    if (!t) return 0;
    pthread_mutex_lock(&t->lock);
    endpoint *e = find(t, id);
    int on = e && e->backing_off;
    if (on) {
        *until = e->until;
        *wait_ms = e->wait_ms;
    }
    pthread_mutex_unlock(&t->lock);
    return on;
}
