/* Internal declarations of the redu sandbox SDK for C. Not installed. */
#ifndef REDU_INTERNAL_H
#define REDU_INTERNAL_H

#include "redu/sandbox.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- arena: every result is one arena, freed whole by redu_free ------------------------------------------------- */

typedef struct redu__arena redu__arena;
redu__arena *redu__arena_new(void);
void redu__arena_free(redu__arena *a);
void *redu__alloc(redu__arena *a, size_t size);          /* zeroed; aborts on out of memory */
char *redu__strdup(redu__arena *a, const char *s);       /* NULL stays NULL */
char *redu__strndup(redu__arena *a, const char *s, size_t n);
char *redu__sprintf(redu__arena *a, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
/* A result of `size` bytes inside a new arena: redu_free(result) frees the arena. */
void *redu__result_new(size_t size, redu__arena **arena);
/* A result of `size` bytes inside an existing arena, which redu_free(result) then frees (an answer's arena, adopted). */
void *redu__result_in(redu__arena *a, size_t size);
redu__arena *redu__result_arena(const void *result);

/* ---- growable byte buffer and JSON writer ----------------------------------------------------------------------- */

typedef struct redu__buf {
    char *data;
    size_t len, cap;
    /* JSON writer state: for each open container, whether it has a member yet. */
    unsigned char first[64];
    int depth;
    int after_key;
} redu__buf;

void redu__buf_init(redu__buf *b);
void redu__buf_free(redu__buf *b);
void redu__buf_put(redu__buf *b, const void *p, size_t n);
void redu__buf_puts(redu__buf *b, const char *s);
void redu__buf_printf(redu__buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
char *redu__buf_take(redu__buf *b);                      /* NUL-terminated, malloc'd; the buffer is emptied */

void redu__jw_obj(redu__buf *b);
void redu__jw_end_obj(redu__buf *b);
void redu__jw_arr(redu__buf *b);
void redu__jw_end_arr(redu__buf *b);
void redu__jw_key(redu__buf *b, const char *key);
void redu__jw_str(redu__buf *b, const char *s);
void redu__jw_strn(redu__buf *b, const char *s, size_t n);
void redu__jw_int(redu__buf *b, int64_t v);
void redu__jw_num(redu__buf *b, double v);              /* the shortest text that reads back as v */
void redu__jw_bool(redu__buf *b, int v);
void redu__jw_null(redu__buf *b);
void redu__jw_raw(redu__buf *b, const char *json);      /* a value already written as JSON */
void redu__jw_value(redu__buf *b, const redu_json *v);  /* a parsed value written again */
/* key + value helpers, each skipped when the value is not given */
void redu__jw_kstr(redu__buf *b, const char *key, const char *s);
void redu__jw_kint(redu__buf *b, const char *key, redu_opt_int v);
void redu__jw_knum(redu__buf *b, const char *key, redu_opt_num v);
void redu__jw_kbool(redu__buf *b, const char *key, redu_opt_bool v);
void redu__jw_kstrs(redu__buf *b, const char *key, const char *const *items, size_t n);
void redu__jw_kenv(redu__buf *b, const char *key, const redu_kv *env, size_t n);

/* ---- JSON parse ---------------------------------------------------------------------------------------------------- */

struct redu_json {
    redu_json_type type;
    int b;
    double num;
    const char *text;          /* a number's text, a string's text */
    size_t len;                /* a string's length */
    size_t n;                  /* items or members */
    redu_json **items;         /* array items, or object member values */
    const char **keys;         /* object member names */
};

/* Parses text (len bytes) into the arena; NULL when it is not one JSON value. */
redu_json *redu__json_parse(redu__arena *a, const char *text, size_t len);
int redu__json_is_obj(const redu_json *v);
int redu__json_is_arr(const redu_json *v);
int redu__json_is_str(const redu_json *v);
int redu__json_is_num(const redu_json *v);
int redu__json_is_bool(const redu_json *v);
int redu__json_has(const redu_json *obj, const char *key);    /* present, null included */
void redu__json_remove(redu_json *obj, const char *key);       /* every member of that name taken out */

/* Typed reads of an object's member, copied into the arena (strings stay valid with it). */
const char *redu__get_str(redu__arena *a, const redu_json *obj, const char *key);       /* NULL: absent, null, other */
const char *redu__get_strn(redu__arena *a, const redu_json *obj, const char *key, size_t *len); /* "" when absent */
int redu__get_int(const redu_json *obj, const char *key, int64_t *out);                 /* 1 when a whole number */
int redu__get_num(const redu_json *obj, const char *key, double *out);                  /* 1 when a number */
int redu__get_bool(const redu_json *obj, const char *key);                              /* 1 only for true */
const char *const *redu__get_strs(redu__arena *a, const redu_json *obj, const char *key, size_t *n);
/* An array of strings or numbers as text ("443", "8000-8999"). */
const char *const *redu__get_strs_any(redu__arena *a, const redu_json *obj, const char *key, size_t *n);

/* ---- the client and HTTP ----------------------------------------------------------------------------------------- */

typedef struct redu__direct_table redu__direct_table;

struct redu_client {
    char *base_url;
    char *api_key;
    char *token;
    redu_token_fn token_fn;
    void *token_ctx;
    int64_t request_timeout_ms;
    int64_t poll_interval_ms;
    int64_t max_rate_limit_retries;
    char *user_agent;
    int direct_on;
    void *share;                       /* CURLSH */
    pthread_mutex_t locks[8];
    pthread_mutex_t pool_lock;
    void *pool[16];                    /* idle CURL easy handles */
    int pool_n;
    redu__direct_table *direct;        /* direct command endpoints by sandbox id (direct.c) */
};

typedef struct redu__req {
    const char *json_body;             /* a JSON body as text */
    const void *raw_body;              /* or bytes, sent as application/octet-stream */
    size_t raw_len;
    int has_raw_body;
    int raw;                           /* hand back a 2xx body's bytes as they are (a file) */
    const char *idempotency_key;
    const char *range;                 /* a Range header's value */
    int64_t timeout_ms;                /* 0: the client's */
} redu__req;

/* An answer, in its own arena (free with redu__arena_free(resp->arena)). */
typedef struct redu__resp {
    redu__arena *arena;
    int status;
    char *body;
    size_t len;
    redu_json *json;                   /* parsed body (not for raw), NULL when empty */
    const char *content_type;
    const char *content_range;
    const char *retry_after;
} redu__resp;

void redu__resp_free(redu__resp *r);
/* Frees the answer's shell and hands back its arena (a result made in it with redu__result_in now owns it). */
redu__arena *redu__resp_release(redu__resp *r);

/* One HTTP exchange: the answer, or an error (network_error, a non-2xx, a 2xx that is not JSON). */
redu_error *redu__once(redu_client *c, const char *method, const char *path, const redu__req *req, redu__resp **out);
/* redu__once, sent again after 429 rate_limited up to max_rate_limit_retries times. */
redu_error *redu__request(redu_client *c, const char *method, const char *path, const redu__req *req,
                          redu__resp **out);
/* A read with its retries: a 202 pending, an answer that never came, 429 sandbox_busy or too_many_log_reads are read
 * again, three times in all. */
redu_error *redu__read(redu_client *c, const char *path, const char *what, const redu__req *req, redu__resp **out);

/* The rules every command start follows (exec, start_command). accept returns 1 when the answer is the result. */
typedef int (*redu__accept_fn)(const redu__resp *r);
redu_error *redu__keyed(redu_client *c, const char *path, const char *body, const redu_exec_options *opts,
                        const char *what, const char *method, redu__accept_fn accept, redu__resp **out,
                        char **key_out, int *attempts_out);

/* A 202 answered with a pending body: waited on (state kept in *state when not NULL), or handed back (no_wait). */
int redu__is_pending(const redu_json *body);
redu_error *redu__pending_out(const redu__resp *r, redu_pending **pending);

/* ---- errors ------------------------------------------------------------------------------------------------------ */

redu_error *redu__error_new(int status, const char *code, const char *message, const char *hint);
redu_error *redu__errorf(int status, const char *code, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
redu_error *redu__invalid(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
redu_error *redu__unexpected(const redu__resp *r, const char *method, const char *path, const char *what);
redu_error *redu__error_from_answer(const redu__resp *r, const char *method, const char *path);
void redu__error_set_where(redu_error *e, const char *method, const char *path);
void redu__error_set_workflow(redu_error *e, const char *workflow_id);
void redu__error_set_ran(redu_error *e, redu_ran ran, const char *key);
void redu__error_set_hint(redu_error *e, const char *hint);
void redu__error_set_details(redu_error *e, const redu_json *details);
int redu__is_no_answer(const redu_error *e);
int redu__code_is(const redu_error *e, const char *code);

/* ---- helpers ------------------------------------------------------------------------------------------------------ */

int64_t redu__now_ms(void);
void redu__sleep_ms(int64_t ms);
/* Number text read and written with a decimal point whatever locale the program set: enter before strtod, snprintf of
 * a double or strptime on this thread, and leave with what enter gave back. */
void *redu__c_locale_enter(void);
void redu__c_locale_leave(void *old);
char *redu__new_key(void);                                       /* "sdk-<uuid>", malloc'd */
/* Percent-encodes a path segment or query value into the buffer, as encodeURIComponent does. */
void redu__buf_encode(redu__buf *b, const char *s);
/* A non-empty path segment, or an invalid_argument error naming `what`. */
redu_error *redu__check_seg(const char *v, const char *what);
char *redu__path(const char *fmt, ...);                           /* malloc'd; %s are encoded segments: use redu__seg */

/* ---- parsers of the answer shapes (shapes.c and the module files) ------------------------------------------------ */

void redu__parse_sandbox(redu__arena *a, const redu_json *v, redu_sandbox *out);
void redu__parse_template(redu__arena *a, const redu_json *v, redu_template *out);
void redu__parse_public_name(redu__arena *a, const redu_json *v, redu_public_name *out);
void redu__parse_exec_result(redu__arena *a, const redu_json *v, redu_exec_result *out);
void redu__parse_command(redu__arena *a, const redu_json *v, redu_command *out);
redu_sandbox_price *redu__parse_price(redu__arena *a, const redu_json *v);
void redu__parse_egress_rules(redu__arena *a, const redu_json *arr, const redu_egress_rule **rules, size_t *n);
void redu__parse_sandbox_egress(redu__arena *a, const redu_json *v, redu_sandbox_egress *out);
void redu__parse_secret_views(redu__arena *a, const redu_json *arr, const redu_secret_view **out, size_t *n);
/* The error a create's first command ended with (its answer's exec_error), in the arena. */
redu_error *redu__parse_embedded_error(redu__arena *a, const redu_json *v, int status, const char *method,
                                       const char *path);
/* The result shapes of the other modules (types agent), each filling the pointer of the request state, or leaving it
 * NULL when that module does not parse it yet. */
void redu__request_state_fill(redu__arena *a, redu_request_state *st, int status, const redu_json *body);
/* A created sandbox's first command as this client gives it: exec when it ran to its end, else exec_error (never
 * returned as the call's error: the sandbox was made). asked: the create carried one. */
void redu__with_exec(redu__arena *a, redu_sandbox *s, int asked);

/* The result parsers of the other modules (each in its module's file). */
redu_snapshot *redu__parse_snapshot(redu__arena *a, const redu_json *v);
redu_terminal *redu__parse_terminal(redu__arena *a, const redu_json *v);
redu_terminal_closed *redu__parse_terminal_closed(redu__arena *a, const redu_json *v);
redu_state_result *redu__parse_state_result(redu__arena *a, const redu_json *v);
redu_egress_changed *redu__parse_egress_changed(redu__arena *a, const redu_json *v);
redu_lifecycle *redu__parse_lifecycle(redu__arena *a, const redu_json *v);
redu_sandbox_secrets *redu__parse_sandbox_secrets(redu__arena *a, const redu_json *v);
redu_sandbox_ssh *redu__parse_sandbox_ssh(redu__arena *a, const redu_json *v);
redu_template_build *redu__parse_template_build(redu__arena *a, const redu_json *v);
/* A snapshot's price (snapshots.c), also what a template build's answers carry. */
const redu_snapshot_price *redu__parse_snapshot_price(redu__arena *a, const redu_json *v);

/* Writes an egress policy, secrets, volumes, a command body. */
void redu__jw_egress(redu__buf *b, const char *key, const redu_egress_policy *p);
redu_error *redu__jw_secrets(redu__buf *b, const char *key, const redu_secret_input *s, size_t n);
redu_error *redu__command_body(const redu_exec_input *in, const char *method, redu__buf *b);

/* ---- direct commands (direct.c) --------------------------------------------------------------------------------- */

/* Keeps a created sandbox's direct endpoint (while direct commands are on). Returns 1 when the answer is an endpoint,
 * 0 when it is not (then it is dropped from the result). */
int redu__direct_learn(redu_client *c, const char *sandbox_id, const redu_json *direct);
/* The sandbox's expires_at as an answer of the API said it (NULL: no end), kept while its endpoint is: a direct pause or
 * resume answers it as this client last saw it. */
void redu__direct_saw_expires_at(redu_client *c, const char *id, const char *expires_at);
void redu__direct_forget(redu_client *c, const char *sandbox_id);
void redu__direct_free(redu_client *c);
/* An exec sent straight to the sandbox's endpoint. Returns 1 when it handled the command (result or error set), 0 when
 * the command must go to the API. */
int redu__direct_exec(redu_client *c, const char *id, const char *body, const redu_exec_input *in,
                      redu_exec_result **out, redu_error **err);
/* A pause or resume (action "pause" or "resume") at the sandbox's own endpoint, when its token may do it. Returns 1 when
 * it handled the call (result or error set), 0 when it must go to the API. */
int redu__direct_state(redu_client *c, const char *id, const char *action, redu_state_result **out, redu_error **err);

#endif
