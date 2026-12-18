/*
 * A small test harness for the C tests: tests register themselves, each runs against a new fake redu API (the
 * TypeScript client's own fake, tests/fake/fake-redu.ts, started once per test program with Node.js).
 *
 *   TEST(name) { redu_client *c = t_client(NULL); ... T_ERR(e, 404, "sandbox_not_found"); ... }
 *
 * t_eval(js) runs `js` as the body of an async function of (fake, ANSWERS) in the fake's process and gives back the
 * JSON text of what it returns (the harness keeps it until the next t_eval).
 */
#ifndef REDU_T_H
#define REDU_T_H

#include "redu/sandbox.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*t_fn)(void);
void t_register(const char *name, t_fn fn);
void t_fail(const char *file, int line, const char *fmt, ...);

/* The fake's base URL for the running test. */
const char *t_url(void);
/* A client for the fake: key "key-ok", poll 5 ms, request timeout 3000 ms, as the TypeScript tests make theirs; fields
 * of o that are set win. Freed by the harness after the test. */
redu_client *t_client(const redu_client_options *o);
/* JS run in the fake's process (body of an async function of fake, ANSWERS); its result as JSON text, kept by the
 * harness until the next t_eval. A JS error fails the test. */
const char *t_eval(const char *fmt, ...);
/* The same, read as a string (free()), a whole number, or a boolean. */
char *t_eval_str(const char *fmt, ...);
long long t_eval_int(const char *fmt, ...);
int t_eval_bool(const char *fmt, ...);
/* A string's JSON text, for building JS ("\"...\""); free(). */
char *t_js_str(const char *s);

#define TEST(name)                                                                     \
    static void name(void);                                                            \
    __attribute__((constructor)) static void t_reg_##name(void) { t_register(#name, name); } \
    static void name(void)

#define T_FAIL(...) t_fail(__FILE__, __LINE__, __VA_ARGS__)
#define T_ASSERT(cond)                                                                 \
    do {                                                                               \
        if (!(cond)) T_FAIL("assertion failed: %s", #cond);                            \
    } while (0)
#define T_OK(expr)                                                                     \
    do {                                                                               \
        redu_error *t_e_ = (expr);                                                     \
        if (t_e_) T_FAIL("%s failed: %d %s: %s", #expr, t_e_->status, t_e_->code, t_e_->message); \
    } while (0)
#define T_EQ_INT(a, b)                                                                 \
    do {                                                                               \
        long long t_a_ = (long long)(a), t_b_ = (long long)(b);                        \
        if (t_a_ != t_b_) T_FAIL("%s == %s: %lld != %lld", #a, #b, t_a_, t_b_);        \
    } while (0)
#define T_EQ_STR(a, b)                                                                 \
    do {                                                                               \
        const char *t_a_ = (a), *t_b_ = (b);                                           \
        if (!t_a_ || !t_b_ || strcmp(t_a_, t_b_) != 0)                                 \
            T_FAIL("%s == %s: \"%s\" != \"%s\"", #a, #b, t_a_ ? t_a_ : "(null)", t_b_ ? t_b_ : "(null)"); \
    } while (0)
#define T_NULL(a)                                                                      \
    do {                                                                               \
        if ((a) != NULL) T_FAIL("%s is not NULL", #a);                                 \
    } while (0)
#define T_CONTAINS(hay, needle)                                                        \
    do {                                                                               \
        const char *t_h_ = (hay), *t_n_ = (needle);                                    \
        if (!t_h_ || !strstr(t_h_, t_n_)) T_FAIL("%s does not contain \"%s\": \"%s\"", #hay, t_n_, t_h_ ? t_h_ : "(null)"); \
    } while (0)
/* An error with this status and code (the error is freed). */
#define T_ERR(expr, st, cd)                                                            \
    do {                                                                               \
        redu_error *t_e_ = (expr);                                                     \
        if (!t_e_) T_FAIL("%s succeeded, expected %d %s", #expr, (int)(st), (cd));     \
        if (t_e_->status != (st) || strcmp(t_e_->code, (cd)) != 0)                     \
            T_FAIL("%s: got %d %s (%s), expected %d %s", #expr, t_e_->status, t_e_->code, t_e_->message, (int)(st), (cd)); \
        redu_free(t_e_);                                                               \
    } while (0)

#ifdef __cplusplus
}
#endif
#endif
