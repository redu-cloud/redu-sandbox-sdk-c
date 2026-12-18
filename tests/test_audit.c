/* The audit log against the fake redu API: a page, its kinds and limit, its retries and refusals, the log page after
 * page, and the check of its hash chain. The chain fixtures (fixtures/audit-chain.json, float-repr.json) were written by
 * Python with the sandbox service's own hash: every redu SDK's tests check the same records. Each test is named after
 * the TypeScript test it ports. */
#include "t.h"

#include <math.h>
#include <time.h>

/* The library's own reader, SHA-256, float writer and page reader, as the TypeScript tests import theirs. */
typedef struct redu__arena redu__arena;
redu__arena *redu__arena_new(void);
void redu__arena_free(redu__arena *a);
redu_json *redu__json_parse(redu__arena *a, const char *text, size_t len);
void redu__sha256_hex(const void *data, size_t len, char out[65]);
const char *redu__audit_py_float(double x, char buf[40]);
long redu__audit_event_texts(redu__arena *a, const char *body, size_t len, const char *const **out);

#define FIXTURE REDU_TESTS_DIR "/fixtures/audit-chain.json"
#define FLOATS REDU_TESTS_DIR "/fixtures/float-repr.json"
#define ZEROS REDU_AUDIT_CHAIN_START

/* ---- the fixtures ------------------------------------------------------------------------------------------------ */

typedef struct fixture {
    redu__arena *a;
    const redu_json *json;
    const char *records[16];
    const char *canonical[16];          /* NULL for a withheld record */
    const char *hashes[16];
    int withheld[16];
    size_t n;
} fixture;

static char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) T_FAIL("cannot open %s", path);
    char *buf = NULL;
    size_t n = 0, cap = 0;
    for (;;) {
        if (n + 4096 > cap) {
            cap = cap ? cap * 2 : 65536;
            buf = realloc(buf, cap);
            if (!buf) abort();
        }
        size_t got = fread(buf + n, 1, cap - n, f);
        n += got;
        if (got == 0) break;
    }
    fclose(f);
    buf[n] = 0;
    *len = n;
    return buf;
}

static const redu_json *parse_file(redu__arena *a, const char *path) {
    size_t len;
    char *text = read_file(path, &len);
    const redu_json *v = redu__json_parse(a, text, len);
    free(text);
    if (!v) T_FAIL("%s is not JSON", path);
    return v;
}

static fixture FIX;

static void fix_load(void) {
    if (FIX.a) return;
    FIX.a = redu__arena_new();
    FIX.json = parse_file(FIX.a, FIXTURE);
    const redu_json *records = redu_json_get(FIX.json, "records");
    FIX.n = redu_json_size(records);
    T_ASSERT(FIX.n == 9);
    for (size_t i = 0; i < FIX.n; i++) {
        FIX.records[i] = redu_json_string(redu_json_at(records, i), NULL);
        FIX.canonical[i] = redu_json_string(redu_json_at(redu_json_get(FIX.json, "canonical"), i), NULL);
        FIX.hashes[i] = redu_json_string(redu_json_at(redu_json_get(FIX.json, "hashes"), i), NULL);
    }
    const redu_json *w = redu_json_get(FIX.json, "withheld");
    for (size_t i = 0; i < redu_json_size(w); i++) {
        int64_t at;
        if (redu_json_int64(redu_json_at(w, i), &at)) FIX.withheld[at] = 1;
    }
}

__attribute__((destructor)) static void fix_free(void) { redu__arena_free(FIX.a); }

/* JS that makes FIX the fixture in the fake's process. */
static const char *js_fix(void) {
    static char js[1024];
    if (!js[0]) {
        char *p = t_js_str(FIXTURE);
        snprintf(js, sizeof js, "const FIX = JSON.parse(process.getBuiltinModule('node:fs').readFileSync(%s, 'utf8'));", p);
        free(p);
    }
    return js;
}

static char *new_sandbox(const char *project) { return t_eval_str("return fake.addSandbox('%s').id", project); }

/* A sandbox of proj-a whose audit log holds the fixture's records. */
static char *sandbox_with_log(void) {
    char *id = new_sandbox("proj-a");
    t_eval("%s fake.logAudit('%s', FIX.records)", js_fix(), id);
    return id;
}

/* The since of each read of the audit log, as JSON text (["0","4"]). */
static const char *sinces(void) {
    return t_eval("return fake.requestsTo('GET', /\\/audit$/).map((r) => r.query.get('since'))");
}

/* s with its first `from` replaced by `to` (malloc'd), as JS's replace with a string does. */
static char *replace1(const char *s, const char *from, const char *to) {
    const char *at = strstr(s, from);
    if (!at) T_FAIL("\"%s\" is not in the text", from);
    size_t n = strlen(s), fn = strlen(from), tn = strlen(to);
    char *o = malloc(n - fn + tn + 1);
    if (!o) abort();
    memcpy(o, s, (size_t)(at - s));
    memcpy(o + (at - s), to, tn);
    strcpy(o + (at - s) + tn, at + fn);
    return o;
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static redu_audit_chain_result *verify(const char *const *records, size_t n, const redu_audit_chain_options *o) {
    redu_audit_chain_result *r;
    T_OK(redu_verify_audit_chain(records, n, o, &r));
    return r;
}

/* Every event of the log from options, with each raw text kept (free with free_entries). */
typedef struct entries {
    redu_audit_entry *items[64];
    const char *raw[64];
    size_t n;
} entries;

static void collect(redu_client *c, const char *id, const redu_audit_log_options *o, entries *out) {
    memset(out, 0, sizeof *out);
    redu_audit_events *it;
    T_OK(redu_sandboxes_audit_events(c, id, o, &it));
    for (;;) {
        redu_audit_entry *e;
        redu_error *err = redu_audit_events_next(it, &e);
        if (err) {
            redu_audit_events_free(it);
            T_FAIL("audit_events_next: %d %s: %s", err->status, err->code, err->message);
        }
        if (!e) break;
        if (out->n == 64) T_FAIL("too many entries");
        out->items[out->n] = e;
        out->raw[out->n] = e->raw;
        out->n++;
    }
    redu_audit_events_free(it);
}

static void free_entries(entries *e) {
    for (size_t i = 0; i < e->n; i++) redu_free(e->items[i]);
    e->n = 0;
}

/* ---- the audit log ----------------------------------------------------------------------------------------------- */

TEST(audit_log_since_limit_and_kind_in_the_query_each_record_unchanged_its_own_text_in_raw) {
    fix_load();
    redu_client *c = t_client(NULL);
    char *id = sandbox_with_log();
    redu_audit_log_options o = {0};
    o.since = REDU_INT(0);
    o.limit = REDU_INT(50);
    redu_audit_log_page *p;
    T_OK(redu_sandboxes_audit_log(c, id, &o, &p));
    T_ASSERT(t_eval_bool("const q = fake.seen.at(-1).query; "
                         "return q.get('since') === '0' && q.get('limit') === '50' && q.get('kind') === null"));
    T_EQ_INT(p->count, FIX.n);
    redu__arena *a = redu__arena_new();
    for (size_t i = 0; i < p->count; i++) {
        T_EQ_STR(p->raw[i], FIX.records[i]);
        /* each event is its record, parsed */
        char *got = redu_json_text(p->events[i].json);
        char *want = redu_json_text(redu__json_parse(a, FIX.records[i], strlen(FIX.records[i])));
        T_EQ_STR(got, want);
        redu_free(got);
        redu_free(want);
        T_EQ_INT(p->events[i].seq, (long long)i + 1);
    }
    redu__arena_free(a);
    T_EQ_INT(p->next_since, 9);
    T_EQ_INT(p->more, 0);
    const redu_audit_event *first = &p->events[0];
    T_EQ_INT(first->seq, 1);
    T_EQ_STR(first->prev, ZEROS);
    T_EQ_STR(first->h, FIX.hashes[0]);
    T_EQ_STR(first->kind, "sandbox.claim");
    T_EQ_STR(first->trust, "host");
    T_NULL(first->withheld);
    const redu_audit_event *w = &p->events[3];
    T_EQ_STR(w->withheld, REDU_AUDIT_WITHHELD_PLATFORM_DETAIL);
    T_EQ_STR(w->h, FIX.hashes[3]);
    T_EQ_STR(w->prev, FIX.hashes[2]);
    T_ASSERT(w->has_bytes && w->bytes == 375);
    /* t_ns is past 2^53: read exactly from the record's own text, which holds it as it was written */
    T_ASSERT(first->has_t_ns && first->t_ns == 1763700000124456792LL);
    T_CONTAINS(p->raw[0], "\"t_ns\": 1763700000124456792");
    redu_free(p);
    free(id);
}

TEST(kind_one_value_the_kinds_comma_separated_only_those_kinds_come_back) {
    fix_load();
    redu_client *c = t_client(NULL);
    char *id = sandbox_with_log();
    const char *two[] = {"exec", "file.write"};
    redu_audit_log_options o = {0};
    o.kinds = two;
    o.kinds_count = 2;
    redu_audit_log_page *p;
    T_OK(redu_sandboxes_audit_log(c, id, &o, &p));
    T_EQ_STR(t_eval("return fake.seen.at(-1).query.getAll('kind')"), "[\"exec,file.write\"]");
    T_EQ_INT(p->count, 3);
    T_EQ_STR(p->events[0].kind, "exec.request");
    T_EQ_STR(p->events[1].kind, "exec.result");
    T_EQ_STR(p->events[2].kind, "file.write");
    redu_free(p);

    redu_audit_log_options vm = {0};
    vm.kind = "vm";
    T_OK(redu_sandboxes_audit_log(c, id, &vm, &p));
    T_EQ_INT(p->count, 2);
    T_EQ_INT(p->events[0].seq, 4);
    T_EQ_INT(p->events[1].seq, 8);
    redu_free(p);

    long long n = t_eval_int("return fake.seen.length");
    const char *none[1] = {NULL};
    redu_audit_log_options empty = {0};
    empty.kinds = none;
    empty.kinds_count = 0;
    T_ERR(redu_sandboxes_audit_log(c, id, &empty, &p), 0, "invalid_argument");
    redu_audit_log_options blank = {0};
    blank.kind = "";
    T_ERR(redu_sandboxes_audit_log(c, id, &blank, &p), 0, "invalid_argument");
    redu_audit_log_options before = {0};
    before.since = REDU_INT(-1);
    T_ERR(redu_sandboxes_audit_log(c, id, &before, &p), 0, "invalid_argument");
    T_EQ_INT(t_eval_int("return fake.seen.length"), n);

    redu_audit_log_options upper = {0};
    upper.kind = "Exec";
    redu_error *e = redu_sandboxes_audit_log(c, id, &upper, &p);
    T_ASSERT(e);
    T_EQ_STR(e->code, "validation_error");
    redu_free(e);
    free(id);
}

TEST(limit_cuts_a_page_more_true_the_next_page_starts_from_next_since) {
    fix_load();
    redu_client *c = t_client(NULL);
    char *id = sandbox_with_log();
    redu_audit_log_options o = {0};
    o.limit = REDU_INT(4);
    redu_audit_log_page *p1, *p2;
    T_OK(redu_sandboxes_audit_log(c, id, &o, &p1));
    T_EQ_INT(p1->count, 4);
    for (size_t i = 0; i < 4; i++) T_EQ_INT(p1->events[i].seq, (long long)i + 1);
    T_EQ_INT(p1->next_since, 4);
    T_EQ_INT(p1->more, 1);
    o.since = REDU_INT(p1->next_since);
    T_OK(redu_sandboxes_audit_log(c, id, &o, &p2));
    T_EQ_INT(p2->count, 4);
    for (size_t i = 0; i < 4; i++) T_EQ_INT(p2->events[i].seq, (long long)i + 5);
    char *since = t_eval_str("return fake.seen.at(-1).query.get('since')");
    T_EQ_STR(since, "4");
    free(since);
    redu_free(p1);
    redu_free(p2);
    free(id);
}

TEST(a_202_a_dropped_answer_and_a_429_too_many_log_reads_are_read_again_the_429_after_its_retry_after) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("%s fake.logAudit('%s', FIX.records.slice(0, 2))", js_fix(), id);
    t_eval("fake.pendingAudit = 1; fake.inject({ method: 'GET', path: /\\/audit$/, drop: true })");
    redu_audit_log_page *p;
    T_OK(redu_sandboxes_audit_log(c, id, NULL, &p));
    T_EQ_INT(p->count, 2);
    redu_free(p);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/audit$/).length"), 3);

    t_eval("const a = ANSWERS.AUDIT_LOG_READS; fake.inject({ method: 'GET', path: /\\/audit$/, respond: { status: 429, "
           "headers: { 'retry-after': '1' }, json: { error: { code: a.code, message: a.message, hint: a.hint } } } })");
    int64_t t0 = now_ms();
    T_OK(redu_sandboxes_audit_log(c, id, NULL, &p));
    T_EQ_INT(p->count, 2);
    redu_free(p);
    T_ASSERT(now_ms() - t0 >= 900); /* waited out the Retry-After */

    t_eval("const a = ANSWERS.AUDIT_LOG_READS; fake.inject({ method: 'GET', path: /\\/audit$/, times: 3, respond: { "
           "status: 429, headers: { 'retry-after': '0' }, json: { error: { code: a.code, message: a.message } } } })");
    T_ERR(redu_sandboxes_audit_log(c, id, NULL, &p), 429, "too_many_log_reads");
    free(id);
}

TEST(a_502_event_log_unreadable_is_thrown_at_once_404_sandbox_not_found_for_another_accounts_sandbox) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("const a = ANSWERS.EVENT_LOG_UNREADABLE; fake.inject({ method: 'GET', path: /\\/audit$/, respond: { status: "
           "502, json: { error: { code: a.code, message: a.message, hint: a.hint } } } })");
    redu_audit_log_options o = {0};
    o.since = REDU_INT(7);
    redu_audit_log_page *p;
    redu_error *e = redu_sandboxes_audit_log(c, id, &o, &p);
    T_ASSERT(e);
    T_EQ_INT(e->status, 502);
    T_EQ_STR(e->code, "event_log_unreadable");
    char *hint = t_eval_str("return ANSWERS.EVENT_LOG_UNREADABLE.hint");
    T_EQ_STR(e->hint, hint);
    free(hint);
    redu_free(e);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/audit$/).length"), 1);
    char *theirs = new_sandbox("proj-b");
    T_ERR(redu_sandboxes_audit_log(c, theirs, NULL, &p), 404, "sandbox_not_found");
    free(theirs);
    free(id);
}

TEST(audit_events_follows_next_since_to_more_false_every_event_once_and_in_order_each_with_its_own_text) {
    fix_load();
    redu_client *c = t_client(NULL);
    char *id = sandbox_with_log();
    redu_audit_log_options o = {0};
    o.limit = REDU_INT(4);
    entries all;
    collect(c, id, &o, &all);
    T_EQ_INT(all.n, 9);
    for (size_t i = 0; i < all.n; i++) {
        T_EQ_INT(all.items[i]->event.seq, (long long)i + 1);
        T_EQ_STR(all.items[i]->raw, FIX.records[i]);
    }
    free_entries(&all);
    T_EQ_STR(sinces(), "[\"0\",\"4\",\"8\"]");
    redu_audit_log_options from7 = {0};
    from7.since = REDU_INT(7);
    collect(c, id, &from7, &all);
    T_EQ_INT(all.n, 2);
    T_EQ_INT(all.items[0]->event.seq, 8);
    T_EQ_INT(all.items[1]->event.seq, 9);
    free_entries(&all);
    free(id);
}

TEST(a_stretch_of_other_kinds_an_empty_page_with_more_true_is_followed_not_the_end) {
    redu_client *c = t_client(NULL);
    char *id = sandbox_with_log();
    t_eval("fake.auditScanMax = 3");
    redu_audit_log_options o = {0};
    o.kind = "rule";
    entries all;
    collect(c, id, &o, &all);
    T_EQ_INT(all.n, 1);
    T_EQ_INT(all.items[0]->event.seq, 9);
    free_entries(&all);
    T_EQ_STR(sinces(), "[\"0\",\"3\",\"6\"]");
    free(id);
}

TEST(the_no_loop_guard_a_next_since_that_does_not_move_past_since_ends_the_follow_with_no_event_twice) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("%s const text = `{\"events\":[${FIX.records[6]}],\"next_since\":7,\"more\":true}`; "
           "fake.inject({ method: 'GET', path: new RegExp('/%s/audit$'), times: 50, respond: { status: 200, text, "
           "contentType: 'application/json' } })", js_fix(), id);
    entries all;
    collect(c, id, NULL, &all);
    T_EQ_INT(all.n, 1);
    T_EQ_INT(all.items[0]->event.seq, 7);
    free_entries(&all);
    T_EQ_STR(sinces(), "[\"0\",\"7\"]");
    free(id);
}

TEST(a_200_that_is_not_a_page_of_records_is_unexpected_answer) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.inject({ method: 'GET', path: /\\/audit$/, respond: { status: 200, json: { events: 'no', next_since: 1, "
           "more: false } } })");
    redu_audit_log_page *p;
    T_ERR(redu_sandboxes_audit_log(c, id, NULL, &p), 200, "unexpected_answer");
    free(id);
}

/* ---- verify_audit_chain ------------------------------------------------------------------------------------------- */

TEST(the_services_own_chain_checks_out_the_withheld_records_own_h_is_passed_over_the_order_across_it_is_not) {
    fix_load();
    redu_audit_chain_result *r = verify(FIX.records, FIX.n, NULL);
    T_EQ_INT(r->ok, 1);
    T_EQ_INT(r->checked, 8);
    T_EQ_INT(r->withheld, 1);
    T_ASSERT(r->has_last);
    T_EQ_INT(r->last.seq, 9);
    T_EQ_STR(r->last.h, FIX.hashes[8]);
    T_NULL(r->problem);
    redu_free(r);
}

TEST(each_records_text_is_the_one_pythons_json_dumps_writes_big_ints_floats_escapes_sorted_keys_a_respelled_text) {
    fix_load();
    for (size_t i = 0; i < FIX.n; i++) {
        if (FIX.withheld[i]) continue;
        char *text, *h;
        T_OK(redu_audit_canonical_text(FIX.records[i], &text));
        if (strcmp(text, FIX.canonical[i]) != 0) T_FAIL("record %zu: %s\n    != %s", i + 1, text, FIX.canonical[i]);
        redu_free(text);
        T_OK(redu_audit_record_hash(FIX.records[i], &h));
        if (strcmp(h, FIX.hashes[i]) != 0) T_FAIL("record %zu: %s != %s", i + 1, h, FIX.hashes[i]);
        redu_free(h);
    }
}

TEST(end_to_end_the_pages_the_fake_answers_check_page_by_page_each_from_the_last_ones_last) {
    redu_client *c = t_client(NULL);
    char *id = sandbox_with_log();
    redu_audit_log_options o = {0};
    o.limit = REDU_INT(5);
    redu_audit_log_page *p1, *p2;
    T_OK(redu_sandboxes_audit_log(c, id, &o, &p1));
    redu_audit_chain_result *r1 = verify(p1->raw, p1->count, NULL);
    T_ASSERT(r1->ok && r1->has_last && r1->last.seq == 5);
    o.since = REDU_INT(p1->next_since);
    T_OK(redu_sandboxes_audit_log(c, id, &o, &p2));
    redu_audit_chain_options after = {0};
    redu_audit_chain_point last = r1->last; /* a copy: it outlives the result */
    redu_free(r1);
    after.after = &last;
    redu_audit_chain_result *r2 = verify(p2->raw, p2->count, &after);
    T_EQ_INT(r2->ok, 1);
    redu_free(r2);
    redu_free(p1);
    redu_free(p2);
    redu_audit_log_options two = {0};
    two.limit = REDU_INT(2);
    entries all;
    collect(c, id, &two, &all);
    redu_audit_chain_result *r3 = verify(all.raw, all.n, NULL);
    T_EQ_INT(r3->checked, 8);
    redu_free(r3);
    free_entries(&all);
    free(id);
}

TEST(a_changed_byte_is_hash_mismatch_at_that_record) {
    fix_load();
    const char *recs[16];
    memcpy(recs, FIX.records, sizeof recs);
    char *changed = replace1(FIX.records[2], "\"exit_code\":0", "\"exit_code\":1");
    T_ASSERT(strcmp(changed, FIX.records[2]) != 0);
    recs[2] = changed;
    redu_audit_chain_result *r = verify(recs, FIX.n, NULL);
    T_EQ_INT(r->ok, 0);
    T_EQ_STR(r->problem->reason, REDU_AUDIT_CHAIN_HASH_MISMATCH);
    T_ASSERT(r->problem->has_seq && r->problem->seq == 3);
    T_EQ_INT(r->problem->index, 2);
    T_EQ_INT(r->checked, 2);
    T_ASSERT(r->has_last);
    T_EQ_INT(r->last.seq, 2);
    T_EQ_STR(r->last.h, FIX.hashes[1]);
    redu_free(r);
    free(changed);
}

TEST(a_record_removed_in_the_middle_or_two_swapped_is_seq_gap) {
    fix_load();
    const char *removed[16];
    size_t n = 0;
    for (size_t i = 0; i < FIX.n; i++) if (i != 4) removed[n++] = FIX.records[i];
    redu_audit_chain_result *r = verify(removed, n, NULL);
    T_EQ_STR(r->problem->reason, REDU_AUDIT_CHAIN_SEQ_GAP);
    T_EQ_INT(r->problem->seq, 6);
    redu_free(r);
    const char *swapped[16];
    memcpy(swapped, FIX.records, sizeof swapped);
    swapped[0] = FIX.records[1];
    swapped[1] = FIX.records[0];
    r = verify(swapped, FIX.n, NULL);
    T_EQ_STR(r->problem->reason, REDU_AUDIT_CHAIN_SEQ_GAP);
    redu_free(r);
}

TEST(a_prev_that_is_not_the_h_before_it_is_prev_mismatch_a_withheld_records_included) {
    fix_load();
    const char *recs[16];
    memcpy(recs, FIX.records, sizeof recs);
    char fs[65];
    memset(fs, 'f', 64);
    fs[64] = 0;
    char *bad_prev = replace1(FIX.records[3], FIX.hashes[2], fs);
    recs[3] = bad_prev;
    redu_audit_chain_result *r = verify(recs, FIX.n, NULL);
    T_EQ_STR(r->problem->reason, REDU_AUDIT_CHAIN_PREV_MISMATCH);
    T_EQ_INT(r->problem->seq, 4);
    redu_free(r);
    /* a withheld record's h that was changed breaks the next record's prev */
    char from[80], to[80];
    snprintf(from, sizeof from, "\"h\":\"%s\"", FIX.hashes[3]);
    snprintf(to, sizeof to, "\"h\":\"%s\"", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
    char *bad_h = replace1(FIX.records[3], from, to);
    memcpy(recs, FIX.records, sizeof recs);
    recs[3] = bad_h;
    r = verify(recs, FIX.n, NULL);
    T_EQ_STR(r->problem->reason, REDU_AUDIT_CHAIN_PREV_MISMATCH);
    T_EQ_INT(r->problem->seq, 5);
    redu_free(r);
    free(bad_prev);
    free(bad_h);
}

TEST(a_page_that_does_not_start_the_log_needs_after_without_it_seq_gap_that_says_so) {
    fix_load();
    const char *const *page = FIX.records + 3; /* records 3 to 8 */
    redu_audit_chain_result *r = verify(page, 6, NULL);
    T_EQ_STR(r->problem->reason, REDU_AUDIT_CHAIN_SEQ_GAP);
    T_EQ_INT(r->problem->index, 0);
    T_CONTAINS(r->problem->message, "since=0");
    redu_free(r);
    redu_audit_chain_point before = {3, ""};
    snprintf(before.h, sizeof before.h, "%s", FIX.hashes[2]);
    redu_audit_chain_options o = {0};
    o.after = &before;
    r = verify(page, 6, &o);
    T_EQ_INT(r->ok, 1);
    redu_free(r);
    snprintf(before.h, sizeof before.h, "%s", ZEROS);
    r = verify(page, 6, &o);
    T_EQ_STR(r->problem->reason, REDU_AUDIT_CHAIN_PREV_MISMATCH);
    redu_free(r);
}

TEST(chain_false_checks_each_records_own_h_only_as_for_a_read_with_kind) {
    fix_load();
    const char *some[3] = {FIX.records[1], FIX.records[3], FIX.records[6]};
    redu_audit_chain_result *r = verify(some, 3, NULL);
    T_EQ_STR(r->problem->reason, REDU_AUDIT_CHAIN_SEQ_GAP);
    redu_free(r);
    redu_audit_chain_options o = {0};
    o.chain = REDU_BOOL(0);
    r = verify(some, 3, &o);
    T_EQ_INT(r->ok, 1);
    T_EQ_INT(r->checked, 2);
    T_EQ_INT(r->withheld, 1);
    T_ASSERT(r->has_last);
    T_EQ_INT(r->last.seq, 7);
    T_EQ_STR(r->last.h, FIX.hashes[6]);
    T_NULL(r->problem);
    redu_free(r);
    char *changed = replace1(some[0], "printf", "Printf");
    const char *one[1] = {changed};
    r = verify(one, 1, &o);
    T_EQ_STR(r->problem->reason, REDU_AUDIT_CHAIN_HASH_MISMATCH);
    redu_free(r);
    free(changed);
}

TEST(not_a_record_not_json_not_an_object_no_seq_or_h) {
    char a64[65];
    memset(a64, 'a', 64);
    a64[64] = 0;
    char quoted_seq[128], trailing[128];
    snprintf(quoted_seq, sizeof quoted_seq, "{\"seq\":\"1\",\"h\":\"%s\"}", a64);
    snprintf(trailing, sizeof trailing, "{\"seq\":1,\"h\":\"%s\"} x", a64);
    const char *raws[] = {"{", "[1,2]", "{\"seq\":1}", quoted_seq, trailing, NULL};
    for (size_t i = 0; i < sizeof raws / sizeof *raws; i++) {
        redu_audit_chain_result *r = verify(&raws[i], 1, NULL);
        if (!r->problem || strcmp(r->problem->reason, REDU_AUDIT_CHAIN_NOT_A_RECORD) != 0)
            T_FAIL("%s: not refused as not_a_record", raws[i] ? raws[i] : "NULL");
        redu_free(r);
    }
    char *text;
    T_ERR(redu_audit_canonical_text("[]", &text), 0, "invalid_argument");
}

TEST(the_page_reader_splits_a_200_into_each_events_own_text_whitespace_and_all) {
    fix_load();
    redu__arena *a = redu__arena_new();
    size_t n = strlen(FIX.records[0]) + strlen(FIX.records[6]) + 128;
    char *body = malloc(n);
    snprintf(body, n, "{ \"events\" : [ %s ,\n%s ], \"next_since\": 7, \"more\": false }", FIX.records[0], FIX.records[6]);
    const char *const *texts;
    long got = redu__audit_event_texts(a, body, strlen(body), &texts);
    free(body);
    T_EQ_INT(got, 2);
    T_EQ_STR(texts[0], FIX.records[0]);
    T_EQ_STR(texts[1], FIX.records[6]);
    const char *empty = "{\"events\":[],\"next_since\":0,\"more\":false}";
    T_EQ_INT(redu__audit_event_texts(a, empty, strlen(empty), &texts), 0);
    const char *no_events = "{\"next_since\":0}";
    T_EQ_INT(redu__audit_event_texts(a, no_events, strlen(no_events), &texts), -1);
    const char *trailing_comma = "{\"events\":[1,]}";
    T_EQ_INT(redu__audit_event_texts(a, trailing_comma, strlen(trailing_comma), &texts), -1);
    redu__arena_free(a);
}

TEST(floats_are_written_as_pythons_repr_writes_them_pairs_written_by_python) {
    redu__arena *a = redu__arena_new();
    const redu_json *pairs = redu_json_get(parse_file(a, FLOATS), "pairs");
    T_ASSERT(redu_json_size(pairs) > 1000);
    char buf[40];
    for (size_t i = 0; i < redu_json_size(pairs); i++) {
        const char *text = redu_json_string(redu_json_at(redu_json_at(pairs, i), 0), NULL);
        const char *repr = redu_json_string(redu_json_at(redu_json_at(pairs, i), 1), NULL);
        const char *got = redu__audit_py_float(strtod(text, NULL), buf);
        if (strcmp(got, repr) != 0) {
            redu__arena_free(a);
            T_FAIL("%s: %s != %s", text, got, repr);
        }
    }
    redu__arena_free(a);
    T_EQ_STR(redu__audit_py_float(INFINITY, buf), "Infinity");
    T_EQ_STR(redu__audit_py_float(-0.0, buf), "-0.0");
    T_EQ_STR(redu__audit_py_float(1e16, buf), "1e+16");
    T_EQ_STR(redu__audit_py_float(1e-5, buf), "1e-05");
}

TEST(sha_256_matches_node_crypto_across_the_paddings_edges) {
    static const int sizes[] = {0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 1000};
    char text[1001];
    for (size_t k = 0; k < sizeof sizes / sizeof *sizes; k++) {
        int n = sizes[k];
        for (int i = 0; i < n; i++) text[i] = "abc~"[i % 4];
        text[n] = 0;
        char got[65];
        redu__sha256_hex(text, (size_t)n, got);
        char *want = t_eval_str("const t = 'abc~'.repeat(Math.ceil(%d / 4)).slice(0, %d); "
                                "return process.getBuiltinModule('node:crypto').createHash('sha256').update(t).digest('hex')",
                                n, n);
        if (strcmp(got, want) != 0) {
            free(want);
            T_FAIL("%d bytes: %s", n, got);
        }
        free(want);
    }
}
