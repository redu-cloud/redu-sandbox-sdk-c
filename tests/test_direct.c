/* Direct commands against the fake redu API and a fake of a sandbox's direct endpoint: a node:http server in the fake's
 * process that answers POST /exec, /pause and /resume as the endpoint does. Each test is named after the TypeScript
 * client's test it ports (test/direct.test.ts, and the idle limit's text of test/pause-billing-text.test.ts). */
#include "t.h"
#include "redu/sandbox/direct.h"

#include <pthread.h>
#include <stdint.h>
#include <time.h>

/* The direct module's hooks for tests (src/direct.c): not part of the API. */
void redu__direct_test_clock(int64_t (*now_ms)(void));
int redu__direct_known(redu_client *c, const char *id);
int redu__direct_backoff_of(redu_client *c, const char *id, int64_t *until, int64_t *wait_ms);
int redu__direct_keeps_endpoint(int status);

/* A planted token: found anywhere but the endpoint's own requests, it leaked. */
#define TOKEN "dTok_PLANTED-x0123456789abcdefghijklmnopqrs"
#define TOKEN_JS "'" TOKEN "'"
#define EP "const ep = globalThis.__ep; "
#define DEQ "const deq = (a, b) => process.getBuiltinModule('node:util').isDeepStrictEqual(a, b); "

/* The endpoint, in the fake's process: the last test's stopped, a new one started, and every create answering it. When
 * its plan is empty it answers a command with "direct: <command>". */
static const char *const ENDPOINT_JS =
    "const { createServer } = await import('node:http');\n"
    "if (globalThis.__ep) await globalThis.__ep.stop();\n"
    "const TOKEN = " TOKEN_JS ";\n"
    "const send = (res, status, json) => {\n"
    "  const data = Buffer.from(JSON.stringify(json));\n"
    "  res.writeHead(status, { 'content-type': 'application/json', 'content-length': String(data.length) });\n"
    "  res.end(data);\n"
    "};\n"
    "const ep = { server: null, address: '', seen: [], sockets: new Set(), plan: [], send };\n"
    "ep.start = async (port = 0) => {\n"
    "  ep.server = createServer((req, res) => {\n"
    "    const chunks = [];\n"
    "    req.on('data', (c) => chunks.push(c));\n"
    "    req.on('end', () => {\n"
    "      let body;\n"
    "      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { body = undefined; }\n"
    "      const s = { method: req.method, path: req.url, headers: req.headers, body, socket: req.socket };\n"
    "      ep.seen.push(s);\n"
    "      const step = ep.plan.shift();\n"
    "      if (step) return step(req, res, s);\n"
    "      if (req.headers.authorization !== `Bearer ${TOKEN}`)\n"
    "        return send(res, 401, { error: { code: 'unauthorized', message: 'this sandbox token is required' } });\n"
    "      const b = body || {};\n"
    "      send(res, 200, { exit_code: 0, signal: null, stdout: `direct: ${b.argv ? b.argv.join(' ') : b.command}\\n`,\n"
    "        stderr: '', stdout_truncated: false, stderr_truncated: false, duration_ms: 1.25,\n"
    "        timings: { direct_total_ms: 1.4, shim_round_trip_ms: 0.9 } });\n"
    "    });\n"
    "  });\n"
    "  ep.server.on('connection', (s) => ep.sockets.add(s));\n"
    "  await new Promise((r) => ep.server.listen(port, '127.0.0.1', r));\n"
    "  ep.address = `127.0.0.1:${ep.server.address().port}`;\n"
    "};\n"
    "ep.stop = async () => {\n"
    "  if (!ep.server) return;\n"
    "  ep.server.closeAllConnections();\n"
    "  await new Promise((r) => ep.server.close(() => r()));\n"
    "  ep.server = null;\n"
    "};\n"
    "await ep.start();\n"
    "globalThis.__ep = ep;\n"
    "fake.directFor = () => ({ address: ep.address, token: TOKEN });\n"
    "return ep.address;\n";

static char *address; /* this test's endpoint, "127.0.0.1:<port>" */
static int64_t clock_ms;
static int64_t fake_clock(void) { return clock_ms; }

/* A new endpoint for this test, REDU_DIRECT unset, the real clock, and a client. */
static redu_client *setup(void) {
    unsetenv("REDU_DIRECT");
    redu__direct_test_clock(NULL);
    free(address);
    address = t_eval_str("%s", ENDPOINT_JS);
    return t_client(NULL);
}

static long port_of(void) { return strtol(strrchr(address, ':') + 1, NULL, 10); }
static long long ep_seen(void) { return t_eval_int(EP "return ep.seen.length"); }
static long long api_execs(void) {
    return t_eval_int("return fake.seen.filter((r) => r.method === 'POST' && /\\/exec$/.test(r.path)).length");
}
static long long api_states(void) {
    return t_eval_int("return fake.seen.filter((r) => r.method === 'POST' && /\\/(pause|resume)$/.test(r.path)).length");
}
/* Every request the fake redu saw, headers and bodies, holds the token somewhere. */
static int api_saw_token(void) {
    return t_eval_bool("return JSON.stringify(fake.seen.map((r) => ({ m: r.method, p: r.path, h: r.headers, b: r.body, "
                       "raw: r.raw.toString('utf8') }))).includes(" TOKEN_JS ")");
}
static void ep_stop(void) { t_eval(EP "await ep.stop()"); }
static void ep_start(long port) { t_eval(EP "await ep.start(%ld)", port); }
/* The endpoint's next answer: an error with this status and code. */
static void ep_refuses(int status, const char *code) {
    t_eval(EP "ep.plan.push((q, res) => ep.send(res, %d, { error: { code: '%s', message: 'refused' } }))", status, code);
}
/* The endpoint's next answer to a pause or resume: 200 with this state. */
static void ep_state(const char *state, int already) {
    t_eval(EP "ep.plan.push((q, res) => ep.send(res, 200, { state: '%s', already: %s, direct_n: 7, "
              "timings: { direct_total_ms: 1.1 } }))", state, already ? "true" : "false");
}
/* Creates answer a token that may also pause and resume. */
static void all_ops(void) {
    t_eval("fake.directFor = () => ({ address: '%s', token: " TOKEN_JS ", ops: ['exec', 'pause', 'resume'] })", address);
}

static redu_sandbox *make(redu_client *c) {
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_sandbox *s = NULL;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    return s;
}

static char *make_id(redu_client *c) {
    redu_sandbox *s = make(c);
    char *id = strdup(s->id);
    redu_free(s);
    return id;
}

static redu_error *exec2(redu_client *c, const char *id, const char *a0, const char *a1, redu_exec_result **out) {
    const char *argv[2] = {a0, a1};
    redu_exec_input in = {0};
    in.argv = argv;
    in.argc = a1 ? 2 : 1;
    return redu_sandboxes_exec(c, id, &in, NULL, out);
}

/* `true` run in the sandbox: whether it went straight to the endpoint. */
static int run_true(redu_client *c, const char *id) {
    redu_exec_result *r = NULL;
    T_OK(exec2(c, id, "true", NULL, &r));
    int direct = r->direct;
    redu_free(r);
    return direct;
}

/* A pause or resume: whether it was done at the endpoint (via "direct"). */
static int state_direct(redu_client *c, const char *id, int pause) {
    redu_state_result *r = NULL;
    if (pause) T_OK(redu_sandboxes_pause(c, id, NULL, &r, NULL));
    else T_OK(redu_sandboxes_resume(c, id, NULL, &r, NULL));
    int direct = r->via && !strcmp(r->via, "direct");
    redu_free(r);
    return direct;
}

static int64_t ms_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---- direct commands ---------------------------------------------------------------------------------------------- */

TEST(positive_control_a_sandbox_created_with_an_endpoint_takes_its_command_there_with_its_token_and_the_api_runs_nothing) {
    redu_client *c = setup();
    char *id = make_id(c);
    const char *argv[] = {"echo", "hi"};
    redu_kv env[] = {{"A", "b"}};
    redu_exec_input in = {0};
    in.argv = argv;
    in.argc = 2;
    in.env = env;
    in.env_count = 1;
    in.cwd = "/tmp";
    in.stdin_text = "x";
    in.timeout_ms = REDU_INT(5000);
    redu_exec_result *out = NULL;
    T_OK(redu_sandboxes_exec(c, id, &in, NULL, &out));
    T_EQ_INT(ep_seen(), 1);
    T_ASSERT(t_eval_bool(EP "const r = ep.seen[0]; return r.method === 'POST' && r.path === '/exec'"));
    char *h = t_eval_str(EP "return ep.seen[0].headers.authorization");
    T_EQ_STR(h, "Bearer " TOKEN);
    free(h);
    T_ASSERT(t_eval_bool(EP "return ep.seen[0].headers['content-type'] === 'application/json'"));
    T_ASSERT(t_eval_bool(EP "const r = ep.seen[0]; "
                            "return r.headers['content-length'] === String(Buffer.byteLength(JSON.stringify(r.body)))"));
    /* the API's exec body, as the API is sent it */
    T_ASSERT(t_eval_bool(DEQ EP "return deq(ep.seen[0].body, { argv: ['echo', 'hi'], env: { A: 'b' }, cwd: '/tmp', "
                                "stdin: 'x', timeout_ms: 5000 })"));
    /* the API's result, field for field, and that it went straight */
    T_ASSERT(out->has_exit_code);
    T_EQ_INT(out->exit_code, 0);
    T_ASSERT(!out->has_signal);
    T_EQ_STR(out->stdout_text, "direct: echo hi\n");
    T_EQ_INT(out->stdout_len, 16);
    T_EQ_STR(out->stderr_text, "");
    T_ASSERT(!out->stdout_truncated && !out->stderr_truncated);
    T_ASSERT(out->has_duration_ms && out->duration_ms == 1.25);
    T_EQ_STR(out->idempotency_key, "");
    T_EQ_INT(out->attempts, 1);
    T_EQ_INT(out->direct, 1);
    redu_free(out);
    T_EQ_INT(api_execs(), 0);
    free(id);
}

TEST(the_token_is_never_sent_to_the_api_by_the_create_the_commands_or_the_delete_nor_by_a_command_that_fell_back) {
    redu_client *c = setup();
    char *id = make_id(c);
    T_ASSERT(run_true(c, id));
    ep_refuses(409, "sandbox_suspended");
    T_ASSERT(!run_true(c, id)); /* to the API now */
    redu_sandbox *s = NULL;
    T_OK(redu_sandboxes_get(c, id, &s));
    redu_free(s);
    T_OK(redu_sandboxes_delete(c, id, NULL, NULL));
    T_EQ_INT(api_execs(), 1);
    T_ASSERT(!api_saw_token());
    /* POSITIVE CONTROL: the planted token is what the endpoint was sent */
    T_ASSERT(t_eval_bool(EP "return ep.seen.length === 2 && ep.seen.every((r) => r.headers.authorization === "
                            "'Bearer " TOKEN "')"));
    free(id);
}

TEST(the_created_sandbox_carries_direct_typed_and_a_read_never_has_it) {
    redu_client *c = setup();
    redu_sandbox *s = make(c);
    T_ASSERT(s->direct);
    T_EQ_STR(s->direct->address, address);
    T_EQ_STR(s->direct->token, TOKEN);
    T_EQ_INT(s->direct->ops_count, 0);
    redu_sandbox *g = NULL;
    T_OK(redu_sandboxes_get(c, s->id, &g));
    T_NULL(g->direct);
    redu_free(g);
    redu_free(s);
}

TEST(a_create_answered_with_no_endpoint_every_command_through_the_api_the_endpoint_never_contacted) {
    redu_client *c = setup();
    t_eval("fake.directFor = null");
    redu_sandbox *s = make(c);
    T_NULL(s->direct);
    redu_exec_result *out = NULL;
    T_OK(exec2(c, s->id, "true", NULL, &out));
    T_EQ_INT(out->direct, 0);
    T_ASSERT(strncmp(out->idempotency_key, "sdk-", 4) == 0);
    redu_free(out);
    redu_free(s);
    T_EQ_INT(ep_seen(), 0);
    T_EQ_INT(api_execs(), 1);
}

TEST(an_endpoint_that_does_not_parse_a_host_name_a_short_token_is_dropped_and_never_used) {
    redu_client *c = setup();
    const char *bad[] = {"{ address: 'localhost:%ld', token: " TOKEN_JS " }", "{ address: '127.0.0.1:%ld', token: 'short' }"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        char js[256];
        snprintf(js, sizeof js, bad[i], port_of());
        t_eval("fake.directFor = () => (%s)", js);
        char *id = make_id(c);
        T_ASSERT(!redu__direct_known(c, id));
        T_ASSERT(!run_true(c, id));
        free(id);
    }
    T_EQ_INT(ep_seen(), 0);
    T_EQ_INT(api_execs(), 2);
}

/* Refused, and nothing ran there: the API runs it, and the sandbox's next command goes to the endpoint again. */
static void refused_and_kept(int status, const char *code) {
    redu_client *c = setup();
    char *id = make_id(c);
    ep_refuses(status, code);
    redu_exec_result *out = NULL;
    T_OK(exec2(c, id, "true", NULL, &out));
    T_EQ_INT(out->direct, 0);
    T_EQ_STR(out->stdout_text, "ran: true\n"); /* the fake API's answer */
    redu_free(out);
    T_EQ_INT(api_execs(), 1);
    T_ASSERT(run_true(c, id)); /* the endpoint kept */
    T_EQ_INT(ep_seen(), 2);
    T_EQ_INT(api_execs(), 1);
    free(id);
}

#define REFUSED_KEPT(status, code)                                                                                     \
    TEST(refused_##status##_##code##_nothing_ran_there_so_the_api_runs_it_and_the_sandboxs_next_command_goes_to_the_endpoint_again) { \
        refused_and_kept(status, #code);                                                                               \
    }
REFUSED_KEPT(409, sandbox_paused)
REFUSED_KEPT(409, sandbox_not_running)
REFUSED_KEPT(409, sandbox_suspended)
REFUSED_KEPT(429, busy)
REFUSED_KEPT(503, sandbox_saved)
REFUSED_KEPT(500, internal)
REFUSED_KEPT(502, guest_error)

/* Refused, and nothing ran there: the API runs it, and the sandbox's next commands go to the API. */
static void refused_and_dropped(int status, const char *code) {
    redu_client *c = setup();
    char *id = make_id(c);
    ep_refuses(status, code);
    redu_exec_result *out = NULL;
    T_OK(exec2(c, id, "true", NULL, &out));
    T_EQ_INT(out->direct, 0);
    T_EQ_STR(out->stdout_text, "ran: true\n");
    redu_free(out);
    T_EQ_INT(ep_seen(), 1);
    T_EQ_INT(api_execs(), 1);
    T_ASSERT(!run_true(c, id));
    T_EQ_INT(ep_seen(), 1);
    T_EQ_INT(api_execs(), 2);
    free(id);
}

#define REFUSED_DROPPED(status, code)                                                                                  \
    TEST(refused_##status##_##code##_nothing_ran_there_so_the_api_runs_it_and_the_sandboxs_next_commands_go_to_the_api) { \
        refused_and_dropped(status, #code);                                                                            \
    }
REFUSED_DROPPED(401, unauthorized)
REFUSED_DROPPED(404, not_found)
REFUSED_DROPPED(405, method_not_allowed)
REFUSED_DROPPED(413, too_large)

TEST(n400_invalid_request_and_403_denied_by_rule_are_thrown_as_the_api_would_answer_them_ran_no_and_the_endpoint_stays_in_use) {
    redu_client *c = setup();
    char *id = make_id(c);
    t_eval(EP "ep.plan.push((q, res) => ep.send(res, 400, { error: { code: 'invalid_request', "
              "message: 'timeout_ms must be an integer from 1 to 3600000' } }))");
    redu_exec_result *out = NULL;
    redu_error *e400 = exec2(c, id, "true", NULL, &out);
    T_ASSERT(e400);
    T_EQ_INT(e400->status, 400);
    T_EQ_STR(e400->code, "invalid_request");
    T_EQ_INT(e400->ran, REDU_RAN_NO);
    T_EQ_STR(e400->message, "timeout_ms must be an integer from 1 to 3600000");
    t_eval(EP "ep.plan.push((q, res) => ep.send(res, 403, { error: { code: 'denied_by_rule', "
              "message: 'the sandbox rules refuse this command' } }))");
    redu_error *e403 = exec2(c, id, "true", NULL, &out);
    T_ASSERT(e403);
    T_EQ_INT(e403->status, 403);
    T_EQ_STR(e403->code, "denied_by_rule");
    T_EQ_INT(e403->ran, REDU_RAN_NO);
    redu_error *both[] = {e400, e403};
    for (int i = 0; i < 2; i++) {
        T_ASSERT(!strstr(both[i]->message, TOKEN));
        T_ASSERT(!both[i]->hint || !strstr(both[i]->hint, TOKEN));
        T_ASSERT(!strstr(both[i]->path, TOKEN));
    }
    redu_free(e400);
    redu_free(e403);
    T_EQ_INT(api_execs(), 0);
    T_ASSERT(run_true(c, id));
    free(id);
}

TEST(no_connection_nothing_listens_at_the_address_the_api_runs_it) {
    redu_client *c = setup();
    char *id = make_id(c);
    ep_stop();
    T_ASSERT(!run_true(c, id));
    T_EQ_INT(api_execs(), 1);
    free(id);
}

TEST(a_connection_that_could_not_be_made_this_command_goes_to_the_api_and_a_later_one_directly_again_after_the_backoff) {
    redu_client *c = setup();
    clock_ms = 1000000;
    redu__direct_test_clock(fake_clock);
    char *id = make_id(c);
    long port = port_of();
    ep_stop(); /* nothing listens: refused, nothing sent */
    int64_t t0 = clock_ms, until = 0, wait = 0;
    T_ASSERT(!run_true(c, id));
    T_EQ_INT(api_execs(), 1);
    T_ASSERT(redu__direct_backoff_of(c, id, &until, &wait));
    T_EQ_INT(until, t0 + REDU_DIRECT_RETRY_FIRST_MS);
    T_EQ_INT(wait, REDU_DIRECT_RETRY_FIRST_MS);
    ep_start(port); /* the address answers again */
    clock_ms = t0 + REDU_DIRECT_RETRY_FIRST_MS - 1;
    T_ASSERT(!run_true(c, id));
    T_EQ_INT(ep_seen(), 0); /* nothing tried inside the backoff */
    T_EQ_INT(api_execs(), 2);
    clock_ms = t0 + REDU_DIRECT_RETRY_FIRST_MS;
    redu_exec_result *again = NULL;
    T_OK(exec2(c, id, "echo", "back", &again));
    T_EQ_INT(again->direct, 1);
    T_EQ_STR(again->stdout_text, "direct: echo back\n");
    redu_free(again);
    T_EQ_INT(ep_seen(), 1);
    T_EQ_INT(api_execs(), 2);
    T_ASSERT(!redu__direct_backoff_of(c, id, &until, &wait)); /* reached: no backoff left */
    redu__direct_test_clock(NULL);
    free(id);
}

TEST(the_backoff_doubles_each_time_the_connection_fails_again_1_2_4_s_at_most_30_s_and_a_command_that_reaches_it_resets_it) {
    redu_client *c = setup();
    clock_ms = 5000000;
    redu__direct_test_clock(fake_clock);
    char *id = make_id(c);
    long port = port_of();
    ep_stop();
    int64_t waits[8], until = 0, wait = 0, u2 = 0, w2 = 0;
    int n = 0;
    T_ASSERT(!run_true(c, id));
    for (int i = 0; i < 7; i++) {
        T_ASSERT(redu__direct_backoff_of(c, id, &until, &wait));
        waits[n++] = wait;
        clock_ms = until - 1; /* inside it: nothing tried, nothing changes */
        T_ASSERT(!run_true(c, id));
        T_ASSERT(redu__direct_backoff_of(c, id, &u2, &w2));
        T_EQ_INT(u2, until);
        T_EQ_INT(w2, wait);
        clock_ms = until; /* at its end: tried, and refused again */
        T_ASSERT(!run_true(c, id));
        T_ASSERT(redu__direct_backoff_of(c, id, &u2, &w2));
        T_EQ_INT(u2, clock_ms + w2);
    }
    T_ASSERT(redu__direct_backoff_of(c, id, &until, &wait));
    waits[n++] = wait;
    const int64_t want[8] = {1000, 2000, 4000, 8000, 16000, REDU_DIRECT_RETRY_MAX_MS, REDU_DIRECT_RETRY_MAX_MS,
                             REDU_DIRECT_RETRY_MAX_MS};
    for (int i = 0; i < 8; i++) T_EQ_INT(waits[i], want[i]);
    T_EQ_INT(ep_seen(), 0);
    /* the address answers again: the next try reaches it, and the backoff starts over at its first step */
    ep_start(port);
    clock_ms = until;
    T_ASSERT(run_true(c, id));
    T_ASSERT(!redu__direct_backoff_of(c, id, &until, &wait));
    ep_stop(); /* its kept connection goes with the server */
    T_ASSERT(!run_true(c, id));
    T_ASSERT(redu__direct_backoff_of(c, id, &until, &wait));
    T_EQ_INT(wait, REDU_DIRECT_RETRY_FIRST_MS);
    /* every command still ran once, by one of the two paths */
    T_EQ_INT(api_execs() + ep_seen(), 17);
    redu__direct_test_clock(NULL);
    free(id);
}

TEST(no_connection_within_300_ms_an_address_that_drops_it_the_api_runs_it_at_once) {
    redu_client *c = setup();
    /* TEST-NET-1 (RFC 5737): routed nowhere, so the connection is never made (or refused at once) */
    t_eval("fake.directFor = () => ({ address: '192.0.2.1:49983', token: " TOKEN_JS " })");
    char *id = make_id(c);
    int64_t t0 = ms_now();
    T_ASSERT(!run_true(c, id));
    int64_t took = ms_now() - t0;
    if (took >= 2000) T_FAIL("took %lld ms", (long long)took);
    T_EQ_INT(api_execs(), 1);
    free(id);
}

TEST(a_connection_broken_after_the_command_was_sent_thrown_ran_unknown_and_never_sent_again_to_the_api_no_second_run) {
    redu_client *c = setup();
    char *id = make_id(c);
    t_eval(EP "ep.plan.push((q, res, seen) => { seen.socket.destroy(); })");
    redu_exec_result *out = NULL;
    redu_error *e = exec2(c, id, "touch", "/tmp/once", &out);
    T_ASSERT(e);
    T_EQ_INT(e->status, 0);
    T_EQ_STR(e->code, "network_error");
    T_EQ_INT(e->ran, REDU_RAN_UNKNOWN);
    T_CONTAINS(e->hint, "check its effects");
    redu_free(e);
    T_EQ_INT(ep_seen(), 1);
    T_EQ_INT(api_execs(), 0);
    /* the sandbox's next command goes to the API */
    T_ASSERT(!run_true(c, id));
    T_EQ_INT(api_execs(), 1);
    T_EQ_INT(ep_seen(), 1);
    free(id);
}

TEST(a_kept_connection_the_endpoint_closed_as_the_request_went_out_reset_before_any_answer_once_more_on_a_new_connection) {
    redu_client *c = setup();
    char *id = make_id(c);
    T_ASSERT(run_true(c, id)); /* opens the kept connection */
    t_eval(EP "ep.plan.push((q, res, seen) => { seen.socket.destroy(); })");
    redu_exec_result *out = NULL;
    T_OK(exec2(c, id, "echo", "again", &out));
    T_EQ_INT(out->direct, 1);
    T_EQ_INT(out->attempts, 2);
    T_EQ_STR(out->stdout_text, "direct: echo again\n");
    redu_free(out);
    T_EQ_INT(ep_seen(), 3);
    T_ASSERT(t_eval_bool(EP "return ep.seen[0].socket === ep.seen[1].socket && ep.seen[1].socket !== ep.seen[2].socket"));
    T_EQ_INT(api_execs(), 0);
    free(id);
}

TEST(no_answer_within_the_commands_timeout_and_the_margin_cut_at_request_timeout_ms_here_thrown_ran_unknown_no_second_run) {
    setup();
    redu_client_options o = {0};
    o.request_timeout_ms = REDU_INT(300);
    redu_client *quick = t_client(&o);
    char *id = make_id(quick);
    t_eval(EP "ep.plan.push(() => undefined)"); /* never answers */
    redu_exec_result *out = NULL;
    redu_error *e = exec2(quick, id, "sleep", "100", &out);
    T_ASSERT(e);
    T_EQ_STR(e->code, "network_error");
    T_EQ_INT(e->ran, REDU_RAN_UNKNOWN);
    T_CONTAINS(e->message, "no answer came back");
    redu_free(e);
    T_EQ_INT(api_execs(), 0);
    free(id);
}

TEST(commands_to_one_sandbox_share_a_kept_connection) {
    redu_client *c = setup();
    char *id = make_id(c);
    for (int i = 0; i < 5; i++) T_ASSERT(run_true(c, id));
    T_EQ_INT(ep_seen(), 5);
    T_EQ_INT(t_eval_int(EP "return new Set(ep.seen.map((r) => r.socket)).size"), 1);
    T_EQ_INT(t_eval_int(EP "return ep.sockets.size"), 1);
    free(id);
}

TEST(delete_forgets_the_endpoint_no_command_to_that_id_goes_there_again) {
    redu_client *c = setup();
    char *id = make_id(c);
    T_OK(redu_sandboxes_delete(c, id, NULL, NULL));
    redu_exec_result *out = NULL;
    T_ERR(exec2(c, id, "true", NULL, &out), 404, "sandbox_not_found"); /* from the API: it is gone */
    T_EQ_INT(ep_seen(), 0);
    T_EQ_INT(api_execs(), 1);
    free(id);
}

TEST(an_idempotency_key_of_the_callers_goes_to_the_api_the_only_place_a_key_is_kept) {
    redu_client *c = setup();
    char *id = make_id(c);
    const char *argv[] = {"true"};
    redu_exec_input in = {0};
    in.argv = argv;
    in.argc = 1;
    redu_exec_options o = {0};
    o.idempotency_key = "mine-1";
    redu_exec_result *out = NULL;
    T_OK(redu_sandboxes_exec(c, id, &in, &o, &out));
    T_EQ_STR(out->idempotency_key, "mine-1");
    T_EQ_INT(out->direct, 0);
    redu_free(out);
    T_EQ_INT(ep_seen(), 0);
    free(id);
}

TEST(off_with_the_option_direct_false_and_with_redu_direct_0_every_command_through_the_api) {
    setup();
    redu_client_options o = {0};
    o.direct = REDU_BOOL(0);
    redu_client *off = t_client(&o);
    redu_sandbox *s = make(off);
    T_ASSERT(s->direct); /* still on the sandbox */
    T_EQ_STR(s->direct->address, address);
    T_EQ_STR(s->direct->token, TOKEN);
    T_ASSERT(!run_true(off, s->id));
    redu_free(s);
    const char *values[] = {"0", "false", "OFF", "no"};
    for (size_t i = 0; i < sizeof values / sizeof *values; i++) {
        setenv("REDU_DIRECT", values[i], 1);
        redu_client *env_off = t_client(NULL);
        unsetenv("REDU_DIRECT");
        char *id = make_id(env_off);
        T_ASSERT(!run_true(env_off, id));
        free(id);
    }
    T_EQ_INT(ep_seen(), 0);
    T_EQ_INT(api_execs(), 5);
    setenv("REDU_DIRECT", "1", 1);
    redu_client *on = t_client(NULL);
    unsetenv("REDU_DIRECT");
    char *id = make_id(on);
    T_ASSERT(run_true(on, id));
    free(id);
}

TEST(the_result_is_read_as_the_api_reads_it_outputs_cut_at_64_kib_on_a_character_a_signal_only_as_a_number) {
    redu_client *c = setup();
    char *id = make_id(c);
    /* 80 KiB of UTF-8 */
    t_eval(EP "ep.plan.push((q, res) => ep.send(res, 200, { exit_code: 1.9, signal: 'SIGKILL', "
              "stdout: '\\u00e9'.repeat(40 * 1024), stderr: 'e', stdout_truncated: false, stderr_truncated: true, "
              "duration_ms: '7' }))");
    redu_exec_result *r = NULL;
    T_OK(exec2(c, id, "true", NULL, &r));
    T_EQ_INT(r->direct, 1);
    T_EQ_INT(r->stdout_len, 64 * 1024);
    T_EQ_INT(strlen(r->stdout_text), 64 * 1024);
    T_ASSERT((unsigned char)r->stdout_text[r->stdout_len - 2] == 0xC3 &&
             (unsigned char)r->stdout_text[r->stdout_len - 1] == 0xA9); /* ends with a whole character */
    T_ASSERT(r->has_exit_code);
    T_EQ_INT(r->exit_code, 1);
    T_ASSERT(!r->has_signal);
    T_ASSERT(r->stdout_truncated && r->stderr_truncated);
    T_ASSERT(!r->has_duration_ms);
    T_EQ_STR(r->stderr_text, "e");
    redu_free(r);
    t_eval(EP "ep.plan.push((q, res) => ep.send(res, 200, { exit_code: null, signal: 9, stdout: '', stderr: '' }))");
    T_OK(exec2(c, id, "true", NULL, &r));
    T_ASSERT(!r->has_exit_code);
    T_ASSERT(r->has_signal);
    T_EQ_INT(r->signal, 9);
    redu_free(r);
    /* no exit_code, or not an object: it ran (200), and its result cannot be read */
    t_eval(EP "ep.plan.push((q, res) => ep.send(res, 200, { stdout: '' }))");
    redu_error *e = exec2(c, id, "true", NULL, &r);
    T_ASSERT(e);
    T_EQ_INT(e->status, 200);
    T_EQ_STR(e->code, "unexpected_answer");
    T_EQ_INT(e->ran, REDU_RAN_YES);
    redu_free(e);
    T_ASSERT(!redu__direct_known(c, id));
    char *id2 = make_id(c);
    t_eval(EP "ep.plan.push((q, res) => ep.send(res, 200, []))");
    e = exec2(c, id2, "true", NULL, &r);
    T_ASSERT(e);
    T_EQ_STR(e->code, "unexpected_answer");
    T_EQ_INT(e->ran, REDU_RAN_YES);
    redu_free(e);
    T_EQ_INT(api_execs(), 0);
    free(id2);
    free(id);
}

TEST(parsedirect_an_ipv4_literal_and_its_port_plain_decimal_and_a_url_safe_token_of_32_to_256_characters) {
    redu_client *c = setup();
    const char *good[] = {
        "{ address: '10.1.1.23:49983', token: " TOKEN_JS ", host: 'x' }",
        "{ address: '255.255.255.255:65535', token: 'a'.repeat(256) }",
        "{ address: '0.0.0.0:1', token: '_-'.repeat(16) }",
    };
    const char *bad[] = {
        "null", "'x'", "[]", "{ address: '10.1.1.23:49983' }",
        "{ address: '010.1.1.23:49983', token: " TOKEN_JS " }",
        "{ address: '10.1.1.256:1', token: " TOKEN_JS " }",
        "{ address: '10.1.1.23:0', token: " TOKEN_JS " }",
        "{ address: '10.1.1.23:65536', token: " TOKEN_JS " }",
        "{ address: 'evil.example:80', token: " TOKEN_JS " }",
        "{ address: '[::1]:80', token: " TOKEN_JS " }",
        "{ address: '10.1.1.23:49983', token: 'a'.repeat(31) }",
        "{ address: '10.1.1.23:49983', token: " TOKEN_JS " + '/' }",
        "{ address: '10.1.1.23:49983', token: 'a'.repeat(257) }",
        "{ address: '10.1.1.23:049983', token: " TOKEN_JS " }",
        "{ address: '10.1.1.23', token: " TOKEN_JS " }",
        "{ address: '10.1.1:49983', token: " TOKEN_JS " }",
        "{ address: '10.1.1.23.4:1', token: " TOKEN_JS " }",
        "{ address: '10.1.1.23:49983:1', token: " TOKEN_JS " }",
        "{ address: ' 10.1.1.23:49983', token: " TOKEN_JS " }",
        "{ address: 10, token: " TOKEN_JS " }",
    };
    for (size_t i = 0; i < sizeof good / sizeof *good; i++) {
        t_eval("fake.directFor = () => (%s)", good[i]);
        char *id = make_id(c);
        if (!redu__direct_known(c, id)) T_FAIL("not kept: %s", good[i]);
        free(id);
    }
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        t_eval("fake.directFor = () => (%s)", bad[i]);
        char *id = make_id(c);
        if (redu__direct_known(c, id)) T_FAIL("kept: %s", bad[i]);
        free(id);
    }
    /* POSITIVE CONTROL: one that parses, with a field it does not know, is used */
    t_eval("fake.directFor = () => ({ address: '%s', token: " TOKEN_JS ", host: 'x' })", address);
    char *id = make_id(c);
    T_ASSERT(run_true(c, id));
    free(id);
}

/* ---- a client used from many threads ---------------------------------------------------------------------------- */

typedef struct worker {
    redu_client *c;
    const char *id;
    int direct;
    int failed;
} worker;

static void *work(void *p) {
    worker *w = p;
    redu_exec_result *r = NULL;
    redu_error *e = exec2(w->c, w->id, "true", NULL, &r);
    if (e) {
        w->failed = 1;
        redu_free(e);
    } else {
        w->direct = r->direct;
        redu_free(r);
    }
    return NULL;
}

TEST(a_client_used_from_many_threads_sends_at_most_16_commands_at_once_to_one_endpoint_and_runs_each_once) {
    redu_client *c = setup();
    char *id = make_id(c);
    enum { N = 24 };
    t_eval(EP "ep.active = 0; ep.most = 0; for (let i = 0; i < 24; i++) ep.plan.push((q, res) => { ep.active++; "
              "ep.most = Math.max(ep.most, ep.active); setTimeout(() => { ep.active--; ep.send(res, 200, { exit_code: 0, "
              "signal: null, stdout: '', stderr: '', stdout_truncated: false, stderr_truncated: false, duration_ms: 1 "
              "}); }, 600); })");
    pthread_t th[N];
    worker w[N];
    for (int i = 0; i < N; i++) {
        w[i] = (worker){c, id, 0, 0};
        T_ASSERT(pthread_create(&th[i], NULL, work, &w[i]) == 0);
    }
    for (int i = 0; i < N; i++) pthread_join(th[i], NULL);
    for (int i = 0; i < N; i++) T_ASSERT(!w[i].failed && w[i].direct);
    T_EQ_INT(ep_seen(), N);
    /* the cap was reached (so it was tested) and never passed */
    T_EQ_INT(t_eval_int(EP "return ep.most"), REDU_DIRECT_MAX_SOCKETS);
    T_EQ_INT(api_execs(), 0);
    free(id);
}

/* ---- direct pause and resume ------------------------------------------------------------------------------------- */

TEST(positive_control_a_token_with_pause_and_resume_both_go_to_the_endpoint_with_the_token_and_no_body_the_apis_result_shape_via_direct) {
    redu_client *c = setup();
    all_ops();
    redu_sandbox *s = make(c);
    ep_state("paused", 0);
    ep_state("running", 0);
    redu_state_result *p = NULL;
    T_OK(redu_sandboxes_pause(c, s->id, NULL, &p, NULL));
    T_EQ_STR(p->id, s->id);
    T_EQ_STR(p->action, "pause");
    T_EQ_STR(p->status, "paused");
    T_ASSERT(!p->already);
    T_NULL(p->from);
    T_EQ_STR(p->via, "direct");
    /* its JSON reads as the API's answer */
    T_EQ_STR(redu_json_string(redu_json_get(p->json, "status"), NULL), "paused");
    T_EQ_STR(redu_json_string(redu_json_get(p->json, "via"), NULL), "direct");
    T_EQ_STR(redu_json_string(redu_json_get(p->json, "id"), NULL), s->id);
    /* expires_at: as this client last saw it, here the create's */
    T_EQ_STR(p->expires_at, s->expires_at);
    redu_free(p);
    redu_state_result *r = NULL;
    T_OK(redu_sandboxes_resume(c, s->id, NULL, &r, NULL));
    T_EQ_STR(r->id, s->id);
    T_EQ_STR(r->action, "resume");
    T_EQ_STR(r->status, "running");
    T_EQ_STR(r->via, "direct");
    redu_free(r);
    T_ASSERT(t_eval_bool(DEQ EP "return deq(ep.seen.map((x) => [x.method, x.path, x.headers.authorization, "
                                "x.headers['content-length'], x.body]), [['POST', '/pause', 'Bearer " TOKEN "', '0', "
                                "undefined], ['POST', '/resume', 'Bearer " TOKEN "', '0', undefined]])"));
    T_ASSERT(t_eval_bool(EP "return ep.seen.every((x) => x.headers['content-type'] === undefined)"));
    T_EQ_INT(api_states(), 0);
    T_ASSERT(!api_saw_token());
    /* the create's ops are on the sandbox */
    T_EQ_INT(s->direct->ops_count, 3);
    T_EQ_STR(s->direct->ops[0], "exec");
    T_EQ_STR(s->direct->ops[1], "pause");
    T_EQ_STR(s->direct->ops[2], "resume");
    redu_free(s);
}

TEST(already_as_the_endpoint_says_it) {
    redu_client *c = setup();
    all_ops();
    char *id = make_id(c);
    ep_state("paused", 1);
    redu_state_result *p = NULL;
    T_OK(redu_sandboxes_pause(c, id, NULL, &p, NULL));
    T_EQ_INT(p->already, 1);
    T_EQ_STR(p->via, "direct");
    T_ASSERT(redu_json_bool(redu_json_get(p->json, "already")));
    redu_free(p);
    free(id);
}

TEST(no_ops_commands_only_or_only_one_of_them_the_other_goes_to_the_api_the_endpoint_never_asked) {
    redu_client *c = setup();
    char *s = make_id(c); /* { address, token } only */
    T_ASSERT(!state_direct(c, s, 1));
    T_EQ_INT(ep_seen(), 0);
    T_EQ_INT(api_states(), 1);
    t_eval("fake.directFor = () => ({ address: '%s', token: " TOKEN_JS ", ops: ['exec', 'pause'] })", address);
    char *t = make_id(c);
    ep_state("paused", 0);
    T_ASSERT(state_direct(c, t, 1));
    T_ASSERT(!state_direct(c, t, 0));
    T_ASSERT(t_eval_bool(DEQ EP "return deq(ep.seen.map((x) => x.path), ['/pause'])"));
    free(t);
    free(s);
}

/* Refused there: the same call to the API, and the endpoint kept (the next pause and command go to it). */
static void state_refused_and_kept(int status, const char *code) {
    redu_client *c = setup();
    all_ops();
    char *id = make_id(c);
    ep_refuses(status, code);
    T_ASSERT(!state_direct(c, id, 0));
    T_EQ_INT(api_states(), 1);
    ep_state("paused", 0);
    T_ASSERT(state_direct(c, id, 1));
    T_ASSERT(run_true(c, id));
    free(id);
}

#define STATE_KEPT(status, code)                                                                                       \
    TEST(answered_##status##_##code##_the_same_call_to_the_api_and_the_endpoint_kept_the_next_pause_and_command_go_to_it) { \
        state_refused_and_kept(status, #code);                                                                         \
    }
STATE_KEPT(403, no_lease)
STATE_KEPT(403, op_not_allowed)
STATE_KEPT(409, pause_not_direct)
STATE_KEPT(409, sandbox_suspended)
STATE_KEPT(409, sandbox_busy)
STATE_KEPT(429, rate_limited)
STATE_KEPT(503, sandbox_saved)
STATE_KEPT(500, internal)

TEST(n401_to_the_api_and_the_endpoint_retired_for_everything) {
    redu_client *c = setup();
    all_ops();
    char *id = make_id(c);
    ep_refuses(401, "unauthorized");
    T_ASSERT(!state_direct(c, id, 1));
    T_ASSERT(!state_direct(c, id, 0));
    T_ASSERT(!run_true(c, id));
    T_EQ_INT(ep_seen(), 1);
    T_EQ_INT(api_states(), 2);
    T_EQ_INT(api_execs(), 1);
    free(id);
}

TEST(n404_an_endpoint_from_before_pause_and_resume_to_the_api_pause_and_resume_off_for_that_sandbox_its_commands_still_direct) {
    redu_client *c = setup();
    all_ops();
    char *id = make_id(c);
    ep_refuses(404, "not_found");
    T_ASSERT(!state_direct(c, id, 1));
    T_ASSERT(!state_direct(c, id, 0));
    T_ASSERT(run_true(c, id));
    T_ASSERT(t_eval_bool(DEQ EP "return deq(ep.seen.map((x) => x.path), ['/pause', '/exec'])"));
    T_EQ_INT(api_states(), 2);
    free(id);
}

TEST(a_200_that_is_not_the_asked_state_or_not_json_to_the_api) {
    redu_client *c = setup();
    all_ops();
    char *id = make_id(c);
    ep_state("running", 0);
    t_eval(EP "ep.plan.push((q, res) => { res.writeHead(200, { 'content-length': '3' }); res.end('abc'); })");
    T_ASSERT(!state_direct(c, id, 1));
    T_ASSERT(!state_direct(c, id, 1));
    T_EQ_INT(api_states(), 2);
    T_EQ_INT(ep_seen(), 2);
    free(id);
}

TEST(no_connection_to_the_api_at_once) {
    redu_client *c = setup();
    all_ops();
    char *id = make_id(c);
    ep_stop();
    int64_t t0 = ms_now();
    T_ASSERT(!state_direct(c, id, 1));
    int64_t took = ms_now() - t0;
    if (took >= 2000) T_FAIL("took %lld ms", (long long)took);
    T_EQ_INT(api_states(), 1);
    free(id);
}

TEST(no_answer_within_2000_ms_or_a_connection_broken_after_the_request_went_out_to_the_api_safe_to_repeat) {
    redu_client *c = setup();
    all_ops();
    char *id = make_id(c);
    t_eval(EP "ep.plan.push(() => undefined)"); /* never answers */
    int64_t t0 = ms_now();
    T_ASSERT(!state_direct(c, id, 1));
    int64_t took = ms_now() - t0;
    if (took < REDU_DIRECT_STATE_ANSWER_MS - 50 || took >= REDU_DIRECT_STATE_ANSWER_MS + 1500)
        T_FAIL("took %lld ms", (long long)took);
    t_eval(EP "ep.plan.push((q) => q.socket.destroy())");
    T_ASSERT(!state_direct(c, id, 0));
    T_EQ_INT(api_states(), 2);
    free(id);
}

TEST(expires_at_as_the_client_last_saw_it_the_creates_then_an_extends) {
    redu_client *c = setup();
    all_ops();
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.timeout_s = REDU_INT(600);
    redu_sandbox *s = NULL;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    redu_sandbox *e = NULL;
    T_OK(redu_sandboxes_extend(c, s->id, 3600, NULL, &e, NULL));
    T_ASSERT(e->expires_at && s->expires_at && strcmp(e->expires_at, s->expires_at) != 0);
    ep_state("paused", 0);
    redu_state_result *p = NULL;
    T_OK(redu_sandboxes_pause(c, s->id, NULL, &p, NULL));
    T_EQ_STR(p->via, "direct");
    T_EQ_STR(p->expires_at, e->expires_at);
    T_EQ_STR(redu_json_string(redu_json_get(p->json, "expires_at"), NULL), e->expires_at);
    redu_free(p);
    redu_free(e);
    redu_free(s);
}

TEST(off_with_direct_false_every_pause_and_resume_through_the_api) {
    setup();
    all_ops();
    redu_client_options o = {0};
    o.direct = REDU_BOOL(0);
    redu_client *off = t_client(&o);
    char *id = make_id(off);
    T_ASSERT(!state_direct(off, id, 1));
    T_EQ_INT(ep_seen(), 0);
    T_EQ_INT(api_states(), 1);
    free(id);
}

TEST(parsedirect_ops_kept_as_known_names_exec_always_unknown_ones_dropped_none_commands_only) {
    redu_client *c = setup();
    /* each: the ops answered, then whether a pause and a resume go to the endpoint */
    const struct { const char *ops; int pause, resume; } cases[] = {
        {"['exec', 'pause', 'resume']", 1, 1},
        {"['resume', 'delete']", 0, 1},
        {"['exec']", 0, 0},
        {"'pause'", 0, 0},
        {"undefined", 0, 0},
    };
    long long direct_states = 0;
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        t_eval("fake.directFor = () => ({ address: '%s', token: " TOKEN_JS ", ops: %s })", address, cases[i].ops);
        char *id = make_id(c);
        if (cases[i].pause) ep_state("paused", 0);
        if (state_direct(c, id, 1) != cases[i].pause) T_FAIL("pause, ops %s", cases[i].ops);
        if (cases[i].resume) ep_state("running", 0);
        if (state_direct(c, id, 0) != cases[i].resume) T_FAIL("resume, ops %s", cases[i].ops);
        T_ASSERT(run_true(c, id)); /* commands always */
        direct_states += cases[i].pause + cases[i].resume;
        free(id);
    }
    T_EQ_INT(ep_seen(), direct_states + 5);
}

TEST(which_answers_keep_the_endpoint_for_commands_409_429_and_5xx_never_401_or_anything_unexpected) {
    const int keep[] = {409, 429, 500, 502, 503, 504, 599};
    const int drop[] = {401, 404, 405, 411, 413, 431, 200, 400, 403};
    for (size_t i = 0; i < sizeof keep / sizeof *keep; i++)
        if (!redu__direct_keeps_endpoint(keep[i])) T_FAIL("%d", keep[i]);
    for (size_t i = 0; i < sizeof drop / sizeof *drop; i++)
        if (redu__direct_keeps_endpoint(drop[i])) T_FAIL("%d", drop[i]);
}

TEST(kept_connections_closed_after_25_s_idle_under_the_endpoints_30_s_a_connection_within_300_ms_an_answer_within_2_s) {
    T_EQ_INT(REDU_DIRECT_IDLE_MS, 25000);
    T_ASSERT(REDU_DIRECT_IDLE_MS < 30000);
    T_EQ_INT(REDU_DIRECT_CONNECT_TIMEOUT_MS, 300);
    T_EQ_INT(REDU_DIRECT_STATE_ANSWER_MS, 2000);
}

/* ---- what the source says (pause-billing-text.test.ts) ---------------------------------------------------------- */

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *s = malloc((size_t)n + 1);
    size_t got = fread(s, 1, (size_t)n, f);
    s[got] = 0;
    fclose(f);
    return s;
}

/* A comment's text on one line: a line break with the next line's leading star is one space, and so is each run of
 * white space. */
static char *flat(const char *s) {
    size_t n = strlen(s), k = 0;
    char *o = malloc(n + 1);
    for (size_t i = 0; i < n; i++) {
        char ch = s[i];
        if (ch == '\n') {
            size_t j = i + 1;
            while (j < n && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n')) j++;
            if (j < n && s[j] == '*' && !(j + 1 < n && s[j + 1] == '/')) j++;
            i = j - 1;
            ch = ' ';
        }
        if (ch == ' ' || ch == '\t' || ch == '\r') {
            if (k > 0 && o[k - 1] == ' ') continue;
            ch = ' ';
        }
        o[k++] = ch;
    }
    o[k] = 0;
    return o;
}

TEST(the_direct_endpoints_idle_limit_is_stated_as_it_is_30_s) {
    char *raw = slurp(REDU_TESTS_DIR "/../src/direct.c");
    T_ASSERT(raw);
    char *text = flat(raw);
    T_CONTAINS(text, "closes a connection idle for 30 s");
    T_ASSERT(!strstr(text, "closes one after 120 s"));
    free(text);
    free(raw);
}

TEST(the_token_stays_on_the_result_as_direct_and_never_in_its_json) {
    redu_client *c = setup();
    redu_sandbox *s = make(c);
    T_ASSERT(s->direct && s->direct->token && s->direct->address);
    T_NULL(redu_json_get(s->json, "direct"));
    char *text = redu_json_text(s->json);
    T_ASSERT(text && !strstr(text, s->direct->token));
    redu_free(text);
    redu_free(s);
}
