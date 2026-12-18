/* The core against the fake redu API: credentials, errors, create, a request's wait, exec's key rules, files,
 * background commands. Each test names the real behaviour it checks. */
#include "t.h"

static char *new_sandbox(void) {
    return t_eval_str("return fake.addSandbox('proj-a').id");
}

TEST(api_key_goes_in_x_api_key_with_the_user_agent) {
    redu_client *c = t_client(NULL);
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    redu_free(l);
    char *k = t_eval_str("return fake.seen.at(-1).headers['x-api-key']");
    T_EQ_STR(k, "key-ok");
    free(k);
    T_ASSERT(!t_eval_bool("return 'authorization' in fake.seen.at(-1).headers"));
    char *ua = t_eval_str("return fake.seen.at(-1).headers['user-agent']");
    T_ASSERT(strncmp(ua, "redu-sandbox-sdk-c/", 19) == 0);
    free(ua);
}

static int token_calls;
static const char *token_fn(void *ctx) {
    (void)ctx;
    token_calls++;
    return "session-token";
}

TEST(a_session_token_goes_in_authorization_and_may_come_from_a_function) {
    redu_client_options o = {0};
    o.token_fn = token_fn;
    redu_client *c = t_client(&o);
    token_calls = 0;
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    T_EQ_INT(l->count, 0);
    redu_free(l);
    char *h = t_eval_str("return fake.seen.at(-1).headers.authorization");
    T_EQ_STR(h, "Bearer session-token");
    free(h);
    T_EQ_INT(token_calls, 1);
}

TEST(key_and_token_together_or_neither_are_refused_before_any_request) {
    redu_client *c = NULL;
    redu_client_options o = {0};
    o.base_url = t_url();
    redu_error *e = redu_client_new(&o, &c);
    T_ASSERT(e && strstr(e->message, "No credential"));
    redu_free(e);
    o.api_key = "a";
    o.token = "b";
    e = redu_client_new(&o, &c);
    T_ASSERT(e && strstr(e->message, "not both"));
    redu_free(e);
    T_EQ_INT(t_eval_int("return fake.seen.length"), 0);
}

TEST(redu_api_key_is_the_default_and_the_base_url_loses_its_slash) {
    setenv("REDU_API_KEY", "key-ok", 1);
    char base[256];
    snprintf(base, sizeof base, "%s/", t_url());
    redu_client_options o = {0};
    o.base_url = base;
    redu_client *c = NULL;
    T_OK(redu_client_new(&o, &c));
    unsetenv("REDU_API_KEY");
    T_EQ_STR(redu_client_base_url(c), t_url());
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    redu_free(l);
    redu_client_free(c);
}

TEST(an_unknown_key_is_401_unauthorized) {
    redu_client_options o = {0};
    o.api_key = "nope";
    redu_client *c = t_client(&o);
    redu_sandbox_list *l;
    redu_error *e = redu_sandboxes_list(c, &l);
    T_ASSERT(e);
    T_EQ_INT(e->status, 401);
    T_EQ_STR(e->code, "unauthorized");
    T_EQ_STR(e->message, "Invalid API Key");
    redu_free(e);
}

TEST(a_plain_text_403_becomes_forbidden_with_its_text) {
    redu_client_options o = {0};
    o.token = "expired";
    redu_client *c = t_client(&o);
    redu_sandbox_list *l;
    redu_error *e = redu_sandboxes_list(c, &l);
    T_ASSERT(e);
    T_EQ_INT(e->status, 403);
    T_EQ_STR(e->code, "forbidden");
    T_EQ_STR(e->message, "Access denied");
    redu_free(e);
}

TEST(a_full_access_key_is_403_insufficient_scope_with_details) {
    redu_client_options o = {0};
    o.api_key = "key-star";
    redu_client *c = t_client(&o);
    redu_template_list *l;
    redu_error *e = redu_sandboxes_templates(c, &l);
    T_ASSERT(e);
    T_EQ_INT(e->status, 403);
    T_EQ_STR(e->code, "insufficient_scope");
    T_CONTAINS(e->hint, "sandbox:*");
    const redu_json *g = redu_json_get(e->details, "granted_scopes");
    T_EQ_INT(redu_json_size(g), 1);
    T_EQ_STR(redu_json_string(redu_json_at(g, 0), NULL), "*");
    redu_free(e);
}

TEST(another_accounts_sandbox_is_404_with_its_hint) {
    redu_client *c = t_client(NULL);
    char *theirs = t_eval_str("return fake.addSandbox('proj-b').id");
    redu_sandbox *s;
    redu_error *e = redu_sandboxes_get(c, theirs, &s);
    T_ASSERT(e);
    T_EQ_INT(e->status, 404);
    T_EQ_STR(e->code, "sandbox_not_found");
    char *hint = t_eval_str("return ANSWERS.SANDBOX_NOT_FOUND.hint");
    T_EQ_STR(e->hint, hint);
    free(hint);
    free(theirs);
    redu_free(e);
}

TEST(rate_limited_is_sent_again_after_retry_after) {
    redu_client *c = t_client(NULL);
    t_eval("fake.inject({ path: /\\/v1\\/sandboxes$/, respond: { status: 429, json: { error: { code: 'rate_limited', "
           "message: 'Too many requests, please try again later.' } }, headers: { 'retry-after': '0' } } })");
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    redu_free(l);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/v1\\/sandboxes$/).length"), 2);
}

TEST(a_retry_after_over_60_s_is_handed_to_the_caller) {
    redu_client *c = t_client(NULL);
    t_eval("fake.inject({ path: /\\/v1\\/sandboxes$/, respond: { status: 429, json: { error: 'Too many requests, please "
           "try again later.' }, headers: { 'retry-after': '600' } } })");
    redu_sandbox_list *l;
    redu_error *e = redu_sandboxes_list(c, &l);
    T_ASSERT(e);
    T_EQ_STR(e->code, "rate_limited");
    T_ASSERT(e->has_retry_after_s);
    T_EQ_INT(e->retry_after_s, 600);
    redu_free(e);
}

TEST(create_201_sends_only_the_given_fields) {
    redu_client *c = t_client(NULL);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.name = "demo";
    in.timeout_s = REDU_INT(600);
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_STR(s->status, "running");
    T_EQ_STR(s->name, "demo");
    T_ASSERT(t_eval_bool("const b = fake.seen.at(-1).body; return JSON.stringify(b) === "
                         "JSON.stringify({ template: 'ubuntu-node', name: 'demo', timeout_s: 600 })"));
    redu_free(s);
}

TEST(create_202_is_waited_on_until_its_201) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.create = 2");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.is_public = REDU_BOOL(1);
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(s->is_public);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/v1\\/sandboxes\\/requests\\/sandbox-create-/).length"), 3);
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/v1\\/sandboxes$/).length"), 1);
    redu_free(s);
}

TEST(create_no_wait_hands_the_202_back_and_get_request_reads_it) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.create = 1");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_create_options o = {0};
    o.no_wait = 1;
    redu_sandbox *s;
    redu_pending *p;
    T_OK(redu_sandboxes_create(c, &in, &o, &s, &p));
    T_NULL(s);
    T_ASSERT(p && strncmp(p->workflow_id, "sandbox-create-", 15) == 0);
    T_ASSERT(strncmp(p->message, "Still running. GET /v1/sandboxes/requests/", 42) == 0);
    T_EQ_INT(redu_request_kind_of(p->workflow_id), REDU_REQUEST_CREATE);
    redu_request_state *st;
    T_OK(redu_get_request(c, p->workflow_id, &st));
    T_EQ_INT(st->done, 0);
    redu_free(st);
    T_OK(redu_get_request(c, p->workflow_id, &st));
    T_EQ_INT(st->done, 1);
    T_EQ_INT(st->kind, REDU_REQUEST_CREATE);
    T_ASSERT(st->sandbox && st->sandbox->id);
    redu_free(st);
    redu_free(p);
}

TEST(waiting_past_the_timeout_is_wait_timeout_with_the_workflow_id) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.create = 1000");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_create_options o = {0};
    o.wait_timeout_ms = REDU_INT(60);
    redu_sandbox *s;
    redu_error *e = redu_sandboxes_create(c, &in, &o, &s, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "wait_timeout");
    T_ASSERT(e->workflow_id && strncmp(e->workflow_id, "sandbox-create-", 15) == 0);
    T_CONTAINS(e->hint, "Do not create another sandbox");
    redu_free(e);
}

TEST(exec_200_with_exit_code_and_output_and_a_key) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_exec_input in = {0};
    in.command = "echo hi";
    redu_exec_result *r;
    T_OK(redu_sandboxes_exec(c, id, &in, NULL, &r));
    T_ASSERT(r->has_exit_code);
    T_EQ_INT(r->exit_code, 0);
    T_EQ_STR(r->stdout_text, "ran: echo hi\n");
    T_EQ_INT(r->attempts, 1);
    char *k = t_eval_str("return fake.seen.at(-1).headers['idempotency-key']");
    T_ASSERT(strncmp(k, "sdk-", 4) == 0);
    T_EQ_STR(k, r->idempotency_key);
    free(k);
    redu_free(r);
    free(id);
}

TEST(exec_argv_and_options_are_sent_as_given_with_the_callers_key) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    const char *argv[] = {"node", "-v"};
    redu_kv env[] = {{"A", "1"}};
    redu_exec_input in = {0};
    in.argv = argv;
    in.argc = 2;
    in.env = env;
    in.env_count = 1;
    in.cwd = "/tmp";
    in.stdin_text = "x";
    in.timeout_ms = REDU_INT(5000);
    redu_exec_options o = {0};
    o.idempotency_key = "mine-1";
    redu_exec_result *r;
    T_OK(redu_sandboxes_exec(c, id, &in, &o, &r));
    T_EQ_STR(r->idempotency_key, "mine-1");
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.at(-1).body) === JSON.stringify({ argv: ['node', '-v'], "
                         "env: { A: '1' }, cwd: '/tmp', stdin: 'x', timeout_ms: 5000 })"));
    redu_free(r);
    free(id);
}

TEST(exec_argv_and_command_together_or_neither_are_refused) {
    redu_client *c = t_client(NULL);
    const char *argv[] = {"a"};
    redu_exec_input both = {0};
    both.argv = argv;
    both.argc = 1;
    both.command = "b";
    redu_exec_result *r;
    T_ERR(redu_sandboxes_exec(c, "x", &both, NULL, &r), 0, "invalid_argument");
    redu_exec_input none = {0};
    T_ERR(redu_sandboxes_exec(c, "x", &none, NULL, &r), 0, "invalid_argument");
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/exec$/).length"), 0);
}

TEST(exec_202_is_sent_again_with_the_same_key_and_runs_once) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push(['pending', { result: { stdout: 'done\\n' } }])");
    redu_exec_input in = {0};
    in.command = "sleep 35; echo done";
    redu_exec_result *r;
    T_OK(redu_sandboxes_exec(c, id, &in, NULL, &r));
    T_EQ_STR(r->stdout_text, "done\n");
    T_EQ_INT(r->attempts, 2);
    T_ASSERT(t_eval_bool("const k = fake.requestsTo('POST', /\\/exec$/).map((q) => q.headers['idempotency-key']); "
                         "return k.length === 2 && k[0] === k[1]"));
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    redu_free(r);
    free(id);
}

TEST(exec_result_lost_is_ran_yes_and_never_repeated) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push([{ answer: ANSWERS.SANDBOX_RESULT_LOST }])");
    redu_exec_input in = {0};
    in.command = "x";
    redu_exec_result *r;
    redu_error *e = redu_sandboxes_exec(c, id, &in, NULL, &r);
    T_ASSERT(e);
    T_EQ_STR(e->code, "exec_result_lost");
    T_EQ_INT(e->ran, REDU_RAN_YES);
    T_ASSERT(e->idempotency_key != NULL);
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/exec$/).length"), 1);
    redu_free(e);
    free(id);
}

TEST(exec_not_started_under_the_clients_key_is_tried_once_more_under_a_new_key) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push([{ answer: ANSWERS.SANDBOX_EXEC_NOT_STARTED }])");
    redu_exec_input in = {0};
    in.command = "x";
    redu_exec_result *r;
    T_OK(redu_sandboxes_exec(c, id, &in, NULL, &r));
    T_ASSERT(t_eval_bool("const k = fake.requestsTo('POST', /\\/exec$/).map((q) => q.headers['idempotency-key']); "
                         "return k.length === 2 && k[0] !== k[1]"));
    redu_free(r);
    free(id);
}

TEST(files_write_then_read_whole_and_in_ranges) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    const char data[] = "hello\0world, binary kept";
    redu_written_file *w;
    redu_write_file_options wo = {"0644"};
    T_OK(redu_sandboxes_write_file(c, id, "/root/a b?.bin", data, sizeof data - 1, &wo, &w));
    T_EQ_INT(w->bytes, sizeof data - 1);
    redu_free(w);
    redu_bytes *b;
    T_OK(redu_sandboxes_read_file(c, id, "/root/a b?.bin", &b));
    T_EQ_INT(b->len, sizeof data - 1);
    T_ASSERT(memcmp(b->data, data, b->len) == 0);
    redu_free(b);
    redu_file_range *fr;
    T_OK(redu_sandboxes_read_file_range(c, id, "/root/a b?.bin", 6, 5, &fr));
    T_EQ_INT(fr->len, 5);
    T_EQ_INT(fr->offset, 6);
    T_EQ_INT(fr->next, 11);
    T_ASSERT(memcmp(fr->data, "world", 5) == 0);
    redu_free(fr);
    redu_file_read_options ro = {0};
    ro.chunk_bytes = REDU_INT(4);
    T_OK(redu_sandboxes_read_large_file(c, id, "/root/a b?.bin", &ro, &b));
    T_EQ_INT(b->len, sizeof data - 1);
    T_ASSERT(memcmp(b->data, data, b->len) == 0);
    redu_free(b);
    T_ERR(redu_sandboxes_read_file(c, id, "/nope", &b), 404, "file_not_found");
    T_ERR(redu_sandboxes_read_file(c, id, "root/a", &b), 0, "invalid_argument");
    free(id);
}

TEST(background_command_started_and_waited_for) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_command_input in = {0};
    in.command = "echo hi";
    redu_command *cmd;
    T_OK(redu_sandboxes_start_command(c, id, &in, NULL, &cmd));
    T_ASSERT(cmd->id && cmd->idempotency_key);
    redu_command_end *end;
    T_OK(redu_sandboxes_wait_for_command(c, id, cmd->id, NULL, &end));
    T_ASSERT(end->command->status && strcmp(end->command->status, "running") != 0);
    redu_command_list *l;
    T_OK(redu_sandboxes_list_commands(c, id, &l));
    T_ASSERT(l->count >= 1);
    redu_free(l);
    redu_free(end);
    redu_free(cmd);
    free(id);
}

TEST(delete_is_204_with_no_body_then_404) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    T_OK(redu_sandboxes_delete(c, id, NULL, NULL));
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).method === 'DELETE' && fake.seen.at(-1).body === undefined"));
    redu_sandbox *s;
    T_ERR(redu_sandboxes_get(c, id, &s), 404, "sandbox_not_found");
    free(id);
}

TEST(sandboxes_enabled_reads_the_capabilities_block) {
    redu_client *c = t_client(NULL);
    int on = -1;
    T_OK(redu_sandboxes_enabled(c, &on));
    T_EQ_INT(on, 1);
}
