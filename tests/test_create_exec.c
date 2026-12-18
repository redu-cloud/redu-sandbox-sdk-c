/* The TypeScript client's test/create-exec.test.ts, ported: a create's FIRST COMMAND (create's exec), against the same
 * fake redu API. The sandbox answered carries exec (the command's result as exec gives it) or exec_error (the error exec
 * would give, with ran), never returned as the call's error since the sandbox was made. Each TEST is named after the
 * test it ports. */
#include "t.h"

#define CREATE_BODY "fake.requestsTo('POST', /\\/v1\\/sandboxes$/).at(-1).body"
#define COMMAND_RUNS "fake.requestsTo('POST', /\\/exec$/).length"

static redu_error *refused(redu_error *e, const char *what) {
    if (!e) T_FAIL("%s succeeded, expected an error", what);
    return e;
}
#define REFUSAL(expr) refused((expr), #expr)

static redu_sandbox *create_with(redu_client *c, const redu_exec_input *exec) {
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.exec = exec;
    redu_sandbox *s = NULL;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    return s;
}

static redu_sandbox *create_running(redu_client *c, const char *command) {
    redu_exec_input ex = {0};
    ex.command = command;
    return create_with(c, &ex);
}

/* ---- the body: exec's own, checked before sending ---------------------------------------------------------------- */

TEST(command_form_sent_as_given_and_nothing_the_caller_did_not_give) {
    redu_client *c = t_client(NULL);
    redu_sandbox *s = create_running(c, "node -v");
    T_ASSERT(t_eval_bool("return JSON.stringify(" CREATE_BODY ".exec) === JSON.stringify({ command: 'node -v' })"));
    char *t = t_eval_str("return " CREATE_BODY ".template");
    T_EQ_STR(t, "ubuntu-node");
    free(t);
    redu_free(s);
}

TEST(argv_form_with_env_cwd_stdin_and_timeout_ms_each_sent_as_given) {
    redu_client *c = t_client(NULL);
    const char *argv[] = {"node", "-e", "process.stdin.pipe(process.stdout)"};
    redu_kv env[] = {{"A", "1"}};
    redu_exec_input ex = {0};
    ex.argv = argv;
    ex.argc = 3;
    ex.env = env;
    ex.env_count = 1;
    ex.cwd = "/root";
    ex.stdin_text = "in";
    ex.timeout_ms = REDU_INT(5000);
    redu_sandbox *s = create_with(c, &ex);
    T_ASSERT(t_eval_bool("return JSON.stringify(" CREATE_BODY ".exec) === JSON.stringify({ argv: ['node', '-e', "
                         "'process.stdin.pipe(process.stdout)'], env: { A: '1' }, cwd: '/root', stdin: 'in', "
                         "timeout_ms: 5000 })"));
    redu_free(s);
}

TEST(a_create_without_exec_sends_no_exec_and_its_sandbox_carries_neither_exec_nor_exec_error) {
    redu_client *c = t_client(NULL);
    redu_sandbox *s = create_with(c, NULL);
    T_ASSERT(t_eval_bool("return !('exec' in " CREATE_BODY ")"));
    T_NULL(s->exec);
    T_NULL(s->exec_error);
    T_NULL(redu_json_get(s->json, "exec"));
    redu_free(s);
}

/* exec is a typed pointer here: "not an object" (a string, null) has no C form, and NULL is "no first command". */
TEST(execs_own_refusals_before_sending_both_forms_neither) {
    redu_client *c = t_client(NULL);
    const char *argv[] = {"ls"};
    redu_exec_input both = {0};
    both.argv = argv;
    both.argc = 1;
    both.command = "ls";
    redu_exec_input neither = {0};
    const redu_exec_input *bad[] = {&both, &neither};
    for (size_t i = 0; i < 2; i++) {
        redu_create_sandbox_input in = {0};
        in.template_name = "ubuntu-node";
        in.exec = bad[i];
        redu_sandbox *s;
        T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), 0, "invalid_argument");
    }
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/v1\\/sandboxes$/).length"), 0);
}

TEST(an_exec_the_server_refuses_timeout_ms_out_of_range_is_its_400_thrown_and_nothing_is_made) {
    redu_client *c = t_client(NULL);
    redu_exec_input ex = {0};
    ex.command = "x";
    ex.timeout_ms = REDU_INT(60000);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.exec = &ex;
    redu_sandbox *s;
    T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), 400, "validation_error");
    T_EQ_INT(t_eval_int("return fake.rows.size"), 0);
}

/* ---- the answer: exec, the result as exec gives it --------------------------------------------------------------- */

TEST(created_201_the_sandbox_with_exec_exit_code_and_output_and_no_exec_error) {
    redu_client *c = t_client(NULL);
    redu_sandbox *s = create_running(c, "node -v");
    T_EQ_STR(s->status, "running");
    T_ASSERT(s->exec != NULL);
    char *j = redu_json_text(s->exec->json);
    T_EQ_STR(j, "{\"exit_code\":0,\"signal\":null,\"stdout\":\"ran: node -v\\n\",\"stderr\":\"\",\"stdout_truncated\":false,"
                "\"stderr_truncated\":false,\"duration_ms\":12.5}");
    redu_free(j);
    T_ASSERT(s->exec->has_exit_code && s->exec->exit_code == 0);
    T_EQ_INT(s->exec->has_signal, 0);
    T_EQ_STR(s->exec->stdout_text, "ran: node -v\n");
    T_EQ_STR(s->exec->stderr_text, "");
    T_EQ_INT(s->exec->stdout_truncated, 0);
    T_EQ_INT(s->exec->stderr_truncated, 0);
    T_ASSERT(s->exec->has_duration_ms && s->exec->duration_ms == 12.5);
    T_NULL(s->exec_error);
    /* one call: no command was sent through the exec route */
    T_EQ_INT(t_eval_int("return " COMMAND_RUNS), 0);
    T_EQ_INT(t_eval_int("return fake.createExecsRun"), 1);
    redu_free(s);
}

TEST(a_command_that_ran_and_failed_is_a_result_exit_code_1_as_with_exec_not_an_error) {
    redu_client *c = t_client(NULL);
    t_eval("fake.nextCreateExec = { result: { exit_code: 1, stderr: 'boom\\n' } }");
    const char *argv[] = {"false"};
    redu_exec_input ex = {0};
    ex.argv = argv;
    ex.argc = 1;
    redu_sandbox *s = create_with(c, &ex);
    T_ASSERT(s->exec != NULL);
    T_EQ_INT(s->exec->exit_code, 1);
    T_EQ_STR(s->exec->stderr_text, "boom\n");
    T_NULL(s->exec_error);
    redu_free(s);
}

TEST(a_create_answered_202_is_waited_on_and_the_requests_201_carries_the_commands_result) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.create = 2");
    redu_sandbox *s = create_running(c, "uname");
    T_ASSERT(s->exec != NULL);
    T_EQ_STR(s->exec->stdout_text, "ran: uname\n");
    T_NULL(s->exec_error);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\//).length"), 3);
    redu_free(s);
}

TEST(with_no_wait_get_request_gives_the_outcome_the_same_way_once_the_create_has_ended) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.create = 1; fake.nextCreateExec = { answer: ANSWERS.SANDBOX_BUSY }");
    redu_exec_input ex = {0};
    ex.command = "uname";
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.exec = &ex;
    redu_create_options o = {0};
    o.no_wait = 1;
    redu_sandbox *s;
    redu_pending *p;
    T_OK(redu_sandboxes_create(c, &in, &o, &s, &p));
    T_ASSERT(p && p->workflow_id);
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, p->workflow_id, 0, &st));
    T_ASSERT(st->done && st->kind == REDU_REQUEST_CREATE && st->sandbox);
    T_NULL(st->sandbox->exec);
    T_ASSERT(st->sandbox->exec_error != NULL);
    T_EQ_STR(st->sandbox->exec_error->code, "sandbox_busy");
    T_EQ_INT(st->sandbox->exec_error->ran, REDU_RAN_NO);
    redu_free(st);
    redu_free(p);
}

/* ---- the error case: exec_error, exposed and never returned ------------------------------------------------------ */

TEST(a_command_that_did_not_run_the_sandbox_is_returned_with_exec_error_ran_no) {
    redu_client *c = t_client(NULL);
    t_eval("fake.nextCreateExec = { answer: ANSWERS.SANDBOX_BUSY }");
    redu_sandbox *s = create_running(c, "make");
    T_ASSERT(s->id != NULL);
    T_ASSERT(t_eval_bool("return fake.rows.has('%s')", s->id));
    T_NULL(s->exec);
    const redu_error *e = s->exec_error;
    T_ASSERT(e != NULL);
    T_EQ_STR(e->code, "sandbox_busy");
    char *message = t_eval_str("return ANSWERS.SANDBOX_BUSY.message");
    T_EQ_STR(e->message, message);
    free(message);
    char where[128];
    snprintf(where, sizeof where, "POST /v1/sandboxes/%s/exec", s->id);
    T_CONTAINS(e->hint, where);
    T_EQ_INT(e->ran, REDU_RAN_NO);
    T_EQ_INT(e->status, 201);
    T_EQ_STR(e->method, "POST");
    T_EQ_STR(e->path, "/v1/sandboxes");
    T_NULL(e->idempotency_key);
    /* the client never runs it again by itself */
    T_EQ_INT(t_eval_int("return " COMMAND_RUNS), 0);
    redu_free(s);
}

TEST(ran_as_execs_errors_say_it_code_by_code_never_no_unless_redu_said_it_ran_nothing) {
    redu_client *c = t_client(NULL);
    static const struct { const char *code; redu_ran ran; } cases[] = {
        {"exec_not_started", REDU_RAN_NO}, {"sandbox_not_running", REDU_RAN_NO}, {"sandbox_busy", REDU_RAN_NO},
        {"denied_by_sandbox_rules", REDU_RAN_NO}, {"exec_result_lost", REDU_RAN_YES},
        {"exec_outcome_unknown", REDU_RAN_UNKNOWN}, {"a_code_from_later", REDU_RAN_UNKNOWN},
        {"__proto__", REDU_RAN_UNKNOWN},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        t_eval("fake.nextCreateExec = { answer: { status: 0, code: '%s', message: 'm %s' } }", cases[i].code,
               cases[i].code);
        redu_sandbox *s = create_running(c, "x");
        int ok = s->exec == NULL && s->exec_error && !strcmp(s->exec_error->code, cases[i].code) &&
                 s->exec_error->ran == cases[i].ran;
        if (!ok) {
            redu_free(s);
            T_FAIL("code %s: not given as exec_error with ran %d", cases[i].code, (int)cases[i].ran);
        }
        redu_free(s);
    }
}

TEST(a_201_that_says_nothing_of_the_command_although_one_was_asked_is_not_known_ran_unknown) {
    redu_client *c = t_client(NULL);
    t_eval("fake.nextCreateExec = 'missing'");
    redu_sandbox *s = create_running(c, "x");
    T_NULL(s->exec);
    T_ASSERT(s->exec_error != NULL);
    T_EQ_STR(s->exec_error->code, "unexpected_answer");
    T_EQ_INT(s->exec_error->ran, REDU_RAN_UNKNOWN);
    redu_free(s);
}

/* toJSON in TypeScript: here exec_error itself carries what a log needs. */
TEST(a_sandbox_with_exec_error_carries_code_message_and_ran_for_a_log) {
    redu_client *c = t_client(NULL);
    t_eval("fake.nextCreateExec = { answer: ANSWERS.SANDBOX_EXEC_OUTCOME_UNKNOWN }");
    redu_sandbox *s = create_running(c, "x");
    T_ASSERT(s->exec_error != NULL);
    T_EQ_STR(s->exec_error->code, "exec_outcome_unknown");
    T_EQ_INT(s->exec_error->ran, REDU_RAN_UNKNOWN);
    T_ASSERT(s->exec_error->message != NULL && *s->exec_error->message);
    redu_free(s);
}

TEST(after_ran_no_exec_runs_the_command_in_the_sandbox_that_was_made) {
    redu_client *c = t_client(NULL);
    t_eval("fake.nextCreateExec = { answer: ANSWERS.SANDBOX_EXEC_NOT_STARTED }");
    redu_sandbox *s = create_running(c, "node -v");
    T_ASSERT(s->exec_error && s->exec_error->ran == REDU_RAN_NO);
    redu_exec_input in = {0};
    in.command = "node -v";
    redu_exec_result *r;
    T_OK(redu_sandboxes_exec(c, s->id, &in, NULL, &r));
    T_EQ_STR(r->stdout_text, "ran: node -v\n");
    redu_free(r);
    redu_free(s);
}

/* ---- the scope: a create's command needs what exec needs --------------------------------------------------------- */

TEST(a_key_granted_sandbox_create_only_is_403_insufficient_scope_and_nothing_is_made) {
    redu_client_options o = {0};
    o.api_key = "key-create";
    redu_client *c = t_client(&o);
    redu_exec_input ex = {0};
    ex.command = "id";
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.exec = &ex;
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_INT(e->status, 403);
    T_EQ_STR(e->code, "insufficient_scope");
    T_EQ_STR(redu_json_string(redu_json_get(e->details, "required_scope"), NULL), "sandbox:exec");
    const redu_json *g = redu_json_get(e->details, "granted_scopes");
    T_EQ_INT(redu_json_size(g), 1);
    T_EQ_STR(redu_json_string(redu_json_at(g, 0), NULL), "sandbox:create");
    redu_free(e);
    T_EQ_INT(t_eval_int("return fake.rows.size"), 0);
    T_EQ_INT(t_eval_int("return fake.createExecsRun"), 0);
}

TEST(the_same_key_creates_without_a_command_a_key_with_sandbox_exec_too_creates_with_one) {
    redu_client_options o = {0};
    o.api_key = "key-create";
    redu_client *c = t_client(&o);
    redu_sandbox *plain = create_with(c, NULL);
    T_NULL(plain->exec);
    T_NULL(plain->exec_error);
    redu_free(plain);
    o.api_key = "key-create-exec";
    redu_client *c2 = t_client(&o);
    redu_sandbox *s = create_running(c2, "id");
    T_ASSERT(s->exec != NULL);
    T_EQ_STR(s->exec->stdout_text, "ran: id\n");
    redu_free(s);
}

TEST(a_signed_in_session_is_never_scope_gated) {
    t_eval("fake.tokens.set('session-token', { project: 'proj-a', sub: 'aaaaaaaa-0000-4000-8000-000000000001', "
           "allowed: true })");
    redu_client_options o = {0};
    o.token = "session-token";
    redu_client *c = t_client(&o);
    redu_sandbox *s = create_running(c, "id");
    T_ASSERT(s->exec != NULL);
    T_EQ_INT(s->exec->exit_code, 0);
    redu_free(s);
}
