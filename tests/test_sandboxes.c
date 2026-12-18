/* The TypeScript client's test/sandboxes.test.ts, ported: construction and credentials, errors, rate limits, reads,
 * create, max_spend, exec and delete, against the same fake redu API. Each TEST is named after the test it ports. The
 * public names tests are ported with that module. */
#include "t.h"

#include <locale.h>

static char *new_sandbox(void) { return t_eval_str("return fake.addSandbox('proj-a').id"); }
static char *random_id(void) { return t_eval_str("return crypto.randomUUID()"); }

/* The error a call failed with (the test fails when it succeeded). */
static redu_error *refused(redu_error *e, const char *what) {
    if (!e) T_FAIL("%s succeeded, expected an error", what);
    return e;
}
#define REFUSAL(expr) refused((expr), #expr)

static redu_sandbox *create_from(redu_client *c, const char *template_name) {
    redu_create_sandbox_input in = {0};
    in.template_name = template_name;
    redu_sandbox *s = NULL;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    return s;
}

/* ---- construction and credentials -------------------------------------------------------------------------------- */

TEST(an_api_key_goes_in_x_api_key) {
    redu_client *c = t_client(NULL);
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    redu_free(l);
    char *k = t_eval_str("return fake.seen.at(-1).headers['x-api-key']");
    T_EQ_STR(k, "key-ok");
    free(k);
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).headers.authorization === undefined"));
    T_ASSERT(t_eval_bool("return /^redu-sandbox-sdk-c\\//.test(String(fake.seen.at(-1).headers['user-agent']))"));
}

static int token_calls;
static const char *session_token(void *ctx) {
    (void)ctx;
    token_calls++;
    return "session-token";
}

TEST(a_session_token_goes_in_authorization_bearer_and_may_be_a_function_for_a_fresh_one) {
    redu_client_options o = {0};
    o.token_fn = session_token;
    redu_client *c = t_client(&o);
    token_calls = 0;
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    T_EQ_INT(l->count, 0);
    redu_free(l);
    char *h = t_eval_str("return fake.seen.at(-1).headers.authorization");
    T_EQ_STR(h, "Bearer session-token");
    free(h);
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).headers['x-api-key'] === undefined"));
    T_EQ_INT(token_calls, 1);
}

TEST(api_key_and_token_together_or_neither_are_refused_before_any_request) {
    redu_client *c = NULL;
    redu_client_options o = {0};
    o.base_url = t_url();
    redu_error *e = REFUSAL(redu_client_new(&o, &c));
    T_CONTAINS(e->message, "No credential");
    T_EQ_INT(e->status, 0);
    T_EQ_STR(e->code, "invalid_argument");
    redu_free(e);
    o.api_key = "a";
    o.token = "b";
    e = REFUSAL(redu_client_new(&o, &c));
    T_CONTAINS(e->message, "not both");
    redu_free(e);
    o.token = NULL;
    o.token_fn = session_token;
    e = REFUSAL(redu_client_new(&o, &c));
    T_CONTAINS(e->message, "not both");
    redu_free(e);
    T_NULL(c);
    T_EQ_INT(t_eval_int("return fake.seen.length"), 0);
}

TEST(redu_api_key_is_the_default_credential_and_the_base_url_loses_its_trailing_slash) {
    setenv("REDU_API_KEY", "key-ok", 1);
    char base[256];
    snprintf(base, sizeof base, "%s/", t_url());
    redu_client_options o = {0};
    o.base_url = base;
    redu_client *c = NULL;
    redu_error *e = redu_client_new(&o, &c);
    unsetenv("REDU_API_KEY");
    T_OK(e);
    T_EQ_STR(redu_client_base_url(c), t_url());
    redu_sandbox_list *l;
    e = redu_sandboxes_list(c, &l);
    redu_free(l);
    redu_client_free(c);
    T_OK(e);
    char *k = t_eval_str("return fake.seen.at(-1).headers['x-api-key']");
    T_EQ_STR(k, "key-ok");
    free(k);
}

/* ---- errors are typed, with status, code, message, hint ----------------------------------------------------------- */

TEST(an_unknown_api_key_is_401_unauthorized_invalid_api_key) {
    redu_client_options o = {0};
    o.api_key = "nope";
    redu_client *c = t_client(&o);
    redu_sandbox_list *l;
    redu_error *e = REFUSAL(redu_sandboxes_list(c, &l));
    T_EQ_INT(e->status, 401);
    T_EQ_STR(e->code, "unauthorized");
    T_EQ_STR(e->message, "Invalid API Key");
    redu_free(e);
}

TEST(a_refused_session_token_is_the_auth_layers_plain_text_403_as_code_forbidden) {
    redu_client_options o = {0};
    o.token = "expired";
    redu_client *c = t_client(&o);
    redu_sandbox_list *l;
    redu_error *e = REFUSAL(redu_sandboxes_list(c, &l));
    T_EQ_INT(e->status, 403);
    T_EQ_STR(e->code, "forbidden");
    T_EQ_STR(e->message, "Access denied");
    redu_free(e);
}

TEST(a_full_access_star_key_is_403_insufficient_scope_with_required_scope_in_details) {
    redu_client_options o = {0};
    o.api_key = "key-star";
    redu_client *c = t_client(&o);
    redu_template_list *l;
    redu_error *e = REFUSAL(redu_sandboxes_templates(c, &l));
    T_EQ_INT(e->status, 403);
    T_EQ_STR(e->code, "insufficient_scope");
    T_CONTAINS(e->hint, "sandbox:*");
    const redu_json *g = redu_json_get(e->details, "granted_scopes");
    T_EQ_INT(redu_json_size(g), 1);
    T_EQ_STR(redu_json_string(redu_json_at(g, 0), NULL), "*");
    T_ASSERT(redu_json_string(redu_json_get(e->details, "required_scope"), NULL) != NULL);
    redu_free(e);
}

TEST(an_account_the_preview_does_not_admit_is_403_sandboxes_not_available) {
    redu_client_options o = {0};
    o.api_key = "key-closed";
    redu_client *c = t_client(&o);
    redu_sandbox_list *l;
    T_ERR(redu_sandboxes_list(c, &l), 403, "sandboxes_not_available");
}

TEST(a_sandbox_that_is_not_the_callers_is_404_sandbox_not_found_with_its_hint) {
    redu_client *c = t_client(NULL);
    char *theirs = t_eval_str("return fake.addSandbox('proj-b').id");
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_get(c, theirs, &s));
    T_EQ_INT(e->status, 404);
    T_EQ_STR(e->code, "sandbox_not_found");
    char *message = t_eval_str("return ANSWERS.SANDBOX_NOT_FOUND.message");
    char *hint = t_eval_str("return ANSWERS.SANDBOX_NOT_FOUND.hint");
    T_EQ_STR(e->message, message);
    T_EQ_STR(e->hint, hint);
    T_EQ_STR(e->method, "GET");
    free(message);
    free(hint);
    free(theirs);
    redu_free(e);
}

TEST(a_validation_error_keeps_its_issues_in_details) {
    redu_client *c = t_client(NULL);
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_get(c, "not-a-uuid", &s));
    T_EQ_INT(e->status, 400);
    T_EQ_STR(e->code, "validation_error");
    T_EQ_STR(e->message, "A sandbox id is a UUID (see GET /v1/sandboxes)");
    T_EQ_INT(redu_json_type_of(e->details), REDU_JSON_ARRAY);
    redu_free(e);
}

TEST(a_proxys_html_502_is_code_bad_gateway_with_our_sentence_never_the_page) {
    redu_client *c = t_client(NULL);
    t_eval("fake.inject({ path: /\\/v1\\/sandboxes$/, method: 'POST', respond: { status: 502, text: "
           "'<html><body>Bad Gateway</body></html>' } })");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_INT(e->status, 502);
    T_EQ_STR(e->code, "bad_gateway");
    T_ASSERT(strstr(e->message, "<html>") == NULL);
    redu_free(e);
}

/* toJSON in TypeScript: here the error struct itself carries what a log needs. */
TEST(an_error_carries_the_fields_a_log_needs) {
    redu_client *c = t_client(NULL);
    char *id = random_id();
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_get(c, id, &s));
    T_EQ_STR(e->code, "sandbox_not_found");
    T_EQ_INT(e->status, 404);
    T_ASSERT(e->hint != NULL);
    T_ASSERT(e->message != NULL && *e->message);
    redu_free(e);
    free(id);
}

/* ---- rate limits ------------------------------------------------------------------------------------------------- */

TEST(rate_limited_429_is_sent_again_after_its_retry_after) {
    redu_client *c = t_client(NULL);
    t_eval("fake.inject({ path: /\\/v1\\/sandboxes$/, respond: { status: 429, json: { error: { code: 'rate_limited', "
           "message: 'Too many requests, please try again later.' } }, headers: { 'retry-after': '0' } } })");
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    T_EQ_INT(l->count, 0);
    redu_free(l);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/v1\\/sandboxes$/).length"), 2);
}

TEST(a_retry_after_over_60_s_is_handed_to_the_caller_with_retry_after_s) {
    redu_client *c = t_client(NULL);
    t_eval("fake.inject({ path: /\\/v1\\/sandboxes$/, respond: { status: 429, json: { error: 'Too many requests, please "
           "try again later.' }, headers: { 'retry-after': '600' } } })");
    redu_sandbox_list *l;
    redu_error *e = REFUSAL(redu_sandboxes_list(c, &l));
    T_EQ_STR(e->code, "rate_limited");
    T_ASSERT(e->has_retry_after_s);
    T_EQ_INT(e->retry_after_s, 600);
    redu_free(e);
}

/* ---- reads: templates, list, get --------------------------------------------------------------------------------- */

TEST(templates_200_templates) {
    redu_client *c = t_client(NULL);
    redu_template_list *l;
    T_OK(redu_sandboxes_templates(c, &l));
    char *want = t_eval_str("return JSON.stringify(fake.templates)");
    char *got = redu_json_text(redu_json_get(l->json, "templates"));
    T_EQ_STR(got, want);
    T_EQ_INT(l->count, 1);
    T_EQ_STR(l->items[0].id, "11111111-1111-4111-8111-111111111111");
    T_EQ_STR(l->items[0].name, "ubuntu-node");
    T_ASSERT(l->items[0].has_vcpus && l->items[0].vcpus == 1);
    T_ASSERT(l->items[0].has_memory_mb && l->items[0].memory_mb == 1024);
    T_ASSERT(l->items[0].has_disk_gb && l->items[0].disk_gb == 4);
    redu_free(got);
    free(want);
    redu_free(l);
}

TEST(a_reads_202_is_asked_again_since_requests_does_not_read_its_id) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.templates = 2");
    redu_template_list *l;
    T_OK(redu_sandboxes_templates(c, &l));
    T_EQ_INT(l->count, 1);
    redu_free(l);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/templates$/).length"), 3);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\//).length"), 0);
}

TEST(a_read_that_stays_pending_three_times_is_still_pending) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.list = 5");
    redu_sandbox_list *l;
    redu_error *e = REFUSAL(redu_sandboxes_list(c, &l));
    T_EQ_STR(e->code, "still_pending");
    T_EQ_INT(e->status, 202);
    T_ASSERT(e->workflow_id && strncmp(e->workflow_id, "sandbox-list-", 13) == 0);
    redu_free(e);
}

TEST(a_read_whose_connection_drops_is_read_again) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.inject({ path: /\\/v1\\/sandboxes\\/[0-9a-f-]+$/, drop: true })");
    redu_sandbox *s;
    T_OK(redu_sandboxes_get(c, id, &s));
    T_EQ_STR(s->id, id);
    redu_free(s);
    free(id);
}

TEST(list_shows_only_the_callers_live_sandboxes) {
    redu_client *c = t_client(NULL);
    char *mine = new_sandbox();
    t_eval("fake.addSandbox('proj-b')");
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    T_EQ_INT(l->count, 1);
    T_EQ_STR(l->items[0].id, mine);
    redu_free(l);
    free(mine);
}

/* ---- create ------------------------------------------------------------------------------------------------------ */

TEST(create_201_with_the_running_sandbox_only_the_given_fields_are_sent) {
    redu_client *c = t_client(NULL);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.name = "demo";
    in.timeout_s = REDU_INT(600);
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_STR(s->status, "running");
    T_EQ_STR(s->name, "demo");
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.at(-1).body) === "
                         "JSON.stringify({ template: 'ubuntu-node', name: 'demo', timeout_s: 600 })"));
    redu_free(s);
}

TEST(create_202_is_waited_on_through_the_request_until_its_201) {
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
    T_ASSERT(p && p->workflow_id && strncmp(p->workflow_id, "sandbox-create-", 15) == 0);
    T_EQ_STR(p->status, "pending");
    T_ASSERT(strncmp(p->message, "Still running. GET /v1/sandboxes/requests/", 42) == 0);
    T_EQ_INT(redu_request_kind_of(p->workflow_id), REDU_REQUEST_CREATE);
    T_EQ_STR(redu_request_kind_name(redu_request_kind_of(p->workflow_id)), "create");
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

TEST(a_create_that_ends_in_a_failure_is_that_failure_with_its_workflow_id) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.create = 1; fake.nextCreateFailure = ANSWERS.SANDBOX_QUOTA_EXCEEDED");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_INT(e->status, 409);
    T_EQ_STR(e->code, "quota_exceeded");
    T_ASSERT(e->workflow_id && strncmp(e->workflow_id, "sandbox-create-", 15) == 0);
    redu_free(e);
}

TEST(a_request_read_that_misses_is_read_again_within_the_wait) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.create = 1; fake.inject({ path: /\\/requests\\//, drop: true }); "
           "fake.inject({ path: /\\/requests\\//, respond: { status: 504, text: 'gateway timeout' } })");
    redu_sandbox *s = create_from(c, "ubuntu-node");
    T_ASSERT(s->id != NULL);
    redu_free(s);
}

TEST(one_500_sandbox_request_failed_on_the_read_is_read_again_a_second_is_the_outcome) {
    redu_client *c = t_client(NULL);
    const char *body = "{ error: { code: ANSWERS.SANDBOX_FAILED.code, message: ANSWERS.SANDBOX_FAILED.message, "
                       "hint: ANSWERS.SANDBOX_FAILED.hint } }";
    t_eval("fake.pendingReads.create = 1; fake.inject({ path: /\\/requests\\//, respond: { status: 500, json: %s } })",
           body);
    redu_sandbox *s = create_from(c, "ubuntu-node");
    T_ASSERT(s->id != NULL);
    redu_free(s);

    t_eval("fake.pendingReads.create = 1; fake.inject({ path: /\\/requests\\//, respond: { status: 500, json: %s }, "
           "times: 2 })", body);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_error *e = REFUSAL(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_STR(e->code, "sandbox_request_failed");
    T_ASSERT(e->workflow_id && strncmp(e->workflow_id, "sandbox-create-", 15) == 0);
    redu_free(e);
}

TEST(a_request_that_is_not_the_callers_is_404_sandbox_request_not_found) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.create = 3");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_create_options o = {0};
    o.no_wait = 1;
    redu_sandbox *s;
    redu_pending *p;
    T_OK(redu_sandboxes_create(c, &in, &o, &s, &p));
    redu_client_options other = {0};
    other.api_key = "key-other";
    redu_client *c2 = t_client(&other);
    redu_request_state *st;
    T_ERR(redu_wait_for_request(c2, p->workflow_id, 0, &st), 404, "sandbox_request_not_found");
    redu_free(p);
}

TEST(waiting_past_wait_timeout_ms_is_wait_timeout_with_the_workflow_id_and_a_hint_not_to_create_another) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingReads.create = 1000");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_create_options o = {0};
    o.wait_timeout_ms = REDU_INT(30);
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_create(c, &in, &o, &s, NULL));
    T_EQ_STR(e->code, "wait_timeout");
    T_ASSERT(e->workflow_id && strncmp(e->workflow_id, "sandbox-create-", 15) == 0);
    T_CONTAINS(e->hint, "there will be two");
    redu_free(e);
}

/* The C client keeps its connection between calls: the create here goes out on a kept one, as most do, and is still
 * sent once. */
TEST(a_lost_answer_to_a_create_is_thrown_never_repeated) {
    redu_client *c = t_client(NULL);
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    redu_free(l);
    t_eval("fake.inject({ method: 'POST', path: /\\/v1\\/sandboxes$/, dropAfter: true })");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_STR(e->code, "network_error");
    T_EQ_INT(e->status, 0);
    redu_free(e);
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/v1\\/sandboxes$/).length"), 1);
    T_EQ_INT(t_eval_int("return fake.rows.size"), 1);
}

TEST(idempotency_key_is_sent_as_idempotency_key) {
    redu_client *c = t_client(NULL);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_create_options o = {0};
    o.idempotency_key = "create-1";
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, &o, &s, NULL));
    redu_free(s);
    char *k = t_eval_str("return fake.seen.at(-1).headers['idempotency-key']");
    T_EQ_STR(k, "create-1");
    free(k);
}

TEST(a_strict_schema_an_unknown_template_is_400_template_not_found) {
    redu_client *c = t_client(NULL);
    redu_create_sandbox_input in = {0};
    in.template_name = "nope";
    redu_sandbox *s;
    T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), 400, "template_not_found");
}

TEST(a_billing_gates_402_is_thrown_as_it_is) {
    redu_client *c = t_client(NULL);
    t_eval("fake.inject({ method: 'POST', path: /\\/v1\\/sandboxes$/, respond: { status: 402, json: { error: { "
           "code: 'billing_setup_incomplete', message: 'Your billing setup is not complete, so resources cannot be "
           "created yet.', hint: 'Finish account verification and billing setup, then try again.' } } } })");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_sandbox *s;
    T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), 402, "billing_setup_incomplete");
}

/* ---- max_spend --------------------------------------------------------------------------------------------------- */

TEST(an_api_without_spend_caps_refuses_max_spend_400_validation_error) {
    redu_client *c = t_client(NULL);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.max_spend = REDU_NUM(5);
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_STR(e->code, "validation_error");
    T_CONTAINS(e->message, "max_spend");
    redu_free(e);
}

TEST(with_spend_caps_max_spend_is_sent_and_the_sandbox_shows_spend_and_max_spend) {
    redu_client *c = t_client(NULL);
    t_eval("fake.spendCaps = true");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.max_spend = REDU_NUM(5);
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.at(-1).body) === "
                         "JSON.stringify({ template: 'ubuntu-node', max_spend: 5 })"));
    T_ASSERT(s->has_max_spend && s->max_spend == 5);
    T_ASSERT(s->has_spend && s->spend == 0);
    /* null until the first usage read */
    T_NULL(s->spend_updated_at);
    T_EQ_INT(redu_json_type_of(redu_json_get(s->json, "spend_updated_at")), REDU_JSON_NULL);
    T_ASSERT(redu_json_get(s->json, "spend_updated_at") != NULL);
    redu_sandbox *again;
    T_OK(redu_sandboxes_get(c, s->id, &again));
    T_ASSERT(redu_json_get(again->json, "spend_updated_at") != NULL);
    redu_free(again);
    redu_free(s);
}

TEST(with_spend_caps_a_cap_under_0_10_is_refused_and_0_10_itself_is_taken) {
    redu_client *c = t_client(NULL);
    t_eval("fake.spendCaps = true");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.max_spend = REDU_NUM(0.05);
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_INT(e->status, 400);
    T_EQ_STR(e->code, "validation_error");
    T_CONTAINS(e->message, "at least GBP 0.10");
    redu_free(e);
    in.max_spend = REDU_NUM(0.1);
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(s->has_max_spend && s->max_spend == 0.1);
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).body.max_spend === 0.1"));
    redu_free(s);
}

TEST(with_billing_each_template_has_its_price) {
    redu_client *c = t_client(NULL);
    t_eval("fake.spendCaps = true");
    redu_template_list *l;
    T_OK(redu_sandboxes_templates(c, &l));
    const redu_sandbox_price *p = l->items[0].price;
    T_ASSERT(p != NULL);
    T_EQ_STR(p->currency, "GBP");
    T_ASSERT(p->cpu_per_vcpu_hour_busy == 0.038);
    T_ASSERT(p->memory_per_gb_hour == 0.012);
    T_ASSERT(p->included_disk_gb == 10);
    /* a 1 vCPU / 1 GB sandbox costs GBP 0.012 an hour idle and GBP 0.05 an hour busy */
    T_ASSERT(p->idle_per_hour == 0.012);
    T_ASSERT(p->busy_per_hour == 0.05);
    redu_free(l);
}

TEST(without_billing_templates_have_no_price) {
    redu_client *c = t_client(NULL);
    redu_template_list *l;
    T_OK(redu_sandboxes_templates(c, &l));
    T_NULL(l->items[0].price);
    redu_free(l);
}

TEST(a_key_over_its_monthly_cap_is_402_spend_cap_reached_with_its_hint) {
    redu_client *c = t_client(NULL);
    t_eval("fake.inject({ method: 'POST', path: /\\/v1\\/sandboxes$/, respond: { status: 402, json: { error: { "
           "code: 'spend_cap_reached', message: 'This API key has reached its sandbox spend cap for this month.', "
           "hint: 'Raise the cap on a new key, or wait for next month.' } } } })");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_sandbox *s;
    redu_error *e = REFUSAL(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_INT(e->status, 402);
    T_EQ_STR(e->code, "spend_cap_reached");
    T_ASSERT(e->hint != NULL);
    redu_free(e);
}

/* ---- exec -------------------------------------------------------------------------------------------------------- */

static redu_exec_result *exec_command(redu_client *c, const char *id, const char *command, const redu_exec_options *o) {
    redu_exec_input in = {0};
    in.command = command;
    redu_exec_result *r = NULL;
    T_OK(redu_sandboxes_exec(c, id, &in, o, &r));
    return r;
}

static redu_error *exec_refused(redu_client *c, const char *id, const char *command, const redu_exec_options *o) {
    redu_exec_input in = {0};
    in.command = command;
    redu_exec_result *r = NULL;
    return REFUSAL(redu_sandboxes_exec(c, id, &in, o, &r));
}

#define EXEC_KEYS "fake.requestsTo('POST', /\\/exec$/).map((q) => q.headers['idempotency-key'])"

TEST(exec_200_with_the_exit_code_and_output_every_call_carries_an_idempotency_key) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_exec_result *r = exec_command(c, id, "echo hi", NULL);
    T_ASSERT(r->has_exit_code);
    T_EQ_INT(r->exit_code, 0);
    T_EQ_STR(r->stdout_text, "ran: echo hi\n");
    T_EQ_INT(r->attempts, 1);
    char *k = t_eval_str("return fake.seen.at(-1).headers['idempotency-key']");
    T_ASSERT(strncmp(k, "sdk-", 4) == 0);
    T_EQ_STR(k, r->idempotency_key);
    free(k);
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.at(-1).body) === JSON.stringify({ command: 'echo hi' })"));
    redu_free(r);
    free(id);
}

TEST(exec_argv_and_the_options_are_sent_as_given_the_callers_own_key_is_used) {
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

TEST(exec_argv_and_command_together_or_neither_are_refused_before_any_request) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    const char *argv[] = {"a"};
    redu_exec_input both = {0};
    both.argv = argv;
    both.argc = 1;
    both.command = "b";
    redu_exec_result *r;
    T_ERR(redu_sandboxes_exec(c, id, &both, NULL, &r), 0, "invalid_argument");
    redu_exec_input none = {0};
    T_ERR(redu_sandboxes_exec(c, id, &none, NULL, &r), 0, "invalid_argument");
    T_ERR(redu_sandboxes_exec(c, id, NULL, NULL, &r), 0, "invalid_argument");
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/exec$/).length"), 0);
    free(id);
}

TEST(exec_202_is_sent_again_with_the_same_key_and_the_command_runs_once) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push(['pending', { result: { stdout: 'done\\n' } }])");
    redu_exec_result *r = exec_command(c, id, "sleep 35; echo done", NULL);
    T_EQ_STR(r->stdout_text, "done\n");
    T_EQ_INT(r->attempts, 2);
    T_ASSERT(t_eval_bool("const k = " EXEC_KEYS "; return k.length === 2 && k[0] === k[1]"));
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    redu_free(r);
    free(id);
}

TEST(a_lost_connection_after_the_command_was_started_is_sent_again_with_the_same_key_one_run) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.inject({ path: /\\/exec$/, dropAfter: true })");
    redu_exec_result *r = exec_command(c, id, "touch /tmp/x", NULL);
    T_EQ_INT(r->exit_code, 0);
    T_EQ_INT(r->attempts, 2);
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    redu_free(r);
    free(id);
}

TEST(a_proxys_502_page_says_nothing_about_the_command_sent_again_with_the_same_key) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.inject({ path: /\\/exec$/, respond: { status: 502, text: '<html>bad gateway</html>' } })");
    redu_exec_result *r = exec_command(c, id, "true", NULL);
    T_EQ_INT(r->attempts, 2);
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    redu_free(r);
    free(id);
}

TEST(a_2xx_whose_body_is_not_json_got_through_sent_again_with_the_same_key_one_run) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push([{ result: { stdout: 'once\\n' } }]); "
           "fake.inject({ path: /\\/exec$/, replaceAfter: { status: 200, text: '<html><body>ok</body></html>' } })");
    redu_exec_result *r = exec_command(c, id, "echo once", NULL);
    T_EQ_STR(r->stdout_text, "once\n");
    T_EQ_INT(r->attempts, 2);
    T_ASSERT(t_eval_bool("const k = " EXEC_KEYS "; return k[0] === k[1]"));
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    redu_free(r);
    free(id);
}

TEST(a_2xx_whose_body_is_not_json_on_the_last_attempt_is_ran_unknown_never_no) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.inject({ path: /\\/exec$/, replaceAfter: { status: 200, text: '<html><body>ok</body></html>' } })");
    redu_exec_options o = {0};
    o.max_attempts = REDU_INT(1);
    redu_error *e = exec_refused(c, id, "echo once", &o);
    T_EQ_STR(e->code, "unexpected_answer");
    T_EQ_INT(e->status, 200);
    T_EQ_INT(e->ran, REDU_RAN_UNKNOWN);
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    redu_free(e);
    free(id);
}

TEST(exec_outcome_unknown_once_one_more_read_with_the_key_gets_the_result) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push([{ answer: ANSWERS.SANDBOX_EXEC_OUTCOME_UNKNOWN }, { result: { stdout: 'late\\n' } }])");
    redu_exec_result *r = exec_command(c, id, "x", NULL);
    T_EQ_STR(r->stdout_text, "late\n");
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    redu_free(r);
    free(id);
}

TEST(exec_outcome_unknown_twice_is_how_the_run_ended_ran_unknown_with_the_key) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push([{ answer: ANSWERS.SANDBOX_EXEC_OUTCOME_UNKNOWN }])");
    redu_error *e = exec_refused(c, id, "x", NULL);
    T_EQ_STR(e->code, "exec_outcome_unknown");
    T_EQ_INT(e->status, 502);
    T_EQ_INT(e->ran, REDU_RAN_UNKNOWN);
    T_ASSERT(e->idempotency_key && strncmp(e->idempotency_key, "sdk-", 4) == 0);
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/exec$/).length"), 2);
    redu_free(e);
    free(id);
}

TEST(exec_result_lost_it_ran_thrown_at_once_with_ran_yes_never_repeated) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push([{ answer: ANSWERS.SANDBOX_RESULT_LOST }])");
    redu_error *e = exec_refused(c, id, "cat big", NULL);
    T_EQ_STR(e->code, "exec_result_lost");
    T_EQ_INT(e->ran, REDU_RAN_YES);
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/exec$/).length"), 1);
    redu_free(e);
    free(id);
}

TEST(exec_not_started_under_the_clients_own_key_is_tried_once_more_under_a_new_key) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push([{ answer: ANSWERS.SANDBOX_EXEC_NOT_STARTED }])");
    redu_exec_result *r = exec_command(c, id, "x", NULL);
    T_EQ_INT(r->exit_code, 0);
    T_ASSERT(t_eval_bool("const k = " EXEC_KEYS "; return k.length === 2 && k[0] !== k[1]"));
    char *second = t_eval_str("return " EXEC_KEYS "[1]");
    T_EQ_STR(r->idempotency_key, second);
    free(second);
    redu_free(r);
    free(id);
}

TEST(exec_not_started_under_the_callers_key_is_thrown_with_ran_no_and_the_keyed_hint) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push([{ answer: ANSWERS.SANDBOX_EXEC_NOT_STARTED }])");
    redu_exec_options o = {0};
    o.idempotency_key = "mine-2";
    redu_error *e = exec_refused(c, id, "x", &o);
    T_EQ_STR(e->code, "exec_not_started");
    T_EQ_INT(e->ran, REDU_RAN_NO);
    T_EQ_STR(e->idempotency_key, "mine-2");
    T_CONTAINS(e->hint, "new Idempotency-Key");
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/exec$/).length"), 1);
    redu_free(e);
    free(id);
}

TEST(sandbox_busy_429_is_not_a_rate_limit_a_new_key_once_then_thrown_with_ran_no) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push([{ answer: ANSWERS.SANDBOX_BUSY }], [{ answer: ANSWERS.SANDBOX_BUSY }])");
    redu_error *e = exec_refused(c, id, "x", NULL);
    T_EQ_INT(e->status, 429);
    T_EQ_STR(e->code, "sandbox_busy");
    T_EQ_INT(e->ran, REDU_RAN_NO);
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/exec$/).length"), 2);
    redu_free(e);
    free(id);
}

TEST(idempotency_key_reused_409_for_the_same_key_with_another_command) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_exec_options o = {0};
    o.idempotency_key = "k";
    redu_free(exec_command(c, id, "one", &o));
    redu_error *e = exec_refused(c, id, "two", &o);
    T_EQ_INT(e->status, 409);
    T_EQ_STR(e->code, "idempotency_key_reused");
    T_EQ_INT(e->ran, REDU_RAN_NO);
    redu_free(e);
    free(id);
}

TEST(the_same_key_and_the_same_command_is_answered_from_the_first_run_never_run_twice) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_exec_options o = {0};
    o.idempotency_key = "same";
    redu_exec_result *a = exec_command(c, id, "date", &o);
    redu_exec_result *b = exec_command(c, id, "date", &o);
    T_EQ_STR(b->stdout_text, a->stdout_text);
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    redu_free(a);
    redu_free(b);
    free(id);
}

TEST(a_404_after_a_lost_answer_says_nothing_about_the_first_run_ran_unknown) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.inject({ path: /\\/exec$/, dropAfter: true }); fake.inject({ path: /\\/exec$/, respond: { status: 404, "
           "json: { error: { code: 'sandbox_not_found', message: ANSWERS.SANDBOX_NOT_FOUND.message, hint: "
           "ANSWERS.SANDBOX_NOT_FOUND.hint } } } })");
    redu_error *e = exec_refused(c, id, "x", NULL);
    T_EQ_STR(e->code, "sandbox_not_found");
    T_EQ_INT(e->ran, REDU_RAN_UNKNOWN);
    redu_free(e);
    free(id);
}

TEST(after_a_lost_answer_the_runs_own_nothing_ran_outcome_409_sandbox_not_running_is_ran_no) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push([{ answer: ANSWERS.SANDBOX_NOT_RUNNING }]); "
           "fake.inject({ path: /\\/exec$/, dropAfter: true })");
    redu_error *e = exec_refused(c, id, "x", NULL);
    T_EQ_STR(e->code, "sandbox_not_running");
    T_EQ_INT(e->ran, REDU_RAN_NO);
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    redu_free(e);
    free(id);
}

TEST(a_404_on_the_first_request_nothing_ran) {
    redu_client *c = t_client(NULL);
    char *id = random_id();
    redu_error *e = exec_refused(c, id, "x", NULL);
    T_EQ_STR(e->code, "sandbox_not_found");
    T_EQ_INT(e->ran, REDU_RAN_NO);
    redu_free(e);
    free(id);
}

TEST(pending_on_every_attempt_is_still_pending_with_ran_unknown_and_a_hint_naming_the_key) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.execPlans.push(['pending'])");
    redu_exec_options o = {0};
    o.max_attempts = REDU_INT(3);
    redu_error *e = exec_refused(c, id, "sleep 99", &o);
    T_EQ_STR(e->code, "still_pending");
    T_EQ_INT(e->ran, REDU_RAN_UNKNOWN);
    T_ASSERT(e->idempotency_key != NULL);
    T_CONTAINS(e->hint, e->idempotency_key);
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/exec$/).length"), 3);
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    redu_free(e);
    free(id);
}

/* The TypeScript test cuts its own fetch; here the fake holds the first answer past the client's request timeout. */
TEST(no_answer_at_all_within_request_timeout_ms_is_network_error_and_is_retried_with_the_same_key) {
    char *id = new_sandbox();
    t_eval("const handle = fake.handle.bind(fake); let held = false; "
           "fake.handle = async (req, res) => { "
           "  if (!held && req.method === 'POST' && /\\/exec$/.test(req.url)) { "
           "    held = true; const end = res.end.bind(res); "
           "    res.end = (...a) => { setTimeout(() => { if (!req.socket.destroyed) end(...a); }, 300); return res; }; "
           "  } "
           "  return handle(req, res); }");
    redu_client_options o = {0};
    o.request_timeout_ms = REDU_INT(50);
    redu_client *slow = t_client(&o);
    redu_exec_result *r = exec_command(slow, id, "x", NULL);
    T_EQ_INT(r->attempts, 2);
    T_EQ_INT(t_eval_int("return fake.runsStarted"), 1);
    T_ASSERT(t_eval_bool("const k = " EXEC_KEYS "; return k.length === 2 && k[0] === k[1]"));
    redu_free(r);
    free(id);
}

/* ---- delete ------------------------------------------------------------------------------------------------------ */

TEST(delete_204_once_the_sandbox_is_gone_with_no_body_sent) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    T_OK(redu_sandboxes_delete(c, id, NULL, NULL));
    T_ASSERT(t_eval_bool("const r = fake.seen.at(-1); return r.method === 'DELETE' && r.body === undefined && "
                         "r.raw.length === 0"));
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    T_EQ_INT(l->count, 0);
    redu_free(l);
    free(id);
}

TEST(delete_202_is_waited_on_until_its_204) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.pendingReads.delete = 2");
    T_OK(redu_sandboxes_delete(c, id, NULL, NULL));
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\/sandbox-delete-/).length"), 3);
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    T_EQ_INT(l->count, 0);
    redu_free(l);
    free(id);
}

TEST(delete_no_wait_hands_back_the_202_and_wait_for_request_then_resolves_done) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.pendingReads.delete = 1");
    redu_wait_options o = {0};
    o.no_wait = 1;
    redu_pending *p = NULL;
    T_OK(redu_sandboxes_delete(c, id, &o, &p));
    T_ASSERT(p && p->workflow_id);
    T_EQ_STR(p->status, "pending");
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, p->workflow_id, 0, &st));
    T_EQ_INT(st->done, 1);
    T_EQ_INT(st->kind, REDU_REQUEST_DELETE);
    redu_free(st);
    redu_free(p);
    free(id);
}

TEST(delete_a_sandbox_that_is_not_there_is_404_sandbox_not_found) {
    redu_client *c = t_client(NULL);
    char *id = random_id();
    redu_error *e = REFUSAL(redu_sandboxes_delete(c, id, NULL, NULL));
    T_EQ_STR(e->code, "sandbox_not_found");
    redu_free(e);
    free(id);
}

/* ---- capabilities ------------------------------------------------------------------------------------------------ */

TEST(sandboxes_enabled_reads_the_sandboxes_block_of_get_v1_capabilities) {
    redu_client *c = t_client(NULL);
    int on = -1;
    T_OK(redu_sandboxes_enabled(c, &on));
    T_EQ_INT(on, 1);
    redu_client_options o = {0};
    o.api_key = "key-closed";
    redu_client *closed = t_client(&o);
    T_OK(redu_sandboxes_enabled(closed, &on));
    T_EQ_INT(on, 0);
}

/* ---- the client's own HTTP (test/direct.test.ts, "Node's own HTTP client for the API", the tests that apply to C) - */

TEST(a_requests_body_goes_with_its_content_length_never_chunked_and_a_bodyless_one_with_neither) {
    redu_client *c = t_client(NULL);
    redu_sandbox *s = create_from(c, "ubuntu-node");
    redu_free(s);
    T_ASSERT(t_eval_bool("const p = fake.seen.find((r) => r.method === 'POST'); return p.headers['content-length'] === "
                         "String(p.raw.length) && p.headers['transfer-encoding'] === undefined"));
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    redu_free(l);
    T_ASSERT(t_eval_bool("const g = fake.seen.at(-1); return g.headers['content-length'] === undefined && "
                         "g.headers['content-type'] === undefined && g.headers['transfer-encoding'] === undefined"));
}

TEST(a_redirect_to_the_same_host_is_followed_one_to_another_host_is_not_so_the_key_never_goes_there) {
    redu_client *c = t_client(NULL);
    t_eval("fake.inject({ method: 'GET', path: /^\\/v1\\/sandboxes$/, respond: { status: 307, headers: { location: "
           "`${fake.url}/v1/sandboxes?after=redirect` } } })");
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    T_EQ_INT(l->count, 0);
    redu_free(l);
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.filter((r) => r.path === '/v1/sandboxes').map((r) => "
                         "r.query.get('after'))) === JSON.stringify([null, 'redirect'])"));
    /* another host: a server of its own, on localhost rather than the fake's 127.0.0.1 */
    long long port = t_eval_int(
        "const http = await import('node:http'); fake.otherSeen = []; "
        "fake.other = http.createServer((q, s) => { fake.otherSeen.push(q.headers); s.end('{}'); }); "
        "await new Promise((r) => fake.other.listen(0, '127.0.0.1', r)); return fake.other.address().port");
    t_eval("fake.inject({ method: 'GET', path: /^\\/v1\\/sandboxes$/, respond: { status: 302, headers: { location: "
           "'http://localhost:%lld/steal' } } })", port);
    redu_error *e = redu_sandboxes_list(c, &l);
    long long other_seen = t_eval_int("const n = fake.otherSeen.length; fake.other.closeAllConnections(); "
                                      "await new Promise((r) => fake.other.close(r)); return n");
    T_ASSERT(e != NULL);
    T_EQ_INT(e->status, 302);
    T_EQ_STR(e->code, "unexpected_answer");
    redu_free(e);
    T_EQ_INT(other_seen, 0);
}

/* test/keep-warm.test.ts keeps Node's own connection warm with a timer; the C client runs nothing between calls. What
 * applies is the connection it keeps: the client's calls share one, closed idle before the API's edge closes it. */
TEST(the_api_connection_is_kept_between_calls) {
    t_eval("fake.connections = 0; fake.server.on('connection', () => { fake.connections++; })");
    redu_client *c = t_client(NULL);
    redu_sandbox *s = create_from(c, "ubuntu-node");
    redu_sandbox *again;
    T_OK(redu_sandboxes_get(c, s->id, &again));
    redu_free(again);
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    redu_free(l);
    redu_exec_options o = {0};
    o.idempotency_key = "k-1";
    const char *argv[] = {"true"};
    redu_exec_input in = {0};
    in.argv = argv;
    in.argc = 1;
    redu_exec_result *r;
    T_OK(redu_sandboxes_exec(c, s->id, &in, &o, &r));
    redu_free(r);
    redu_free(s);
    T_EQ_INT(t_eval_int("return fake.connections"), 1);
}

/* JSON numbers have a decimal point whatever LC_NUMERIC the program set (here one with a decimal comma), both ways:
 * a create's max_spend as it is sent, and a command's duration_ms as it is read. */
TEST(numbers_keep_their_decimal_point_whatever_the_programs_locale) {
    redu_client *c = t_client(NULL);
    t_eval("fake.spendCaps = true");
    char *id = new_sandbox();
    if (!setlocale(LC_NUMERIC, "en_DK.utf8") && !setlocale(LC_NUMERIC, "de_DE.UTF-8")) {
        printf("# no locale with a decimal comma here: only the C locale is checked\n");
    }
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.max_spend = REDU_NUM(0.1);
    redu_sandbox *s = NULL;
    redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
    redu_exec_result *r = NULL;
    redu_exec_input ex = {0};
    ex.command = "x";
    redu_error *e2 = redu_sandboxes_exec(c, id, &ex, NULL, &r);
    setlocale(LC_NUMERIC, "C");
    if (e) redu_free(e2);
    T_OK(e);
    T_OK(e2);
    double max_spend = s->max_spend, duration = r->duration_ms;
    redu_free(s);
    redu_free(r);
    free(id);
    T_ASSERT(max_spend == 0.1);
    T_ASSERT(duration == 12.5);
    T_ASSERT(t_eval_bool("return fake.requestsTo('POST', /\\/v1\\/sandboxes$/).at(-1).body.max_spend === 0.1"));
}
