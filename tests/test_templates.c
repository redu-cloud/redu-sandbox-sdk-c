/* Templates built from container images against the fake redu API: build, list, read, cancel and delete. Each test is
 * named after the TypeScript test it ports. */
#include "t.h"

#define U "11111111-1111-4111-8111-111111111111"

static redu_template_build *build(redu_client *c, const char *name) {
    redu_template_build_input in = {0};
    in.name = name;
    in.image = "python:3.12";
    redu_template_build *b;
    T_OK(redu_sandboxes_build_template(c, &in, NULL, &b, NULL));
    return b;
}

/* fake.finishBuild(id, status): the template it made (malloc'd), or NULL. */
static char *finish(const char *build_id, const char *status) {
    const char *v = t_eval("return fake.finishBuild('%s', '%s').template_id", build_id, status);
    if (strcmp(v, "null") == 0) return NULL;
    return strndup(v + 1, strlen(v) - 2); /* a UUID's JSON text, unquoted */
}

/* The last path segment of the first request read at a path matching re. */
static char *first_read_id(const char *re) {
    return t_eval_str("return fake.requestsTo('GET', %s)[0].path.split('/').at(-1)", re);
}

TEST(build_template_201_queued_registry_auth_is_sent_once_and_never_answered_list_then_get_with_its_log) {
    redu_client *c = t_client(NULL);
    redu_registry_auth auth = {"acme", "tok-secret"};
    redu_template_build_input in = {0};
    in.name = "my-py";
    in.image = "ghcr.io/acme/app:1.0";
    in.memory_mb = REDU_INT(2048);
    in.registry_auth = &auth;
    redu_template_build *b;
    T_OK(redu_sandboxes_build_template(c, &in, NULL, &b, NULL));
    char *path = t_eval_str("return fake.seen.at(-1).path");
    T_EQ_STR(path, "/v1/sandboxes/templates/builds");
    free(path);
    T_ASSERT(t_eval_bool("return process.getBuiltinModule('node:util').isDeepStrictEqual(fake.seen.at(-1).body, { name: "
                         "'my-py', image: 'ghcr.io/acme/app:1.0', memory_mb: 2048, registry_auth: { username: 'acme', "
                         "password: 'tok-secret' } })"));
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).headers['idempotency-key'] === undefined"));
    T_EQ_STR(b->name, "my-py");
    T_EQ_STR(b->status, REDU_TEMPLATE_BUILD_QUEUED);
    T_NULL(b->template_id);
    T_ASSERT(b->has_memory_mb && b->memory_mb == 2048);
    char *text = redu_json_text(b->json);
    T_ASSERT(!strstr(text, "tok-secret"));
    redu_free(text);
    T_ASSERT(b->price);
    T_EQ_STR(b->price->currency, "GBP");

    redu_template_build_list *l;
    T_OK(redu_sandboxes_list_template_builds(c, &l));
    T_EQ_INT(l->count, 1);
    T_EQ_STR(l->items[0].id, b->id);
    redu_free(l);

    char *template_id = finish(b->id, "done");
    T_ASSERT(template_id);
    redu_template_build *done;
    T_OK(redu_sandboxes_get_template_build(c, b->id, &done));
    T_EQ_STR(done->status, REDU_TEMPLATE_BUILD_DONE);
    T_CONTAINS(done->log, "registering");
    T_EQ_STR(done->template_id, template_id);

    /* create from one's own template, by its id */
    redu_create_sandbox_input ci = {0};
    ci.template_name = done->template_id;
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &ci, NULL, &s, NULL));
    T_EQ_STR(s->template_name, "my-py");
    redu_free(s);
    redu_free(done);
    redu_free(b);
    free(template_id);
}

TEST(build_template_a_202_is_waited_on_through_sandbox_template_build_uuid_until_its_201) {
    redu_client *c = t_client(NULL);
    t_eval("fake.pendingChange.build = 2");
    redu_template_build *b = build(c, "slow");
    T_EQ_STR(b->status, REDU_TEMPLATE_BUILD_QUEUED);
    redu_free(b);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\/sandbox-template-build-/).length"), 3);
    char *wf = first_read_id("/\\/requests\\/sandbox-template-build-/");
    T_EQ_INT(redu_request_kind_of(wf), REDU_REQUEST_TEMPLATE_BUILD);
    T_EQ_STR(redu_request_kind_name(redu_request_kind_of(wf)), "template_build");
    free(wf);
    T_EQ_INT(redu_request_limit_ms(REDU_REQUEST_TEMPLATE_BUILD), 12 * 60000);
    T_EQ_INT(redu_request_kind_of("sandbox-template-build-get-" U "-" U), REDU_REQUEST_UNKNOWN);
}

TEST(build_template_one_at_a_time_409_template_build_in_progress_a_name_once_and_its_own_checks) {
    redu_client *c = t_client(NULL);
    redu_free(build(c, "one"));
    redu_template_build *b;
    redu_template_build_input two = {0};
    two.name = "two";
    two.image = "python:3.12";
    T_ERR(redu_sandboxes_build_template(c, &two, NULL, &b, NULL), 409, "template_build_in_progress");
    long long n = t_eval_int("return fake.seen.length");
    redu_template_build_input no_image = {0};
    no_image.name = "x";
    T_ERR(redu_sandboxes_build_template(c, &no_image, NULL, &b, NULL), 0, "invalid_argument");
    /* a refusal of registry_auth never shows the password */
    redu_registry_auth half = {NULL, "tok-secret-5"};
    redu_template_build_input leaked = {0};
    leaked.name = "x";
    leaked.image = "y";
    leaked.registry_auth = &half;
    redu_error *e = redu_sandboxes_build_template(c, &leaked, NULL, &b, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "invalid_argument");
    T_ASSERT(!strstr(e->message, "tok-secret-5"));
    redu_free(e);
    T_EQ_INT(t_eval_int("return fake.seen.length"), n);
    redu_template_build_input small = {0};
    small.name = "x";
    small.image = "python:3.12";
    small.memory_mb = REDU_INT(512);
    e = redu_sandboxes_build_template(c, &small, NULL, &b, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "validation_error");
    redu_free(e);
}

TEST(cancel_template_build_cancelling_while_it_runs_finishing_while_it_registers_forgotten_once_it_ended) {
    redu_client *c = t_client(NULL);
    redu_template_build *b = build(c, "c1");
    redu_template_build_cancel *x;
    T_OK(redu_sandboxes_cancel_template_build(c, b->id, &x));
    char *method = t_eval_str("return fake.seen.at(-1).method");
    T_EQ_STR(method, "DELETE");
    free(method);
    T_EQ_STR(x->id, b->id);
    T_EQ_STR(x->status, REDU_TEMPLATE_CANCEL_CANCELLING);
    T_ASSERT(x->message && *x->message);
    redu_free(x);

    t_eval("fake.finishBuild('%s', 'registering')", b->id);
    T_OK(redu_sandboxes_cancel_template_build(c, b->id, &x));
    T_EQ_STR(x->status, REDU_TEMPLATE_CANCEL_FINISHING);
    T_ASSERT(x->hint && *x->hint);
    redu_free(x);

    t_eval("fake.finishBuild('%s', 'failed')", b->id);
    T_OK(redu_sandboxes_cancel_template_build(c, b->id, &x));
    T_EQ_STR(x->id, b->id);
    T_EQ_STR(x->status, REDU_TEMPLATE_CANCEL_FORGOTTEN);
    T_NULL(x->message);
    T_NULL(x->hint);
    T_NULL(x->workflow_id);
    T_NULL(x->json);
    redu_free(x);

    redu_error *e = redu_sandboxes_cancel_template_build(c, b->id, &x);
    T_ASSERT(e);
    T_EQ_INT(e->status, 404);
    T_EQ_STR(e->code, "template_build_not_found");
    redu_free(e);
    redu_free(b);
}

TEST(delete_template_204_409_template_in_use_names_the_snapshots_a_202_is_waited_on_404_template_not_found) {
    redu_client *c = t_client(NULL);
    redu_template_build *b = build(c, "d1");
    char *tid = finish(b->id, "done");
    T_ASSERT(tid);
    t_eval("fake.privateTemplates.get('%s').snapshots.push({ id: '" U "', name: 'before-upgrade' })", tid);
    redu_error *e = redu_sandboxes_delete_template(c, tid, NULL, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 409);
    T_EQ_STR(e->code, "template_in_use");
    char *snaps = redu_json_text(redu_json_get(e->details, "snapshots"));
    T_EQ_STR(snaps, "[{\"id\":\"" U "\",\"name\":\"before-upgrade\"}]");
    redu_free(snaps);
    redu_free(e);

    t_eval("fake.privateTemplates.get('%s').snapshots.length = 0; fake.pendingChange.templateDelete = 1", tid);
    T_OK(redu_sandboxes_delete_template(c, tid, NULL, NULL));
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\/sandbox-template-delete-/).length"), 2);
    char *wf = first_read_id("/\\/requests\\/sandbox-template-delete-/");
    T_EQ_INT(redu_request_kind_of(wf), REDU_REQUEST_DELETE_TEMPLATE);
    T_EQ_STR(redu_request_kind_name(redu_request_kind_of(wf)), "delete_template");
    free(wf);
    T_EQ_INT(t_eval_int("return fake.privateTemplates.size"), 0);
    T_ERR(redu_sandboxes_delete_template(c, tid, NULL, NULL), 404, "template_not_found");
    free(tid);
    redu_free(b);
}

TEST(delete_template_with_wait_false_hands_back_the_202_a_failure_at_its_end_is_thrown_with_its_snapshots) {
    redu_client *c = t_client(NULL);
    redu_template_build *b = build(c, "d2");
    char *tid = finish(b->id, "done");
    T_ASSERT(tid);
    t_eval("fake.privateTemplates.get('%s').snapshots.push({ id: '" U "', name: null }); "
           "fake.pendingChange.templateDelete = 1", tid);
    redu_wait_options o = {0};
    o.no_wait = 1;
    redu_pending *p;
    T_OK(redu_sandboxes_delete_template(c, tid, &o, &p));
    T_ASSERT(p && p->workflow_id && strncmp(p->workflow_id, "sandbox-template-delete-", 24) == 0);
    redu_request_state *st;
    redu_error *e = redu_wait_for_request(c, p->workflow_id, 0, &st);
    T_ASSERT(e);
    T_EQ_STR(e->code, "template_in_use");
    T_EQ_STR(e->workflow_id, p->workflow_id);
    char *snaps = redu_json_text(redu_json_get(e->details, "snapshots"));
    T_EQ_STR(snaps, "[{\"id\":\"" U "\",\"name\":null}]");
    redu_free(snaps);
    redu_free(e);
    redu_free(p);
    free(tid);
    redu_free(b);
}

TEST(a_builds_refusal_by_code_429_template_build_rate_limited) {
    redu_client *c = t_client(NULL);
    t_eval("fake.nextChangeFailure.build = ANSWERS.TEMPLATE_BUILD_RATE_LIMITED");
    redu_template_build_input in = {0};
    in.name = "r";
    in.image = "python:3.12";
    redu_template_build *b;
    T_ERR(redu_sandboxes_build_template(c, &in, NULL, &b, NULL), 429, "template_build_rate_limited");
    redu_template_build_list *l;
    T_OK(redu_sandboxes_list_template_builds(c, &l));
    T_EQ_INT(l->count, 0);
    redu_free(l);
}

/* This client's own rule, beyond the TypeScript tests: an answer that repeats the registry password never brings it
 * into an error. */
TEST(a_registry_password_an_answer_repeats_is_never_copied_into_an_error) {
    redu_client *c = t_client(NULL);
    t_eval("fake.inject({ method: 'POST', path: /\\/templates\\/builds$/, respond: { status: 400, json: { error: { "
           "code: 'validation_error', message: 'registry_auth.password tok-secret is wrong', hint: 'not tok-secret' } "
           "} } }); fake.inject({ method: 'POST', path: /\\/templates\\/builds$/, respond: { status: 200, json: { "
           "echo: 'tok-secret' } } })");
    redu_registry_auth auth = {"acme", "tok-secret"};
    redu_template_build_input in = {0};
    in.name = "p";
    in.image = "python:3.12";
    in.registry_auth = &auth;
    redu_template_build *b;
    for (int i = 0; i < 2; i++) {
        redu_error *e = redu_sandboxes_build_template(c, &in, NULL, &b, NULL);
        T_ASSERT(e);
        T_EQ_STR(e->code, i == 0 ? "validation_error" : "unexpected_answer");
        T_ASSERT(!strstr(e->message, "tok-secret"));
        T_ASSERT(!e->hint || !strstr(e->hint, "tok-secret"));
        char *d = redu_json_text(e->details);
        T_ASSERT(!d || !strstr(d, "tok-secret"));
        redu_free(d);
        redu_free(e);
    }
}
