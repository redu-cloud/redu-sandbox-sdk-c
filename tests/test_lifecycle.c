/* A sandbox's life against the fake redu API: extend, pause, suspend and resume, its lifecycle, the account's limits,
 * ended sandboxes, sandboxes with no end and the free sandbox's own rules, and what the docs say a pause costs. Each
 * test is named after the TypeScript client's test it ports. */
#include "t.h"

#include <dirent.h>
#include <regex.h>

/* Deep equality in the fake's process, key order aside. */
#define DEQ "const deq = (a, b) => process.getBuiltinModule('node:util').isDeepStrictEqual(a, b); "

static char *new_sandbox(void) { return t_eval_str("return fake.addSandbox('proj-a').id"); }
/* A sandbox made a second ago: an extend's ask (from now) past its longest life (from its create) is then capped even
 * when this client's extend reaches the fake within the millisecond of the create. */
static char *new_sandbox_made_a_second_ago(void) {
    return t_eval_str("return fake.addSandbox('proj-a', { created_at: new Date(Date.now() - 1000).toISOString() }).id");
}
/* The fake's live expires_at of a sandbox (NULL: no end). */
static char *expires_of(const char *id) { return t_eval_str("return fake.rows.get('%s').sandbox.expires_at", id); }
static void no_end_offered(void) { t_eval("fake.platformMaxLifetimeS = null; fake.card = true"); }
static long long creates(void) { return t_eval_int("return fake.requestsTo('POST', /^\\/v1\\/sandboxes$/).length"); }
static long long extends_sent(void) { return t_eval_int("return fake.requestsTo('POST', /\\/extend$/).length"); }

/* An error with this code, whatever its status (the error is freed). */
#define T_CODE(expr, cd)                                                               \
    do {                                                                               \
        redu_error *t_e_ = (expr);                                                     \
        if (!t_e_) T_FAIL("%s succeeded, expected %s", #expr, (cd));                   \
        if (strcmp(t_e_->code, (cd)) != 0) T_FAIL("%s: got %s (%s), expected %s", #expr, t_e_->code, t_e_->message, (cd)); \
        redu_free(t_e_);                                                               \
    } while (0)

/* A validation error's first issue is on this field. */
static int first_issue_on(const redu_error *e, const char *field) {
    const redu_json *path = redu_json_get(redu_json_at(e->details, 0), "path");
    const char *p = redu_json_string(redu_json_at(path, 0), NULL);
    return redu_json_size(path) == 1 && p && strcmp(p, field) == 0;
}

/* ---- extend (features.test.ts) ----------------------------------------------------------------------------------- */

TEST(extend_200_the_sandbox_with_its_new_end_previous_expires_at_extended_and_max_expires_at_no_key_sent) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    char *before = expires_of(id);
    redu_sandbox *x;
    T_OK(redu_sandboxes_extend(c, id, 7200, NULL, &x, NULL));
    T_EQ_STR(x->id, id);
    T_ASSERT(x->has_extend);
    T_EQ_STR(x->previous_expires_at, before);
    T_EQ_INT(x->extended, 1);
    T_EQ_INT(x->capped, 0);
    T_ASSERT(x->expires_at && strcmp(x->expires_at, before) > 0);
    T_ASSERT(x->max_expires_at != NULL);
    T_ASSERT(t_eval_bool(DEQ "const r = fake.requestsTo('POST', /\\/extend$/)[0]; "
                             "return deq(r.body, { timeout_s: 7200 }) && r.headers['idempotency-key'] === undefined"));
    redu_free(x);
    free(before);
    free(id);
}

TEST(extend_a_shorter_ask_keeps_the_later_end_extended_false_past_30_days_it_is_capped) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox_made_a_second_ago();
    redu_sandbox *x;
    T_OK(redu_sandboxes_extend(c, id, 60, NULL, &x, NULL));
    T_EQ_INT(x->extended, 0);
    char *now = expires_of(id);
    T_EQ_STR(x->expires_at, now);
    free(now);
    redu_free(x);
    T_OK(redu_sandboxes_extend(c, id, 2592000, NULL, &x, NULL));
    T_EQ_INT(x->capped, 1);
    T_EQ_STR(x->expires_at, x->max_expires_at);
    redu_free(x);
    free(id);
}

TEST(extend_an_idempotency_key_is_sent_when_given) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_extend_options o = {0};
    o.idempotency_key = "keep-1";
    redu_sandbox *x;
    T_OK(redu_sandboxes_extend(c, id, 600, &o, &x, NULL));
    char *k = t_eval_str("return fake.requestsTo('POST', /\\/extend$/)[0].headers['idempotency-key']");
    T_EQ_STR(k, "keep-1");
    free(k);
    redu_free(x);
    free(id);
}

TEST(extend_202_is_waited_on_through_the_request_until_its_200_wait_false_hands_it_back) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.pendingState.extend = 2");
    redu_sandbox *x;
    T_OK(redu_sandboxes_extend(c, id, 3600, NULL, &x, NULL));
    T_EQ_STR(x->id, id);
    T_ASSERT(x->has_extend);
    T_ASSERT(redu_json_get(x->json, "previous_expires_at") != NULL);
    redu_free(x);
    t_eval("fake.pendingState.extend = 1");
    redu_extend_options o = {0};
    o.no_wait = 1;
    redu_pending *p;
    T_OK(redu_sandboxes_extend(c, id, 3600, &o, &x, &p));
    T_NULL(x);
    T_ASSERT(p && p->workflow_id && strncmp(p->workflow_id, "sandbox-extend-", 15) == 0);
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, p->workflow_id, 0, &st));
    T_ASSERT(st->done && st->kind == REDU_REQUEST_EXTEND);
    T_EQ_STR(st->sandbox->id, id);
    redu_free(st);
    redu_free(p);
    free(id);
}

TEST(extend_400_validation_error_past_30_days_404_for_another_accounts_sandbox_409_sandbox_deleting) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_sandbox *x;
    T_CODE(redu_sandboxes_extend(c, id, 2592001, NULL, &x, NULL), "validation_error");
    char *theirs = t_eval_str("return fake.addSandbox('proj-b').id");
    T_CODE(redu_sandboxes_extend(c, theirs, 600, NULL, &x, NULL), "sandbox_not_found");
    t_eval("fake.pendingReads.delete = 5");
    redu_wait_options wo = {0};
    wo.no_wait = 1;
    redu_pending *p;
    T_OK(redu_sandboxes_delete(c, id, &wo, &p));
    redu_free(p);
    T_ERR(redu_sandboxes_extend(c, id, 600, NULL, &x, NULL), 409, "sandbox_deleting");
    free(theirs);
    free(id);
}

TEST(extend_a_lost_answer_is_thrown_never_sent_again_by_the_client) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.inject({ method: 'POST', path: /\\/extend$/, dropAfter: true })");
    redu_sandbox *x;
    T_CODE(redu_sandboxes_extend(c, id, 600, NULL, &x, NULL), "network_error");
    T_EQ_INT(extends_sent(), 1);
    free(id);
}

/* ---- pause, suspend, resume (features.test.ts) ------------------------------------------------------------------- */

TEST(pause_200_paused_with_no_body_and_no_idempotency_key_again_already) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    char *exp = expires_of(id);
    redu_state_result *r;
    T_OK(redu_sandboxes_pause(c, id, NULL, &r, NULL));
    T_EQ_STR(r->id, id);
    T_EQ_STR(r->action, "pause");
    T_EQ_STR(r->status, "paused");
    T_EQ_INT(r->already, 0);
    T_ASSERT(redu_json_get(r->json, "already") == NULL);
    T_EQ_STR(r->expires_at, exp);
    T_NULL(r->via);
    T_ASSERT(t_eval_bool("const q = fake.requestsTo('POST', /\\/pause$/)[0]; "
                         "return q.body === undefined && q.headers['idempotency-key'] === undefined"));
    redu_free(r);
    T_OK(redu_sandboxes_pause(c, id, NULL, &r, NULL));
    T_EQ_INT(r->already, 1);
    redu_free(r);
    free(exp);
    free(id);
}

TEST(a_paused_sandbox_refuses_a_command_409_sandbox_not_running_ran_no) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_state_result *r;
    T_OK(redu_sandboxes_pause(c, id, NULL, &r, NULL));
    redu_free(r);
    redu_exec_input in = {0};
    in.command = "true";
    redu_exec_result *x;
    redu_error *e = redu_sandboxes_exec(c, id, &in, NULL, &x);
    T_ASSERT(e);
    T_EQ_STR(e->code, "sandbox_not_running");
    T_EQ_INT(e->ran, REDU_RAN_NO);
    redu_free(e);
    free(id);
}

TEST(suspend_then_resume_from_disk_a_suspended_sandbox_cannot_be_paused_409_sandbox_suspended) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_state_result *r;
    T_OK(redu_sandboxes_suspend(c, id, NULL, &r, NULL));
    T_EQ_STR(r->status, "suspended");
    redu_free(r);
    T_CODE(redu_sandboxes_pause(c, id, NULL, &r, NULL), "sandbox_suspended");
    T_OK(redu_sandboxes_resume(c, id, NULL, &r, NULL));
    T_EQ_STR(r->status, "running");
    T_EQ_STR(r->from, "disk");
    redu_free(r);
    T_OK(redu_sandboxes_resume(c, id, NULL, &r, NULL));
    T_EQ_INT(r->already, 1);
    redu_free(r);
    free(id);
}

TEST(a_command_resumes_a_suspended_sandbox_and_says_so_resumed_true) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_state_result *r;
    T_OK(redu_sandboxes_suspend(c, id, NULL, &r, NULL));
    redu_free(r);
    redu_exec_input in = {0};
    in.command = "true";
    redu_exec_result *x;
    T_OK(redu_sandboxes_exec(c, id, &in, NULL, &x));
    T_EQ_INT(x->resumed, 1);
    T_ASSERT(x->has_duration_ms && x->duration_ms == 12.5);
    redu_free(x);
    free(id);
}

TEST(state_409_sandbox_cannot_suspend_and_409_sandbox_resume_unavailable_are_thrown_with_their_hints) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.cannotSuspend = true");
    redu_state_result *r;
    redu_error *e1 = redu_sandboxes_suspend(c, id, NULL, &r, NULL);
    T_ASSERT(e1);
    T_EQ_STR(e1->code, "sandbox_cannot_suspend");
    T_ASSERT(e1->hint && *e1->hint);
    redu_free(e1);
    T_OK(redu_sandboxes_suspend(c, id, NULL, &r, NULL));
    redu_free(r);
    t_eval("fake.resumeUnavailable = true");
    T_CODE(redu_sandboxes_resume(c, id, NULL, &r, NULL), "sandbox_resume_unavailable");
    free(id);
}

TEST(state_202_is_waited_on_through_sandbox_state_id_until_its_200_another_change_meanwhile_is_409_sandbox_state_busy) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.pendingState.state = 3");
    redu_wait_options o = {0};
    o.no_wait = 1;
    redu_state_result *r;
    redu_pending *p;
    T_OK(redu_sandboxes_suspend(c, id, &o, &r, &p));
    T_NULL(r);
    T_ASSERT(p && p->workflow_id);
    char want[128];
    snprintf(want, sizeof want, "sandbox-state-%s", id);
    T_EQ_STR(p->workflow_id, want);
    T_CODE(redu_sandboxes_resume(c, id, NULL, &r, NULL), "sandbox_state_busy");
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, p->workflow_id, 0, &st));
    T_ASSERT(st->done && st->kind == REDU_REQUEST_STATE);
    T_ASSERT(st->state != NULL);
    T_EQ_STR(st->state->status, "suspended");
    redu_free(st);
    t_eval("fake.pendingState.state = 1");
    T_OK(redu_sandboxes_resume(c, id, NULL, &r, NULL));
    T_EQ_STR(r->from, "disk");
    redu_free(r);
    redu_free(p);
    free(id);
}

TEST(a_state_change_that_ends_in_a_failure_is_thrown_as_that_failure) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_state_result *r;
    T_OK(redu_sandboxes_suspend(c, id, NULL, &r, NULL));
    redu_free(r);
    t_eval("fake.pendingState.state = 1");
    redu_error *e = redu_sandboxes_pause(c, id, NULL, &r, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "sandbox_suspended");
    char want[128];
    snprintf(want, sizeof want, "sandbox-state-%s", id);
    T_EQ_STR(e->workflow_id, want);
    redu_free(e);
    free(id);
}

TEST(a_sandbox_that_is_not_the_callers_404_sandbox_not_found) {
    redu_client *c = t_client(NULL);
    char *theirs = t_eval_str("return fake.addSandbox('proj-b').id");
    redu_state_result *r;
    T_CODE(redu_sandboxes_resume(c, theirs, NULL, &r, NULL), "sandbox_not_found");
    free(theirs);
}

TEST(a_file_call_on_a_paused_sandbox_409_sandbox_not_running) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_state_result *r;
    T_OK(redu_sandboxes_pause(c, id, NULL, &r, NULL));
    redu_free(r);
    redu_written_file *w;
    T_CODE(redu_sandboxes_write_file(c, id, "/a", "x", 1, NULL, &w), "sandbox_not_running");
    free(id);
}

TEST(commands_503_exec_not_started_under_the_callers_key_thrown_ran_no_409_sandbox_not_running_on_a_paused_sandbox) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.startPlans.push([{ answer: ANSWERS.SANDBOX_EXEC_NOT_STARTED }])");
    redu_command_input in = {0};
    in.command = "true";
    redu_exec_options o = {0};
    o.idempotency_key = "mine-1";
    redu_command *cmd;
    redu_error *e = redu_sandboxes_start_command(c, id, &in, &o, &cmd);
    T_ASSERT(e);
    T_EQ_STR(e->code, "exec_not_started");
    T_EQ_INT(e->ran, REDU_RAN_NO);
    T_EQ_STR(e->idempotency_key, "mine-1");
    redu_free(e);
    redu_state_result *r;
    T_OK(redu_sandboxes_pause(c, id, NULL, &r, NULL));
    redu_free(r);
    T_CODE(redu_sandboxes_start_command(c, id, &in, NULL, &cmd), "sandbox_not_running");
    free(id);
}

/* ---- a sandbox with volumes (egress-volumes-prices.test.ts) ------------------------------------------------------ */

/* The snapshot's and the fork's parts of this test belong to those calls' own module; its suspend and pause are here. */
TEST(a_sandbox_with_volumes_its_snapshot_fork_and_suspend_are_409_sandbox_has_volumes_a_pause_is_fine) {
    redu_client *c = t_client(NULL);
    char *vol = t_eval_str("return fake.addVolume('proj-a').id");
    redu_volume_input v = {0};
    v.id = vol;
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.volumes = &v;
    in.volumes_count = 1;
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    redu_state_result *r;
    redu_error *e = redu_sandboxes_suspend(c, s->id, NULL, &r, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 409);
    T_EQ_STR(e->code, "sandbox_has_volumes");
    char *hint = t_eval_str("return ANSWERS.SANDBOX_HAS_VOLUMES.hint");
    T_EQ_STR(e->hint, hint);
    free(hint);
    redu_free(e);
    T_OK(redu_sandboxes_pause(c, s->id, NULL, &r, NULL));
    T_EQ_STR(r->status, "paused");
    redu_free(r);
    redu_free(s);
    free(vol);
}

/* ---- lifecycle (lifecycle-templates-secrets-ssh.test.ts) --------------------------------------------------------- */

TEST(get_lifecycle_the_idle_pause_the_end_and_the_spend_in_one_view) {
    redu_client *c = t_client(NULL);
    char *id = t_eval_str("return fake.addSandbox('proj-a', { idle_pause_s: 300, spend: 0.2, max_spend: 1 }).id");
    char *exp = expires_of(id);
    redu_lifecycle *l;
    T_OK(redu_sandboxes_get_lifecycle(c, id, &l));
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).path === '/v1/sandboxes/%s/lifecycle'", id));
    T_EQ_STR(l->id, id);
    T_ASSERT(l->has_idle_pause_s);
    T_EQ_INT(l->idle_pause_s, 300);
    T_EQ_INT(l->idle_pause_changeable, 1);
    T_ASSERT(l->spend == 0.2);
    T_ASSERT(l->has_max_spend && l->max_spend == 1);
    T_NULL(l->key_spend_cap);
    T_NULL(l->changed);
    T_EQ_STR(l->expires_at, exp);
    T_ASSERT(l->max_expires_at != NULL);
    redu_free(l);
    free(exp);
    free(id);
}

TEST(get_lifecycle_a_202_is_read_again_404_sandbox_not_found_for_another_accounts) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.pendingChange.lifecycleRead = 1");
    redu_lifecycle *l;
    T_OK(redu_sandboxes_get_lifecycle(c, id, &l));
    T_EQ_STR(l->id, id);
    redu_free(l);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/lifecycle$/).length"), 2);
    char *other = t_eval_str("return fake.addSandbox('proj-b').id");
    T_CODE(redu_sandboxes_get_lifecycle(c, other, &l), "sandbox_not_found");
    free(other);
    free(id);
}

TEST(set_lifecycle_only_the_fields_given_are_sent_null_removes_the_cap_with_no_idempotency_key_changed_says_what_it_did) {
    redu_client *c = t_client(NULL);
    char *id = t_eval_str("return fake.addSandbox('proj-a', { max_spend: 2, spend: 0.1 }).id");
    redu_lifecycle_input in = {0};
    in.idle_pause_s = REDU_INT(600);
    redu_lifecycle *a;
    T_OK(redu_sandboxes_set_lifecycle(c, id, &in, NULL, &a, NULL));
    T_ASSERT(t_eval_bool(DEQ "const q = fake.seen.at(-1); return deq(q.body, { idle_pause_s: 600 }) && "
                             "q.method === 'PUT' && q.headers['idempotency-key'] === undefined"));
    T_ASSERT(a->changed && a->changed->idle_pause_s);
    T_EQ_INT(a->changed->idle_pause_s->has_from, 0);
    T_EQ_INT(a->changed->idle_pause_s->to, 600);
    T_NULL(a->changed->max_spend);
    T_NULL(a->changed->expires_at);
    T_EQ_INT(redu_json_size(a->changed->json), 1);
    T_ASSERT(a->has_idle_pause_s);
    T_EQ_INT(a->idle_pause_s, 600);
    redu_free(a);
    redu_lifecycle_input in2 = {0};
    in2.remove_max_spend = 1;
    in2.timeout_s = REDU_INT(7200);
    redu_lifecycle *b;
    T_OK(redu_sandboxes_set_lifecycle(c, id, &in2, NULL, &b, NULL));
    T_ASSERT(t_eval_bool(DEQ "return deq(fake.seen.at(-1).body, { max_spend: null, timeout_s: 7200 })"));
    T_ASSERT(b->changed && b->changed->max_spend);
    T_ASSERT(b->changed->max_spend->has_from && b->changed->max_spend->from == 2);
    T_EQ_INT(b->changed->max_spend->has_to, 0);
    T_ASSERT(b->changed->expires_at && b->changed->expires_at->extended);
    T_EQ_INT(b->has_max_spend, 0);
    redu_free(b);
    free(id);
}

TEST(set_lifecycle_a_202_is_waited_on_through_sandbox_lifecycle_id_wait_false_hands_it_back) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.pendingChange.lifecycle = 2");
    redu_lifecycle_input in = {0};
    in.idle_pause_s = REDU_INT(0);
    redu_lifecycle *a;
    T_OK(redu_sandboxes_set_lifecycle(c, id, &in, NULL, &a, NULL));
    T_ASSERT(a->changed && a->changed->idle_pause_s);
    T_EQ_INT(a->changed->idle_pause_s->has_from, 0);
    T_EQ_INT(a->changed->idle_pause_s->to, 0);
    redu_free(a);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', new RegExp('/requests/sandbox-lifecycle-%s$')).length", id), 3);
    t_eval("fake.pendingChange.lifecycle = 1");
    redu_lifecycle_input in2 = {0};
    in2.timeout_s = REDU_INT(600);
    redu_wait_options o = {0};
    o.no_wait = 1;
    redu_pending *p;
    T_OK(redu_sandboxes_set_lifecycle(c, id, &in2, &o, &a, &p));
    T_NULL(a);
    char want[128];
    snprintf(want, sizeof want, "sandbox-lifecycle-%s", id);
    T_EQ_STR(p->workflow_id, want);
    T_EQ_INT(redu_request_kind_of(p->workflow_id), REDU_REQUEST_LIFECYCLE);
    T_EQ_INT(redu_request_limit_ms(REDU_REQUEST_LIFECYCLE), 25 * 60000);
    redu_error *e = redu_sandboxes_set_lifecycle(c, id, &in2, NULL, &a, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 409);
    T_EQ_STR(e->code, "lifecycle_busy");
    redu_free(e);
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, p->workflow_id, 0, &st));
    T_ASSERT(st->done && st->kind == REDU_REQUEST_LIFECYCLE);
    T_ASSERT(st->lifecycle && st->lifecycle->changed && st->lifecycle->changed->expires_at);
    redu_free(st);
    redu_free(p);
    free(id);
}

TEST(set_lifecycle_its_refusals_and_a_failure_that_says_what_it_applied_first) {
    redu_client *c = t_client(NULL);
    char *id = t_eval_str("return fake.addSandbox('proj-a', { spend: 0.5 }).id");
    redu_lifecycle *l;
    redu_lifecycle_input empty = {0};
    T_ERR(redu_sandboxes_set_lifecycle(c, id, &empty, NULL, &l, NULL), 0, "invalid_argument");
    T_ERR(redu_sandboxes_set_lifecycle(c, id, NULL, NULL, &l, NULL), 0, "invalid_argument");
    /* a cap and its removal at once cannot be one body */
    redu_lifecycle_input both = {0};
    both.max_spend = REDU_NUM(5);
    both.remove_max_spend = 1;
    T_ERR(redu_sandboxes_set_lifecycle(c, id, &both, NULL, &l, NULL), 0, "invalid_argument");
    T_EQ_INT(t_eval_int("return fake.requestsTo('PUT', /\\/lifecycle$/).length"), 0);
    redu_lifecycle_input below = {0};
    below.max_spend = REDU_NUM(0.4);
    T_ERR(redu_sandboxes_set_lifecycle(c, id, &below, NULL, &l, NULL), 409, "max_spend_below_spend");
    t_eval("fake.idlePauseChangeable = false");
    redu_lifecycle_input idle = {0};
    idle.idle_pause_s = REDU_INT(60);
    T_CODE(redu_sandboxes_set_lifecycle(c, id, &idle, NULL, &l, NULL), "idle_pause_not_changeable");
    t_eval("fake.idlePauseChangeable = true; fake.nextChangeFailure.lifecycle = { ...ANSWERS.IDLE_PAUSE_OUTCOME_UNKNOWN, "
           "extra: { applied: { max_spend: { from: null, to: 5 } } } }");
    redu_lifecycle_input two = {0};
    two.max_spend = REDU_NUM(5);
    two.idle_pause_s = REDU_INT(60);
    redu_error *e = redu_sandboxes_set_lifecycle(c, id, &two, NULL, &l, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 502);
    T_EQ_STR(e->code, "idle_pause_outcome_unknown");
    char *applied = redu_json_text(redu_json_get(e->details, "applied"));
    T_EQ_STR(applied, "{\"max_spend\":{\"from\":null,\"to\":5}}");
    redu_free(applied);
    redu_free(e);
    /* a 502 of redu's own is its answer, never read again as a lost one */
    T_ASSERT(redu_is_sandbox_answer_code("idle_pause_outcome_unknown"));
    T_EQ_INT(t_eval_int("return fake.requestsTo('PUT', /\\/lifecycle$/).length"), 3);
    free(id);
}

/* ---- limits and ended sandboxes (lifecycle-templates-secrets-ssh.test.ts) ---------------------------------------- */

TEST(limits_the_limits_what_counts_against_them_and_what_is_left) {
    redu_client *c = t_client(NULL);
    t_eval("fake.addSandbox('proj-a', { vcpus: 2, memory_mb: 2048, disk_gb: 4 }); "
           "fake.addSandbox('proj-a', { vcpus: 1, memory_mb: 1024, disk_gb: 4, status: 'paused' }); "
           "fake.addSandbox('proj-b', { vcpus: 4 }); fake.pendingChange.limits = 1");
    redu_sandbox_limits *l;
    T_OK(redu_sandboxes_limits(c, &l));
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/v1\\/sandboxes\\/limits$/).length"), 2);
    T_EQ_INT(l->used.sandboxes, 2);
    T_EQ_INT(l->used.vcpus, 3);
    T_EQ_INT(l->used.memory_mb, 3072);
    T_EQ_INT(l->used.disk_gb, 8);
    T_EQ_INT(l->available.sandboxes, 8);
    T_EQ_INT(l->available.vcpus, 13);
    T_EQ_INT(l->available.memory_mb, 29696);
    T_EQ_INT(l->available.disk_gb, 92);
    T_EQ_INT(l->by_status.starting, 0);
    T_EQ_INT(l->by_status.running, 1);
    T_EQ_INT(l->by_status.paused, 1);
    T_EQ_INT(l->by_status.suspended, 0);
    T_EQ_INT(l->snapshots.limit, 10);
    T_EQ_INT(l->snapshots.used, 0);
    T_CONTAINS(l->raise, "support@redu.cloud");
    redu_free(l);
}

TEST(list_ended_pages_with_limit_and_cursor_newest_end_first_get_ended_reads_one) {
    redu_client *c = t_client(NULL);
    char *old = t_eval_str("return fake.addEnded('proj-a', { end_reason: 'expired' }, 3 * 3600000).id");
    char *mid = t_eval_str("return fake.addEnded('proj-a', { end_reason: 'max_spend', spend: 1, max_spend: 1 }, "
                           "2 * 3600000).id");
    char *recent = t_eval_str("return fake.addEnded('proj-a', {}, 3600000).id");
    t_eval("fake.addEnded('proj-b')");
    redu_ended_list_options o = {0};
    o.limit = REDU_INT(2);
    redu_ended_sandbox_page *p1;
    T_OK(redu_sandboxes_list_ended(c, &o, &p1));
    T_ASSERT(t_eval_bool("const q = fake.seen.at(-1).query; return q.get('state') === 'ended' && q.get('limit') === '2'"));
    T_EQ_INT(p1->count, 2);
    T_EQ_STR(p1->sandboxes[0].id, recent);
    T_EQ_STR(p1->sandboxes[1].id, mid);
    T_ASSERT(p1->next_cursor != NULL);
    redu_ended_list_options o2 = {0};
    o2.limit = REDU_INT(2);
    o2.cursor = p1->next_cursor;
    redu_ended_sandbox_page *p2;
    T_OK(redu_sandboxes_list_ended(c, &o2, &p2));
    char *cursor = t_js_str(p1->next_cursor);
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).query.get('cursor') === %s", cursor));
    free(cursor);
    T_EQ_INT(p2->count, 1);
    T_EQ_STR(p2->sandboxes[0].id, old);
    T_NULL(p2->next_cursor);
    redu_ended_sandbox_page *all;
    T_OK(redu_sandboxes_list_ended(c, NULL, &all));
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).query.get('limit') === null"));
    T_EQ_INT(all->count, 3);
    redu_ended_sandbox *one;
    T_OK(redu_sandboxes_get_ended(c, mid, &one));
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).query.get('state') === 'ended'"));
    T_EQ_STR(one->id, mid);
    T_EQ_STR(one->status, "ended");
    T_EQ_STR(one->end_reason, "max_spend");
    T_ASSERT(one->spend == 1);
    T_ASSERT(one->has_max_spend && one->max_spend == 1);
    T_ASSERT(one->readable_until != NULL);
    redu_free(one);
    redu_free(all);
    redu_free(p2);
    redu_free(p1);
    free(old);
    free(mid);
    free(recent);
}

TEST(get_ended_404_sandbox_not_found_for_a_live_sandbox_a_limit_out_of_range_is_refused_by_redu) {
    redu_client *c = t_client(NULL);
    char *live = new_sandbox();
    redu_ended_sandbox *one;
    T_ERR(redu_sandboxes_get_ended(c, live, &one), 404, "sandbox_not_found");
    redu_ended_list_options o = {0};
    o.limit = REDU_INT(101);
    redu_ended_sandbox_page *p;
    T_CODE(redu_sandboxes_list_ended(c, &o, &p), "validation_error");
    redu_ended_list_options empty = {0};
    empty.cursor = "";
    T_ERR(redu_sandboxes_list_ended(c, &empty, &p), 0, "invalid_argument");
    redu_ended_list_options zero = {0};
    zero.limit = REDU_INT(0);
    T_ERR(redu_sandboxes_list_ended(c, &zero, &p), 0, "invalid_argument");
    free(live);
}

/* ---- no end: timeout_s 0 at a create and an extend (no-end-free-limits.test.ts) ---------------------------------- */

TEST(create_sends_timeout_s_0_as_given_and_every_read_shows_no_end_expires_at_and_max_expires_at_null) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.timeout_s = REDU_INT(0);
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(t_eval_bool(DEQ "return deq(fake.requestsTo('POST', /^\\/v1\\/sandboxes$/).at(-1).body, "
                             "{ template: 'ubuntu-node', timeout_s: 0 })"));
    T_NULL(s->expires_at);
    T_NULL(s->max_expires_at);
    redu_sandbox *read;
    T_OK(redu_sandboxes_get(c, s->id, &read));
    T_NULL(read->expires_at);
    T_NULL(read->max_expires_at);
    redu_free(read);
    redu_sandbox_list *list;
    T_OK(redu_sandboxes_list(c, &list));
    int found = 0;
    for (size_t i = 0; i < list->count; i++) {
        if (strcmp(list->items[i].id, s->id) == 0) {
            found = 1;
            T_NULL(list->items[i].expires_at);
        }
    }
    T_ASSERT(found);
    redu_free(list);
    redu_lifecycle *l;
    T_OK(redu_sandboxes_get_lifecycle(c, s->id, &l));
    T_NULL(l->expires_at);
    T_NULL(l->max_expires_at);
    redu_free(l);
    redu_free(s);
}

TEST(extend_with_0_takes_the_end_away_a_later_finite_extend_keeps_no_end) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    char *id = new_sandbox();
    char *before = expires_of(id);
    redu_sandbox *x;
    T_OK(redu_sandboxes_extend(c, id, 0, NULL, &x, NULL));
    T_ASSERT(t_eval_bool(DEQ "return deq(fake.requestsTo('POST', /\\/extend$/).at(-1).body, { timeout_s: 0 })"));
    T_NULL(x->expires_at);
    T_NULL(x->max_expires_at);
    T_EQ_STR(x->previous_expires_at, before);
    T_EQ_INT(x->extended, 1);
    T_EQ_INT(x->capped, 0);
    redu_free(x);
    redu_sandbox *y;
    T_OK(redu_sandboxes_extend(c, id, 3600, NULL, &y, NULL));
    T_NULL(y->expires_at);
    T_EQ_INT(y->extended, 0);
    T_EQ_INT(y->capped, 0);
    redu_free(y);
    redu_sandbox *read;
    T_OK(redu_sandboxes_get(c, id, &read));
    T_NULL(read->expires_at);
    redu_free(read);
    free(before);
    free(id);
}

TEST(an_extend_with_0_that_answers_202_is_waited_on_and_its_end_reads_no_end) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    char *id = new_sandbox();
    t_eval("fake.pendingState.extend = 1");
    redu_sandbox *x;
    T_OK(redu_sandboxes_extend(c, id, 0, NULL, &x, NULL));
    T_NULL(x->expires_at);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\/sandbox-extend-/).length"), 2);
    redu_free(x);
    free(id);
}

TEST(a_pause_of_a_sandbox_with_no_end_answers_expires_at_null) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.timeout_s = REDU_INT(0);
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    redu_state_result *p;
    T_OK(redu_sandboxes_pause(c, s->id, NULL, &p, NULL));
    T_EQ_STR(p->status, "paused");
    T_NULL(p->expires_at);
    redu_free(p);
    redu_free(s);
}

TEST(a_lifecycle_change_of_a_sandbox_with_no_end_keeps_it) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.timeout_s = REDU_INT(0);
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    redu_lifecycle_input li = {0};
    li.timeout_s = REDU_INT(3600);
    redu_lifecycle *l;
    T_OK(redu_sandboxes_set_lifecycle(c, s->id, &li, NULL, &l, NULL));
    const redu_expires_at_change *ch = l->changed ? l->changed->expires_at : NULL;
    T_ASSERT(ch);
    T_NULL(ch->from);
    T_NULL(ch->to);
    T_EQ_INT(ch->capped, 0);
    T_EQ_INT(ch->extended, 0);
    T_NULL(l->expires_at);
    T_NULL(l->max_expires_at);
    redu_free(l);
    redu_free(s);
}

TEST(no_end_403_no_end_needs_card_for_an_account_with_no_card_at_a_create_and_an_extend_thrown_at_once_never_sent_again) {
    redu_client *c = t_client(NULL);
    t_eval("fake.platformMaxLifetimeS = null; fake.card = false");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.timeout_s = REDU_INT(0);
    in.free_sandbox = REDU_BOOL(0);
    redu_sandbox *s;
    redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 403);
    T_EQ_STR(e->code, "no_end_needs_card");
    T_CONTAINS(e->hint, "payment method");
    redu_free(e);
    T_EQ_INT(creates(), 1);
    char *id = new_sandbox();
    redu_sandbox *x;
    T_ERR(redu_sandboxes_extend(c, id, 0, NULL, &x, NULL), 403, "no_end_needs_card");
    T_EQ_INT(extends_sent(), 1);
    char *exp = expires_of(id);
    T_ASSERT(exp != NULL);
    free(exp);
    free(id);
}

TEST(where_no_end_is_not_offered_or_with_volumes_redu_refuses_0_with_a_validation_issue_on_timeout_s) {
    redu_client *c = t_client(NULL);
    /* the fake's default: a platform whose sandboxes live at most 30 days */
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.timeout_s = REDU_INT(0);
    redu_sandbox *s;
    redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 400);
    T_EQ_STR(e->code, "validation_error");
    T_ASSERT(first_issue_on(e, "timeout_s"));
    T_CONTAINS(e->message, "not offered");
    redu_free(e);
    no_end_offered();
    char *vol = t_eval_str("return fake.addVolume('proj-a').id");
    redu_volume_input v = {0};
    v.id = vol;
    in.volumes = &v;
    in.volumes_count = 1;
    redu_error *w = redu_sandboxes_create(c, &in, NULL, &s, NULL);
    T_ASSERT(w);
    T_EQ_STR(w->code, "validation_error");
    T_CONTAINS(w->message, "volumes");
    redu_free(w);
    char *with_volume = t_eval_str("return fake.addSandbox('proj-a', { volumes: [{ volume_id: '%s', mount_path: '/work', "
                                   "status: 'attached' }] }).id", vol);
    redu_sandbox *x;
    T_CODE(redu_sandboxes_extend(c, with_volume, 0, NULL, &x, NULL), "validation_error");
    /* all three were sent: the client refuses none of them */
    T_EQ_INT(creates(), 2);
    T_EQ_INT(extends_sent(), 1);
    free(with_volume);
    free(vol);
}

TEST(no_end_503_no_end_unavailable_is_redus_own_answer_thrown_at_once_and_at_a_creates_end_after_its_202_never_read_again) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    t_eval("fake.noEndUnavailable = true");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.timeout_s = REDU_INT(0);
    redu_sandbox *s;
    T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), 503, "no_end_unavailable");
    T_EQ_INT(creates(), 1);
    char *id = new_sandbox();
    t_eval("fake.noEndUnavailable = true");
    redu_sandbox *x;
    T_ERR(redu_sandboxes_extend(c, id, 0, NULL, &x, NULL), 503, "no_end_unavailable");
    T_EQ_INT(extends_sent(), 1);
    /* at the end of a create that answered 202: a 503 with redu's code ends the wait (a 503 without one is read again) */
    t_eval("fake.pendingReads.create = 1; fake.nextCreateFailure = ANSWERS.NO_END_UNAVAILABLE");
    redu_create_options o = {0};
    o.wait_timeout_ms = REDU_INT(2000);
    redu_error *late = redu_sandboxes_create(c, &in, &o, &s, NULL);
    T_ASSERT(late);
    T_EQ_INT(late->status, 503);
    T_EQ_STR(late->code, "no_end_unavailable");
    T_ASSERT(late->workflow_id && strncmp(late->workflow_id, "sandbox-create-", 15) == 0);
    redu_free(late);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\/sandbox-create-/).length"), 2);
    free(id);
}

TEST(no_end_503_no_end_unavailable_at_the_end_of_an_extend_that_answered_202_thrown_never_read_again_and_the_end_stays) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    char *id = new_sandbox();
    char *before = expires_of(id);
    t_eval("fake.noEndUnavailable = true; fake.pendingState.extend = 1");
    redu_extend_options o = {0};
    o.wait_timeout_ms = REDU_INT(2000);
    redu_sandbox *x;
    redu_error *e = redu_sandboxes_extend(c, id, 0, &o, &x, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 503);
    T_EQ_STR(e->code, "no_end_unavailable");
    T_ASSERT(e->workflow_id && strncmp(e->workflow_id, "sandbox-extend-", 15) == 0);
    redu_free(e);
    /* one read while it ran (202), one with its end: a 503 with redu's own code is never taken for a lost answer */
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\/sandbox-extend-/).length"), 2);
    T_EQ_INT(extends_sent(), 1);
    redu_sandbox *read;
    T_OK(redu_sandboxes_get(c, id, &read));
    T_EQ_STR(read->expires_at, before);
    redu_free(read);
    free(before);
    free(id);
}

/* ---- lives up to the account's max_lifetime_s (no-end-free-limits.test.ts) --------------------------------------- */

TEST(an_extend_past_the_accounts_longest_life_is_sent_as_given_and_cut_there_by_redu_capped) {
    redu_client *c = t_client(NULL);
    t_eval("fake.platformMaxLifetimeS = 365 * 86400");
    char *id = new_sandbox_made_a_second_ago();
    redu_sandbox *x;
    T_OK(redu_sandboxes_extend(c, id, 31536000, NULL, &x, NULL));
    T_ASSERT(t_eval_bool(DEQ "return deq(fake.requestsTo('POST', /\\/extend$/).at(-1).body, { timeout_s: 31536000 })"));
    T_EQ_INT(x->capped, 1);
    T_ASSERT(x->max_expires_at != NULL);
    T_EQ_STR(x->expires_at, x->max_expires_at);
    redu_free(x);
    free(id);
}

/* The fork's part of this test belongs to the fork's own module; its lifecycle change is here. */
TEST(fork_and_set_lifecycle_send_timeout_s_as_given_redu_refuses_0_there_no_end_is_asked_of_extend_and_takes_a_long_finite_one) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    char *id = new_sandbox();
    redu_lifecycle_input zero = {0};
    zero.timeout_s = REDU_INT(0);
    redu_lifecycle *l;
    T_CODE(redu_sandboxes_set_lifecycle(c, id, &zero, NULL, &l, NULL), "validation_error");
    T_ASSERT(t_eval_bool(DEQ "return deq(fake.requestsTo('PUT', /\\/lifecycle$/).at(-1).body, { timeout_s: 0 })"));
    redu_lifecycle_input long_life = {0};
    long_life.timeout_s = REDU_INT(90 * 86400);
    T_OK(redu_sandboxes_set_lifecycle(c, id, &long_life, NULL, &l, NULL));
    T_ASSERT(l->changed && l->changed->expires_at && l->changed->expires_at->extended);
    T_NULL(l->max_expires_at);
    redu_free(l);
    free(id);
}

/* ---- the free sandbox (no-end-free-limits.test.ts) ---------------------------------------------------------------- */

TEST(free_sandbox_its_other_codes_are_thrown_as_redus_answers_with_their_hints) {
    redu_client *c = t_client(NULL);
    char *id = t_eval_str("return fake.addSandbox('proj-a', { free: true }).id");
    redu_sandbox *s;
    T_OK(redu_sandboxes_get(c, id, &s));
    T_EQ_INT(s->is_free, 1);
    redu_free(s);
    t_eval("const hours = ANSWERS.FREE_HOURS_USED; fake.inject({ method: 'POST', path: /\\/resume$/, respond: { status: "
           "hours.status, json: { error: { code: hours.code, message: hours.message, hint: hours.hint } } } })");
    redu_state_result *r;
    redu_error *e = redu_sandboxes_resume(c, id, NULL, &r, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 402);
    T_EQ_STR(e->code, "free_sandbox_hours_used");
    T_CONTAINS(e->hint, "1st, UTC");
    redu_free(e);
    static const struct { int status; const char *code; } answers[] = {{403, "free_sandbox_exists"},
                                                                       {409, "free_sandbox_creating"}};
    for (size_t i = 0; i < sizeof answers / sizeof *answers; i++) {
        t_eval("fake.inject({ method: 'POST', path: /^\\/v1\\/sandboxes$/, respond: { status: %d, json: { error: { code: "
               "'%s', message: \"redu's sentence\" } } } })", answers[i].status, answers[i].code);
        redu_create_sandbox_input in = {0};
        in.template_name = "ubuntu-node";
        in.free_sandbox = REDU_BOOL(1);
        T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), answers[i].status, answers[i].code);
    }
    free(id);
}

TEST(an_extend_of_it_with_0_is_403_free_sandbox_options_also_for_an_account_with_a_card_where_no_end_is_offered) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    char *id = t_eval_str("return fake.addSandbox('proj-a', { free: true }).id");
    char *before = expires_of(id);
    redu_sandbox *x;
    redu_error *e = redu_sandboxes_extend(c, id, 0, NULL, &x, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 403);
    T_EQ_STR(e->code, "free_sandbox_options");
    T_CONTAINS(e->message, "at most 30 days after its create");
    T_CONTAINS(e->hint, "60 to 2592000");
    redu_free(e);
    T_ASSERT(t_eval_bool(DEQ "return deq(fake.requestsTo('POST', /\\/extend$/).at(-1).body, { timeout_s: 0 })"));
    T_EQ_INT(extends_sent(), 1);
    redu_sandbox *read;
    T_OK(redu_sandboxes_get(c, id, &read));
    T_EQ_STR(read->expires_at, before);
    redu_free(read);
    /* a paid sandbox of the same account takes it */
    char *paid = new_sandbox();
    T_OK(redu_sandboxes_extend(c, paid, 0, NULL, &x, NULL));
    T_NULL(x->expires_at);
    redu_free(x);
    free(paid);
    free(before);
    free(id);
}

TEST(it_lives_at_most_30_days_after_its_create_whatever_the_account_a_longer_ask_is_a_400_issue_on_timeout_s_one_within_it_is_capped_there) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    char *id = t_eval_str("globalThis.created = Date.now() - 29 * 86400000; "
                          "return fake.addSandbox('proj-a', { free: true, created_at: new Date(created).toISOString() }).id");
    redu_sandbox *x;
    redu_error *e = redu_sandboxes_extend(c, id, 2592001, NULL, &x, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 400);
    T_EQ_STR(e->code, "validation_error");
    T_ASSERT(first_issue_on(e, "timeout_s"));
    T_CONTAINS(e->message, "for the free sandbox");
    redu_free(e);
    T_OK(redu_sandboxes_extend(c, id, 2 * 86400, NULL, &x, NULL));
    T_EQ_INT(x->capped, 1);
    char *latest = t_eval_str("return new Date(globalThis.created + 2592000000).toISOString()");
    T_EQ_STR(x->max_expires_at, latest);
    T_EQ_STR(x->expires_at, x->max_expires_at);
    free(latest);
    redu_free(x);
    /* a paid sandbox of the same age, of the same account, has no latest end */
    char *paid = t_eval_str("return fake.addSandbox('proj-a', { created_at: new Date(globalThis.created).toISOString() }).id");
    redu_sandbox *y;
    T_OK(redu_sandboxes_extend(c, paid, 2 * 86400, NULL, &y, NULL));
    T_EQ_INT(y->capped, 0);
    T_NULL(y->max_expires_at);
    redu_free(y);
    free(paid);
    free(id);
}

TEST(set_lifecycle_no_max_spend_for_it_403_free_sandbox_options_null_included_timeout_s_at_most_30_days_its_idle_pause_changes_as_any_sandboxs) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    char *id = t_eval_str("return fake.addSandbox('proj-a', { free: true }).id");
    redu_lifecycle *l;
    redu_lifecycle_input cap = {0};
    cap.max_spend = REDU_NUM(5);
    redu_error *e = redu_sandboxes_set_lifecycle(c, id, &cap, NULL, &l, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 403);
    T_EQ_STR(e->code, "free_sandbox_options");
    T_CONTAINS(e->message, "takes no max_spend");
    redu_free(e);
    redu_lifecycle_input lift = {0};
    lift.remove_max_spend = 1;
    T_ERR(redu_sandboxes_set_lifecycle(c, id, &lift, NULL, &l, NULL), 403, "free_sandbox_options");
    T_ASSERT(t_eval_bool(DEQ "return deq(fake.requestsTo('PUT', /\\/lifecycle$/).at(-1).body, { max_spend: null })"));
    redu_lifecycle_input long_life = {0};
    long_life.timeout_s = REDU_INT(2592001);
    e = redu_sandboxes_set_lifecycle(c, id, &long_life, NULL, &l, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 400);
    T_EQ_STR(e->code, "validation_error");
    T_CONTAINS(e->message, "for the free sandbox");
    redu_free(e);
    redu_lifecycle_input idle = {0};
    idle.idle_pause_s = REDU_INT(300);
    T_OK(redu_sandboxes_set_lifecycle(c, id, &idle, NULL, &l, NULL));
    T_ASSERT(l->changed && l->changed->idle_pause_s);
    T_EQ_INT(l->changed->idle_pause_s->has_from, 0);
    T_EQ_INT(l->changed->idle_pause_s->to, 300);
    redu_free(l);
    free(id);
}

/* ---- limits: no_end, max_lifetime_s and free_sandbox (no-end-free-limits.test.ts) -------------------------------- */

TEST(limits_read_when_redu_answers_them) {
    redu_client *c = t_client(NULL);
    no_end_offered();
    redu_sandbox_limits *l;
    T_OK(redu_sandboxes_limits(c, &l));
    T_ASSERT(l->has_no_end && l->no_end);
    T_ASSERT(l->has_max_lifetime_s);
    T_EQ_INT(l->max_lifetime_s, 31536000);
    const redu_free_sandbox_limits *f = l->free_sandbox;
    T_ASSERT(f);
    T_ASSERT(f->has_available && f->available);
    T_NULL(f->reason);
    T_EQ_INT(redu_json_type_of(redu_json_get(f->json, "reason")), REDU_JSON_NULL);
    T_ASSERT(redu_json_get(f->json, "reason") != NULL);
    T_ASSERT(f->has_hours_used && f->hours_used == 12.5);
    T_ASSERT(f->has_hours_left && f->hours_left == 37.5);
    T_EQ_STR(f->resets_at, "2027-01-01T00:00:00.000Z");
    T_ASSERT(f->size);
    T_EQ_INT(f->size->vcpus, 1);
    T_EQ_INT(f->size->memory_mb, 1024);
    T_ASSERT(f->has_hours_per_month && f->hours_per_month == 50);
    T_EQ_STR(f->month, "2026-12");
    T_NULL(f->sandbox_id);
    T_CONTAINS(f->counted, "suspended time does not");
    T_CONTAINS(f->at_limit, "deleted");
    /* its own longest life, 30 days, whatever the account's own (365 days here, with no end on offer) */
    T_ASSERT(f->has_max_lifetime_s);
    T_EQ_INT(f->max_lifetime_s, 2592000);
    redu_free(l);
    t_eval("fake.card = false");
    redu_sandbox_limits *n;
    T_OK(redu_sandboxes_limits(c, &n));
    T_ASSERT(n->has_no_end && !n->no_end);
    T_EQ_INT(n->max_lifetime_s, 2592000);
    redu_free(n);
}

TEST(limits_free_sandbox_says_why_it_cannot_be_had_now) {
    redu_client *c = t_client(NULL);
    t_eval("fake.freeSandboxView = { available: false, reason: { code: 'trial_exhausted', message: 'Your seven-day free "
           "trial has expired, and with it the free sandbox.' }, hours_used: 0, hours_left: 50, resets_at: "
           "'2027-01-01T00:00:00.000Z' }");
    redu_sandbox_limits *l;
    T_OK(redu_sandboxes_limits(c, &l));
    const redu_free_sandbox_limits *f = l->free_sandbox;
    T_ASSERT(f);
    T_ASSERT(f->has_available && !f->available);
    T_ASSERT(f->reason);
    T_EQ_STR(f->reason->code, "trial_exhausted");
    T_NULL(f->size);
    redu_free(l);
}

TEST(limits_absent_from_an_api_from_before_them_nothing_breaks) {
    redu_client *c = t_client(NULL);
    t_eval("fake.limitsLifetime = false; fake.freeSandboxView = null");
    redu_sandbox_limits *l;
    T_OK(redu_sandboxes_limits(c, &l));
    T_EQ_INT(l->has_no_end, 0);
    T_EQ_INT(l->has_max_lifetime_s, 0);
    T_NULL(l->free_sandbox);
    T_EQ_INT(l->limits.sandboxes, 10);
    T_EQ_INT(l->snapshots.limit, 10);
    T_EQ_INT(l->snapshots.used, 0);
    redu_free(l);
}

TEST(limits_every_field_of_free_sandbox_may_be_absent_nothing_breaks) {
    redu_client *c = t_client(NULL);
    t_eval("fake.freeSandboxView = {}");
    redu_sandbox_limits *l;
    T_OK(redu_sandboxes_limits(c, &l));
    const redu_free_sandbox_limits *empty = l->free_sandbox;
    T_ASSERT(empty);
    T_EQ_INT(redu_json_size(empty->json), 0);
    T_EQ_INT(empty->has_available, 0);
    T_NULL(empty->reason);
    T_NULL(empty->size);
    T_EQ_INT(empty->has_hours_left, 0);
    T_NULL(empty->resets_at);
    T_EQ_INT(empty->has_max_lifetime_s, 0);
    redu_free(l);
    t_eval("fake.freeSandboxView = { hours_left: 3, sandbox_id: '6f1c2a7e-8b9d-4e3f-a1b2-c3d4e5f60718' }");
    T_OK(redu_sandboxes_limits(c, &l));
    const redu_free_sandbox_limits *some = l->free_sandbox;
    T_ASSERT(some);
    T_ASSERT(some->has_hours_left && some->hours_left == 3);
    T_EQ_STR(some->sandbox_id, "6f1c2a7e-8b9d-4e3f-a1b2-c3d4e5f60718");
    T_EQ_INT(some->has_available, 0);
    T_EQ_INT(some->has_max_lifetime_s, 0);
    redu_free(l);
}

/* ---- an ended sandbox's end_reason (no-end-free-limits.test.ts) -------------------------------------------------- */

TEST(lost_a_sandbox_with_no_end_that_a_hardware_failure_ended_as_list_ended_and_get_ended_read_it) {
    redu_client *c = t_client(NULL);
    char *lost = t_eval_str("return fake.addEnded('proj-a', { end_reason: 'lost', spend: 4.2 }).id");
    redu_ended_sandbox_page *page;
    T_OK(redu_sandboxes_list_ended(c, NULL, &page));
    T_EQ_INT(page->count, 1);
    T_EQ_STR(page->sandboxes[0].id, lost);
    T_EQ_STR(page->sandboxes[0].end_reason, "lost");
    redu_free(page);
    redu_ended_sandbox *one;
    T_OK(redu_sandboxes_get_ended(c, lost, &one));
    T_EQ_STR(one->end_reason, "lost");
    T_ASSERT(one->spend == 4.2);
    redu_free(one);
    free(lost);
}

/* ---- what the docs say a pause and a suspend cost (pause-billing-text.test.ts) ----------------------------------- */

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

/* A comment's text on one line: each line's leading " * " dropped, every run of white space one space. */
static char *flat(const char *text) {
    size_t n = strlen(text), k = 0;
    char *o = malloc(n + 1);
    for (size_t i = 0; i < n; i++) {
        char ch = text[i];
        if (ch == '\n') {
            size_t j = i + 1;
            while (j < n && (text[j] == ' ' || text[j] == '\t')) j++;
            if (j < n && text[j] == '*' && !(j + 1 < n && text[j + 1] == '/')) j++;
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

/* The words that said a paused or suspended sandbox is billed for its memory, or not at all for it, and the old text
 * of the direct endpoint's idle limit. */
static const struct { const char *re; int icase; } WRONG[] = {
    {"billed for (its|that) memory", 1}, {"billed for memory", 1}, {"no memory charge", 1},
    {"not billed for memory", 1}, {"closes one after 120 s", 0},
};
#define N_WRONG (sizeof WRONG / sizeof *WRONG)

static int matches(const char *text, size_t i) {
    regex_t re;
    if (regcomp(&re, WRONG[i].re, REG_EXTENDED | REG_NOSUB | (WRONG[i].icase ? REG_ICASE : 0)) != 0) abort();
    int m = regexec(&re, text, 0, NULL, 0) == 0;
    regfree(&re);
    return m;
}

#define ROOT REDU_TESTS_DIR "/.."

TEST(no_text_says_a_paused_or_suspended_sandbox_is_billed_for_its_memory_or_carries_no_charge_for_it) {
    const char *fixed[] = {ROOT "/README.md", ROOT "/docs/design.md", ROOT "/include/redu/sandbox.h",
                           ROOT "/src/lifecycle.c", ROOT "/src/direct.c"};
    char *files[64];
    size_t n = 0;
    for (size_t i = 0; i < sizeof fixed / sizeof *fixed; i++) files[n++] = strdup(fixed[i]);
    DIR *d = opendir(ROOT "/include/redu/sandbox");
    T_ASSERT(d);
    struct dirent *ent;
    while ((ent = readdir(d)) && n < sizeof files / sizeof *files) {
        size_t len = strlen(ent->d_name);
        if (len > 2 && strcmp(ent->d_name + len - 2, ".h") == 0) {
            char *p = NULL;
            if (asprintf(&p, "%s/include/redu/sandbox/%s", ROOT, ent->d_name) < 0) abort();
            files[n++] = p;
        }
    }
    closedir(d);
    int checked = 0;
    for (size_t f = 0; f < n; f++) {
        char *raw = slurp(files[f]);
        if (raw) {
            checked++;
            char *text = flat(raw);
            for (size_t i = 0; i < N_WRONG; i++)
                if (matches(text, i)) T_FAIL("%s: %s", files[f], WRONG[i].re);
            free(text);
            free(raw);
        }
        free(files[f]);
    }
    /* the lifecycle header and this module's source are among them */
    T_ASSERT(checked >= 4);
}

TEST(the_patterns_find_the_old_texts_known_positives_so_a_pattern_that_matches_nothing_cannot_pass) {
    T_ASSERT(matches("it is billed for its memory as while it runs, never for CPU", 0));
    T_ASSERT(matches("CPUs stop, memory kept: billed for memory, never CPU; no commands", 1));
    T_ASSERT(matches("memory and disk saved, memory freed: no memory charge", 2));
    T_ASSERT(matches("its memory freed, so it is not billed for memory while suspended", 3));
    T_ASSERT(matches("(the endpoint closes one after 120 s)", 4));
}

TEST(pause_and_suspend_say_storage_only_at_the_storage_rate_never_cpu_or_memory_by_the_hour) {
    char *raw = slurp(ROOT "/include/redu/sandbox/lifecycle.h");
    T_ASSERT(raw);
    char *source = flat(raw);
    const char *actions[] = {"pause", "suspend"};
    for (size_t i = 0; i < 2; i++) {
        char key[64];
        snprintf(key, sizeof key, "POST /v1/sandboxes/{id}/%s:", actions[i]);
        const char *from = strstr(source, key);
        if (!from) T_FAIL("%s's doc is not found", actions[i]);
        const char *end = strstr(from, "*/");
        T_ASSERT(end);
        char *doc = strndup(from, (size_t)(end - from));
        T_CONTAINS(doc, "costs storage only");
        T_CONTAINS(doc, "its memory at the storage rate");
        T_CONTAINS(doc, "never CPU or memory by the hour");
        free(doc);
    }
    free(source);
    free(raw);
}

/* The C SDK has no reference document beside its headers: pause's own doc is checked. */
TEST(a_pause_made_at_the_sandboxs_endpoint_is_said_to_read_running_in_get_list_and_the_console) {
    char *raw = slurp(ROOT "/include/redu/sandbox/lifecycle.h");
    T_ASSERT(raw);
    char *source = flat(raw);
    T_CONTAINS(source, "the sandbox still reads running in redu_sandboxes_get and redu_sandboxes_list until it is "
                       "resumed or paused through the API");
    free(source);
    free(raw);
}
