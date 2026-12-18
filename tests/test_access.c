/* Ways into a sandbox against the fake redu API: public names, the web terminal, terminals and SSH through the
 * platform, SSH keys, and secrets bound to hosts. Each test is named after the TypeScript test it ports. */
#include "t.h"

#define KEY "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@laptop"
#define SECRET_VALUE "sk-test-0123456789-never-echoed"

static char *public_sandbox(void) {
    return t_eval_str("return fake.addSandbox('proj-a', { public: true, dns: [] }).id");
}

static char *plain_sandbox(void) { return t_eval_str("return fake.addSandbox('proj-a').id"); }

/* Whether any part of an error says s (what TypeScript's JSON.stringify(e.toJSON()) would show). */
static int err_mentions(const redu_error *e, const char *s) {
    const char *parts[] = {e->code, e->message, e->hint, e->workflow_id, e->idempotency_key, e->method, e->path};
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++)
        if (parts[i] && strstr(parts[i], s)) return 1;
    char *d = redu_json_text(e->details);
    int in = d && strstr(d, s) != NULL;
    redu_free(d);
    return in;
}

/* An error with this code (the error is freed). */
#define T_CODE(expr, cd)                                                                                       \
    do {                                                                                                       \
        redu_error *t_c_ = (expr);                                                                             \
        if (!t_c_) T_FAIL("%s succeeded, expected %s", #expr, (cd));                                           \
        if (strcmp(t_c_->code, (cd)) != 0) T_FAIL("%s: got %s (%s), expected %s", #expr, t_c_->code, t_c_->message, (cd)); \
        redu_free(t_c_);                                                                                       \
    } while (0)

/* ---- public names (sandboxes.test.ts) ----------------------------------------------------------------------------- */

TEST(public_name_201_with_id_domain_port_url_and_the_name_shows_on_the_sandbox) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    redu_public_name_input in = {3000, NULL};
    redu_public_name *n;
    T_OK(redu_sandboxes_add_public_name(c, id, &in, NULL, &n, NULL));
    T_EQ_INT(n->port, 3000);
    char url[512];
    snprintf(url, sizeof url, "https://%s", n->domain);
    T_EQ_STR(n->url, url);
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.at(-1).body) === JSON.stringify({ port: 3000 })"));
    redu_sandbox *s;
    T_OK(redu_sandboxes_get(c, id, &s));
    T_EQ_INT(s->dns_count, 1);
    T_EQ_STR(s->dns[0].id, n->id);
    T_EQ_STR(s->dns[0].domain, n->domain);
    T_EQ_INT(s->dns[0].port, n->port);
    T_EQ_STR(s->dns[0].url, n->url);
    redu_free(s);
    redu_free(n);
    free(id);
}

TEST(a_sandbox_made_without_public_409_sandbox_not_public) {
    redu_client *c = t_client(NULL);
    char *id = plain_sandbox();
    redu_public_name_input in = {3000, NULL};
    redu_public_name *n;
    T_ERR(redu_sandboxes_add_public_name(c, id, &in, NULL, &n, NULL), 409, "sandbox_not_public");
    T_NULL(n);
    free(id);
}

TEST(a_port_that_has_a_name_409_port_already_named) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    redu_public_name_input in = {8080, NULL};
    redu_public_name *n;
    T_OK(redu_sandboxes_add_public_name(c, id, &in, NULL, &n, NULL));
    redu_free(n);
    T_CODE(redu_sandboxes_add_public_name(c, id, &in, NULL, &n, NULL), "port_already_named");
    free(id);
}

TEST(public_name_202_is_waited_on_through_the_request_until_its_201_with_the_name) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    t_eval("fake.pendingReads.dnsAdd = 1");
    redu_public_name_input in = {5173, "app.example.com"};
    redu_public_name *n;
    T_OK(redu_sandboxes_add_public_name(c, id, &in, NULL, &n, NULL));
    T_EQ_STR(n->domain, "app.example.com");
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', new RegExp('/requests/sandbox-dns-add-' + '%s' + '-5173$')).length",
                        id), 2);
    redu_free(n);
    free(id);
}

TEST(remove_public_name_204_and_202_waited_on_an_unknown_name_is_404_sandbox_dns_not_found) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    redu_public_name_input ia = {3000, NULL}, ib = {3001, NULL};
    redu_public_name *a, *b;
    T_OK(redu_sandboxes_add_public_name(c, id, &ia, NULL, &a, NULL));
    T_OK(redu_sandboxes_add_public_name(c, id, &ib, NULL, &b, NULL));
    T_OK(redu_sandboxes_remove_public_name(c, id, a->id, NULL, NULL));
    t_eval("fake.pendingReads.dnsRemove = 1");
    T_OK(redu_sandboxes_remove_public_name(c, id, b->id, NULL, NULL));
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\/sandbox-dns-remove-/).length"), 2);
    redu_sandbox *s;
    T_OK(redu_sandboxes_get(c, id, &s));
    T_ASSERT(s->dns != NULL);
    T_EQ_INT(s->dns_count, 0);
    redu_free(s);
    T_CODE(redu_sandboxes_remove_public_name(c, id, "99999", NULL, NULL), "sandbox_dns_not_found");
    redu_free(a);
    redu_free(b);
    free(id);
}

TEST(a_name_left_on_a_deleted_sandbox_can_still_be_removed) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    redu_public_name_input in = {3000, NULL};
    redu_public_name *n;
    T_OK(redu_sandboxes_add_public_name(c, id, &in, NULL, &n, NULL));
    t_eval("fake.rows.get('%s').deleted = true", id);
    T_OK(redu_sandboxes_remove_public_name(c, id, n->id, NULL, NULL));
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).method === 'DELETE'"));
    redu_free(n);
    free(id);
}

/* ---- the web terminal (features.test.ts) -------------------------------------------------------------------------- */

TEST(web_terminal_201_the_url_username_and_password_with_no_body_and_no_idempotency_key_sent) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    redu_opened_terminal *o;
    T_OK(redu_sandboxes_open_terminal(c, id, NULL, NULL, &o, NULL));
    T_EQ_INT(o->kind, REDU_TERMINAL_WEB);
    const redu_terminal *t = o->terminal;
    T_ASSERT(t && strncmp(t->url, "https://", 8) == 0);
    T_EQ_STR(t->username, "redu");
    char *pw = t_eval_str("return fake.passwords.at(-1)");
    T_EQ_STR(t->password, pw);
    T_EQ_INT(t->port, 7681);
    T_ASSERT(t_eval_bool("const r = fake.requestsTo('POST', /\\/terminal$/)[0]; "
                         "return r.body === undefined && r.headers['idempotency-key'] === undefined"));
    free(pw);
    redu_free(o);
    free(id);
}

TEST(web_terminal_202_the_password_from_the_202_is_joined_with_the_url_from_the_requests_end) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    t_eval("fake.pendingState.termOpen = 2");
    redu_opened_terminal *o;
    T_OK(redu_sandboxes_open_terminal(c, id, NULL, NULL, &o, NULL));
    T_EQ_INT(o->kind, REDU_TERMINAL_WEB);
    char *pw = t_eval_str("return fake.passwords.at(-1)");
    T_EQ_STR(o->terminal->password, pw);
    T_CONTAINS(o->terminal->url, "terminal");
    T_EQ_STR(o->terminal->username, "redu");
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\/sandbox-terminal-/).length"), 3);
    free(pw);
    redu_free(o);
    free(id);
}

TEST(wait_false_hands_back_the_202_with_its_password_get_request_reads_the_opens_end_without_one) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    t_eval("fake.pendingState.termOpen = 1");
    redu_wait_options w = {0};
    w.no_wait = 1;
    redu_opened_terminal *o;
    redu_pending_terminal *p;
    T_OK(redu_sandboxes_open_terminal(c, id, NULL, &w, &o, &p));
    T_NULL(o);
    T_EQ_STR(p->status, "pending");
    char *pw = t_eval_str("return fake.passwords.at(-1)");
    T_EQ_STR(p->password, pw);
    redu_request_state *st;
    T_OK(redu_get_request(c, p->workflow_id, &st));
    T_EQ_INT(st->done, 0);
    redu_free(st);
    T_OK(redu_get_request(c, p->workflow_id, &st));
    T_ASSERT(st->done && st->kind == REDU_REQUEST_OPEN_TERMINAL);
    T_ASSERT(st->terminal != NULL);
    T_NULL(st->terminal->password);
    redu_free(st);
    free(pw);
    redu_free(p);
    free(id);
}

TEST(an_open_that_ends_in_a_failure_never_puts_the_password_in_the_error) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    t_eval("fake.pendingState.termOpen = 1; fake.nextTerminalFailure = ANSWERS.TERMINAL_NOT_STARTED");
    redu_opened_terminal *o;
    redu_error *e = redu_sandboxes_open_terminal(c, id, NULL, NULL, &o, NULL);
    T_ASSERT(e != NULL);
    T_EQ_STR(e->code, "terminal_not_started");
    char *pw = t_eval_str("return fake.passwords.at(-1)");
    T_ASSERT(!err_mentions(e, pw));
    free(pw);
    redu_free(e);
    free(id);
}

TEST(terminal_409_sandbox_not_public_and_409_terminal_busy_while_an_open_runs) {
    redu_client *c = t_client(NULL);
    char *plain = plain_sandbox();
    redu_opened_terminal *o;
    T_CODE(redu_sandboxes_open_terminal(c, plain, NULL, NULL, &o, NULL), "sandbox_not_public");
    char *id = public_sandbox();
    t_eval("fake.pendingState.termOpen = 3");
    redu_wait_options w = {0};
    w.no_wait = 1;
    redu_pending *p;
    T_OK(redu_sandboxes_open_terminal(c, id, NULL, &w, &o, &p));
    T_ASSERT(p != NULL);
    redu_free(p);
    T_ERR(redu_sandboxes_open_terminal(c, id, NULL, NULL, &o, NULL), 409, "terminal_busy");
    free(plain);
    free(id);
}

TEST(close_terminal_200_stopped_then_none_a_202_is_waited_on_until_its_200) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    redu_opened_terminal *o;
    T_OK(redu_sandboxes_open_terminal(c, id, NULL, NULL, &o, NULL));
    redu_free(o);
    redu_terminal_closed *cl;
    T_OK(redu_sandboxes_close_terminal(c, id, NULL, &cl, NULL));
    T_EQ_STR(cl->terminal, "stopped");
    T_EQ_INT(cl->stopped, 1);
    T_ASSERT(cl->dns_id && *cl->dns_id);
    redu_free(cl);
    t_eval("fake.pendingState.termClose = 1");
    T_OK(redu_sandboxes_close_terminal(c, id, NULL, &cl, NULL));
    T_EQ_STR(cl->terminal, "none");
    T_NULL(cl->dns_id);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\/sandbox-terminal-/).length"), 2);
    redu_free(cl);
    free(id);
}

TEST(closing_on_a_paused_sandbox_not_stopped_with_its_hint) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    redu_opened_terminal *o;
    T_OK(redu_sandboxes_open_terminal(c, id, NULL, NULL, &o, NULL));
    redu_free(o);
    char path[256];
    snprintf(path, sizeof path, "/v1/sandboxes/%s/pause", id);
    redu_response *pr;
    T_OK(redu_request(c, "POST", path, NULL, &pr));
    T_EQ_INT(pr->status, 200);
    redu_free(pr);
    redu_terminal_closed *cl;
    T_OK(redu_sandboxes_close_terminal(c, id, NULL, &cl, NULL));
    T_EQ_STR(cl->terminal, "not_stopped");
    T_EQ_INT(cl->stopped, 0);
    T_ASSERT(cl->hint && *cl->hint);
    redu_free(cl);
    free(id);
}

/* ---- secrets (lifecycle-templates-secrets-ssh.test.ts) ------------------------------------------------------------ */

TEST(set_secrets_replaces_them_remove_secrets_removes_them_a_202_is_waited_on_through_sandbox_secrets_id) {
    redu_client *c = t_client(NULL);
    char *id = plain_sandbox();
    const char *hosts[] = {"api.example.com", "API.Example.com."};
    redu_secret_input sec = {"TOKEN", SECRET_VALUE, hosts, 2};
    redu_sandbox_secrets *a;
    T_OK(redu_sandboxes_set_secrets(c, id, &sec, 1, NULL, &a, NULL));
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).method === 'PUT'"));
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.at(-1).body) === JSON.stringify({ secrets: [{ name: 'TOKEN', "
                         "value: '" SECRET_VALUE "', hosts: ['api.example.com', 'API.Example.com.'] }] })"));
    T_EQ_STR(a->id, id);
    T_EQ_INT(a->secrets_count, 1);
    T_EQ_STR(a->secrets[0].name, "TOKEN");
    T_EQ_INT(a->secrets[0].hosts_count, 1);
    T_EQ_STR(a->secrets[0].hosts[0], "api.example.com");
    redu_free(a);
    t_eval("fake.pendingChange.secrets = 1");
    redu_sandbox_secrets *r;
    T_OK(redu_sandboxes_remove_secrets(c, id, NULL, &r, NULL));
    T_ASSERT(t_eval_bool("return fake.requestsTo('DELETE', /\\/secrets$/)[0].body === undefined"));
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/requests\\/sandbox-secrets-/).length"), 2);
    T_EQ_STR(r->id, id);
    T_EQ_INT(r->secrets_count, 0);
    T_EQ_INT(redu_json_size(redu_json_get(r->json, "secrets")), 0);
    redu_free(r);
    char wf[256];
    snprintf(wf, sizeof wf, "sandbox-secrets-%s", id);
    T_EQ_INT(redu_request_kind_of(wf), REDU_REQUEST_SECRETS);
    T_EQ_INT(redu_request_limit_ms(REDU_REQUEST_SECRETS), 55 * 60000);
    free(id);
}

TEST(a_secret_value_is_never_echoed_not_in_a_refusal_a_failure_or_a_type_error) {
    redu_client *c = t_client(NULL);
    char *id = plain_sandbox();
    const char *hosts[] = {"api.example.com"};
    redu_sandbox_secrets *s;
    redu_secret_input lower = {"lower", SECRET_VALUE, hosts, 1};
    redu_error *bad = redu_sandboxes_set_secrets(c, id, &lower, 1, NULL, &s, NULL);
    T_ASSERT(bad != NULL);
    T_EQ_STR(bad->code, "validation_error");
    T_ASSERT(!err_mentions(bad, SECRET_VALUE));
    redu_free(bad);
    t_eval("fake.nextChangeFailure.secrets = ANSWERS.SECRETS_OUTCOME_UNKNOWN");
    redu_secret_input tok = {"TOKEN", SECRET_VALUE, hosts, 1};
    redu_error *lost = redu_sandboxes_set_secrets(c, id, &tok, 1, NULL, &s, NULL);
    T_ASSERT(lost != NULL);
    T_EQ_INT(lost->status, 502);
    T_EQ_STR(lost->code, "secrets_outcome_unknown");
    T_ASSERT(!err_mentions(lost, SECRET_VALUE));
    redu_free(lost);
    /* redu's own 502: returned at once, never sent again */
    T_EQ_INT(t_eval_int("return fake.requestsTo('PUT', /\\/secrets$/).length"), 2);
    /* refused before sending: a secret with no hosts, and no list at all */
    redu_secret_input no_hosts = {"TOKEN", SECRET_VALUE, NULL, 0};
    redu_error *te = redu_sandboxes_set_secrets(c, id, &no_hosts, 1, NULL, &s, NULL);
    T_ASSERT(te != NULL);
    T_EQ_STR(te->code, "invalid_argument");
    T_ASSERT(!err_mentions(te, SECRET_VALUE));
    redu_free(te);
    T_ERR(redu_sandboxes_set_secrets(c, id, NULL, 1, NULL, &s, NULL), 0, "invalid_argument");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.secrets = &no_hosts;
    in.secrets_count = 1;
    redu_sandbox *sb;
    redu_error *te2 = redu_sandboxes_create(c, &in, NULL, &sb, NULL);
    T_ASSERT(te2 != NULL);
    T_EQ_STR(te2->code, "invalid_argument");
    T_ASSERT(!err_mentions(te2, SECRET_VALUE));
    redu_free(te2);
    T_EQ_INT(t_eval_int("return fake.requestsTo('PUT', /\\/secrets$/).length"), 2);
    free(id);
}

TEST(secrets_409_secrets_change_busy_while_one_runs_409_secrets_unsupported) {
    redu_client *c = t_client(NULL);
    char *id = plain_sandbox();
    t_eval("fake.pendingChange.secrets = 3");
    redu_wait_options w = {0};
    w.no_wait = 1;
    redu_sandbox_secrets *s;
    redu_pending *p;
    T_OK(redu_sandboxes_remove_secrets(c, id, &w, &s, &p));
    T_NULL(s);
    T_ASSERT(p != NULL);
    redu_free(p);
    T_CODE(redu_sandboxes_set_secrets(c, id, NULL, 0, NULL, &s, NULL), "secrets_change_busy");
    char *other = plain_sandbox();
    t_eval("fake.nextChangeFailure.secrets = ANSWERS.SECRETS_UNSUPPORTED");
    T_CODE(redu_sandboxes_set_secrets(c, other, NULL, 0, NULL, &s, NULL), "secrets_unsupported");
    free(other);
    free(id);
}

/* ---- SSH (lifecycle-templates-secrets-ssh.test.ts) ---------------------------------------------------------------- */

TEST(ssh_409_ssh_unavailable_where_the_platform_has_no_ssh) {
    redu_client *c = t_client(NULL);
    char *id = plain_sandbox();
    redu_sandbox_ssh *s;
    T_CODE(redu_sandboxes_get_ssh(c, id, &s), "ssh_unavailable");
    redu_ssh_session *o;
    T_CODE(redu_sandboxes_open_ssh(c, id, NULL, NULL, &o, NULL), "ssh_unavailable");
    free(id);
}

TEST(add_ssh_key_get_ssh_remove_ssh_key_by_fingerprint_remove_all_ssh_keys) {
    redu_client *c = t_client(NULL);
    t_eval("fake.streams = true");
    char *id = plain_sandbox();
    redu_sandbox_ssh *added;
    T_OK(redu_sandboxes_add_ssh_key(c, id, KEY, NULL, &added, NULL));
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).path === '/v1/sandboxes/%s/ssh/keys'", id));
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.at(-1).body) === JSON.stringify({ key: '" KEY "' })"));
    T_EQ_STR(added->server, "running");
    T_EQ_INT(added->keys_count, 1);
    const char *fp = added->keys[0].fingerprint;
    T_ASSERT(fp && strncmp(fp, "SHA256:", 7) == 0);
    T_EQ_STR(added->keys[0].type, "ssh-ed25519");
    T_EQ_STR(added->keys[0].comment, "me@laptop");
    T_EQ_STR(added->connect.user, "root");
    T_CONTAINS(added->connect.ssh_config, id);
    redu_sandbox_ssh *got;
    T_OK(redu_sandboxes_get_ssh(c, id, &got));
    T_EQ_INT(got->keys_count, 1);
    T_EQ_STR(got->keys[0].fingerprint, fp);
    redu_free(got);
    redu_sandbox_ssh *removed;
    T_OK(redu_sandboxes_remove_ssh_key(c, id, fp, NULL, &removed, NULL));
    /* the fingerprint's + and / are sent encoded, so they arrive as they are */
    char *js_fp = t_js_str(fp);
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).query.get('fingerprint') === %s", js_fp));
    free(js_fp);
    T_EQ_INT(removed->keys_count, 0);
    redu_free(removed);
    redu_free(added);
    T_OK(redu_sandboxes_add_ssh_key(c, id, KEY, NULL, &added, NULL));
    redu_free(added);
    redu_sandbox_ssh *none;
    T_OK(redu_sandboxes_remove_all_ssh_keys(c, id, NULL, &none, NULL));
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).query.get('all') === 'true'"));
    T_EQ_STR(none->server, "stopped");
    T_EQ_INT(none->keys_count, 0);
    redu_free(none);
    free(id);
}

TEST(a_change_of_keys_that_answers_202_is_waited_on_ssh_keys_and_ssh_revoke_for_every_key) {
    redu_client *c = t_client(NULL);
    t_eval("fake.streams = true");
    char *id = plain_sandbox();
    t_eval("fake.pendingChange.ssh = 1");
    redu_sandbox_ssh *a;
    T_OK(redu_sandboxes_add_ssh_key(c, id, KEY, NULL, &a, NULL));
    T_EQ_INT(a->keys_count, 1);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', new RegExp('/requests/sandbox-ssh-keys-%s$')).length", id), 2);
    redu_free(a);
    t_eval("fake.pendingChange.ssh = 1");
    redu_wait_options w = {0};
    w.no_wait = 1;
    redu_pending *p;
    T_OK(redu_sandboxes_remove_all_ssh_keys(c, id, &w, &a, &p));
    T_NULL(a);
    char wf[256];
    snprintf(wf, sizeof wf, "sandbox-ssh-revoke-%s", id);
    T_EQ_STR(p->workflow_id, wf);
    T_EQ_INT(redu_request_kind_of(p->workflow_id), REDU_REQUEST_SSH_KEYS);
    snprintf(wf, sizeof wf, "sandbox-ssh-keys-%s", id);
    T_EQ_INT(redu_request_kind_of(wf), REDU_REQUEST_SSH_KEYS);
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, p->workflow_id, 0, &st));
    T_ASSERT(st->done && st->kind == REDU_REQUEST_SSH_KEYS && st->ssh && st->ssh->keys_count == 0);
    redu_free(st);
    redu_free(p);
    free(id);
}

TEST(a_key_redu_refuses_400_validation_error_and_the_line_is_not_echoed) {
    redu_client *c = t_client(NULL);
    t_eval("fake.streams = true");
    char *id = plain_sandbox();
    redu_sandbox_ssh *s;
    redu_error *e = redu_sandboxes_add_ssh_key(c, id, "-----BEGIN OPENSSH PRIVATE KEY----- abc", NULL, &s, NULL);
    T_ASSERT(e != NULL);
    T_EQ_STR(e->code, "validation_error");
    T_ASSERT(!err_mentions(e, "PRIVATE KEY"));
    redu_free(e);
    T_ERR(redu_sandboxes_add_ssh_key(c, id, "", NULL, &s, NULL), 0, "invalid_argument");
    free(id);
}

TEST(open_ssh_201_with_the_url_the_one_time_token_known_hosts_and_a_ready_ssh_command) {
    redu_client *c = t_client(NULL);
    t_eval("fake.streams = true");
    char *id = plain_sandbox();
    redu_ssh_session_input in = {REDU_INT(600)};
    redu_ssh_session *o;
    T_OK(redu_sandboxes_open_ssh(c, id, &in, NULL, &o, NULL));
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.at(-1).body) === JSON.stringify({ idle_timeout_s: 600 })"));
    T_EQ_STR(o->kind, "websocket");
    char *tok = t_eval_str("return fake.sessionTokens.at(-1)");
    T_EQ_STR(o->token, tok);
    T_EQ_INT(o->idle_timeout_s, 600);
    T_EQ_INT(o->subprotocols_count, 2);
    T_EQ_STR(o->user, "root");
    T_CONTAINS(o->ssh, o->token);
    T_ASSERT(o->known_hosts_count > 0);
    free(tok);
    redu_free(o);
    T_OK(redu_sandboxes_open_ssh(c, id, NULL, NULL, &o, NULL));
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).body === undefined"));
    redu_free(o);
    free(id);
}

TEST(open_ssh_a_202_is_opened_again_up_to_session_open_attempts_in_all_wait_false_hands_it_back) {
    redu_client *c = t_client(NULL);
    t_eval("fake.streams = true");
    char *id = plain_sandbox();
    t_eval("fake.pendingSessions = 1");
    redu_ssh_session *o;
    T_OK(redu_sandboxes_open_ssh(c, id, NULL, NULL, &o, NULL));
    char *tok = t_eval_str("return fake.sessionTokens.at(-1)");
    T_EQ_STR(o->token, tok);
    free(tok);
    redu_free(o);
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/ssh$/).length"), 2);
    t_eval("fake.pendingSessions = %d", REDU_SESSION_OPEN_ATTEMPTS);
    redu_error *e = redu_sandboxes_open_ssh(c, id, NULL, NULL, &o, NULL);
    T_ASSERT(e != NULL);
    T_EQ_INT(e->status, 202);
    T_EQ_STR(e->code, "still_pending");
    T_ASSERT(e->workflow_id && strncmp(e->workflow_id, "sandbox-stream-ssh-", 19) == 0);
    redu_free(e);
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/ssh$/).length"), 2 + REDU_SESSION_OPEN_ATTEMPTS);
    t_eval("fake.pendingSessions = 1");
    redu_open_ssh_options no = {1};
    redu_pending *p;
    T_OK(redu_sandboxes_open_ssh(c, id, NULL, &no, &o, &p));
    T_NULL(o);
    T_EQ_STR(p->status, "pending");
    T_ASSERT(strncmp(p->workflow_id, "sandbox-stream-ssh-", 19) == 0);
    redu_free(p);
    free(id);
}

TEST(an_answer_this_client_does_not_know_never_carries_the_token_into_the_error) {
    redu_client *c = t_client(NULL);
    t_eval("fake.streams = true");
    char *id = plain_sandbox();
    t_eval("fake.inject({ method: 'POST', path: /\\/ssh$/, respond: { status: 200, json: { token: 'tok-should-not-leak' } } })");
    redu_ssh_session *o;
    redu_error *e = redu_sandboxes_open_ssh(c, id, NULL, NULL, &o, NULL);
    T_ASSERT(e != NULL);
    T_EQ_STR(e->code, "unexpected_answer");
    T_ASSERT(!err_mentions(e, "tok-should-not-leak"));
    redu_free(e);
    free(id);
}

/* ---- the terminal over the platform's websocket (lifecycle-templates-secrets-ssh.test.ts) ------------------------- */

TEST(any_live_sandbox_private_ones_included_kind_websocket_its_size_and_idle_timeout_sent) {
    redu_client *c = t_client(NULL);
    t_eval("fake.streams = true");
    char *id = plain_sandbox();
    redu_terminal_input in = {REDU_INT(120), REDU_INT(40), REDU_INT(300)};
    redu_opened_terminal *o;
    T_OK(redu_sandboxes_open_terminal(c, id, &in, NULL, &o, NULL));
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.at(-1).body) === "
                         "JSON.stringify({ cols: 120, rows: 40, idle_timeout_s: 300 })"));
    T_EQ_INT(o->kind, REDU_TERMINAL_WEBSOCKET);
    const redu_terminal_session *t = o->session;
    T_ASSERT(t != NULL);
    T_EQ_STR(t->kind, "websocket");
    char *tok = t_eval_str("return fake.sessionTokens.at(-1)");
    T_EQ_STR(t->token, tok);
    free(tok);
    T_EQ_INT(t->idle_timeout_s, 300);
    T_ASSERT(strncmp(t->url, "wss://", 6) == 0);
    T_ASSERT(t->note && *t->note);
    redu_free(o);
    redu_terminal_closed *cl;
    T_OK(redu_sandboxes_close_terminal(c, id, NULL, &cl, NULL));
    T_EQ_STR(cl->platform_terminals, "ended");
    T_ASSERT(cl->has_platform_terminals_ended);
    T_EQ_INT(cl->platform_terminals_ended, 1);
    T_ASSERT(cl->platform_terminals_note && *cl->platform_terminals_note);
    redu_free(cl);
    free(id);
}

TEST(websocket_terminal_a_202_is_opened_again_wait_false_hands_it_back) {
    redu_client *c = t_client(NULL);
    t_eval("fake.streams = true");
    char *id = plain_sandbox();
    t_eval("fake.pendingSessions = 2");
    redu_opened_terminal *o;
    T_OK(redu_sandboxes_open_terminal(c, id, NULL, NULL, &o, NULL));
    T_EQ_INT(o->kind, REDU_TERMINAL_WEBSOCKET);
    T_EQ_STR(o->session->kind, "websocket");
    redu_free(o);
    T_EQ_INT(t_eval_int("return fake.requestsTo('POST', /\\/terminal$/).length"), 3);
    t_eval("fake.pendingSessions = 1");
    redu_wait_options w = {0};
    w.no_wait = 1;
    redu_pending *p;
    T_OK(redu_sandboxes_open_terminal(c, id, NULL, &w, &o, &p));
    T_NULL(o);
    T_ASSERT(strncmp(p->workflow_id, "sandbox-stream-terminal-", 24) == 0);
    T_NULL(p->password);
    redu_free(p);
    free(id);
}

TEST(without_it_a_public_sandbox_still_gets_the_web_terminal_a_close_says_the_platforms_terminals_were_not_closed) {
    redu_client *c = t_client(NULL);
    char *id = public_sandbox();
    redu_opened_terminal *o;
    T_OK(redu_sandboxes_open_terminal(c, id, NULL, NULL, &o, NULL));
    T_EQ_INT(o->kind, REDU_TERMINAL_WEB);
    T_EQ_STR(o->terminal->kind, "web");
    char *pw = t_eval_str("return fake.passwords.at(-1)");
    T_EQ_STR(o->terminal->password, pw);
    free(pw);
    redu_free(o);
    redu_terminal_closed *cl;
    T_OK(redu_sandboxes_close_terminal(c, id, NULL, &cl, NULL));
    T_EQ_STR(cl->terminal, "stopped");
    T_EQ_STR(cl->platform_terminals, "not_closed");
    redu_free(cl);
    free(id);
}

/* ---- error codes (lifecycle-templates-secrets-ssh.test.ts) -------------------------------------------------------- */

TEST(redus_own_5xx_codes_of_these_routes_are_sandbox_answer_codes) {
    const char *codes[] = {"idle_pause_outcome_unknown", "usage_not_current", "secrets_failed",
                           "secrets_outcome_unknown", "ssh_failed", "ssh_outcome_unknown"};
    for (size_t i = 0; i < sizeof codes / sizeof *codes; i++) {
        if (!redu_is_sandbox_answer_code(codes[i])) T_FAIL("%s is not a sandbox answer code", codes[i]);
    }
}
