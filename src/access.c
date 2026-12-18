/* Ways in: public names, the web terminal, terminals and SSH through the platform, SSH keys, and secrets bound to hosts. */
#include "internal.h"

/* ---- answer shapes ------------------------------------------------------------------------------------------------ */

static int is_obj_with_str(const redu_json *v, const char *key) {
    return redu__json_is_obj(v) && redu__json_is_str(redu_json_get(v, key));
}

/* A session through the platform's websocket carries its one-time token. */
static int is_session(const redu_json *v) {
    const redu_json *k = redu_json_get(v, "kind");
    return redu__json_is_obj(v) && redu__json_is_str(k) && !strcmp(k->text, "websocket") &&
           redu__json_is_str(redu_json_get(v, "url")) && redu__json_is_str(redu_json_get(v, "token"));
}

static int is_secrets(const redu_json *v) {
    return is_obj_with_str(v, "id") && redu__json_is_arr(redu_json_get(v, "secrets"));
}

static int is_ssh(const redu_json *v) {
    return is_obj_with_str(v, "id") && redu__json_is_arr(redu_json_get(v, "keys"));
}

static int is_public_name(const redu_json *v) { return is_obj_with_str(v, "domain"); }
static int is_closed(const redu_json *v) { return is_obj_with_str(v, "terminal"); }

/* An id the API gives as a string or a number, as its text. */
static const char *id_text(const redu_json *v, const char *key) {
    const redu_json *x = redu_json_get(v, key);
    return x && (x->type == REDU_JSON_STRING || x->type == REDU_JSON_NUMBER) ? x->text : NULL;
}

static void fill_terminal(redu__arena *a, const redu_json *v, redu_terminal *t) {
    t->kind = redu__get_str(a, v, "kind");
    t->dns_id = id_text(v, "dns_id");
    t->domain = redu__get_str(a, v, "domain");
    redu__get_int(v, "port", &t->port);
    t->url = redu__get_str(a, v, "url");
    t->username = redu__get_str(a, v, "username");
    t->password = redu__get_str(a, v, "password");
    t->note = redu__get_str(a, v, "note");
    t->json = v;
}

redu_terminal *redu__parse_terminal(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_terminal *t = redu__alloc(a, sizeof *t);
    fill_terminal(a, v, t);
    return t;
}

static void fill_closed(redu__arena *a, const redu_json *v, redu_terminal_closed *t) {
    t->id = redu__get_str(a, v, "id");
    t->terminal = redu__get_str(a, v, "terminal");
    t->stopped = redu__get_bool(v, "stopped");
    t->dns_id = id_text(v, "dns_id");
    t->note = redu__get_str(a, v, "note");
    t->hint = redu__get_str(a, v, "hint");
    t->platform_terminals = redu__get_str(a, v, "platform_terminals");
    t->has_platform_terminals_ended = redu__get_int(v, "platform_terminals_ended", &t->platform_terminals_ended);
    t->platform_terminals_note = redu__get_str(a, v, "platform_terminals_note");
    t->json = v;
}

redu_terminal_closed *redu__parse_terminal_closed(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_terminal_closed *t = redu__alloc(a, sizeof *t);
    fill_closed(a, v, t);
    return t;
}

static void fill_secrets(redu__arena *a, const redu_json *v, redu_sandbox_secrets *s) {
    s->id = redu__get_str(a, v, "id");
    redu__parse_secret_views(a, redu_json_get(v, "secrets"), &s->secrets, &s->secrets_count);
    s->json = v;
}

redu_sandbox_secrets *redu__parse_sandbox_secrets(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_sandbox_secrets *s = redu__alloc(a, sizeof *s);
    fill_secrets(a, v, s);
    return s;
}

static void fill_ssh(redu__arena *a, const redu_json *v, redu_sandbox_ssh *s) {
    s->id = redu__get_str(a, v, "id");
    s->server = redu__get_str(a, v, "server");
    const redu_json *keys = redu_json_get(v, "keys");
    if (redu__json_is_arr(keys)) {
        redu_ssh_key *k = redu__alloc(a, (keys->n ? keys->n : 1) * sizeof *k);
        for (size_t i = 0; i < keys->n; i++) {
            const redu_json *it = keys->items[i];
            k[i].type = redu__get_str(a, it, "type");
            k[i].fingerprint = redu__get_str(a, it, "fingerprint");
            k[i].comment = redu__get_str(a, it, "comment");
            k[i].json = it;
        }
        s->keys = k;
        s->keys_count = keys->n;
    }
    const redu_json *hk = redu_json_get(v, "host_keys");
    if (redu__json_is_arr(hk)) {
        redu_ssh_host_key *h = redu__alloc(a, (hk->n ? hk->n : 1) * sizeof *h);
        for (size_t i = 0; i < hk->n; i++) {
            const redu_json *it = hk->items[i];
            h[i].type = redu__get_str(a, it, "type");
            h[i].fingerprint = redu__get_str(a, it, "fingerprint");
            h[i].key = redu__get_str(a, it, "key");
            h[i].json = it;
        }
        s->host_keys = h;
        s->host_keys_count = hk->n;
    }
    s->known_hosts = redu__get_strs(a, v, "known_hosts", &s->known_hosts_count);
    const redu_json *cn = redu_json_get(v, "connect");
    if (redu__json_is_obj(cn)) {
        s->connect.user = redu__get_str(a, cn, "user");
        s->connect.host_key_alias = redu__get_str(a, cn, "host_key_alias");
        s->connect.ssh = redu__get_str(a, cn, "ssh");
        s->connect.ssh_config = redu__get_str(a, cn, "ssh_config");
        s->connect.note = redu__get_str(a, cn, "note");
        s->connect.json = cn;
    }
    s->json = v;
}

redu_sandbox_ssh *redu__parse_sandbox_ssh(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_sandbox_ssh *s = redu__alloc(a, sizeof *s);
    fill_ssh(a, v, s);
    return s;
}

/* The fields every session through the platform's websocket has (redu_stream_session, redu_ssh_session). */
#define FILL_STREAM(a, v, s)                                                                                     \
    do {                                                                                                         \
        (s)->id = redu__get_str((a), (v), "id");                                                                 \
        (s)->kind = redu__get_str((a), (v), "kind");                                                             \
        (s)->session_id = redu__get_str((a), (v), "session_id");                                                 \
        (s)->url = redu__get_str((a), (v), "url");                                                               \
        (s)->token = redu__get_str((a), (v), "token");                                                           \
        (s)->protocol = redu__get_str((a), (v), "protocol");                                                     \
        (s)->subprotocols = redu__get_strs((a), (v), "subprotocols", &(s)->subprotocols_count);                  \
        (s)->expires_at = redu__get_str((a), (v), "expires_at");                                                 \
        redu__get_int((v), "idle_timeout_s", &(s)->idle_timeout_s);                                              \
        (s)->note = redu__get_str((a), (v), "note");                                                             \
        (s)->json = (v);                                                                                         \
    } while (0)

/* ---- the shared path of a change: its answer, its request's end, or its 202 --------------------------------------- */

static int64_t wait_ms(const redu_wait_options *o) { return o && o->wait_timeout_ms.set ? o->wait_timeout_ms.value : 0; }

typedef const void *(*state_result_fn)(const redu_request_state *st);
static const void *state_name(const redu_request_state *st) { return st->name; }
static const void *state_closed(const redu_request_state *st) { return st->closed; }
static const void *state_secrets(const redu_request_state *st) { return st->secrets; }
static const void *state_ssh(const redu_request_state *st) { return st->ssh; }

/*
 * One change: sent once (never again on a lost answer; 429 rate_limited after its Retry-After), then either its answer
 * (*r, when its status is ok_status and ok(body) holds), the end of the request a 202 started (*st, done, of kind
 * want, its result_of set; want UNKNOWN and result_of NULL: any end), or the 202 handed back (*pending, no_wait).
 */
static redu_error *change(redu_client *c, const char *method, const char *path, const char *body, const char *key,
                          const redu_wait_options *o, int ok_status, int (*ok)(const redu_json *),
                          redu_request_kind want, state_result_fn result_of, const char *what, redu__resp **r_out,
                          redu_request_state **st_out, redu_pending **pending) {
    *r_out = NULL;
    *st_out = NULL;
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = body;
    req.idempotency_key = key && *key ? key : NULL;
    redu__resp *r;
    redu_error *e = redu__request(c, method, path, &req, &r);
    if (e) return e;
    if (r->status == ok_status && (!ok || ok(r->json))) {
        *r_out = r;
        return NULL;
    }
    if (r->status == 202 && redu__is_pending(r->json)) {
        if (o && o->no_wait) {
            e = redu__pending_out(r, pending);
            redu__resp_free(r);
            return e;
        }
        redu_request_state *st;
        e = redu_wait_for_request(c, redu__get_str(r->arena, r->json, "workflow_id"), wait_ms(o), &st);
        if (e) {
            redu__resp_free(r);
            return e;
        }
        if (st->done && (want == REDU_REQUEST_UNKNOWN || st->kind == want) && (!result_of || result_of(st))) {
            redu__resp_free(r);
            *st_out = st;
            return NULL;
        }
        redu_free(st);
    }
    e = redu__unexpected(r, method, path, what);
    redu__resp_free(r);
    return e;
}

static redu_error *no_pending_out(const redu_wait_options *o, redu_pending **pending) {
    if (pending) *pending = NULL;
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    return NULL;
}

/* ---- public names ------------------------------------------------------------------------------------------------- */

redu_error *redu_sandboxes_add_public_name(redu_client *c, const char *id, const redu_public_name_input *in,
                                           const redu_add_public_name_options *o, redu_public_name **out,
                                           redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (!in) return redu__invalid("add_public_name takes an input with a port.");
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    redu__jw_key(&b, "port");
    redu__jw_int(&b, in->port);
    redu__jw_kstr(&b, "domain", in->domain);
    redu__jw_end_obj(&b);
    redu_wait_options w;
    memset(&w, 0, sizeof w);
    if (o) {
        w.no_wait = o->no_wait;
        w.wait_timeout_ms = o->wait_timeout_ms;
    }
    char *path = redu__path("/v1/sandboxes/%s/dns", id);
    redu__resp *r;
    redu_request_state *st;
    e = change(c, "POST", path, b.data, o ? o->idempotency_key : NULL, &w, 201, is_public_name,
               REDU_REQUEST_ADD_PUBLIC_NAME, state_name, "the public name", &r, &st, pending);
    redu__buf_free(&b);
    free(path);
    if (e) return e;
    if (r) {
        redu_public_name *n = redu__result_in(r->arena, sizeof *n);
        redu__parse_public_name(r->arena, r->json, n);
        redu__resp_release(r);
        *out = n;
    } else if (st) {
        /* the request's own arena holds the name: a result made in it owns it */
        redu_public_name *n = redu__result_in(redu__result_arena(st), sizeof *n);
        *n = *st->name;
        *out = n;
    }
    return NULL;
}

redu_error *redu_sandboxes_remove_public_name(redu_client *c, const char *id, const char *dns_id,
                                              const redu_wait_options *o, redu_pending **pending) {
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = redu__check_seg(dns_id, "dns_id");
    if (!e) e = no_pending_out(o, pending);
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/%s/dns/%s", id, dns_id);
    redu__resp *r;
    redu_request_state *st;
    e = change(c, "DELETE", path, NULL, NULL, o, 204, NULL, REDU_REQUEST_UNKNOWN, NULL, "the removal", &r, &st,
               pending);
    free(path);
    if (e) return e;
    redu__resp_free(r);
    redu_free(st);
    return NULL;
}

/* ---- terminals ---------------------------------------------------------------------------------------------------- */

/* A terminal's open that ended in no answer this client knows: never its body (it may carry a password or a token). */
static redu_error *open_unknown(int status, const char *path, const char *what, const char *workflow_id) {
    redu_error *e = redu__errorf(status, "unexpected_answer",
                                 "redu answered HTTP %d to %s with a body this client does not recognise.", status, what);
    redu__error_set_where(e, "POST", path);
    redu__error_set_workflow(e, workflow_id);
    return e;
}

static redu_error *open_still_pending(const char *message, const char *hint, const char *path,
                                      const char *workflow_id) {
    redu_error *e = redu__error_new(202, "still_pending", message, hint);
    redu__error_set_where(e, "POST", path);
    redu__error_set_workflow(e, workflow_id);
    return e;
}

static const char *nonempty(const char *s) { return s && *s ? s : NULL; }

redu_error *redu_sandboxes_open_terminal(redu_client *c, const char *id, const redu_terminal_input *in,
                                         const redu_wait_options *o, redu_opened_terminal **out,
                                         redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = no_pending_out(o, pending);
    if (e) return e;
    /* only the fields given; none: no body at all (the web terminal takes none of them) */
    redu__buf b;
    redu__buf_init(&b);
    if (in && (in->cols.set || in->rows.set || in->idle_timeout_s.set)) {
        redu__jw_obj(&b);
        redu__jw_kint(&b, "cols", in->cols);
        redu__jw_kint(&b, "rows", in->rows);
        redu__jw_kint(&b, "idle_timeout_s", in->idle_timeout_s);
        redu__jw_end_obj(&b);
    }
    char *path = redu__path("/v1/sandboxes/%s/terminal", id);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = b.data;
    int status = 0;
    char wf[256] = "";
    redu_opened_terminal *res = NULL;
    for (int attempt = 1; attempt <= REDU_SESSION_OPEN_ATTEMPTS; attempt++) {
        if (attempt > 1) redu__sleep_ms(c->poll_interval_ms);
        redu__resp *r;
        e = redu__request(c, "POST", path, &req, &r);
        if (e) break;
        status = r->status;
        const redu_json *v = r->json;
        if (status == 201 && is_session(v)) {
            res = redu__result_in(r->arena, sizeof *res);
            redu_terminal_session *s = redu__alloc(r->arena, sizeof *s);
            FILL_STREAM(r->arena, v, s);
            res->kind = REDU_TERMINAL_WEBSOCKET;
            res->session = s;
            res->json = v;
            redu__resp_release(r);
            break;
        }
        if (status == 201 && is_obj_with_str(v, "url")) {
            res = redu__result_in(r->arena, sizeof *res);
            res->kind = REDU_TERMINAL_WEB;
            res->terminal = redu__parse_terminal(r->arena, v);
            res->json = v;
            redu__resp_release(r);
            break;
        }
        if (status == 202 && redu__is_pending(v) && redu__json_is_str(redu_json_get(v, "password"))) {
            /* the web terminal: its password now, its url at the request's end */
            if (o && o->no_wait) {
                e = redu__pending_out(r, pending);
                redu__resp_free(r);
                break;
            }
            snprintf(wf, sizeof wf, "%s", redu__get_str(r->arena, v, "workflow_id"));
            redu_request_state *st;
            e = redu_wait_for_request(c, wf, wait_ms(o), &st);
            if (e) {
                redu__resp_free(r);
                break;
            }
            if (st->done && st->kind == REDU_REQUEST_OPEN_TERMINAL && st->terminal) {
                redu__arena *a = redu__result_arena(st);
                redu_terminal *t = redu__alloc(a, sizeof *t);
                *t = *st->terminal;
                t->password = redu__strdup(a, redu__get_str(r->arena, v, "password"));
                if (!nonempty(t->username)) t->username = redu__strdup(a, redu__get_str(r->arena, v, "username"));
                if (!nonempty(t->note)) t->note = redu__strdup(a, redu__get_str(r->arena, v, "note"));
                res = redu__result_in(a, sizeof *res);
                res->kind = REDU_TERMINAL_WEB;
                res->terminal = t;
                res->json = st->json;
                redu__resp_free(r);
                break;
            }
            redu_free(st);
            redu__resp_free(r);
            break;
        }
        if (status == 202 && redu__is_pending(v)) {
            /* a terminal over the websocket that was not ready within redu's wait: its token is not kept, open it again */
            if (o && o->no_wait) {
                e = redu__pending_out(r, pending);
                redu__resp_free(r);
                break;
            }
            snprintf(wf, sizeof wf, "%s", redu__get_str(r->arena, v, "workflow_id"));
            redu__resp_free(r);
            if (attempt < REDU_SESSION_OPEN_ATTEMPTS) continue;
            char msg[128];
            snprintf(msg, sizeof msg, "redu had no terminal ready after %d tries.", REDU_SESSION_OPEN_ATTEMPTS);
            e = open_still_pending(msg, "A suspended sandbox is woken first, which can take a minute or two: open the "
                                        "terminal again in a moment.", path, wf);
            break;
        }
        redu__resp_free(r);
        break;
    }
    if (!e && !res && !(pending && *pending)) e = open_unknown(status, path, "the terminal's open", *wf ? wf : NULL);
    redu__buf_free(&b);
    free(path);
    if (e) {
        redu_free(res);
        return e;
    }
    *out = res;
    return NULL;
}

redu_error *redu_sandboxes_close_terminal(redu_client *c, const char *id, const redu_wait_options *o,
                                          redu_terminal_closed **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = no_pending_out(o, pending);
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/%s/terminal", id);
    redu__resp *r;
    redu_request_state *st;
    /* no body: the route refuses any field */
    e = change(c, "DELETE", path, NULL, NULL, o, 200, is_closed, REDU_REQUEST_CLOSE_TERMINAL, state_closed,
               "the terminal's close", &r, &st, pending);
    free(path);
    if (e) return e;
    if (r) {
        redu_terminal_closed *t = redu__result_in(r->arena, sizeof *t);
        fill_closed(r->arena, r->json, t);
        redu__resp_release(r);
        *out = t;
    } else if (st) {
        redu_terminal_closed *t = redu__result_in(redu__result_arena(st), sizeof *t);
        *t = *st->closed;
        *out = t;
    }
    return NULL;
}

/* ---- secrets bound to hosts --------------------------------------------------------------------------------------- */

static redu_error *change_secrets(redu_client *c, const char *method, const char *id, const char *body,
                                  const redu_wait_options *o, redu_sandbox_secrets **out, redu_pending **pending) {
    char *path = redu__path("/v1/sandboxes/%s/secrets", id);
    redu__resp *r;
    redu_request_state *st;
    redu_error *e = change(c, method, path, body, NULL, o, 200, is_secrets, REDU_REQUEST_SECRETS, state_secrets,
                           "the change of secrets", &r, &st, pending);
    free(path);
    if (e) return e;
    if (r) {
        redu_sandbox_secrets *s = redu__result_in(r->arena, sizeof *s);
        fill_secrets(r->arena, r->json, s);
        redu__resp_release(r);
        *out = s;
    } else if (st) {
        redu_sandbox_secrets *s = redu__result_in(redu__result_arena(st), sizeof *s);
        *s = *st->secrets;
        *out = s;
    }
    return NULL;
}

redu_error *redu_sandboxes_set_secrets(redu_client *c, const char *id, const redu_secret_input *secrets, size_t count,
                                       const redu_wait_options *o, redu_sandbox_secrets **out,
                                       redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (!secrets && count) return redu__invalid("secrets must be a list of { name, value, hosts }.");
    if ((e = no_pending_out(o, pending))) return e;
    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    e = redu__jw_secrets(&b, "secrets", secrets, count);
    redu__jw_end_obj(&b);
    if (!e) e = change_secrets(c, "PUT", id, b.data, o, out, pending);
    /* the body holds the values: wiped before it is freed */
    if (b.data) memset(b.data, 0, b.cap);
    redu__buf_free(&b);
    return e;
}

redu_error *redu_sandboxes_remove_secrets(redu_client *c, const char *id, const redu_wait_options *o,
                                          redu_sandbox_secrets **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = no_pending_out(o, pending);
    if (e) return e;
    return change_secrets(c, "DELETE", id, NULL, o, out, pending);
}

/* ---- SSH ---------------------------------------------------------------------------------------------------------- */

redu_error *redu_sandboxes_get_ssh(redu_client *c, const char *id, redu_sandbox_ssh **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/%s/ssh", id);
    redu__resp *r;
    e = redu__read(c, path, "the sandbox's SSH", NULL, &r);
    if (!e && (r->status != 200 || !is_ssh(r->json))) {
        e = redu__unexpected(r, "GET", path, "the sandbox's SSH");
        redu__resp_free(r);
    }
    free(path);
    if (e) return e;
    redu_sandbox_ssh *s = redu__result_in(r->arena, sizeof *s);
    fill_ssh(r->arena, r->json, s);
    redu__resp_release(r);
    *out = s;
    return NULL;
}

/* A change of the keys at path (owned, freed here). */
static redu_error *change_ssh(redu_client *c, const char *method, char *path, const char *body,
                              const redu_wait_options *o, redu_sandbox_ssh **out, redu_pending **pending) {
    redu__resp *r;
    redu_request_state *st;
    redu_error *e = change(c, method, path, body, NULL, o, 200, is_ssh, REDU_REQUEST_SSH_KEYS, state_ssh,
                           "the change of SSH keys", &r, &st, pending);
    free(path);
    if (e) return e;
    if (r) {
        redu_sandbox_ssh *s = redu__result_in(r->arena, sizeof *s);
        fill_ssh(r->arena, r->json, s);
        redu__resp_release(r);
        *out = s;
    } else if (st) {
        redu_sandbox_ssh *s = redu__result_in(redu__result_arena(st), sizeof *s);
        *s = *st->ssh;
        *out = s;
    }
    return NULL;
}

redu_error *redu_sandboxes_add_ssh_key(redu_client *c, const char *id, const char *key, const redu_wait_options *o,
                                       redu_sandbox_ssh **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    if (!key || !*key) return redu__invalid("key must be one public key: the one line of a .pub file.");
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = no_pending_out(o, pending);
    if (e) return e;
    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    redu__jw_kstr(&b, "key", key);
    redu__jw_end_obj(&b);
    e = change_ssh(c, "POST", redu__path("/v1/sandboxes/%s/ssh/keys", id), b.data, o, out, pending);
    redu__buf_free(&b);
    return e;
}

redu_error *redu_sandboxes_remove_ssh_key(redu_client *c, const char *id, const char *fingerprint,
                                          const redu_wait_options *o, redu_sandbox_ssh **out,
                                          redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = redu__check_seg(fingerprint, "fingerprint");
    if (!e) e = no_pending_out(o, pending);
    if (e) return e;
    /* a fingerprint's + and / are sent encoded, so they arrive as they are */
    return change_ssh(c, "DELETE", redu__path("/v1/sandboxes/%s/ssh/keys?fingerprint=%s", id, fingerprint), NULL, o,
                      out, pending);
}

redu_error *redu_sandboxes_remove_all_ssh_keys(redu_client *c, const char *id, const redu_wait_options *o,
                                               redu_sandbox_ssh **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = no_pending_out(o, pending);
    if (e) return e;
    return change_ssh(c, "DELETE", redu__path("/v1/sandboxes/%s/ssh/keys?all=true", id), NULL, o, out, pending);
}

redu_error *redu_sandboxes_open_ssh(redu_client *c, const char *id, const redu_ssh_session_input *in,
                                    const redu_open_ssh_options *o, redu_ssh_session **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    redu__buf b;
    redu__buf_init(&b);
    if (in && in->idle_timeout_s.set) {
        redu__jw_obj(&b);
        redu__jw_kint(&b, "idle_timeout_s", in->idle_timeout_s);
        redu__jw_end_obj(&b);
    }
    char *path = redu__path("/v1/sandboxes/%s/ssh", id);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = b.data;
    int status = 0, done = 0;
    char wf[256] = "";
    redu_ssh_session *res = NULL;
    for (int attempt = 1; attempt <= REDU_SESSION_OPEN_ATTEMPTS && !done; attempt++) {
        if (attempt > 1) redu__sleep_ms(c->poll_interval_ms);
        redu__resp *r;
        e = redu__request(c, "POST", path, &req, &r);
        if (e) break;
        status = r->status;
        const redu_json *v = r->json;
        if (status == 201 && is_session(v)) {
            redu__arena *a = r->arena;
            res = redu__result_in(a, sizeof *res);
            FILL_STREAM(a, v, res);
            res->user = redu__get_str(a, v, "user");
            res->host_key_alias = redu__get_str(a, v, "host_key_alias");
            res->known_hosts = redu__get_strs(a, v, "known_hosts", &res->known_hosts_count);
            res->ssh = redu__get_str(a, v, "ssh");
            redu__resp_release(r);
            break;
        }
        if (status == 202 && redu__is_pending(v)) {
            if (o && o->no_wait) {
                e = redu__pending_out(r, pending);
                redu__resp_free(r);
                break;
            }
            snprintf(wf, sizeof wf, "%s", redu__get_str(r->arena, v, "workflow_id"));
            redu__resp_free(r);
            continue;
        }
        redu__resp_free(r);
        done = 1;
    }
    if (!e && !res && !(pending && *pending)) {
        if (status == 202) {
            char msg[128];
            snprintf(msg, sizeof msg, "redu had no SSH connection ready after %d tries.", REDU_SESSION_OPEN_ATTEMPTS);
            e = open_still_pending(msg, "A suspended sandbox is woken first, which can take a minute or two: open it "
                                        "again in a moment.", path, *wf ? wf : NULL);
        } else {
            /* never the body: a 201 carries the session's token */
            e = open_unknown(status, path, "the SSH connection's open", NULL);
        }
    }
    redu__buf_free(&b);
    free(path);
    if (e) return e;
    *out = res;
    return NULL;
}
