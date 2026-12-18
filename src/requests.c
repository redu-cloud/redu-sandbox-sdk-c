/* Requests that answered 202: their kinds, one read, and the wait until they end. */
#include "internal.h"

#include <ctype.h>

static int is_uuidish(const char *s, size_t n) {
    if (n != 36) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!(isxdigit((unsigned char)c) || c == '-')) return 0;
    }
    return 1;
}

/* rest is exactly "<36>" (one id) or "<36>-<36>" (two). */
static int one_id(const char *rest) { return is_uuidish(rest, strlen(rest)); }
static int two_ids(const char *rest) {
    size_t n = strlen(rest);
    return n == 73 && rest[36] == '-' && is_uuidish(rest, 36) && is_uuidish(rest + 37, 36);
}

static int starts(const char *s, const char *p) { return strncmp(s, p, strlen(p)) == 0; }

redu_request_kind redu_request_kind_of(const char *workflow_id) {
    if (!workflow_id) return REDU_REQUEST_UNKNOWN;
    char id[256];
    size_t n = strlen(workflow_id);
    if (n >= sizeof id) return REDU_REQUEST_UNKNOWN;
    for (size_t i = 0; i <= n; i++) id[i] = (char)tolower((unsigned char)workflow_id[i]);
    if (starts(id, "sandbox-create-")) return REDU_REQUEST_CREATE;
    if (starts(id, "sandbox-delete-")) return REDU_REQUEST_DELETE;
    if (starts(id, "sandbox-dns-add-")) return REDU_REQUEST_ADD_PUBLIC_NAME;
    if (starts(id, "sandbox-dns-remove-")) return REDU_REQUEST_REMOVE_PUBLIC_NAME;
    if (starts(id, "sandbox-terminal-")) return REDU_REQUEST_TERMINAL;
    if (starts(id, "sandbox-extend-")) return REDU_REQUEST_EXTEND;
    if (starts(id, "sandbox-state-")) return REDU_REQUEST_STATE;
    if (starts(id, "sandbox-fork-")) return REDU_REQUEST_FORK;
    if (starts(id, "sandbox-resize-")) return REDU_REQUEST_RESIZE;
    if (starts(id, "sandbox-egress-rules-")) return REDU_REQUEST_CHANGE_EGRESS;
    if (starts(id, "sandbox-lifecycle-")) return REDU_REQUEST_LIFECYCLE;
    if (starts(id, "sandbox-secrets-")) return REDU_REQUEST_SECRETS;
    if (starts(id, "sandbox-ssh-keys-") || starts(id, "sandbox-ssh-revoke-")) return REDU_REQUEST_SSH_KEYS;
    /* a build's start only: its read and its delete are not requests read there */
    if (starts(id, "sandbox-template-build-") && one_id(id + strlen("sandbox-template-build-")))
        return REDU_REQUEST_TEMPLATE_BUILD;
    if (starts(id, "sandbox-template-delete-") && two_ids(id + strlen("sandbox-template-delete-")))
        return REDU_REQUEST_DELETE_TEMPLATE;
    /* a take is sandbox-snapshot-<sandbox id>, a delete sandbox-snapshot-delete-<snapshot id>-<uuid>: told apart by their
     * whole shapes */
    if (starts(id, "sandbox-snapshot-delete-") && two_ids(id + strlen("sandbox-snapshot-delete-")))
        return REDU_REQUEST_DELETE_SNAPSHOT;
    if (starts(id, "sandbox-snapshot-") && one_id(id + strlen("sandbox-snapshot-"))) return REDU_REQUEST_TAKE_SNAPSHOT;
    return REDU_REQUEST_UNKNOWN;
}

const char *redu_request_kind_name(redu_request_kind k) {
    switch (k) {
    case REDU_REQUEST_CREATE: return "create";
    case REDU_REQUEST_DELETE: return "delete";
    case REDU_REQUEST_ADD_PUBLIC_NAME: return "add_public_name";
    case REDU_REQUEST_REMOVE_PUBLIC_NAME: return "remove_public_name";
    case REDU_REQUEST_TERMINAL: return "terminal";
    case REDU_REQUEST_EXTEND: return "extend";
    case REDU_REQUEST_STATE: return "state";
    case REDU_REQUEST_FORK: return "fork";
    case REDU_REQUEST_TAKE_SNAPSHOT: return "take_snapshot";
    case REDU_REQUEST_DELETE_SNAPSHOT: return "delete_snapshot";
    case REDU_REQUEST_RESIZE: return "resize";
    case REDU_REQUEST_CHANGE_EGRESS: return "change_egress";
    case REDU_REQUEST_LIFECYCLE: return "lifecycle";
    case REDU_REQUEST_SECRETS: return "secrets";
    case REDU_REQUEST_SSH_KEYS: return "ssh_keys";
    case REDU_REQUEST_TEMPLATE_BUILD: return "template_build";
    case REDU_REQUEST_DELETE_TEMPLATE: return "delete_template";
    case REDU_REQUEST_OPEN_TERMINAL: return "open_terminal";
    case REDU_REQUEST_CLOSE_TERMINAL: return "close_terminal";
    default: return NULL;
    }
}

int64_t redu_request_limit_ms(redu_request_kind k) {
    const int64_t m = 60000;
    switch (k) {
    case REDU_REQUEST_CREATE: return 40 * m;
    case REDU_REQUEST_DELETE: return 30 * m;
    case REDU_REQUEST_ADD_PUBLIC_NAME: return 20 * m;
    case REDU_REQUEST_REMOVE_PUBLIC_NAME: return 15 * m;
    case REDU_REQUEST_TERMINAL: case REDU_REQUEST_OPEN_TERMINAL: case REDU_REQUEST_CLOSE_TERMINAL: return 30 * m;
    case REDU_REQUEST_EXTEND: return 10 * m;
    case REDU_REQUEST_STATE: return 35 * m;
    case REDU_REQUEST_FORK: return 45 * m;
    case REDU_REQUEST_TAKE_SNAPSHOT: return 40 * m;
    case REDU_REQUEST_DELETE_SNAPSHOT: return 30 * m;
    case REDU_REQUEST_RESIZE: return 20 * m;
    case REDU_REQUEST_CHANGE_EGRESS: return 15 * m;
    case REDU_REQUEST_LIFECYCLE: return 25 * m;
    case REDU_REQUEST_SECRETS: return 55 * m;
    case REDU_REQUEST_SSH_KEYS: return 170 * m;
    case REDU_REQUEST_TEMPLATE_BUILD: return 12 * m;
    case REDU_REQUEST_DELETE_TEMPLATE: return 10 * m;
    default: return 40 * m;
    }
}

redu_error *redu__pending_out(const redu__resp *r, redu_pending **pending) {
    if (!pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    redu__arena *a;
    redu_pending *p = redu__result_new(sizeof *p, &a);
    p->json = redu__json_parse(a, r->body, r->len);
    p->status = redu__get_str(a, p->json, "status");
    p->workflow_id = redu__get_str(a, p->json, "workflow_id");
    p->message = redu__get_str(a, p->json, "message");
    p->username = redu__get_str(a, p->json, "username");
    p->password = redu__get_str(a, p->json, "password");
    p->note = redu__get_str(a, p->json, "note");
    *pending = p;
    return NULL;
}

static int obj_str(const redu_json *v, const char *k) { return redu__json_is_str(redu_json_get(v, k)); }

redu_error *redu_get_request(redu_client *c, const char *workflow_id, redu_request_state **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(workflow_id, "workflow_id");
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/requests/%s", workflow_id);
    redu_request_kind kind = redu_request_kind_of(workflow_id);
    redu__req req;
    memset(&req, 0, sizeof req);
    /* redu holds this read up to 10 s while the request runs: never cut it before the read's own minimum */
    req.timeout_ms = c->request_timeout_ms > REDU_REQUEST_READ_MIN_TIMEOUT_MS ? c->request_timeout_ms
                                                                             : REDU_REQUEST_READ_MIN_TIMEOUT_MS;
    redu__resp *r;
    e = redu__request(c, "GET", path, &req, &r);
    if (e) {
        redu__error_set_workflow(e, workflow_id);
        free(path);
        return e;
    }
    const redu_json *b = r->json;
    redu__arena *a = r->arena;
    redu_request_state *st = redu__result_in(a, sizeof *st);
    st->workflow_id = redu__strdup(a, workflow_id);
    st->kind = kind;
    st->json = b;
    int s = r->status, ok = 0;
    if (s == 202 && redu__is_pending(b)) {
        st->done = 0;
        st->message = redu__get_str(a, b, "message");
        ok = 1;
    } else if ((s == 201 && (kind == REDU_REQUEST_CREATE || kind == REDU_REQUEST_FORK) && obj_str(b, "id")) ||
               (s == 200 && (kind == REDU_REQUEST_EXTEND || kind == REDU_REQUEST_RESIZE) && obj_str(b, "id"))) {
        redu_sandbox *sb = redu__alloc(a, sizeof *sb);
        redu__parse_sandbox(a, b, sb);
        /* a create that carried a first command: its outcome as create gives it (exec, or exec_error) */
        if (kind == REDU_REQUEST_CREATE) redu__with_exec(a, sb, 0);
        st->sandbox = sb;
        ok = 1;
    } else if (s == 201 && kind == REDU_REQUEST_ADD_PUBLIC_NAME && obj_str(b, "domain")) {
        redu_public_name *pn = redu__alloc(a, sizeof *pn);
        redu__parse_public_name(a, b, pn);
        st->name = pn;
        ok = 1;
    } else if (s == 204 && (kind == REDU_REQUEST_DELETE || kind == REDU_REQUEST_REMOVE_PUBLIC_NAME ||
                            kind == REDU_REQUEST_DELETE_SNAPSHOT || kind == REDU_REQUEST_DELETE_TEMPLATE)) {
        ok = 1;
    } else if (s == 201 && kind == REDU_REQUEST_TERMINAL && obj_str(b, "url")) {
        st->kind = REDU_REQUEST_OPEN_TERMINAL;
        ok = 1;
    } else if (s == 200 && kind == REDU_REQUEST_TERMINAL && obj_str(b, "terminal")) {
        st->kind = REDU_REQUEST_CLOSE_TERMINAL;
        ok = 1;
    } else if (s == 200 && kind == REDU_REQUEST_STATE && obj_str(b, "action")) {
        ok = 1;
    } else if (s == 201 && kind == REDU_REQUEST_TAKE_SNAPSHOT && obj_str(b, "id") && obj_str(b, "sandbox_id")) {
        ok = 1;
    } else if (s == 200 && kind == REDU_REQUEST_CHANGE_EGRESS && obj_str(b, "id") &&
               redu__json_is_obj(redu_json_get(b, "egress"))) {
        ok = 1;
    } else if (s == 200 && kind == REDU_REQUEST_LIFECYCLE && obj_str(b, "id") &&
               redu__json_is_bool(redu_json_get(b, "idle_pause_changeable"))) {
        ok = 1;
    } else if (s == 200 && kind == REDU_REQUEST_SECRETS && obj_str(b, "id") &&
               redu__json_is_arr(redu_json_get(b, "secrets"))) {
        ok = 1;
    } else if (s == 200 && kind == REDU_REQUEST_SSH_KEYS && obj_str(b, "id") &&
               redu__json_is_arr(redu_json_get(b, "keys"))) {
        ok = 1;
    } else if (s == 201 && kind == REDU_REQUEST_TEMPLATE_BUILD && obj_str(b, "id") && obj_str(b, "image") &&
               obj_str(b, "status")) {
        ok = 1;
    }
    if (!ok) {
        redu_error *u;
        if (kind == REDU_REQUEST_TERMINAL) {
            /* a terminal's answers may carry its password: never copied into an error's details */
            u = redu__errorf(s, "unexpected_answer",
                             "redu answered HTTP %d to the request with a body this client does not recognise.", s);
            redu__error_set_where(u, "GET", path);
        } else {
            u = redu__unexpected(r, "GET", path, "the request");
        }
        redu__error_set_workflow(u, workflow_id);
        redu__resp_free(r);
        free(path);
        return u;
    }
    if (st->done == 0 && !(s == 202)) st->done = 1;
    if (s != 202) redu__request_state_fill(a, st, s, b);
    redu__resp_release(r);
    free(path);
    *out = st;
    return NULL;
}

static const char *later_hint(redu_request_kind k) {
    switch (k) {
    case REDU_REQUEST_CREATE: return " Do not create another sandbox meanwhile, or there will be two.";
    case REDU_REQUEST_FORK: return " Do not fork again meanwhile, or there will be two copies.";
    case REDU_REQUEST_TAKE_SNAPSHOT: return " The snapshot may still be taken: list_snapshots shows it once it is.";
    case REDU_REQUEST_RESIZE:
        return " Do not resize it again meanwhile (409 resize_busy): get shows its size once it is resized.";
    case REDU_REQUEST_CHANGE_EGRESS:
        return " Do not change its egress rules again meanwhile (409 egress_change_busy): get shows its rules once they "
               "are changed.";
    case REDU_REQUEST_LIFECYCLE:
        return " Do not change its lifecycle again meanwhile (409 lifecycle_busy): get_lifecycle shows it once it is "
               "changed.";
    case REDU_REQUEST_SECRETS:
        return " Do not change its secrets again meanwhile (409 secrets_change_busy): get lists them (names and hosts) "
               "once they are changed.";
    case REDU_REQUEST_SSH_KEYS:
        return " Do not change its SSH keys again meanwhile (409 ssh_keys_busy): get_ssh shows its keys once they are "
               "changed.";
    case REDU_REQUEST_TEMPLATE_BUILD:
        return " Do not build it again meanwhile: list_template_builds lists it once it is accepted.";
    default: return "";
    }
}

redu_error *redu_wait_for_request(redu_client *c, const char *workflow_id, int64_t timeout_ms,
                                  redu_request_state **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(workflow_id, "workflow_id");
    if (e) return e;
    redu_request_kind kind = redu_request_kind_of(workflow_id);
    int64_t limit = timeout_ms > 0 ? timeout_ms : redu_request_limit_ms(kind);
    int64_t deadline = redu__now_ms() + limit;
    int failed_once = 0;
    redu_error *last = NULL;
    for (;;) {
        int64_t started = redu__now_ms();
        redu_request_state *st = NULL;
        e = redu_get_request(c, workflow_id, &st);
        if (!e) {
            failed_once = 0;
            redu_free(last);
            last = NULL;
            if (st->done) {
                *out = st;
                return NULL;
            }
            redu_free(st);
        } else if (redu__code_is(e, "rate_limited") || redu__is_no_answer(e)) {
            redu_free(last);
            last = e;
        } else if (redu__code_is(e, "sandbox_request_failed") && !failed_once) {
            /* redu's own 500 cannot say whether the read failed or the request did: read once more */
            failed_once = 1;
            redu_free(last);
            last = e;
        } else {
            redu_free(last);
            return e;
        }
        int64_t rest = c->poll_interval_ms - (redu__now_ms() - started);
        if (rest < 0) rest = 0;
        if (redu__now_ms() + rest > deadline) {
            char hint[512];
            snprintf(hint, sizeof hint, "Read it later with redu_get_request or redu_wait_for_request.%s",
                     later_hint(kind));
            redu_error *t = redu__errorf(last ? last->status : 202, "wait_timeout",
                                         "The request was still running after %lld s of waiting.",
                                         (long long)((limit + 500) / 1000));
            redu__error_set_hint(t, hint);
            char *path = redu__path("/v1/sandboxes/requests/%s", workflow_id);
            redu__error_set_where(t, "GET", path);
            free(path);
            redu__error_set_workflow(t, workflow_id);
            redu_free(last);
            return t;
        }
        redu__sleep_ms(rest);
    }
}
