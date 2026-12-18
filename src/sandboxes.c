/* Templates, and a sandbox's create, read, list and delete. */
#include "internal.h"

redu_error *redu_sandboxes_templates(redu_client *c, redu_template_list **out) {
    *out = NULL;
    const char *path = "/v1/sandboxes/templates";
    redu__resp *r;
    redu_error *e = redu__read(c, path, "the templates", NULL, &r);
    if (e) return e;
    const redu_json *arr = redu_json_get(r->json, "templates");
    if (r->status != 200 || !redu__json_is_arr(arr)) {
        e = redu__unexpected(r, "GET", path, "the templates");
        redu__resp_free(r);
        return e;
    }
    redu__arena *a = r->arena;
    redu_template_list *l = redu__result_in(a, sizeof *l);
    redu_template *items = redu__alloc(a, (arr->n ? arr->n : 1) * sizeof *items);
    for (size_t i = 0; i < arr->n; i++) redu__parse_template(a, arr->items[i], &items[i]);
    l->items = items;
    l->count = arr->n;
    l->json = r->json;
    redu__resp_release(r);
    *out = l;
    return NULL;
}

redu_error *redu_sandboxes_list(redu_client *c, redu_sandbox_list **out) {
    *out = NULL;
    const char *path = "/v1/sandboxes";
    redu__resp *r;
    redu_error *e = redu__read(c, path, "the list of sandboxes", NULL, &r);
    if (e) return e;
    const redu_json *arr = redu_json_get(r->json, "sandboxes");
    if (r->status != 200 || !redu__json_is_arr(arr)) {
        e = redu__unexpected(r, "GET", path, "the list");
        redu__resp_free(r);
        return e;
    }
    redu__arena *a = r->arena;
    redu_sandbox_list *l = redu__result_in(a, sizeof *l);
    redu_sandbox *items = redu__alloc(a, (arr->n ? arr->n : 1) * sizeof *items);
    for (size_t i = 0; i < arr->n; i++) redu__parse_sandbox(a, arr->items[i], &items[i]);
    l->items = items;
    l->count = arr->n;
    l->json = r->json;
    redu__resp_release(r);
    *out = l;
    return NULL;
}

redu_error *redu_sandboxes_get(redu_client *c, const char *id, redu_sandbox **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/%s", id);
    redu__resp *r;
    e = redu__read(c, path, "the sandbox", NULL, &r);
    if (!e && (r->status != 200 || !redu__json_is_str(redu_json_get(r->json, "id")))) {
        e = redu__unexpected(r, "GET", path, "the sandbox");
        redu__resp_free(r);
    }
    free(path);
    if (e) return e;
    redu_sandbox *s = redu__result_in(r->arena, sizeof *s);
    redu__parse_sandbox(r->arena, r->json, s);
    redu__resp_release(r);
    *out = s;
    return NULL;
}

/* The ran of a first command that did not end as asked, by its code. */
static redu_ran create_exec_ran(const char *code) {
    static const char *const no[] = {"exec_not_started", "sandbox_not_running", "sandbox_busy", "denied_by_sandbox_rules"};
    for (size_t i = 0; i < sizeof no / sizeof *no; i++) if (!strcmp(code, no[i])) return REDU_RAN_NO;
    if (!strcmp(code, "exec_result_lost")) return REDU_RAN_YES;
    return REDU_RAN_UNKNOWN;
}

static redu_error *embedded(redu__arena *a, const char *code, redu_ran ran, const char *message, const char *hint,
                            const redu_json *details) {
    redu_error *e = redu__alloc(a, sizeof *e);
    e->status = 201;
    e->code = redu__strdup(a, code);
    e->message = redu__strdup(a, message);
    e->hint = redu__strdup(a, hint);
    e->ran = ran;
    e->method = "POST";
    e->path = "/v1/sandboxes";
    e->details = details;
    return e;
}

void redu__with_exec(redu__arena *a, redu_sandbox *s, int asked) {
    /* a sandbox read once already (a request's read gave it) is left as it is */
    if (s->exec_error) return;
    const redu_json *raw = redu_json_get(s->json, "exec");
    if (!raw) {
        if (!asked) return;
        s->exec = NULL;
        s->exec_error = embedded(a, "unexpected_answer", REDU_RAN_UNKNOWN,
                                 "redu answered the create without what became of its first command.",
                                 "The sandbox was made. The command may have run: check its effects with exec before "
                                 "running it again.", NULL);
        return;
    }
    if (redu__json_is_obj(raw) && redu__json_has(raw, "error")) {
        const redu_json *err = redu_json_get(raw, "error");
        const char *code = redu__get_str(a, err, "code");
        if (!code || !*code) code = "unexpected_answer";
        const char *message = redu__get_str(a, err, "message");
        /* the rest of its error object */
        const redu_json *details = NULL;
        if (redu__json_is_obj(err)) {
            redu__buf b;
            redu__buf_init(&b);
            int any = 0;
            redu__jw_obj(&b);
            for (size_t i = 0; i < err->n; i++) {
                if (!strcmp(err->keys[i], "code") || !strcmp(err->keys[i], "message") || !strcmp(err->keys[i], "hint"))
                    continue;
                redu__jw_key(&b, err->keys[i]);
                redu__jw_value(&b, err->items[i]);
                any = 1;
            }
            redu__jw_end_obj(&b);
            if (any) details = redu__json_parse(a, b.data, b.len);
            redu__buf_free(&b);
        }
        s->exec = NULL;
        s->exec_error = embedded(a, code, create_exec_ran(code),
                                 message ? message : "The sandbox was made, and its first command did not end as asked.",
                                 redu__get_str(a, err, "hint"), details);
        return;
    }
    if (redu__json_is_obj(raw) && redu__json_has(raw, "exit_code")) return; /* its result, as exec gives it */
    s->exec = NULL;
    s->exec_error = embedded(a, "unexpected_answer", REDU_RAN_UNKNOWN,
                             "redu answered the create's first command with a body this client does not recognise.",
                             "The sandbox was made. The command may have run: check its effects with exec before running "
                             "it again.", raw);
}

redu_error *redu_sandboxes_create(redu_client *c, const redu_create_sandbox_input *in, const redu_create_options *o,
                                  redu_sandbox **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    if (!in) return redu__invalid("create takes an input with a template or a snapshot.");
    if ((in->template_name != NULL) == (in->snapshot != NULL))
        return redu__invalid("Give exactly one of template_name (a name or id from templates) and snapshot (an id from "
                             "list_snapshots).");
    if (in->snapshot && (in->vcpus.set || in->memory_mb.set || in->disk_gb.set))
        return redu__invalid("A sandbox made from a snapshot has the snapshot's size: leave out vcpus, memory_mb and "
                             "disk_gb.");
    if (in->snapshot && in->volumes)
        return redu__invalid("A sandbox made from a snapshot cannot be given volumes at its create: create it from a "
                             "template.");
    if (in->is_public.set && in->is_public.value && in->network_id)
        return redu__invalid("Give is_public or network_id, not both: public puts the sandbox on your default network.");
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");

    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    if (in->template_name) redu__jw_kstr(&b, "template", in->template_name);
    else redu__jw_kstr(&b, "snapshot", in->snapshot);
    redu__jw_kstr(&b, "name", in->name);
    redu__jw_kint(&b, "timeout_s", in->timeout_s);
    redu__jw_kenv(&b, "env", in->env, in->env_count);
    redu__jw_kbool(&b, "public", in->is_public);
    redu__jw_knum(&b, "max_spend", in->max_spend);
    redu__jw_egress(&b, "egress", in->egress);
    redu__jw_kint(&b, "vcpus", in->vcpus);
    redu__jw_kint(&b, "memory_mb", in->memory_mb);
    redu__jw_kint(&b, "disk_gb", in->disk_gb);
    redu__jw_kstr(&b, "network_id", in->network_id);
    if (in->volumes) {
        redu__jw_key(&b, "volumes");
        redu__jw_arr(&b);
        for (size_t i = 0; i < in->volumes_count; i++) {
            redu__jw_obj(&b);
            redu__jw_kstr(&b, "id", in->volumes[i].id);
            redu__jw_kstr(&b, "mount_path", in->volumes[i].mount_path);
            redu__jw_kbool(&b, "format", in->volumes[i].format);
            redu__jw_end_obj(&b);
        }
        redu__jw_end_arr(&b);
    }
    redu__jw_kint(&b, "idle_pause_s", in->idle_pause_s);
    if (in->secrets) {
        redu_error *e = redu__jw_secrets(&b, "secrets", in->secrets, in->secrets_count);
        if (e) { redu__buf_free(&b); return e; }
    }
    redu__jw_kbool(&b, "free", in->free_sandbox);
    int asked = in->exec != NULL;
    if (asked) {
        redu__jw_key(&b, "exec");
        redu_error *e = redu__command_body(in->exec, "create's exec", &b);
        if (e) { redu__buf_free(&b); return e; }
    }
    redu__jw_end_obj(&b);

    const char *path = "/v1/sandboxes";
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = b.data;
    req.idempotency_key = o && o->idempotency_key && *o->idempotency_key ? o->idempotency_key : NULL;
    redu__resp *r;
    redu_error *e = redu__request(c, "POST", path, &req, &r);
    redu__buf_free(&b);
    if (e) return e;
    if (r->status == 201 && redu__json_is_str(redu_json_get(r->json, "id"))) {
        redu_sandbox *s = redu__result_in(r->arena, sizeof *s);
        redu__parse_sandbox(r->arena, r->json, s);
        if (s->direct) {
            /* the endpoint is kept for commands, and left on the result as `direct` only; its token never stays in
             * the result's JSON, so a log of redu_json_text(s->json) never shows it */
            if (redu__direct_learn(c, s->id, redu_json_get(r->json, "direct")))
                redu__direct_saw_expires_at(c, s->id, s->expires_at);
            else
                s->direct = NULL;
            redu__json_remove(r->json, "direct");
        }
        redu__with_exec(r->arena, s, asked);
        redu__resp_release(r);
        *out = s;
        return NULL;
    }
    if (r->status == 202 && redu__is_pending(r->json)) {
        if (o && o->no_wait) {
            e = redu__pending_out(r, pending);
            redu__resp_free(r);
            return e;
        }
        const char *wf = redu__get_str(r->arena, r->json, "workflow_id");
        redu_request_state *st;
        e = redu_wait_for_request(c, wf, o && o->wait_timeout_ms.set ? o->wait_timeout_ms.value : 0, &st);
        if (e) { redu__resp_free(r); return e; }
        if (st->done && st->kind == REDU_REQUEST_CREATE && st->sandbox) {
            /* the request's own arena holds the sandbox: hand back a sandbox result that owns it */
            redu__arena *a = redu__result_arena(st);
            redu_sandbox *s = redu__result_in(a, sizeof *s);
            *s = *st->sandbox;
            redu__with_exec(a, s, asked);
            /* st's header still points at the same arena: drop st's own claim by keeping only s */
            *out = s;
            redu__resp_free(r);
            return NULL;
        }
        redu_free(st);
    }
    e = redu__unexpected(r, "POST", path, "the create");
    redu__resp_free(r);
    return e;
}

redu_error *redu_sandboxes_delete(redu_client *c, const char *id, const redu_wait_options *o, redu_pending **pending) {
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    char *path = redu__path("/v1/sandboxes/%s", id);
    /* its direct endpoint forgotten first: none of its commands goes there again */
    redu__direct_forget(c, id);
    redu__resp *r;
    /* no body: the API refuses any field */
    e = redu__request(c, "DELETE", path, NULL, &r);
    if (e) { free(path); return e; }
    if (r->status == 204) {
        redu__resp_free(r);
        free(path);
        return NULL;
    }
    if (r->status == 202 && redu__is_pending(r->json)) {
        if (o && o->no_wait) {
            e = redu__pending_out(r, pending);
        } else {
            redu_request_state *st;
            e = redu_wait_for_request(c, redu__get_str(r->arena, r->json, "workflow_id"),
                                      o && o->wait_timeout_ms.set ? o->wait_timeout_ms.value : 0, &st);
            if (!e) redu_free(st);
        }
        redu__resp_free(r);
        free(path);
        return e;
    }
    e = redu__unexpected(r, "DELETE", path, "the delete");
    redu__resp_free(r);
    free(path);
    return e;
}
