/* Templates built from container images: build, list, read, cancel, delete. */
#include "internal.h"

/* ---- answer shapes ----------------------------------------------------------------------------------------------- */

static void parse_build_into(redu__arena *a, const redu_json *v, redu_template_build *b) {
    b->id = redu__get_str(a, v, "id");
    b->name = redu__get_str(a, v, "name");
    b->image = redu__get_str(a, v, "image");
    b->status = redu__get_str(a, v, "status");
    b->template_id = redu__get_str(a, v, "template_id");
    b->digest = redu__get_str(a, v, "digest");
    b->error = redu__get_str(a, v, "error");
    b->has_size_bytes = redu__get_int(v, "size_bytes", &b->size_bytes);
    b->has_vcpus = redu__get_int(v, "vcpus", &b->vcpus);
    b->has_memory_mb = redu__get_int(v, "memory_mb", &b->memory_mb);
    b->has_disk_gb = redu__get_int(v, "disk_gb", &b->disk_gb);
    b->cancel_requested = redu__get_bool(v, "cancel_requested");
    b->created_at = redu__get_str(a, v, "created_at");
    b->started_at = redu__get_str(a, v, "started_at");
    b->finished_at = redu__get_str(a, v, "finished_at");
    b->price = redu__parse_snapshot_price(a, redu_json_get(v, "price"));
    b->log = redu__get_str(a, v, "log");
    b->json = v;
}

redu_template_build *redu__parse_template_build(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_template_build *b = redu__alloc(a, sizeof *b);
    parse_build_into(a, v, b);
    return b;
}

/* A build carries its id, image and status. */
static int is_build(const redu_json *v) {
    return redu__json_is_obj(v) && redu__json_is_str(redu_json_get(v, "id")) &&
           redu__json_is_str(redu_json_get(v, "image")) && redu__json_is_str(redu_json_get(v, "status"));
}

/* An error that would show the registry password (an answer that repeated it) is replaced by one without it. */
static redu_error *without_password(redu_error *e, const char *password) {
    if (!e || !password || !*password) return e;
    int shown = (e->message && strstr(e->message, password)) || (e->hint && strstr(e->hint, password));
    if (!shown && e->details) {
        char *t = redu_json_text(e->details);
        shown = t && strstr(t, password) != NULL;
        redu_free(t);
    }
    if (!shown) return e;
    redu_error *safe = redu__errorf(e->status, e->code,
                                    "redu's answer to the template build repeated its registry password, so this "
                                    "client does not show it (HTTP %d).", e->status);
    redu__error_set_where(safe, e->method, e->path);
    redu__error_set_workflow(safe, e->workflow_id);
    redu_free(e);
    return safe;
}

/* ---- build, list, read ------------------------------------------------------------------------------------------- */

static redu_error *build_template(redu_client *c, const redu_template_build_input *in, const redu_wait_options *o,
                                  redu_template_build **out, redu_pending **pending) {
    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    redu__jw_kstr(&b, "name", in->name);
    redu__jw_kstr(&b, "image", in->image);
    redu__jw_kint(&b, "vcpus", in->vcpus);
    redu__jw_kint(&b, "memory_mb", in->memory_mb);
    redu__jw_kint(&b, "disk_gb", in->disk_gb);
    if (in->registry_auth) {
        redu__jw_key(&b, "registry_auth");
        redu__jw_obj(&b);
        redu__jw_kstr(&b, "username", in->registry_auth->username);
        redu__jw_kstr(&b, "password", in->registry_auth->password);
        redu__jw_end_obj(&b);
    }
    redu__jw_end_obj(&b);

    const char *path = "/v1/sandboxes/templates/builds";
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = b.data;
    redu__resp *r;
    /* sent once, with no Idempotency-Key: one build runs at a time per account, so a repeat never starts two */
    redu_error *e = redu__request(c, "POST", path, &req, &r);
    /* the body held the password: wiped before it is freed */
    if (b.data) memset(b.data, 0, b.len);
    redu__buf_free(&b);
    if (e) return e;
    if (r->status == 201 && is_build(r->json)) {
        redu_template_build *t = redu__result_in(r->arena, sizeof *t);
        parse_build_into(r->arena, r->json, t);
        redu__resp_release(r);
        *out = t;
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
        if (st->done && st->kind == REDU_REQUEST_TEMPLATE_BUILD && st->build) {
            /* the request's own arena holds the build: hand back a build result that owns it */
            redu_template_build *t = redu__result_in(redu__result_arena(st), sizeof *t);
            *t = *st->build;
            redu__resp_free(r);
            *out = t;
            return NULL;
        }
        redu_free(st);
    }
    e = redu__unexpected(r, "POST", path, "the template build");
    redu__resp_free(r);
    return e;
}

redu_error *redu_sandboxes_build_template(redu_client *c, const redu_template_build_input *in,
                                          const redu_wait_options *o, redu_template_build **out,
                                          redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    if (!in || !in->name || !in->image) return redu__invalid("build_template takes an input with a name and an image.");
    /* never the password itself in a refusal */
    if (in->registry_auth && (!in->registry_auth->username || !in->registry_auth->password))
        return redu__invalid("registry_auth must have a username and a password, both strings.");
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    redu_error *e = build_template(c, in, o, out, pending);
    return without_password(e, in->registry_auth ? in->registry_auth->password : NULL);
}

redu_error *redu_sandboxes_list_template_builds(redu_client *c, redu_template_build_list **out) {
    *out = NULL;
    const char *path = "/v1/sandboxes/templates/builds";
    redu__resp *r;
    redu_error *e = redu__read(c, path, "the template builds", NULL, &r);
    if (e) return e;
    const redu_json *arr = redu_json_get(r->json, "builds");
    if (r->status != 200 || !redu__json_is_obj(r->json) || !redu__json_is_arr(arr)) {
        e = redu__unexpected(r, "GET", path, "the template builds");
        redu__resp_free(r);
        return e;
    }
    redu__arena *a = r->arena;
    redu_template_build_list *l = redu__result_in(a, sizeof *l);
    redu_template_build *items = redu__alloc(a, (arr->n ? arr->n : 1) * sizeof *items);
    for (size_t i = 0; i < arr->n; i++) parse_build_into(a, arr->items[i], &items[i]);
    l->items = items;
    l->count = arr->n;
    l->json = r->json;
    redu__resp_release(r);
    *out = l;
    return NULL;
}

redu_error *redu_sandboxes_get_template_build(redu_client *c, const char *build_id, redu_template_build **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(build_id, "build_id");
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/templates/builds/%s", build_id);
    redu__resp *r;
    e = redu__read(c, path, "the template build", NULL, &r);
    if (!e && (r->status != 200 || !is_build(r->json))) {
        e = redu__unexpected(r, "GET", path, "the template build");
        redu__resp_free(r);
    }
    free(path);
    if (e) return e;
    redu_template_build *t = redu__result_in(r->arena, sizeof *t);
    parse_build_into(r->arena, r->json, t);
    redu__resp_release(r);
    *out = t;
    return NULL;
}

/* ---- cancel and delete ------------------------------------------------------------------------------------------- */

redu_error *redu_sandboxes_cancel_template_build(redu_client *c, const char *build_id,
                                                 redu_template_build_cancel **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(build_id, "build_id");
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/templates/builds/%s", build_id);
    redu__resp *r;
    /* no body: the API refuses any field */
    e = redu__request(c, "DELETE", path, NULL, &r);
    if (e) { free(path); return e; }
    redu__arena *a = r->arena;
    const redu_json *b = r->json;
    const char *status = redu__get_str(a, b, "status");
    if (r->status == 204 ||
        (r->status == 202 &&
         (redu__is_pending(b) || (status && (!strcmp(status, "cancelling") || !strcmp(status, "finishing")))))) {
        redu_template_build_cancel *x = redu__result_in(a, sizeof *x);
        x->id = redu__strdup(a, build_id);
        if (r->status == 204) {
            x->status = "forgotten";
        } else if (redu__is_pending(b)) {
            x->status = "pending";
            x->workflow_id = redu__get_str(a, b, "workflow_id");
            x->message = redu__get_str(a, b, "message");
            x->json = b;
        } else {
            if (redu__json_is_str(redu_json_get(b, "id"))) x->id = redu__get_str(a, b, "id");
            x->status = status;
            x->message = redu__get_str(a, b, "message");
            x->hint = redu__get_str(a, b, "hint");
            x->json = b;
        }
        redu__resp_release(r);
        free(path);
        *out = x;
        return NULL;
    }
    e = redu__unexpected(r, "DELETE", path, "the template build's cancel");
    redu__resp_free(r);
    free(path);
    return e;
}

redu_error *redu_sandboxes_delete_template(redu_client *c, const char *template_id, const redu_wait_options *o,
                                           redu_pending **pending) {
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(template_id, "template_id");
    if (e) return e;
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    char *path = redu__path("/v1/sandboxes/templates/%s", template_id);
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
    e = redu__unexpected(r, "DELETE", path, "the template's delete");
    redu__resp_free(r);
    free(path);
    return e;
}
