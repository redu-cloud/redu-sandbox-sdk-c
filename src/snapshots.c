/* Snapshots and fork: take, list, read and delete snapshots, and a sandbox copied while it runs. */
#include "internal.h"

/* ---- answer shapes ----------------------------------------------------------------------------------------------- */

const redu_snapshot_price *redu__parse_snapshot_price(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_snapshot_price *p = redu__alloc(a, sizeof *p);
    p->currency = redu__get_str(a, v, "currency");
    redu__get_num(v, "per_gb_month", &p->per_gb_month);
    /* null while its size is not known */
    p->has_per_month = redu__get_num(v, "per_month", &p->per_month);
    p->json = v;
    return p;
}

static void parse_snapshot_into(redu__arena *a, const redu_json *v, redu_snapshot *s) {
    s->id = redu__get_str(a, v, "id");
    s->name = redu__get_str(a, v, "name");
    s->sandbox_id = redu__get_str(a, v, "sandbox_id");
    s->template_name = redu__get_str(a, v, "template");
    s->status = redu__get_str(a, v, "status");
    s->has_vcpus = redu__get_int(v, "vcpus", &s->vcpus);
    s->has_memory_mb = redu__get_int(v, "memory_mb", &s->memory_mb);
    s->has_disk_gb = redu__get_int(v, "disk_gb", &s->disk_gb);
    s->has_size_bytes = redu__get_int(v, "size_bytes", &s->size_bytes);
    s->created_at = redu__get_str(a, v, "created_at");
    s->price = redu__parse_snapshot_price(a, redu_json_get(v, "price"));
    s->json = v;
}

redu_snapshot *redu__parse_snapshot(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_snapshot *s = redu__alloc(a, sizeof *s);
    parse_snapshot_into(a, v, s);
    return s;
}

/* A snapshot carries the sandbox it was taken of; a sandbox never does. */
static int is_snapshot(const redu_json *v) {
    return redu__json_is_obj(v) && redu__json_is_str(redu_json_get(v, "id")) &&
           redu__json_is_str(redu_json_get(v, "sandbox_id"));
}

/* ---- snapshots --------------------------------------------------------------------------------------------------- */

redu_error *redu_sandboxes_take_snapshot(redu_client *c, const char *id, const redu_take_snapshot_input *in,
                                         const redu_take_snapshot_options *o, redu_snapshot **out,
                                         redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");

    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    if (in) redu__jw_kstr(&b, "name", in->name);
    redu__jw_end_obj(&b);

    char *path = redu__path("/v1/sandboxes/%s/snapshots", id);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = b.data;
    req.idempotency_key = o && o->idempotency_key && *o->idempotency_key ? o->idempotency_key : NULL;
    redu__resp *r;
    /* sent once: a take whose answer was lost may have taken the snapshot */
    e = redu__request(c, "POST", path, &req, &r);
    redu__buf_free(&b);
    if (e) { free(path); return e; }
    if (r->status == 201 && is_snapshot(r->json)) {
        redu_snapshot *s = redu__result_in(r->arena, sizeof *s);
        parse_snapshot_into(r->arena, r->json, s);
        redu__resp_release(r);
        free(path);
        *out = s;
        return NULL;
    }
    if (r->status == 202 && redu__is_pending(r->json)) {
        if (o && o->no_wait) {
            e = redu__pending_out(r, pending);
            redu__resp_free(r);
            free(path);
            return e;
        }
        const char *wf = redu__get_str(r->arena, r->json, "workflow_id");
        redu_request_state *st;
        e = redu_wait_for_request(c, wf, o && o->wait_timeout_ms.set ? o->wait_timeout_ms.value : 0, &st);
        if (e) { redu__resp_free(r); free(path); return e; }
        if (st->done && st->kind == REDU_REQUEST_TAKE_SNAPSHOT && st->snapshot) {
            /* the request's own arena holds the snapshot: hand back a snapshot result that owns it */
            redu_snapshot *s = redu__result_in(redu__result_arena(st), sizeof *s);
            *s = *st->snapshot;
            redu__resp_free(r);
            free(path);
            *out = s;
            return NULL;
        }
        redu_free(st);
    }
    e = redu__unexpected(r, "POST", path, "the snapshot's take");
    redu__resp_free(r);
    free(path);
    return e;
}

redu_error *redu_sandboxes_list_snapshots(redu_client *c, redu_snapshot_list **out) {
    *out = NULL;
    const char *path = "/v1/sandboxes/snapshots";
    redu__resp *r;
    redu_error *e = redu__read(c, path, "the list of snapshots", NULL, &r);
    if (e) return e;
    const redu_json *arr = redu_json_get(r->json, "snapshots");
    if (r->status != 200 || !redu__json_is_obj(r->json) || !redu__json_is_arr(arr)) {
        e = redu__unexpected(r, "GET", path, "the list of snapshots");
        redu__resp_free(r);
        return e;
    }
    redu__arena *a = r->arena;
    redu_snapshot_list *l = redu__result_in(a, sizeof *l);
    redu_snapshot *items = redu__alloc(a, (arr->n ? arr->n : 1) * sizeof *items);
    for (size_t i = 0; i < arr->n; i++) parse_snapshot_into(a, arr->items[i], &items[i]);
    l->items = items;
    l->count = arr->n;
    l->json = r->json;
    redu__resp_release(r);
    *out = l;
    return NULL;
}

redu_error *redu_sandboxes_get_snapshot(redu_client *c, const char *snapshot_id, redu_snapshot **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(snapshot_id, "snapshot_id");
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/snapshots/%s", snapshot_id);
    redu__resp *r;
    e = redu__read(c, path, "the snapshot", NULL, &r);
    if (!e && (r->status != 200 || !is_snapshot(r->json))) {
        e = redu__unexpected(r, "GET", path, "the snapshot");
        redu__resp_free(r);
    }
    free(path);
    if (e) return e;
    redu_snapshot *s = redu__result_in(r->arena, sizeof *s);
    parse_snapshot_into(r->arena, r->json, s);
    redu__resp_release(r);
    *out = s;
    return NULL;
}

redu_error *redu_sandboxes_delete_snapshot(redu_client *c, const char *snapshot_id, const redu_wait_options *o,
                                           redu_pending **pending) {
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(snapshot_id, "snapshot_id");
    if (e) return e;
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    char *path = redu__path("/v1/sandboxes/snapshots/%s", snapshot_id);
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
    e = redu__unexpected(r, "DELETE", path, "the snapshot's delete");
    redu__resp_free(r);
    free(path);
    return e;
}

/* ---- fork -------------------------------------------------------------------------------------------------------- */

redu_error *redu_sandboxes_fork(redu_client *c, const char *id, const redu_fork_sandbox_input *in,
                                const redu_fork_options *o, redu_sandbox **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");

    /* only the fields given, as given: redu checks them (timeout_s 0 is its 400) */
    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    if (in) {
        redu__jw_kstr(&b, "name", in->name);
        redu__jw_kint(&b, "timeout_s", in->timeout_s);
        redu__jw_kenv(&b, "env", in->env, in->env_count);
        redu__jw_knum(&b, "max_spend", in->max_spend);
        redu__jw_kint(&b, "idle_pause_s", in->idle_pause_s);
    }
    redu__jw_end_obj(&b);

    char *path = redu__path("/v1/sandboxes/%s/fork", id);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = b.data;
    req.idempotency_key = o && o->idempotency_key && *o->idempotency_key ? o->idempotency_key : NULL;
    redu__resp *r;
    /* sent once: a second fork makes a second copy */
    e = redu__request(c, "POST", path, &req, &r);
    redu__buf_free(&b);
    if (e) { free(path); return e; }
    if (r->status == 201 && redu__json_is_obj(r->json) && redu__json_is_str(redu_json_get(r->json, "id"))) {
        redu_sandbox *s = redu__result_in(r->arena, sizeof *s);
        redu__parse_sandbox(r->arena, r->json, s);
        redu__resp_release(r);
        free(path);
        *out = s;
        return NULL;
    }
    if (r->status == 202 && redu__is_pending(r->json)) {
        if (o && o->no_wait) {
            e = redu__pending_out(r, pending);
            redu__resp_free(r);
            free(path);
            return e;
        }
        const char *wf = redu__get_str(r->arena, r->json, "workflow_id");
        redu_request_state *st;
        e = redu_wait_for_request(c, wf, o && o->wait_timeout_ms.set ? o->wait_timeout_ms.value : 0, &st);
        if (e) { redu__resp_free(r); free(path); return e; }
        if (st->done && st->kind == REDU_REQUEST_FORK && st->sandbox) {
            /* the request's own arena holds the copy: hand back a sandbox result that owns it */
            redu_sandbox *s = redu__result_in(redu__result_arena(st), sizeof *s);
            *s = *st->sandbox;
            redu__resp_free(r);
            free(path);
            *out = s;
            return NULL;
        }
        redu_free(st);
    }
    e = redu__unexpected(r, "POST", path, "the fork");
    redu__resp_free(r);
    free(path);
    return e;
}
