/* A sandbox's life: pause, suspend, resume, extend, its lifecycle settings, the account's limits and ended sandboxes. */
#include "internal.h"

/* ---- answer shapes ----------------------------------------------------------------------------------------------- */

static int is_str_at(const redu_json *v, const char *key) { return redu__json_is_str(redu_json_get(v, key)); }

static void parse_state(redu__arena *a, const redu_json *v, redu_state_result *s) {
    s->id = redu__get_str(a, v, "id");
    s->action = redu__get_str(a, v, "action");
    s->status = redu__get_str(a, v, "status");
    s->already = redu__get_bool(v, "already");
    s->from = redu__get_str(a, v, "from");
    s->expires_at = redu__get_str(a, v, "expires_at");
    s->via = redu__get_str(a, v, "via");
    s->json = v;
}

redu_state_result *redu__parse_state_result(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_state_result *s = redu__alloc(a, sizeof *s);
    parse_state(a, v, s);
    return s;
}

/* A lifecycle: its id, and its idle_pause_changeable as every lifecycle answer has it. */
static int is_lifecycle(const redu_json *v) {
    return redu__json_is_obj(v) && is_str_at(v, "id") && redu__json_is_bool(redu_json_get(v, "idle_pause_changeable"));
}

static const redu_lifecycle_changes *parse_changes(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_lifecycle_changes *ch = redu__alloc(a, sizeof *ch);
    const redu_json *ip = redu_json_get(v, "idle_pause_s");
    if (redu__json_is_obj(ip)) {
        redu_idle_pause_change *c = redu__alloc(a, sizeof *c);
        c->has_from = redu__get_int(ip, "from", &c->from);
        redu__get_int(ip, "to", &c->to);
        ch->idle_pause_s = c;
    }
    const redu_json *ms = redu_json_get(v, "max_spend");
    if (redu__json_is_obj(ms)) {
        redu_max_spend_change *c = redu__alloc(a, sizeof *c);
        c->has_from = redu__get_num(ms, "from", &c->from);
        c->has_to = redu__get_num(ms, "to", &c->to);
        ch->max_spend = c;
    }
    const redu_json *ex = redu_json_get(v, "expires_at");
    if (redu__json_is_obj(ex)) {
        redu_expires_at_change *c = redu__alloc(a, sizeof *c);
        c->from = redu__get_str(a, ex, "from");
        c->to = redu__get_str(a, ex, "to");
        c->capped = redu__get_bool(ex, "capped");
        c->extended = redu__get_bool(ex, "extended");
        ch->expires_at = c;
    }
    ch->json = v;
    return ch;
}

static void parse_lifecycle(redu__arena *a, const redu_json *v, redu_lifecycle *l) {
    l->id = redu__get_str(a, v, "id");
    l->status = redu__get_str(a, v, "status");
    l->has_idle_pause_s = redu__get_int(v, "idle_pause_s", &l->idle_pause_s);
    l->idle_pause_changeable = redu__get_bool(v, "idle_pause_changeable");
    l->created_at = redu__get_str(a, v, "created_at");
    l->expires_at = redu__get_str(a, v, "expires_at");
    l->max_expires_at = redu__get_str(a, v, "max_expires_at");
    redu__get_num(v, "spend", &l->spend);
    l->has_max_spend = redu__get_num(v, "max_spend", &l->max_spend);
    l->spend_updated_at = redu__get_str(a, v, "spend_updated_at");
    const redu_json *k = redu_json_get(v, "key_spend_cap");
    if (redu__json_is_obj(k)) {
        redu_key_spend_cap *cap = redu__alloc(a, sizeof *cap);
        redu__get_num(k, "cap", &cap->cap);
        redu__get_num(k, "spent", &cap->spent);
        l->key_spend_cap = cap;
    }
    l->changed = parse_changes(a, redu_json_get(v, "changed"));
    l->as_recorded = redu__get_bool(v, "as_recorded");
    l->json = v;
}

redu_lifecycle *redu__parse_lifecycle(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_lifecycle *l = redu__alloc(a, sizeof *l);
    parse_lifecycle(a, v, l);
    return l;
}

static void parse_counts(const redu_json *v, redu_sandbox_resource_counts *c) {
    redu__get_int(v, "sandboxes", &c->sandboxes);
    redu__get_int(v, "vcpus", &c->vcpus);
    redu__get_int(v, "memory_mb", &c->memory_mb);
    redu__get_int(v, "disk_gb", &c->disk_gb);
}

static const redu_free_sandbox_limits *parse_free(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_free_sandbox_limits *f = redu__alloc(a, sizeof *f);
    f->has_available = redu__json_is_bool(redu_json_get(v, "available"));
    f->available = redu__get_bool(v, "available");
    const redu_json *why = redu_json_get(v, "reason");
    if (redu__json_is_obj(why)) {
        redu_free_sandbox_reason *r = redu__alloc(a, sizeof *r);
        r->code = redu__get_str(a, why, "code");
        r->message = redu__get_str(a, why, "message");
        r->hint = redu__get_str(a, why, "hint");
        f->reason = r;
    }
    const redu_json *size = redu_json_get(v, "size");
    if (redu__json_is_obj(size)) {
        redu_sandbox_size *s = redu__alloc(a, sizeof *s);
        redu__get_int(size, "vcpus", &s->vcpus);
        redu__get_int(size, "memory_mb", &s->memory_mb);
        f->size = s;
    }
    f->has_hours_per_month = redu__get_num(v, "hours_per_month", &f->hours_per_month);
    f->has_hours_used = redu__get_num(v, "hours_used", &f->hours_used);
    f->has_hours_left = redu__get_num(v, "hours_left", &f->hours_left);
    f->month = redu__get_str(a, v, "month");
    f->resets_at = redu__get_str(a, v, "resets_at");
    f->sandbox_id = redu__get_str(a, v, "sandbox_id");
    f->counted = redu__get_str(a, v, "counted");
    f->at_limit = redu__get_str(a, v, "at_limit");
    f->has_max_lifetime_s = redu__get_int(v, "max_lifetime_s", &f->max_lifetime_s);
    f->json = v;
    return f;
}

static void parse_limits(redu__arena *a, const redu_json *v, redu_sandbox_limits *l) {
    parse_counts(redu_json_get(v, "limits"), &l->limits);
    parse_counts(redu_json_get(v, "used"), &l->used);
    parse_counts(redu_json_get(v, "available"), &l->available);
    const redu_json *by = redu_json_get(v, "by_status");
    redu__get_int(by, "starting", &l->by_status.starting);
    redu__get_int(by, "running", &l->by_status.running);
    redu__get_int(by, "paused", &l->by_status.paused);
    redu__get_int(by, "suspended", &l->by_status.suspended);
    const redu_json *snap = redu_json_get(v, "snapshots");
    redu__get_int(snap, "limit", &l->snapshots.limit);
    redu__get_int(snap, "used", &l->snapshots.used);
    l->counted = redu__get_str(a, v, "counted");
    l->raise = redu__get_str(a, v, "raise");
    l->has_no_end = redu__json_is_bool(redu_json_get(v, "no_end"));
    l->no_end = redu__get_bool(v, "no_end");
    l->has_max_lifetime_s = redu__get_int(v, "max_lifetime_s", &l->max_lifetime_s);
    l->free_sandbox = parse_free(a, redu_json_get(v, "free_sandbox"));
    l->json = v;
}

static void parse_ended(redu__arena *a, const redu_json *v, redu_ended_sandbox *e) {
    e->id = redu__get_str(a, v, "id");
    e->name = redu__get_str(a, v, "name");
    e->template_name = redu__get_str(a, v, "template");
    e->status = redu__get_str(a, v, "status");
    e->has_vcpus = redu__get_int(v, "vcpus", &e->vcpus);
    e->has_memory_mb = redu__get_int(v, "memory_mb", &e->memory_mb);
    e->has_disk_gb = redu__get_int(v, "disk_gb", &e->disk_gb);
    e->created_at = redu__get_str(a, v, "created_at");
    e->ended_at = redu__get_str(a, v, "ended_at");
    e->end_reason = redu__get_str(a, v, "end_reason");
    redu__get_num(v, "spend", &e->spend);
    e->has_max_spend = redu__get_num(v, "max_spend", &e->max_spend);
    e->readable_until = redu__get_str(a, v, "readable_until");
    e->from_snapshot = redu__get_str(a, v, "from_snapshot");
    e->forked_from = redu__get_str(a, v, "forked_from");
    e->network_id = redu__get_str(a, v, "network_id");
    e->json = v;
}

/* ---- waits ------------------------------------------------------------------------------------------------------- */

/* A 202 answered with a pending body: handed back (no_wait), or waited on until its request ends. *st is set only when
 * the wait ended without an error; r stays the caller's. */
static redu_error *after_202(redu_client *c, const redu__resp *r, int no_wait, redu_opt_int wait_timeout_ms,
                             redu_pending **pending, redu_request_state **st) {
    *st = NULL;
    if (no_wait) return redu__pending_out(r, pending);
    const char *wf = redu__get_str(r->arena, r->json, "workflow_id");
    return redu_wait_for_request(c, wf, wait_timeout_ms.set ? wait_timeout_ms.value : 0, st);
}

/* ---- pause, resume, suspend -------------------------------------------------------------------------------------- */

/* The three state changes. No body, and never an Idempotency-Key: redu keys its replay cache on the credential and the
 * key whatever the route, so a reused key would replay a pause's answer for a resume. Not repeated on a lost answer. A
 * pause or a resume goes to the sandbox's own endpoint first when its create gave this client a token that may do it. */
static redu_error *change_state(redu_client *c, const char *id, const char *action, const redu_wait_options *o,
                                redu_state_result **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    if (strcmp(action, "suspend") != 0) {
        redu_state_result *direct = NULL;
        redu_error *direct_err = NULL;
        if (redu__direct_state(c, id, action, &direct, &direct_err)) {
            if (direct_err) {
                redu_free(direct);
                return direct_err;
            }
            if (direct) {
                *out = direct;
                return NULL;
            }
        }
    }
    char *path = redu__path("/v1/sandboxes/%s/%s", id, action);
    redu__resp *r;
    e = redu__request(c, "POST", path, NULL, &r);
    if (e) {
        free(path);
        return e;
    }
    if (r->status == 200 && redu__json_is_obj(r->json) && is_str_at(r->json, "status") &&
        is_str_at(r->json, "action")) {
        redu_state_result *s = redu__result_in(r->arena, sizeof *s);
        parse_state(r->arena, r->json, s);
        redu__direct_saw_expires_at(c, id, s->expires_at);
        redu__resp_release(r);
        free(path);
        *out = s;
        return NULL;
    }
    if (r->status == 202 && redu__is_pending(r->json)) {
        redu_request_state *st;
        e = after_202(c, r, o && o->no_wait, o ? o->wait_timeout_ms : (redu_opt_int){0, 0}, pending, &st);
        if (e || !st) {
            redu__resp_free(r);
            free(path);
            return e;
        }
        if (st->done && st->kind == REDU_REQUEST_STATE && st->state) {
            /* the request's own arena holds the result: hand back a result that owns it */
            redu_state_result *s = redu__result_in(redu__result_arena(st), sizeof *s);
            *s = *st->state;
            redu__direct_saw_expires_at(c, id, s->expires_at);
            redu__resp_free(r);
            free(path);
            *out = s;
            return NULL;
        }
        redu_free(st);
    }
    char what[32];
    snprintf(what, sizeof what, "the %s", action);
    e = redu__unexpected(r, "POST", path, what);
    redu__resp_free(r);
    free(path);
    return e;
}

redu_error *redu_sandboxes_pause(redu_client *c, const char *id, const redu_wait_options *o, redu_state_result **out,
                                 redu_pending **pending) {
    return change_state(c, id, "pause", o, out, pending);
}

redu_error *redu_sandboxes_resume(redu_client *c, const char *id, const redu_wait_options *o, redu_state_result **out,
                                  redu_pending **pending) {
    return change_state(c, id, "resume", o, out, pending);
}

redu_error *redu_sandboxes_suspend(redu_client *c, const char *id, const redu_wait_options *o, redu_state_result **out,
                                   redu_pending **pending) {
    return change_state(c, id, "suspend", o, out, pending);
}

/* ---- extend ------------------------------------------------------------------------------------------------------ */

redu_error *redu_sandboxes_extend(redu_client *c, const char *id, int64_t timeout_s, const redu_extend_options *o,
                                  redu_sandbox **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    char *path = redu__path("/v1/sandboxes/%s/extend", id);
    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    redu__jw_kint(&b, "timeout_s", REDU_INT(timeout_s));
    redu__jw_end_obj(&b);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = b.data;
    /* a keep-alive sends none: a repeated key replays the first answer and extends nothing */
    req.idempotency_key = o && o->idempotency_key && *o->idempotency_key ? o->idempotency_key : NULL;
    redu__resp *r;
    e = redu__request(c, "POST", path, &req, &r);
    redu__buf_free(&b);
    if (e) {
        free(path);
        return e;
    }
    if (r->status == 200 && is_str_at(r->json, "id")) {
        redu_sandbox *s = redu__result_in(r->arena, sizeof *s);
        redu__parse_sandbox(r->arena, r->json, s);
        redu__direct_saw_expires_at(c, id, s->expires_at);
        redu__resp_release(r);
        free(path);
        *out = s;
        return NULL;
    }
    if (r->status == 202 && redu__is_pending(r->json)) {
        redu_request_state *st;
        e = after_202(c, r, o && o->no_wait, o ? o->wait_timeout_ms : (redu_opt_int){0, 0}, pending, &st);
        if (e || !st) {
            redu__resp_free(r);
            free(path);
            return e;
        }
        if (st->done && st->kind == REDU_REQUEST_EXTEND && st->sandbox) {
            redu_sandbox *s = redu__result_in(redu__result_arena(st), sizeof *s);
            *s = *st->sandbox;
            redu__direct_saw_expires_at(c, id, s->expires_at);
            redu__resp_free(r);
            free(path);
            *out = s;
            return NULL;
        }
        redu_free(st);
    }
    e = redu__unexpected(r, "POST", path, "the extend");
    redu__resp_free(r);
    free(path);
    return e;
}

/* ---- lifecycle --------------------------------------------------------------------------------------------------- */

redu_error *redu_sandboxes_get_lifecycle(redu_client *c, const char *id, redu_lifecycle **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/%s/lifecycle", id);
    redu__resp *r;
    e = redu__read(c, path, "the sandbox's lifecycle", NULL, &r);
    if (!e && (r->status != 200 || !is_lifecycle(r->json))) {
        e = redu__unexpected(r, "GET", path, "the sandbox's lifecycle");
        redu__resp_free(r);
    }
    free(path);
    if (e) return e;
    redu_lifecycle *l = redu__result_in(r->arena, sizeof *l);
    parse_lifecycle(r->arena, r->json, l);
    redu__resp_release(r);
    *out = l;
    return NULL;
}

redu_error *redu_sandboxes_set_lifecycle(redu_client *c, const char *id, const redu_lifecycle_input *in,
                                         const redu_wait_options *o, redu_lifecycle **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (!in || (!in->timeout_s.set && !in->max_spend.set && !in->remove_max_spend && !in->idle_pause_s.set))
        return redu__invalid("set_lifecycle takes timeout_s, max_spend (remove_max_spend removes the cap) or "
                             "idle_pause_s.");
    if (in->max_spend.set && in->remove_max_spend)
        return redu__invalid("Give max_spend or remove_max_spend, not both.");
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");
    char *path = redu__path("/v1/sandboxes/%s/lifecycle", id);
    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    redu__jw_kint(&b, "timeout_s", in->timeout_s);
    if (in->remove_max_spend) {
        redu__jw_key(&b, "max_spend");
        redu__jw_null(&b);
    } else {
        redu__jw_knum(&b, "max_spend", in->max_spend);
    }
    redu__jw_kint(&b, "idle_pause_s", in->idle_pause_s);
    redu__jw_end_obj(&b);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = b.data;
    redu__resp *r;
    e = redu__request(c, "PUT", path, &req, &r);
    redu__buf_free(&b);
    if (e) {
        free(path);
        return e;
    }
    if (r->status == 200 && is_lifecycle(r->json)) {
        redu_lifecycle *l = redu__result_in(r->arena, sizeof *l);
        parse_lifecycle(r->arena, r->json, l);
        redu__resp_release(r);
        free(path);
        *out = l;
        return NULL;
    }
    if (r->status == 202 && redu__is_pending(r->json)) {
        redu_request_state *st;
        e = after_202(c, r, o && o->no_wait, o ? o->wait_timeout_ms : (redu_opt_int){0, 0}, pending, &st);
        if (e || !st) {
            redu__resp_free(r);
            free(path);
            return e;
        }
        if (st->done && st->kind == REDU_REQUEST_LIFECYCLE && st->lifecycle) {
            redu_lifecycle *l = redu__result_in(redu__result_arena(st), sizeof *l);
            *l = *st->lifecycle;
            redu__resp_free(r);
            free(path);
            *out = l;
            return NULL;
        }
        redu_free(st);
    }
    e = redu__unexpected(r, "PUT", path, "the lifecycle change");
    redu__resp_free(r);
    free(path);
    return e;
}

/* ---- the account's limits and its ended sandboxes ---------------------------------------------------------------- */

redu_error *redu_sandboxes_limits(redu_client *c, redu_sandbox_limits **out) {
    *out = NULL;
    const char *path = "/v1/sandboxes/limits";
    redu__resp *r;
    redu_error *e = redu__read(c, path, "the sandbox limits", NULL, &r);
    if (e) return e;
    if (r->status != 200 || !redu__json_is_obj(r->json) || !redu__json_is_obj(redu_json_get(r->json, "limits")) ||
        !redu__json_is_obj(redu_json_get(r->json, "used"))) {
        e = redu__unexpected(r, "GET", path, "the sandbox limits");
        redu__resp_free(r);
        return e;
    }
    redu_sandbox_limits *l = redu__result_in(r->arena, sizeof *l);
    parse_limits(r->arena, r->json, l);
    redu__resp_release(r);
    *out = l;
    return NULL;
}

redu_error *redu_sandboxes_list_ended(redu_client *c, const redu_ended_list_options *o, redu_ended_sandbox_page **out) {
    *out = NULL;
    if (o && o->limit.set && o->limit.value < 1) return redu__invalid("limit must be a whole number of 1 or more.");
    if (o && o->cursor && !*o->cursor) return redu__invalid("cursor must be the next_cursor of the last page.");
    redu__buf q;
    redu__buf_init(&q);
    redu__buf_puts(&q, "/v1/sandboxes?state=ended");
    if (o && o->limit.set) redu__buf_printf(&q, "&limit=%lld", (long long)o->limit.value);
    if (o && o->cursor) {
        redu__buf_puts(&q, "&cursor=");
        redu__buf_encode(&q, o->cursor);
    }
    char *path = redu__buf_take(&q);
    redu__resp *r;
    redu_error *e = redu__read(c, path, "the ended sandboxes", NULL, &r);
    if (!e && (r->status != 200 || !redu__json_is_obj(r->json) ||
               !redu__json_is_arr(redu_json_get(r->json, "sandboxes")))) {
        e = redu__unexpected(r, "GET", path, "the ended sandboxes");
        redu__resp_free(r);
    }
    free(path);
    if (e) return e;
    redu__arena *a = r->arena;
    const redu_json *arr = redu_json_get(r->json, "sandboxes");
    redu_ended_sandbox_page *p = redu__result_in(a, sizeof *p);
    redu_ended_sandbox *items = redu__alloc(a, (arr->n ? arr->n : 1) * sizeof *items);
    for (size_t i = 0; i < arr->n; i++) parse_ended(a, arr->items[i], &items[i]);
    p->sandboxes = items;
    p->count = arr->n;
    p->next_cursor = redu__get_str(a, r->json, "next_cursor");
    p->json = r->json;
    redu__resp_release(r);
    *out = p;
    return NULL;
}

redu_error *redu_sandboxes_get_ended(redu_client *c, const char *id, redu_ended_sandbox **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/%s?state=ended", id);
    redu__resp *r;
    e = redu__read(c, path, "the ended sandbox", NULL, &r);
    if (!e && (r->status != 200 || !is_str_at(r->json, "id"))) {
        e = redu__unexpected(r, "GET", path, "the ended sandbox");
        redu__resp_free(r);
    }
    free(path);
    if (e) return e;
    redu_ended_sandbox *s = redu__result_in(r->arena, sizeof *s);
    parse_ended(r->arena, r->json, s);
    redu__resp_release(r);
    *out = s;
    return NULL;
}
