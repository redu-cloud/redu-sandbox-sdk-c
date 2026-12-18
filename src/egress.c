/* Egress and size: a running sandbox's egress rules changed, its connection log, and its resize. */
#include "internal.h"

static int64_t wait_ms(const redu_wait_options *o) {
    return o && o->wait_timeout_ms.set ? o->wait_timeout_ms.value : 0;
}

/* ---- a change of egress rules ------------------------------------------------------------------------------------ */

/* A port as the API takes it: a number, or a range "a-b" as a string (as create writes its egress). */
static void jw_port(redu__buf *b, const char *p) {
    const char *q = p;
    while (*q >= '0' && *q <= '9') q++;
    if (*p && !*q && q - p <= 5) redu__jw_raw(b, p);
    else redu__jw_str(b, p);
}

/* The policy as the body itself: default_action, and rules when given (an empty list included). */
static void jw_policy(redu__buf *b, const redu_egress_policy *p) {
    redu__jw_obj(b);
    redu__jw_kstr(b, "default_action", p->default_action);
    if (p->rules) {
        redu__jw_key(b, "rules");
        redu__jw_arr(b);
        for (size_t i = 0; i < p->rules_count; i++) {
            const redu_egress_rule *r = &p->rules[i];
            redu__jw_obj(b);
            redu__jw_kstr(b, "action", r->action);
            redu__jw_kstrs(b, "hosts", r->hosts, r->hosts_count);
            redu__jw_kstrs(b, "cidrs", r->cidrs, r->cidrs_count);
            if (r->ports) {
                redu__jw_key(b, "ports");
                redu__jw_arr(b);
                for (size_t k = 0; k < r->ports_count; k++) jw_port(b, r->ports[k]);
                redu__jw_end_arr(b);
            }
            redu__jw_end_obj(b);
        }
        redu__jw_end_arr(b);
    }
    redu__jw_end_obj(b);
}

/* A change's answer: the sandbox's id and its rules as every read shows them. */
static int is_changed(const redu_json *v) {
    return redu__json_is_obj(v) && redu__json_is_str(redu_json_get(v, "id")) &&
           redu__json_is_obj(redu_json_get(v, "egress"));
}

static void fill_changed(redu__arena *a, const redu_json *v, redu_egress_changed *c) {
    c->id = redu__get_str(a, v, "id");
    redu__parse_sandbox_egress(a, redu_json_get(v, "egress"), &c->egress);
    c->has_connections_closed = redu__get_int(v, "connections_closed", &c->connections_closed);
    c->json = v;
}

redu_egress_changed *redu__parse_egress_changed(redu__arena *a, const redu_json *v) {
    if (!is_changed(v)) return NULL;
    redu_egress_changed *c = redu__alloc(a, sizeof *c);
    fill_changed(a, v, c);
    return c;
}

redu_error *redu_sandboxes_change_egress(redu_client *c, const char *id, const redu_egress_policy *policy,
                                         const redu_wait_options *o, redu_egress_changed **out,
                                         redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (!policy || !policy->default_action)
        return redu__invalid("change_egress takes a policy with default_action (\"allow\" or \"deny\") and rules.");
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");

    redu__buf b;
    redu__buf_init(&b);
    jw_policy(&b, policy);
    char *path = redu__path("/v1/sandboxes/%s/egress", id);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = b.data;
    redu__resp *r;
    /* never with an Idempotency-Key, never sent twice by the client */
    e = redu__request(c, "PUT", path, &req, &r);
    redu__buf_free(&b);
    if (e) {
        free(path);
        return e;
    }
    if (r->status == 200 && is_changed(r->json)) {
        redu_egress_changed *res = redu__result_in(r->arena, sizeof *res);
        fill_changed(r->arena, r->json, res);
        redu__resp_release(r);
        free(path);
        *out = res;
        return NULL;
    }
    if (r->status == 202 && redu__is_pending(r->json)) {
        if (o && o->no_wait) {
            e = redu__pending_out(r, pending);
            redu__resp_free(r);
            free(path);
            return e;
        }
        redu_request_state *st;
        e = redu_wait_for_request(c, redu__get_str(r->arena, r->json, "workflow_id"), wait_ms(o), &st);
        if (e) {
            redu__resp_free(r);
            free(path);
            return e;
        }
        if (st->done && st->kind == REDU_REQUEST_CHANGE_EGRESS && st->changed) {
            /* the request's own arena holds the answer: hand back a result that owns it */
            redu_egress_changed *res = redu__result_in(redu__result_arena(st), sizeof *res);
            *res = *st->changed;
            redu__resp_free(r);
            free(path);
            *out = res;
            return NULL;
        }
        redu_free(st);
    }
    e = redu__unexpected(r, "PUT", path, "the change of egress rules");
    redu__resp_free(r);
    free(path);
    return e;
}

/* ---- the connection log ------------------------------------------------------------------------------------------ */

static void parse_event(redu__arena *a, const redu_json *v, redu_egress_event *e) {
    e->type = redu__get_str(a, v, "type");
    e->has_seq = redu__get_int(v, "seq", &e->seq);
    e->at = redu__get_str(a, v, "at");
    e->host = redu__get_str(a, v, "host");
    e->claimed_host = redu__get_str(a, v, "claimed_host");
    e->address = redu__get_str(a, v, "address");
    e->requested_address = redu__get_str(a, v, "requested_address");
    e->has_port = redu__get_int(v, "port", &e->port);
    e->protocol = redu__get_str(a, v, "protocol");
    e->has_connect_seq = redu__get_int(v, "connect_seq", &e->connect_seq);
    /* a rule's number, or "default" */
    const char *rule = redu__get_str(a, v, "rule");
    if (rule && !strcmp(rule, "default")) e->rule_default = 1;
    else e->has_rule = redu__get_int(v, "rule", &e->rule);
    e->has_bytes_out = redu__get_int(v, "bytes_out", &e->bytes_out);
    e->has_bytes_in = redu__get_int(v, "bytes_in", &e->bytes_in);
    e->has_duration_ms = redu__get_num(v, "duration_ms", &e->duration_ms);
    e->reason = redu__get_str(a, v, "reason");
    const redu_json *counts = redu_json_get(v, "counts");
    if (redu__json_is_obj(counts)) {
        e->has_counts = 1;
        redu__get_int(counts, "too_many_open", &e->counts.too_many_open);
        redu__get_int(counts, "too_fast", &e->counts.too_fast);
        redu__get_int(counts, "local_address", &e->counts.local_address);
    }
    e->json = v;
}

/* since and limit as the log takes them: whole numbers, since 0 or more, limit 1 or more. */
static redu_error *log_options(const redu_egress_log_options *o) {
    if (o && o->since.set && o->since.value < 0) return redu__invalid("since must be a whole number of 0 or more.");
    if (o && o->limit.set && o->limit.value < 1) return redu__invalid("limit must be a whole number of 1 or more.");
    return NULL;
}

redu_error *redu_sandboxes_egress_log(redu_client *c, const char *id, const redu_egress_log_options *o,
                                      redu_egress_log_page **out) {
    *out = NULL;
    redu_error *e = log_options(o);
    if (!e) e = redu__check_seg(id, "id");
    if (e) return e;
    char *base = redu__path("/v1/sandboxes/%s/egress/log", id);
    redu__buf q;
    redu__buf_init(&q);
    redu__buf_puts(&q, base);
    free(base);
    redu__buf_printf(&q, "?since=%lld", (long long)(o && o->since.set ? o->since.value : 0));
    if (o && o->limit.set) redu__buf_printf(&q, "&limit=%lld", (long long)o->limit.value);
    char *path = redu__buf_take(&q);
    redu__resp *r;
    e = redu__read(c, path, "the connection log", NULL, &r);
    if (e) {
        free(path);
        return e;
    }
    const redu_json *events = redu_json_get(r->json, "events");
    const redu_json *next = redu_json_get(r->json, "next_since");
    if (r->status != 200 || !redu__json_is_obj(r->json) || !redu__json_is_arr(events) || !redu__json_is_num(next)) {
        e = redu__unexpected(r, "GET", path, "the connection log");
        redu__resp_free(r);
        free(path);
        return e;
    }
    free(path);
    redu__arena *a = r->arena;
    redu_egress_log_page *p = redu__result_in(a, sizeof *p);
    redu_egress_event *ev = redu__alloc(a, (events->n ? events->n : 1) * sizeof *ev);
    for (size_t i = 0; i < events->n; i++) parse_event(a, events->items[i], &ev[i]);
    p->events = ev;
    p->count = events->n;
    if (!redu__get_int(r->json, "next_since", &p->next_since)) p->next_since = (int64_t)redu_json_number(next);
    const redu_json *more = redu_json_get(r->json, "more");
    p->has_more = redu__json_is_bool(more);
    p->more = redu_json_bool(more);
    p->json = r->json;
    redu__resp_release(r);
    *out = p;
    return NULL;
}

struct redu_egress_events {
    redu_client *c;
    char *id;
    int64_t since;                     /* where the next page is asked from, and where the page held was asked from */
    redu_opt_int limit;
    redu_egress_log_page *page;        /* the page being handed out */
    size_t next;                       /* its next event */
    int done;
};

redu_error *redu_sandboxes_egress_events(redu_client *c, const char *id, const redu_egress_log_options *o,
                                         redu_egress_events **out) {
    *out = NULL;
    redu_error *e = log_options(o);
    if (!e) e = redu__check_seg(id, "id");
    if (e) return e;
    redu_egress_events *it = calloc(1, sizeof *it);
    if (!it) abort();
    it->c = c;
    it->id = strdup(id);
    if (!it->id) abort();
    it->since = o && o->since.set ? o->since.value : 0;
    if (o) it->limit = o->limit;
    *out = it;
    return NULL;
}

redu_error *redu_egress_events_next(redu_egress_events *it, const redu_egress_event **out) {
    *out = NULL;
    for (;;) {
        if (it->page) {
            redu_egress_log_page *p = it->page;
            while (it->next < p->count) {
                const redu_egress_event *ev = &p->events[it->next++];
                /* every event of a page comes after the since it was asked from: one that does not was read already */
                if (ev->has_seq && ev->seq <= it->since) continue;
                *out = ev;
                return NULL;
            }
            it->page = NULL;
            if (p->has_more && !p->more) it->done = 1;
            else if (!(p->has_more && p->more) && p->count == 0) it->done = 1;
            /* the no-loop guard: asking again from where it stands would answer the same page forever */
            else if (!(p->next_since > it->since)) it->done = 1;
            else it->since = p->next_since;
            redu_free(p);
        }
        if (it->done) return NULL;
        redu_egress_log_options o;
        memset(&o, 0, sizeof o);
        o.since = REDU_INT(it->since);
        o.limit = it->limit;
        redu_egress_log_page *p;
        redu_error *e = redu_sandboxes_egress_log(it->c, it->id, &o, &p);
        if (e) return e;
        it->page = p;
        it->next = 0;
    }
}

void redu_egress_events_free(redu_egress_events *it) {
    if (!it) return;
    redu_free(it->page);
    free(it->id);
    free(it);
}

/* ---- resize ------------------------------------------------------------------------------------------------------ */

redu_error *redu_sandboxes_resize(redu_client *c, const char *id, const redu_resize_input *in,
                                  const redu_wait_options *o, redu_sandbox **out, redu_pending **pending) {
    *out = NULL;
    if (pending) *pending = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    if (!in || (!in->vcpus.set && !in->memory_mb.set))
        return redu__invalid("resize takes an input with vcpus, memory_mb or both.");
    if (o && o->no_wait && !pending) return redu__invalid("pending must not be NULL when no_wait is set.");

    redu__buf b;
    redu__buf_init(&b);
    redu__jw_obj(&b);
    redu__jw_kint(&b, "vcpus", in->vcpus);
    redu__jw_kint(&b, "memory_mb", in->memory_mb);
    redu__jw_end_obj(&b);
    char *path = redu__path("/v1/sandboxes/%s/resize", id);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = b.data;
    redu__resp *r;
    /* a size is a target, so the same resize again is safe; still never sent twice, never with an Idempotency-Key (a
     * repeated key would replay the first answer) */
    e = redu__request(c, "POST", path, &req, &r);
    redu__buf_free(&b);
    if (e) {
        free(path);
        return e;
    }
    if (r->status == 200 && redu__json_is_str(redu_json_get(r->json, "id"))) {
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
        redu_request_state *st;
        e = redu_wait_for_request(c, redu__get_str(r->arena, r->json, "workflow_id"), wait_ms(o), &st);
        if (e) {
            redu__resp_free(r);
            free(path);
            return e;
        }
        if (st->done && st->kind == REDU_REQUEST_RESIZE && st->sandbox) {
            /* the request's own arena holds the sandbox: hand back a sandbox result that owns it */
            redu_sandbox *s = redu__result_in(redu__result_arena(st), sizeof *s);
            *s = *st->sandbox;
            redu__resp_free(r);
            free(path);
            *out = s;
            return NULL;
        }
        redu_free(st);
    }
    e = redu__unexpected(r, "POST", path, "the resize");
    redu__resp_free(r);
    free(path);
    return e;
}
