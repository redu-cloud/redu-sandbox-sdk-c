/* Commands: exec (run to the end) and background commands. */
#include "internal.h"

static int accept_exec(const redu__resp *r) {
    return r->status == 200 && redu__json_is_obj(r->json) && redu__json_has(r->json, "exit_code");
}

redu_error *redu_sandboxes_exec(redu_client *c, const char *id, const redu_exec_input *in, const redu_exec_options *o,
                                redu_exec_result **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    redu__buf b;
    redu__buf_init(&b);
    e = redu__command_body(in, "exec", &b);
    if (e) { redu__buf_free(&b); return e; }
    /* Straight to the sandbox when this client created it with a direct endpoint, unless the caller gave a key (only the
     * API keeps one). When nothing ran there, the API runs it below. */
    if (!(o && o->idempotency_key)) {
        redu_exec_result *dr = NULL;
        redu_error *de = NULL;
        if (redu__direct_exec(c, id, b.data, in, &dr, &de)) {
            redu__buf_free(&b);
            *out = dr;
            return de;
        }
    }
    char *path = redu__path("/v1/sandboxes/%s/exec", id);
    redu__resp *r;
    char *key;
    int attempts = 0;
    e = redu__keyed(c, path, b.data, o, "the command", "exec", accept_exec, &r, &key, &attempts);
    redu__buf_free(&b);
    free(path);
    if (e) return e;
    redu_exec_result *res = redu__result_in(r->arena, sizeof *res);
    redu__parse_exec_result(r->arena, r->json, res);
    res->idempotency_key = redu__strdup(r->arena, key);
    res->attempts = attempts;
    free(key);
    redu__resp_release(r);
    *out = res;
    return NULL;
}

/* ---- background commands ----------------------------------------------------------------------------------------- */

static int is_command(const redu_json *v) {
    return redu__json_is_obj(v) && redu__json_is_str(redu_json_get(v, "id")) &&
           redu__json_is_str(redu_json_get(v, "status"));
}

static int accept_start(const redu__resp *r) {
    return r->status >= 200 && r->status < 300 && is_command(redu_json_get(r->json, "command"));
}

redu_error *redu_sandboxes_start_command(redu_client *c, const char *id, const redu_command_input *in,
                                         const redu_exec_options *o, redu_command **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    redu__buf b;
    redu__buf_init(&b);
    e = redu__command_body(in, "start_command", &b);
    if (e) { redu__buf_free(&b); return e; }
    char *path = redu__path("/v1/sandboxes/%s/commands", id);
    redu__resp *r;
    char *key;
    int attempts = 0;
    e = redu__keyed(c, path, b.data, o, "the command's start", "start_command", accept_start, &r, &key, &attempts);
    redu__buf_free(&b);
    free(path);
    if (e) return e;
    redu_command *cmd = redu__result_in(r->arena, sizeof *cmd);
    redu__parse_command(r->arena, redu_json_get(r->json, "command"), cmd);
    cmd->idempotency_key = redu__strdup(r->arena, key);
    cmd->attempts = attempts;
    free(key);
    redu__resp_release(r);
    *out = cmd;
    return NULL;
}

redu_error *redu_sandboxes_list_commands(redu_client *c, const char *id, redu_command_list **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (e) return e;
    char *path = redu__path("/v1/sandboxes/%s/commands", id);
    redu__resp *r;
    e = redu__read(c, path, "the commands", NULL, &r);
    const redu_json *arr = e ? NULL : redu_json_get(r->json, "commands");
    if (!e && (r->status != 200 || !redu__json_is_arr(arr))) {
        e = redu__unexpected(r, "GET", path, "the commands");
        redu__resp_free(r);
    }
    free(path);
    if (e) return e;
    redu__arena *a = r->arena;
    redu_command_list *l = redu__result_in(a, sizeof *l);
    redu_command *items = redu__alloc(a, (arr->n ? arr->n : 1) * sizeof *items);
    for (size_t i = 0; i < arr->n; i++) redu__parse_command(a, arr->items[i], &items[i]);
    l->items = items;
    l->count = arr->n;
    l->json = r->json;
    redu__resp_release(r);
    *out = l;
    return NULL;
}

static redu_error *check_whole(redu_opt_int v, const char *what, int64_t min) {
    if (v.set && v.value < min) return redu__invalid("%s must be a whole number of %lld or more.", what, (long long)min);
    return NULL;
}

static void parse_output(redu__arena *a, const redu_json *v, redu_command_output *o) {
    redu_command *cmd = redu__alloc(a, sizeof *cmd);
    redu__parse_command(a, redu_json_get(v, "command"), cmd);
    o->command = cmd;
    o->stdout_text = redu__get_strn(a, v, "stdout", &o->stdout_len);
    o->stderr_text = redu__get_strn(a, v, "stderr", &o->stderr_len);
    redu__get_int(v, "stdout_offset", &o->stdout_offset);
    redu__get_int(v, "stdout_next", &o->stdout_next);
    redu__get_int(v, "stdout_lost", &o->stdout_lost);
    o->stdout_more = redu__get_bool(v, "stdout_more");
    redu__get_int(v, "stderr_offset", &o->stderr_offset);
    redu__get_int(v, "stderr_next", &o->stderr_next);
    redu__get_int(v, "stderr_lost", &o->stderr_lost);
    o->stderr_more = redu__get_bool(v, "stderr_more");
    o->json = v;
}

redu_error *redu_sandboxes_get_command(redu_client *c, const char *id, const char *command_id,
                                       const redu_get_command_options *o, redu_command_output **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = redu__check_seg(command_id, "command_id");
    if (!e && o) e = check_whole(o->stdout_offset, "stdout_offset", 0);
    if (!e && o) e = check_whole(o->stderr_offset, "stderr_offset", 0);
    if (!e && o) e = check_whole(o->wait_ms, "wait_ms", 0);
    if (e) return e;
    char *base = redu__path("/v1/sandboxes/%s/commands/%s", id, command_id);
    redu__buf p;
    redu__buf_init(&p);
    redu__buf_puts(&p, base);
    free(base);
    char sepc = '?';
    if (o && o->stdout_offset.set) { redu__buf_printf(&p, "%cstdout_offset=%lld", sepc, (long long)o->stdout_offset.value); sepc = '&'; }
    if (o && o->stderr_offset.set) { redu__buf_printf(&p, "%cstderr_offset=%lld", sepc, (long long)o->stderr_offset.value); sepc = '&'; }
    if (o && o->wait_ms.set) { redu__buf_printf(&p, "%cwait_ms=%lld", sepc, (long long)o->wait_ms.value); sepc = '&'; }
    redu__resp *r;
    redu__req req;
    memset(&req, 0, sizeof req);
    /* a read that waits up to wait_ms is never cut before its wait ends */
    if (o && o->wait_ms.set && o->wait_ms.value + 30000 > c->request_timeout_ms) req.timeout_ms = o->wait_ms.value + 30000;
    e = redu__read(c, p.data, "the command", &req, &r);
    if (!e && (r->status != 200 || !is_command(redu_json_get(r->json, "command")))) {
        e = redu__unexpected(r, "GET", p.data, "the command");
        redu__resp_free(r);
    }
    redu__buf_free(&p);
    if (e) return e;
    redu_command_output *res = redu__result_in(r->arena, sizeof *res);
    parse_output(r->arena, r->json, res);
    redu__resp_release(r);
    *out = res;
    return NULL;
}

redu_error *redu_sandboxes_stop_command(redu_client *c, const char *id, const char *command_id, const char *signal,
                                        redu_command **out) {
    *out = NULL;
    static const char *const signals[] = {"TERM", "KILL", "INT", "HUP", "QUIT", "USR1", "USR2"};
    if (!signal) signal = "TERM";
    int known = 0;
    for (size_t i = 0; i < sizeof signals / sizeof *signals; i++) if (!strcmp(signal, signals[i])) known = 1;
    if (!known) return redu__invalid("signal must be one of TERM, KILL, INT, HUP, QUIT, USR1, USR2.");
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = redu__check_seg(command_id, "command_id");
    if (e) return e;
    char *base = redu__path("/v1/sandboxes/%s/commands/%s", id, command_id);
    redu__buf p;
    redu__buf_init(&p);
    redu__buf_printf(&p, "%s?signal=%s", base, signal);
    free(base);
    redu__resp *r;
    e = redu__request(c, "DELETE", p.data, NULL, &r);
    if (!e && !(r->status >= 200 && r->status < 300 && is_command(redu_json_get(r->json, "command")))) {
        e = redu__unexpected(r, "DELETE", p.data, "the command's stop");
        redu__resp_free(r);
    }
    redu__buf_free(&p);
    if (e) return e;
    redu_command *cmd = redu__result_in(r->arena, sizeof *cmd);
    redu__parse_command(r->arena, redu_json_get(r->json, "command"), cmd);
    redu__resp_release(r);
    *out = cmd;
    return NULL;
}

/* ---- following a command ------------------------------------------------------------------------------------------ */

struct redu_command_follow {
    redu_client *c;
    char *id, *command_id;
    int64_t stdout_offset, stderr_offset, wait_ms;
    int has_deadline;
    int64_t deadline, timeout_ms;
    int done;
    int timed_out; /* the last answer came at the follow's end: the next call reports the timeout */
};

redu_error *redu_sandboxes_follow_command(redu_client *c, const char *id, const char *command_id,
                                          const redu_follow_command_options *o, redu_command_follow **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = redu__check_seg(command_id, "command_id");
    if (!e && o) e = check_whole(o->stdout_offset, "stdout_offset", 0);
    if (!e && o) e = check_whole(o->stderr_offset, "stderr_offset", 0);
    if (!e && o) e = check_whole(o->wait_ms, "wait_ms", 0);
    if (!e && o) e = check_whole(o->timeout_ms, "timeout_ms", 0);
    if (e) return e;
    redu_command_follow *f = calloc(1, sizeof *f);
    if (!f) abort();
    f->c = c;
    f->id = strdup(id);
    f->command_id = strdup(command_id);
    f->stdout_offset = o && o->stdout_offset.set ? o->stdout_offset.value : 0;
    f->stderr_offset = o && o->stderr_offset.set ? o->stderr_offset.value : 0;
    f->wait_ms = o && o->wait_ms.set ? o->wait_ms.value : REDU_COMMAND_WAIT_MAX_MS;
    if (f->wait_ms > REDU_COMMAND_WAIT_MAX_MS) f->wait_ms = REDU_COMMAND_WAIT_MAX_MS;
    if (o && o->timeout_ms.set) {
        f->has_deadline = 1;
        f->timeout_ms = o->timeout_ms.value;
        f->deadline = redu__now_ms() + o->timeout_ms.value;
    }
    *out = f;
    return NULL;
}

void redu_command_follow_offsets(const redu_command_follow *f, int64_t *so, int64_t *se) {
    if (so) *so = f->stdout_offset;
    if (se) *se = f->stderr_offset;
}

void redu_command_follow_free(redu_command_follow *f) {
    if (!f) return;
    free(f->id);
    free(f->command_id);
    free(f);
}

static redu_error *follow_timeout(redu_command_follow *f) {
    char *path = redu__path("/v1/sandboxes/%s/commands/%s", f->id, f->command_id);
    redu_error *t = redu__errorf(200, "wait_timeout", "The command was still running after %lld s of following it.",
                                 (long long)((f->timeout_ms + 500) / 1000));
    char hint[256];
    snprintf(hint, sizeof hint,
             "It runs on. Follow it again from stdout_offset %lld and stderr_offset %lld, or stop it with stop_command.",
             (long long)f->stdout_offset, (long long)f->stderr_offset);
    redu__error_set_hint(t, hint);
    redu__error_set_where(t, "GET", path);
    free(path);
    char det[128];
    snprintf(det, sizeof det, "{\"stdout_offset\":%lld,\"stderr_offset\":%lld}", (long long)f->stdout_offset,
             (long long)f->stderr_offset);
    t->details = redu__json_parse(redu__result_arena(t), det, strlen(det));
    return t;
}

redu_error *redu_command_follow_next(redu_command_follow *f, redu_command_output **out) {
    *out = NULL;
    if (f->timed_out) return follow_timeout(f);
    while (!f->done) {
        int64_t wait = f->wait_ms;
        if (f->has_deadline) {
            int64_t left = f->deadline - redu__now_ms();
            if (left < 0) left = 0;
            if (left < wait) wait = left;
        }
        redu_get_command_options go;
        memset(&go, 0, sizeof go);
        go.stdout_offset = REDU_INT(f->stdout_offset);
        go.stderr_offset = REDU_INT(f->stderr_offset);
        go.wait_ms = REDU_INT(wait);
        redu_command_output *o;
        redu_error *e = redu_sandboxes_get_command(f->c, f->id, f->command_id, &go, &o);
        if (e) return e;
        int running = o->command->status && !strcmp(o->command->status, "running");
        int ready = o->stdout_more || o->stderr_more;
        int yield = o->stdout_len || o->stderr_len || o->stdout_lost || o->stderr_lost || !running;
        if (o->stdout_next > f->stdout_offset) f->stdout_offset = o->stdout_next;
        if (o->stderr_next > f->stderr_offset) f->stderr_offset = o->stderr_next;
        if (!running && !ready) f->done = 1;
        if (!f->done && !ready && f->has_deadline && redu__now_ms() >= f->deadline) {
            if (yield) {
                /* hand back this answer first; the next call reports the timeout */
                f->timed_out = 1;
                *out = o;
                return NULL;
            }
            redu_free(o);
            return follow_timeout(f);
        }
        if (yield) {
            *out = o;
            return NULL;
        }
        redu_free(o);
    }
    return NULL;
}

redu_error *redu_sandboxes_wait_for_command(redu_client *c, const char *id, const char *command_id,
                                            const redu_follow_command_options *opts, redu_command_end **out) {
    *out = NULL;
    redu_command_follow *f;
    redu_error *e = redu_sandboxes_follow_command(c, id, command_id, opts, &f);
    if (e) return e;
    redu__buf so, se;
    redu__buf_init(&so);
    redu__buf_init(&se);
    int64_t lost_o = 0, lost_e = 0;
    redu_command_output *last = NULL;
    for (;;) {
        redu_command_output *o;
        e = redu_command_follow_next(f, &o);
        if (e || !o) break;
        redu__buf_put(&so, o->stdout_text, o->stdout_len);
        redu__buf_put(&se, o->stderr_text, o->stderr_len);
        lost_o += o->stdout_lost;
        lost_e += o->stderr_lost;
        redu_free(last);
        last = o;
    }
    redu_command_follow_free(f);
    if (!e && !last) {
        char *path = redu__path("/v1/sandboxes/%s/commands/%s", id, command_id);
        e = redu__error_new(200, "unexpected_answer", "redu ended following the command without its state.", NULL);
        redu__error_set_where(e, "GET", path);
        free(path);
    }
    if (e) {
        redu_free(last);
        redu__buf_free(&so);
        redu__buf_free(&se);
        return e;
    }
    /* the end lives in the last answer's arena */
    redu__arena *a = redu__result_arena(last);
    redu_command_end *end = redu__result_in(a, sizeof *end);
    end->command = last->command;
    end->stdout_text = redu__strndup(a, so.data ? so.data : "", so.len);
    end->stdout_len = so.len;
    end->stderr_text = redu__strndup(a, se.data ? se.data : "", se.len);
    end->stderr_len = se.len;
    end->stdout_lost = lost_o;
    end->stderr_lost = lost_e;
    redu__buf_free(&so);
    redu__buf_free(&se);
    *out = end;
    return NULL;
}
