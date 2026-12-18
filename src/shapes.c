/* The answer shapes of the core routes, read into their structs. Strings point into the result's arena. */
#include "internal.h"

redu_sandbox_price *redu__parse_price(redu__arena *a, const redu_json *v) {
    if (!redu__json_is_obj(v)) return NULL;
    redu_sandbox_price *p = redu__alloc(a, sizeof *p);
    p->currency = redu__get_str(a, v, "currency");
    redu__get_num(v, "cpu_per_vcpu_hour_busy", &p->cpu_per_vcpu_hour_busy);
    redu__get_num(v, "memory_per_gb_hour", &p->memory_per_gb_hour);
    redu__get_num(v, "included_disk_gb", &p->included_disk_gb);
    redu__get_num(v, "idle_per_hour", &p->idle_per_hour);
    redu__get_num(v, "busy_per_hour", &p->busy_per_hour);
    p->has_storage_per_gb_month = redu__get_num(v, "storage_per_gb_month", &p->storage_per_gb_month);
    p->has_paused_or_suspended_per_hour = redu__get_num(v, "paused_or_suspended_per_hour",
                                                        &p->paused_or_suspended_per_hour);
    p->has_paused_or_suspended_per_month = redu__get_num(v, "paused_or_suspended_per_month",
                                                         &p->paused_or_suspended_per_month);
    p->json = v;
    return p;
}

void redu__parse_template(redu__arena *a, const redu_json *v, redu_template *t) {
    t->id = redu__get_str(a, v, "id");
    t->name = redu__get_str(a, v, "name");
    t->has_vcpus = redu__get_int(v, "vcpus", &t->vcpus);
    t->has_memory_mb = redu__get_int(v, "memory_mb", &t->memory_mb);
    t->has_disk_gb = redu__get_int(v, "disk_gb", &t->disk_gb);
    t->price = redu__parse_price(a, redu_json_get(v, "price"));
    t->json = v;
}

void redu__parse_public_name(redu__arena *a, const redu_json *v, redu_public_name *n) {
    /* a name's id is a string or a number */
    const redu_json *id = redu_json_get(v, "id");
    n->id = id && (id->type == REDU_JSON_STRING || id->type == REDU_JSON_NUMBER) ? id->text : NULL;
    n->domain = redu__get_str(a, v, "domain");
    redu__get_int(v, "port", &n->port);
    n->url = redu__get_str(a, v, "url");
    n->json = v;
}

void redu__parse_egress_rules(redu__arena *a, const redu_json *arr, const redu_egress_rule **rules, size_t *n) {
    *rules = NULL;
    *n = 0;
    if (!redu__json_is_arr(arr)) return;
    redu_egress_rule *out = redu__alloc(a, (arr->n ? arr->n : 1) * sizeof *out);
    for (size_t i = 0; i < arr->n; i++) {
        const redu_json *r = arr->items[i];
        out[i].action = redu__get_str(a, r, "action");
        if (redu__json_has(r, "hosts")) out[i].hosts = redu__get_strs(a, r, "hosts", &out[i].hosts_count);
        if (redu__json_has(r, "cidrs")) out[i].cidrs = redu__get_strs(a, r, "cidrs", &out[i].cidrs_count);
        if (redu__json_has(r, "ports")) out[i].ports = redu__get_strs_any(a, r, "ports", &out[i].ports_count);
    }
    *rules = out;
    *n = arr->n;
}

void redu__parse_sandbox_egress(redu__arena *a, const redu_json *v, redu_sandbox_egress *out) {
    out->default_action = redu__get_str(a, v, "default_action");
    redu__parse_egress_rules(a, redu_json_get(v, "rules"), &out->rules, &out->rules_count);
    out->updated_at = redu__get_str(a, v, "updated_at");
    out->json = v;
}

void redu__parse_secret_views(redu__arena *a, const redu_json *arr, const redu_secret_view **out, size_t *n) {
    *out = NULL;
    *n = 0;
    if (!redu__json_is_arr(arr)) return;
    redu_secret_view *s = redu__alloc(a, (arr->n ? arr->n : 1) * sizeof *s);
    for (size_t i = 0; i < arr->n; i++) {
        s[i].name = redu__get_str(a, arr->items[i], "name");
        s[i].hosts = redu__get_strs(a, arr->items[i], "hosts", &s[i].hosts_count);
    }
    *out = s;
    *n = arr->n;
}

static const redu_sandbox_price *price_of(redu__arena *a, const redu_json *v) {
    return redu__parse_price(a, v);
}

void redu__parse_sandbox(redu__arena *a, const redu_json *v, redu_sandbox *s) {
    s->id = redu__get_str(a, v, "id");
    s->name = redu__get_str(a, v, "name");
    s->template_name = redu__get_str(a, v, "template");
    s->status = redu__get_str(a, v, "status");
    s->created_at = redu__get_str(a, v, "created_at");
    s->expires_at = redu__get_str(a, v, "expires_at");
    s->has_vcpus = redu__get_int(v, "vcpus", &s->vcpus);
    s->has_memory_mb = redu__get_int(v, "memory_mb", &s->memory_mb);
    s->has_disk_gb = redu__get_int(v, "disk_gb", &s->disk_gb);
    s->network_id = redu__get_str(a, v, "network_id");
    s->ip_address = redu__get_str(a, v, "ip_address");
    s->is_public = redu__get_bool(v, "public");
    s->public_address = redu__get_str(a, v, "public_address");
    const redu_json *dns = redu_json_get(v, "dns");
    if (redu__json_is_arr(dns)) {
        redu_public_name *d = redu__alloc(a, (dns->n ? dns->n : 1) * sizeof *d);
        for (size_t i = 0; i < dns->n; i++) redu__parse_public_name(a, dns->items[i], &d[i]);
        s->dns = d;
        s->dns_count = dns->n;
    }
    s->has_spend = redu__get_num(v, "spend", &s->spend);
    s->has_max_spend = redu__get_num(v, "max_spend", &s->max_spend);
    s->spend_updated_at = redu__get_str(a, v, "spend_updated_at");
    s->max_expires_at = redu__get_str(a, v, "max_expires_at");
    s->from_snapshot = redu__get_str(a, v, "from_snapshot");
    s->forked_from = redu__get_str(a, v, "forked_from");
    const redu_json *eg = redu_json_get(v, "egress");
    if (redu__json_is_obj(eg)) {
        redu_sandbox_egress *e = redu__alloc(a, sizeof *e);
        redu__parse_sandbox_egress(a, eg, e);
        s->egress = e;
    }
    const redu_json *vols = redu_json_get(v, "volumes");
    if (redu__json_is_arr(vols)) {
        redu_sandbox_volume *vv = redu__alloc(a, (vols->n ? vols->n : 1) * sizeof *vv);
        for (size_t i = 0; i < vols->n; i++) {
            vv[i].volume_id = redu__get_str(a, vols->items[i], "volume_id");
            vv[i].mount_path = redu__get_str(a, vols->items[i], "mount_path");
            vv[i].status = redu__get_str(a, vols->items[i], "status");
            vv[i].json = vols->items[i];
        }
        s->volumes = vv;
        s->volumes_count = vols->n;
    }
    const redu_json *rr = redu_json_get(v, "resize_range");
    if (redu__json_is_obj(rr)) {
        s->resize_range_presence = REDU_PRESENT;
        redu__get_int(rr, "min_vcpus", &s->resize_range.min_vcpus);
        redu__get_int(rr, "max_vcpus", &s->resize_range.max_vcpus);
        redu__get_int(rr, "min_memory_mb", &s->resize_range.min_memory_mb);
        redu__get_int(rr, "max_memory_mb", &s->resize_range.max_memory_mb);
        redu__get_int(rr, "memory_step_mb", &s->resize_range.memory_step_mb);
    } else if (rr && rr->type == REDU_JSON_NULL) {
        s->resize_range_presence = REDU_NULL;
    }
    s->has_idle_pause_s = redu__get_int(v, "idle_pause_s", &s->idle_pause_s);
    const redu_json *sec = redu_json_get(v, "secrets");
    if (redu__json_is_arr(sec)) {
        s->has_secrets = 1;
        redu__parse_secret_views(a, sec, &s->secrets, &s->secrets_count);
    }
    s->is_free = redu__get_bool(v, "free");
    const redu_json *dir = redu_json_get(v, "direct");
    if (redu__json_is_obj(dir)) {
        redu_sandbox_direct *d = redu__alloc(a, sizeof *d);
        d->address = redu__get_str(a, dir, "address");
        d->token = redu__get_str(a, dir, "token");
        d->ops = redu__get_strs(a, dir, "ops", &d->ops_count);
        s->direct = d;
    }
    const redu_json *ex = redu_json_get(v, "exec");
    if (redu__json_is_obj(ex)) {
        redu_exec_result *r = redu__alloc(a, sizeof *r);
        redu__parse_exec_result(a, ex, r);
        s->exec = r;
    }
    if (redu__json_has(v, "previous_expires_at") || redu__json_has(v, "capped") || redu__json_has(v, "extended")) {
        s->has_extend = 1;
        s->previous_expires_at = redu__get_str(a, v, "previous_expires_at");
        s->capped = redu__get_bool(v, "capped");
        s->extended = redu__get_bool(v, "extended");
    }
    const redu_json *rz = redu_json_get(v, "resize");
    if (redu__json_is_obj(rz)) {
        redu_resize_change *ch = redu__alloc(a, sizeof *ch);
        const redu_json *f = redu_json_get(rz, "from"), *t = redu_json_get(rz, "to");
        redu__get_int(f, "vcpus", &ch->from.vcpus);
        redu__get_int(f, "memory_mb", &ch->from.memory_mb);
        redu__get_int(t, "vcpus", &ch->to.vcpus);
        redu__get_int(t, "memory_mb", &ch->to.memory_mb);
        s->resize = ch;
        s->price = price_of(a, redu_json_get(v, "price"));
    }
    s->json = v;
}

void redu__parse_exec_result(redu__arena *a, const redu_json *v, redu_exec_result *r) {
    r->has_exit_code = redu__get_int(v, "exit_code", &r->exit_code);
    r->has_signal = redu__get_int(v, "signal", &r->signal);
    r->stdout_text = redu__get_strn(a, v, "stdout", &r->stdout_len);
    r->stderr_text = redu__get_strn(a, v, "stderr", &r->stderr_len);
    r->stdout_truncated = redu__get_bool(v, "stdout_truncated");
    r->stderr_truncated = redu__get_bool(v, "stderr_truncated");
    r->has_duration_ms = redu__get_num(v, "duration_ms", &r->duration_ms);
    r->resumed = redu__get_bool(v, "resumed");
    r->json = v;
}

void redu__parse_command(redu__arena *a, const redu_json *v, redu_command *c) {
    c->id = redu__get_str(a, v, "id");
    c->status = redu__get_str(a, v, "status");
    c->cmdline = redu__get_str(a, v, "cmdline");
    c->has_pid = redu__get_int(v, "pid", &c->pid);
    c->has_exit_code = redu__get_int(v, "exit_code", &c->exit_code);
    c->has_signal = redu__get_int(v, "signal", &c->signal);
    c->error = redu__get_str(a, v, "error");
    c->started_at = redu__get_str(a, v, "started_at");
    c->ended_at = redu__get_str(a, v, "ended_at");
    c->has_duration_ms = redu__get_num(v, "duration_ms", &c->duration_ms);
    redu__get_int(v, "stdout_bytes", &c->stdout_bytes);
    redu__get_int(v, "stderr_bytes", &c->stderr_bytes);
    c->json = v;
}

/* ---- request bodies ------------------------------------------------------------------------------------------------ */

/* A port as the API takes it: a number, or a range "a-b" as a string. */
static void jw_port(redu__buf *b, const char *p) {
    const char *q = p;
    while (*q >= '0' && *q <= '9') q++;
    if (*p && !*q && q - p <= 5) redu__jw_raw(b, p);
    else redu__jw_str(b, p);
}

void redu__jw_egress(redu__buf *b, const char *key, const redu_egress_policy *p) {
    if (!p) return;
    redu__jw_key(b, key);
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

redu_error *redu__jw_secrets(redu__buf *b, const char *key, const redu_secret_input *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (!s[i].name || !s[i].value || !s[i].hosts) {
            /* the secret is named by its place and name, never its value */
            return redu__invalid("%s[%zu] (%s) must have name, value and hosts: name and value strings, hosts a list "
                                 "of host names.", key, i, s[i].name ? s[i].name : "no name");
        }
    }
    redu__jw_key(b, key);
    redu__jw_arr(b);
    for (size_t i = 0; i < n; i++) {
        redu__jw_obj(b);
        redu__jw_kstr(b, "name", s[i].name);
        redu__jw_kstr(b, "value", s[i].value);
        redu__jw_kstrs(b, "hosts", s[i].hosts, s[i].hosts_count);
        redu__jw_end_obj(b);
    }
    redu__jw_end_arr(b);
    return NULL;
}

redu_error *redu__command_body(const redu_exec_input *in, const char *method, redu__buf *b) {
    if (!in) return redu__invalid("%s takes an input with argv or command.", method);
    if ((in->argv != NULL) == (in->command != NULL))
        return redu__invalid("Give exactly one of argv (a program and its arguments) and command (a shell command line).");
    redu__jw_obj(b);
    if (in->argv) redu__jw_kstrs(b, "argv", in->argv, in->argc);
    else redu__jw_kstr(b, "command", in->command);
    redu__jw_kenv(b, "env", in->env, in->env_count);
    redu__jw_kstr(b, "cwd", in->cwd);
    redu__jw_kstr(b, "stdin", in->stdin_text);
    redu__jw_kint(b, "timeout_ms", in->timeout_ms);
    redu__jw_end_obj(b);
    return NULL;
}
