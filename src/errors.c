/* Errors: redu's envelope, this client's own codes, and the codes the sandbox routes answer with. */
#include "internal.h"

#include <ctype.h>
#include <time.h>

/* The codes the sandbox routes answer a failure of their own with. A 5xx with one of these is redu's answer about the
 * request; a 5xx without one (a proxy's page, a gateway timeout) says nothing about it. */
static const char *const ANSWER_CODES[] = {
    "sandboxes_not_available", "sandbox_not_found", "template_not_found", "template_unavailable", "sandbox_not_running",
    "sandbox_deleting", "quota_exceeded", "sandbox_busy", "invalid_request", "sandboxes_unavailable",
    "exec_outcome_unknown", "exec_not_started", "exec_result_lost", "sandbox_not_public", "address_quota_exceeded",
    "sandbox_ending", "name_in_use", "sandbox_request_failed", "DOMAIN_TAKEN", "DOMAIN_UNVERIFIED", "TARGET_NOT_ALLOWED",
    "domain_check_failed",
    "terminal_busy", "terminal_download_failed", "terminal_checksum_mismatch", "terminal_port_in_use",
    "terminal_unsupported", "terminal_not_started",
    "sandbox_suspended", "sandbox_cannot_suspend", "sandbox_resume_unavailable", "sandbox_state_busy",
    "max_spend_reached", "file_not_found", "file_too_large", "range_not_satisfiable", "command_not_found",
    "snapshot_not_found", "snapshot_limit_reached", "sandbox_busy_for_snapshot", "snapshot_not_possible",
    "snapshot_not_taken", "snapshot_outcome_unknown", "snapshot_unavailable", "snapshot_server_unavailable",
    "snapshot_deleting", "snapshot_in_progress", "fork_not_now", "fork_unsupported", "fork_no_room",
    "resize_not_available", "resize_out_of_range", "resize_refused", "resize_failed", "resize_incomplete",
    "resize_outcome_unknown", "resize_limit_reached", "resize_busy", "size_unsupported", "network_not_found",
    "network_unusable", "security_group_quota_exceeded", "event_log_unreadable", "too_many_log_reads",
    "egress_change_unavailable", "egress_change_unsupported", "egress_not_filtered", "sandbox_changing",
    "egress_change_busy", "egress_rules_refused", "egress_change_outcome_unknown", "volume_not_found", "volume_in_use",
    "volume_not_available", "volume_unsupported", "too_many_volumes", "volumes_unavailable", "volume_attach_failed",
    "sandbox_has_volumes",
    "lifecycle_busy", "idle_pause_not_changeable", "idle_pause_change_unsupported", "idle_pause_outcome_unknown",
    "max_spend_below_spend", "usage_not_current", "spend_cap_reached",
    "template_build_in_progress", "template_build_not_found", "template_build_rate_limited", "template_build_refused",
    "template_builds_unavailable", "template_in_use", "template_limit_reached", "template_name_taken",
    "secrets_change_busy", "secrets_unavailable", "secrets_unsupported", "secrets_refused",
    "secrets_need_egress_filtering", "secrets_failed", "secrets_outcome_unknown",
    "ssh_keys_busy", "ssh_unavailable", "ssh_unsupported", "ssh_keys_revoked", "ssh_key_refused", "ssh_failed",
    "ssh_outcome_unknown", "denied_by_sandbox_rules", "terminal_unavailable", "sessions_not_closable",
    "command_stop_unconfirmed",
    "no_end_needs_card", "no_end_unavailable", "free_sandbox_options", "free_sandbox_mcp_only", "free_sandbox_exists",
    "free_sandbox_creating", "free_sandbox_hours_used", "free_sandbox_size", "free_sandbox_unavailable",
};

int redu_is_sandbox_answer_code(const char *code) {
    if (!code) return 0;
    for (size_t i = 0; i < sizeof ANSWER_CODES / sizeof *ANSWER_CODES; i++)
        if (strcmp(ANSWER_CODES[i], code) == 0) return 1;
    return 0;
}

/* What redu's error envelope calls a bare status, for an answer that has no envelope. */
static const char *code_for_status(int status) {
    switch (status) {
    case 400: return "bad_request";
    case 401: return "unauthorized";
    case 402: return "payment_required";
    case 403: return "forbidden";
    case 404: return "not_found";
    case 405: return "method_not_allowed";
    case 409: return "conflict";
    case 413: return "payload_too_large";
    case 422: return "validation_error";
    case 429: return "rate_limited";
    case 500: return "internal_error";
    case 502: return "bad_gateway";
    case 503: return "service_unavailable";
    case 504: return "gateway_timeout";
    default: return "error";
    }
}

redu_error *redu__error_new(int status, const char *code, const char *message, const char *hint) {
    redu__arena *a;
    redu_error *e = redu__result_new(sizeof *e, &a);
    e->status = status;
    e->code = redu__strdup(a, code ? code : "error");
    e->message = redu__strdup(a, message ? message : "");
    e->hint = redu__strdup(a, hint);
    return e;
}

redu_error *redu__errorf(int status, const char *code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char buf[1024];
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    return redu__error_new(status, code, buf, NULL);
}

redu_error *redu__invalid(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char buf[1024];
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    return redu__error_new(0, "invalid_argument", buf, NULL);
}

void redu__error_set_where(redu_error *e, const char *method, const char *path) {
    redu__arena *a = redu__result_arena(e);
    if (method) e->method = redu__strdup(a, method);
    if (path) e->path = redu__strdup(a, path);
}

void redu__error_set_workflow(redu_error *e, const char *workflow_id) {
    if (workflow_id && !e->workflow_id) e->workflow_id = redu__strdup(redu__result_arena(e), workflow_id);
}

void redu__error_set_ran(redu_error *e, redu_ran ran, const char *key) {
    e->ran = ran;
    if (key) e->idempotency_key = redu__strdup(redu__result_arena(e), key);
}

void redu__error_set_hint(redu_error *e, const char *hint) {
    e->hint = redu__strdup(redu__result_arena(e), hint);
}

static const redu_json *copy_json(redu__arena *a, const redu_json *v) {
    if (!v) return NULL;
    redu__buf b;
    redu__buf_init(&b);
    redu__jw_value(&b, v);
    const redu_json *out = redu__json_parse(a, b.data, b.len);
    redu__buf_free(&b);
    return out;
}

void redu__error_set_details(redu_error *e, const redu_json *details) {
    e->details = copy_json(redu__result_arena(e), details);
}

int redu__code_is(const redu_error *e, const char *code) { return e && e->code && strcmp(e->code, code) == 0; }

int redu__is_no_answer(const redu_error *e) {
    if (e->status == 0) return !redu__code_is(e, "invalid_argument");
    return e->status >= 500 && !redu_is_sandbox_answer_code(e->code);
}

/* Retry-After in seconds (redu's limiters send seconds), or -1. */
static double retry_after_of(const char *v) {
    if (!v || !*v) return -1;
    /* seconds with a decimal point, and an HTTP date's English names, whatever locale the program set */
    void *old = redu__c_locale_enter();
    double out = -1;
    char *end;
    double n = strtod(v, &end);
    while (*end == ' ') end++;
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    if (end != v && *end == 0 && n >= 0) {
        out = n;
    } else if (strptime(v, "%a, %d %b %Y %H:%M:%S GMT", &tm)) {
        time_t at = timegm(&tm), now = time(NULL);
        out = at > now ? (double)(at - now) : 0;
    }
    redu__c_locale_leave(old);
    return out;
}

redu_error *redu__error_from_answer(const redu__resp *r, const char *method, const char *path) {
    redu__arena *tmp = redu__arena_new();
    const redu_json *body = r->len ? redu__json_parse(tmp, r->body, r->len) : NULL;
    redu_error *e = NULL;
    const redu_json *err = redu_json_get(body, "error");
    if (err && err->type == REDU_JSON_STRING) {
        e = redu__error_new(r->status, code_for_status(r->status), err->text, NULL);
    } else if (err && err->type == REDU_JSON_OBJECT) {
        const char *code = redu__get_str(tmp, err, "code");
        const char *message = redu__get_str(tmp, err, "message");
        char fallback[64];
        snprintf(fallback, sizeof fallback, "redu answered HTTP %d.", r->status);
        e = redu__error_new(r->status, code && *code ? code : code_for_status(r->status), message ? message : fallback,
                            redu__get_str(tmp, err, "hint"));
        const redu_json *details = redu_json_get(err, "details");
        if (details) {
            redu__error_set_details(e, details);
        } else {
            /* the rest of the error object (a scope error's required_scope) */
            redu__buf b;
            redu__buf_init(&b);
            int any = 0;
            redu__jw_obj(&b);
            for (size_t i = 0; i < err->n; i++) {
                const char *k = err->keys[i];
                if (!strcmp(k, "code") || !strcmp(k, "message") || !strcmp(k, "hint")) continue;
                redu__jw_key(&b, k);
                redu__jw_value(&b, err->items[i]);
                any = 1;
            }
            redu__jw_end_obj(&b);
            if (any) e->details = redu__json_parse(redu__result_arena(e), b.data, b.len);
            redu__buf_free(&b);
        }
    } else {
        int json_ok = r->len == 0 || body != NULL;
        const char *ct = r->content_type ? r->content_type : "";
        char msg[512];
        if (!json_ok && strncasecmp(ct, "text/plain", 10) == 0 && r->len > 0 && r->len <= 200) {
            size_t s = 0, n = r->len;
            while (s < n && isspace((unsigned char)r->body[s])) s++;
            while (n > s && isspace((unsigned char)r->body[n - 1])) n--;
            snprintf(msg, sizeof msg, "%.*s", (int)(n - s), r->body + s);
        } else {
            snprintf(msg, sizeof msg,
                     "redu answered HTTP %d without its own error body (for example a proxy's error page).", r->status);
        }
        e = redu__error_new(r->status, code_for_status(r->status), msg, NULL);
    }
    double ra = retry_after_of(r->retry_after);
    if (ra >= 0) {
        e->has_retry_after_s = 1;
        e->retry_after_s = ra;
    }
    redu__error_set_where(e, method, path);
    redu__arena_free(tmp);
    return e;
}

redu_error *redu__unexpected(const redu__resp *r, const char *method, const char *path, const char *what) {
    redu_error *e = redu__errorf(r->status, "unexpected_answer",
                                 "redu answered HTTP %d to %s with a body this client does not recognise.", r->status,
                                 what);
    redu__error_set_where(e, method, path);
    if (r->json) redu__error_set_details(e, r->json);
    return e;
}

redu_error *redu__parse_embedded_error(redu__arena *a, const redu_json *v, int status, const char *method,
                                       const char *path) {
    /* An error kept on a result (a create's exec_error): allocated inside the result's arena, so redu_free(result)
     * frees it; it is never passed to redu_free on its own. */
    redu_error *e = redu__alloc(a, sizeof *e);
    const redu_json *err = redu__json_is_obj(redu_json_get(v, "error")) ? redu_json_get(v, "error") : v;
    const char *code = redu__get_str(a, err, "code");
    e->status = status;
    e->code = code ? code : "exec_outcome_unknown";
    e->message = redu__get_str(a, err, "message");
    if (!e->message) e->message = "The first command's outcome is not known.";
    e->hint = redu__get_str(a, err, "hint");
    const char *ran = redu__get_str(a, v, "ran");
    if (!ran) ran = redu__get_str(a, err, "ran");
    e->ran = ran && !strcmp(ran, "yes") ? REDU_RAN_YES : ran && !strcmp(ran, "no") ? REDU_RAN_NO : REDU_RAN_UNKNOWN;
    e->method = redu__strdup(a, method);
    e->path = redu__strdup(a, path);
    e->details = redu_json_get(err, "details");
    return e;
}
