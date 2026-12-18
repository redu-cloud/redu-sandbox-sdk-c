/* How a request that answered 202 ended, read into the struct of its kind. */
#include "internal.h"

void redu__request_state_fill(redu__arena *a, redu_request_state *st, int status, const redu_json *body) {
    (void)status;
    switch (st->kind) {
    case REDU_REQUEST_OPEN_TERMINAL: st->terminal = redu__parse_terminal(a, body); break;
    case REDU_REQUEST_CLOSE_TERMINAL: st->closed = redu__parse_terminal_closed(a, body); break;
    case REDU_REQUEST_STATE: st->state = redu__parse_state_result(a, body); break;
    case REDU_REQUEST_TAKE_SNAPSHOT: st->snapshot = redu__parse_snapshot(a, body); break;
    case REDU_REQUEST_CHANGE_EGRESS: st->changed = redu__parse_egress_changed(a, body); break;
    case REDU_REQUEST_LIFECYCLE: st->lifecycle = redu__parse_lifecycle(a, body); break;
    case REDU_REQUEST_SECRETS: st->secrets = redu__parse_sandbox_secrets(a, body); break;
    case REDU_REQUEST_SSH_KEYS: st->ssh = redu__parse_sandbox_ssh(a, body); break;
    case REDU_REQUEST_TEMPLATE_BUILD: st->build = redu__parse_template_build(a, body); break;
    default: break;
    }
}
