# redu sandbox SDK for C and C++: reference

The short version is the [README](../README.md).

A C client for the redu.cloud API, with a C++ wrapper on top. Version 0.1 covers sandboxes: isolated machines started
from a template, for running commands. It has the features and semantics of the TypeScript, Python, Go and Rust
clients.

- C11 and libcurl 7.68 or later, tested on Linux. The C++ wrapper is one header and needs C++17.
- Every call returns NULL or a `redu_error`, and hands its result back through its last arguments.
- Each result is one allocation: `redu_free` frees it and everything it points to.
- A client is safe to use from many threads at once.
- License: Apache-2.0 (see `LICENSE`).
- Repository: https://github.com/redu-cloud/redu-sandbox-sdk-c
- Homepage: https://redu.cloud
- Documentation: https://docs.redu.cloud/Services/sandboxes

Where sandboxes are not available for an account, every sandbox route answers it `403 sandboxes_not_available`.

**How to read the examples.** A block with `main` is a whole program. Every other C block is the body of a function
`redu_error *example(redu_client *client, const char *id)`: `client` is a client, `id` is a sandbox's id, and the body
returns an error or reaches its end (NULL). Every other C++ block is the body of
`void example(redu::Client &client, const std::string &id)`. The tests build every block of this page that way
(`tests/readme_examples.sh`), so each one compiles and links.

## Install

```sh
git clone https://github.com/redu-cloud/redu-sandbox-sdk-c && cd redu-sandbox-sdk-c
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DREDU_BUILD_TESTS=OFF
cmake --build build && sudo cmake --install build
cc app.c $(pkg-config --cflags --libs redu-sandbox) -lcurl -lpthread -o app
```

It needs a C11 compiler, CMake 3.16 or later, libcurl 7.68 or later with its headers (`libcurl4-openssl-dev` on Debian
and Ubuntu) and POSIX threads. It installs `redu/sandbox.h` (the whole C API), `redu/sandbox.hpp` (the C++ wrapper),
the static library `libredu-sandbox.a`, the shared library (unless `-DREDU_BUILD_SHARED=OFF`) and `redu-sandbox.pc`
for pkg-config.

In a CMake project, add the repository and link `redu::sandbox`:

```cmake
set(REDU_BUILD_TESTS OFF)
add_subdirectory(redu-sandbox-sdk-c) # or FetchContent
target_link_libraries(app PRIVATE redu::sandbox)
```

`REDU_SDK_VERSION` is the version (`"0.1.0"`); the client also sends it in its User-Agent.

## Quick start

```c
#include <redu/sandbox.h>
#include <stdio.h>

int main(void) {
    redu_client *client;
    redu_error *err = redu_client_new(NULL, &client); /* reads REDU_API_KEY */
    if (err) { fprintf(stderr, "%s: %s\n", err->code, err->message); redu_free(err); return 1; }

    redu_create_sandbox_input in = {.template_name = "ubuntu-node", .timeout_s = REDU_INT(600)};
    redu_sandbox *sb;
    err = redu_sandboxes_create(client, &in, NULL, &sb, NULL);
    if (!err) {
        redu_exec_input cmd = {.command = "node -v"};
        redu_exec_result *out;
        err = redu_sandboxes_exec(client, sb->id, &cmd, NULL, &out);
        if (!err) { printf("%lld %s", (long long)out->exit_code, out->stdout_text); redu_free(out); }
        redu_free(redu_sandboxes_delete(client, sb->id, NULL, NULL)); /* always, even after a failure */
        redu_free(sb);
    }
    if (err) { fprintf(stderr, "%s: %s\n", err->code, err->message); redu_free(err); }
    redu_client_free(client);
    return err ? 1 : 0;
}
```

The same in C++:

```cpp
#include <redu/sandbox.hpp>
#include <iostream>

int main() {
    redu::Client client; // reads REDU_API_KEY
    auto sb = client.create("ubuntu-node", 600);
    try {
        auto out = client.exec(sb->id, "node -v");
        std::cout << out->exit_code << " " << out->stdout_text;
    } catch (const redu::Error &e) {
        std::cerr << e.code << ": " << e.what() << "\n";
    }
    client.remove(sb->id); // always, even when the work above failed
}
```

## Credentials

| Field of `redu_client_options` | Sent as | Notes |
|---|---|---|
| `api_key` | `x-api-key` | The key needs `sandbox:*`, or the route's own `sandbox:<action>`. A full-access `*` key does not include sandboxes: `403 insufficient_scope`. |
| `token` | `Authorization: Bearer <token>` | A signed-in session's access token. |
| `token_fn`, `token_ctx` | `Authorization: Bearer <token>` | A function called for each request, which returns a fresh token (a session's token expires). |

Give one of them: two together are refused with `invalid_argument`. With none, the client reads `REDU_API_KEY` from
the environment, and `redu_client_new` returns `invalid_argument` when that is not set either. The base URL is
`base_url`, else `REDU_API_BASE`, else `https://console.redu.cloud`; `redu_client_base_url(client)` says which one the
client calls. The client keeps its own copies of the key and the token, and wipes them in `redu_client_free`.

```c
#include <redu/sandbox.h>
#include <stdio.h>

struct session { char token[4096]; };

/* Your sign-in's current access token. The client copies it at once. It is called from the thread that sends the
 * request, so with a client shared between threads it must be safe to call from several at once. */
static const char *current_token(void *ctx) {
    struct session *s = ctx;
    return s->token; /* refresh it here when it is about to expire */
}

int main(void) {
    struct session s = {"<the access token of your sign-in>"};
    redu_client_options opts = {.token_fn = current_token, .token_ctx = &s};
    redu_client *client;
    redu_error *err = redu_client_new(&opts, &client);
    if (err) { fprintf(stderr, "%s\n", err->message); redu_free(err); return 1; }
    redu_client_free(client);
    return 0;
}
```

A token function that returns NULL or an empty string fails that request with `invalid_argument`, and nothing is sent.

`redu_sandboxes_enabled` tells whether sandboxes are on for the caller's account (from `GET /v1/capabilities`), and
`redu_capabilities` hands back that whole answer as JSON:

```c
int on;
redu_error *err = redu_sandboxes_enabled(client, &on);
if (err) return err;
printf("sandboxes are %s\n", on ? "on" : "off");
```

## Sandboxes

| Function | Route | Result |
|---|---|---|
| `redu_sandboxes_templates(client, &list)` | `GET /v1/sandboxes/templates` | `redu_template_list` (name, vcpus, memory_mb, disk_gb, price) |
| `redu_sandboxes_list(client, &list)` | `GET /v1/sandboxes` | `redu_sandbox_list`: your live sandboxes |
| `redu_sandboxes_get(client, id, &sb)` | `GET /v1/sandboxes/{id}` | one `redu_sandbox` |
| `redu_sandboxes_create(client, &in, opts, &sb, &pending)` | `POST /v1/sandboxes` | the `redu_sandbox` once it is running |
| `redu_sandboxes_exec(client, id, &in, opts, &out)` | `POST /v1/sandboxes/{id}/exec` | `redu_exec_result`: exit code, stdout, stderr |
| `redu_sandboxes_delete(client, id, opts, &pending)` | `DELETE /v1/sandboxes/{id}` | returns once it is gone |
| `redu_sandboxes_add_public_name(client, id, &in, opts, &name, &pending)` | `POST /v1/sandboxes/{id}/dns` | `redu_public_name` (id, domain, port, url) once it serves |
| `redu_sandboxes_remove_public_name(client, id, dns_id, opts, &pending)` | `DELETE /v1/sandboxes/{id}/dns/{dns_id}` | returns once it no longer serves |
| `redu_sandboxes_open_terminal(client, id, &in, opts, &t, &pending)` | `POST /v1/sandboxes/{id}/terminal` | `redu_opened_terminal`: a session over the platform's websocket (any live sandbox), or the web terminal (url, username, password) of a public one |
| `redu_sandboxes_close_terminal(client, id, opts, &closed, &pending)` | `DELETE /v1/sandboxes/{id}/terminal` | `redu_terminal_closed`: whether a terminal was stopped, and the platform's terminals |
| `redu_sandboxes_extend(client, id, timeout_s, opts, &sb, &pending)` | `POST /v1/sandboxes/{id}/extend` | the `redu_sandbox` with its new `expires_at` (NULL: no end) |
| `redu_sandboxes_pause`, `_resume`, `_suspend(client, id, opts, &r, &pending)` | `POST /v1/sandboxes/{id}/pause`, `/resume`, `/suspend` | `redu_state_result` (status, already, from, expires_at) |
| `redu_sandboxes_read_file(client, id, path, &bytes)` | `GET /v1/sandboxes/{id}/files?path=` | `redu_bytes`: a file of at most 8 MiB |
| `redu_sandboxes_read_file_range(client, id, path, offset, length, &part)` | the same, with a `Range` | one `redu_file_range` (data, offset, next, size) |
| `redu_sandboxes_read_file_ranges(...)`, `redu_sandboxes_read_large_file(...)` | the same, part after part | each part as it comes, or the whole file |
| `redu_sandboxes_write_file(client, id, path, data, len, opts, &w)` | `PUT /v1/sandboxes/{id}/files?path=` | `redu_written_file` (path, bytes) |
| `redu_sandboxes_start_command(client, id, &in, opts, &cmd)` | `POST /v1/sandboxes/{id}/commands` | a `redu_command`, running in the background |
| `redu_sandboxes_list_commands(client, id, &list)` | `GET /v1/sandboxes/{id}/commands` | the running ones and the last 32 that ended |
| `redu_sandboxes_get_command(client, id, command_id, opts, &out)` | `GET /v1/sandboxes/{id}/commands/{command_id}` | `redu_command_output`: the command and its output past the offsets |
| `redu_sandboxes_follow_command(...)`, `redu_sandboxes_wait_for_command(...)` | the same, until it ends | its output as it comes, or `redu_command_end` with all of it |
| `redu_sandboxes_stop_command(client, id, command_id, signal, &cmd)` | `DELETE /v1/sandboxes/{id}/commands/{command_id}` | the `redu_command`, signalled |
| `redu_sandboxes_take_snapshot(client, id, &in, opts, &snap, &pending)` | `POST /v1/sandboxes/{id}/snapshots` | `redu_snapshot` once it is taken |
| `redu_sandboxes_list_snapshots(client, &list)` | `GET /v1/sandboxes/snapshots` | your snapshots, oldest first |
| `redu_sandboxes_get_snapshot(client, snapshot_id, &snap)` | `GET /v1/sandboxes/snapshots/{snapshot_id}` | one snapshot |
| `redu_sandboxes_delete_snapshot(client, snapshot_id, opts, &pending)` | `DELETE /v1/sandboxes/snapshots/{snapshot_id}` | returns once it is gone |
| `redu_sandboxes_fork(client, id, &in, opts, &sb, &pending)` | `POST /v1/sandboxes/{id}/fork` | the new copy, a `redu_sandbox`, once it runs |
| `redu_sandboxes_change_egress(client, id, &policy, opts, &changed, &pending)` | `PUT /v1/sandboxes/{id}/egress` | `redu_egress_changed` (id, egress, connections_closed) once the sandbox has the new rules |
| `redu_sandboxes_egress_log(client, id, opts, &page)` | `GET /v1/sandboxes/{id}/egress/log?since=&limit=` | one `redu_egress_log_page` (events, next_since, more) |
| `redu_sandboxes_egress_events(client, id, opts, &events)` | the same, page after page | each event, to the log's end |
| `redu_sandboxes_resize(client, id, &in, opts, &sb, &pending)` | `POST /v1/sandboxes/{id}/resize` | the `redu_sandbox` at its new size, with `resize` (from, to) and `price` |
| `redu_sandboxes_get_lifecycle(client, id, &l)` | `GET /v1/sandboxes/{id}/lifecycle` | `redu_lifecycle`: its idle pause, its end, its spend and caps |
| `redu_sandboxes_set_lifecycle(client, id, &in, opts, &l, &pending)` | `PUT /v1/sandboxes/{id}/lifecycle` | the `redu_lifecycle` after the change, with what it `changed` |
| `redu_sandboxes_limits(client, &l)` | `GET /v1/sandboxes/limits` | `redu_sandbox_limits`: the account's limits, what is used and what is left |
| `redu_sandboxes_list_ended(client, opts, &page)` | `GET /v1/sandboxes?state=ended&limit=&cursor=` | one `redu_ended_sandbox_page` (sandboxes, next_cursor) |
| `redu_sandboxes_get_ended(client, id, &e)` | `GET /v1/sandboxes/{id}?state=ended` | one `redu_ended_sandbox`: when and why it ended, what it cost |
| `redu_sandboxes_audit_log(client, id, opts, &page)` | `GET /v1/sandboxes/{id}/audit?since=&limit=&kind=` | one `redu_audit_log_page` (events, raw, next_since, more) |
| `redu_sandboxes_audit_events(client, id, opts, &events)` | the same, page after page | each record with its own text, to the log's end |
| `redu_verify_audit_chain(records, count, opts, &result)` | none: a check run here | `redu_audit_chain_result` (ok, checked, withheld, last, problem) |
| `redu_sandboxes_build_template(client, &in, opts, &build, &pending)` | `POST /v1/sandboxes/templates/builds` | the `redu_template_build` once redu accepted it |
| `redu_sandboxes_list_template_builds(client, &list)` | `GET /v1/sandboxes/templates/builds` | your builds, newest first |
| `redu_sandboxes_get_template_build(client, build_id, &build)` | `GET /v1/sandboxes/templates/builds/{build_id}` | one build, with its `log` |
| `redu_sandboxes_cancel_template_build(client, build_id, &cancel)` | `DELETE /v1/sandboxes/templates/builds/{build_id}` | `redu_template_build_cancel`: forgotten, cancelling, finishing or pending |
| `redu_sandboxes_delete_template(client, template_id, opts, &pending)` | `DELETE /v1/sandboxes/templates/{template_id}` | returns once it is gone |
| `redu_sandboxes_set_secrets(client, id, secrets, count, opts, &s, &pending)` | `PUT /v1/sandboxes/{id}/secrets` | `redu_sandbox_secrets`: names and hosts, never a value |
| `redu_sandboxes_remove_secrets(client, id, opts, &s, &pending)` | `DELETE /v1/sandboxes/{id}/secrets` | the same, with none left |
| `redu_sandboxes_get_ssh(client, id, &ssh)` | `GET /v1/sandboxes/{id}/ssh` | `redu_sandbox_ssh`: its server, keys, host keys and how to connect |
| `redu_sandboxes_add_ssh_key(client, id, key, opts, &ssh, &pending)` | `POST /v1/sandboxes/{id}/ssh/keys` | the same, with the key |
| `redu_sandboxes_remove_ssh_key(...)`, `redu_sandboxes_remove_all_ssh_keys(...)` | `DELETE /v1/sandboxes/{id}/ssh/keys?fingerprint=`, `?all=true` | the same, without it (or any) |
| `redu_sandboxes_open_ssh(client, id, &in, opts, &session, &pending)` | `POST /v1/sandboxes/{id}/ssh` | `redu_ssh_session`: one connection's url, one-time token and ssh command |
| `redu_get_request(client, workflow_id, &state)` | `GET /v1/sandboxes/requests/{workflow_id}` | one read of a request that answered 202 |
| `redu_wait_for_request(client, workflow_id, timeout_ms, &state)` | the same, until it ends | how it ended |
| `redu_request(client, method, path, body, &response)` | any route | the status and the body |

Every function that can answer 202 takes wait options and a last `redu_pending **pending`: `create`, `delete`,
`add_public_name`, `remove_public_name`, `open_terminal`, `close_terminal`, `extend`, `pause`, `resume`, `suspend`,
`take_snapshot`, `delete_snapshot`, `fork`, `resize`, `change_egress`, `set_lifecycle`, `set_secrets`,
`remove_secrets`, `add_ssh_key`, `remove_ssh_key`, `remove_all_ssh_keys`, `open_ssh`, `build_template` and
`delete_template`. It waits for the request to
end unless asked not to (see "Requests that answered 202").

Extend, pause, suspend, resume, files and background commands need the redu API version that adds them (the API of
20 Nov 2026). An API from before answers them `404 not_found`. Snapshots, forks, egress rules and the egress log need
the version that adds them (also 20 Nov 2026): an API from before answers their routes `404 not_found`, and refuses
`snapshot` and `egress` in a create (`400 validation_error`). A create's size and `network_id`, resize and the audit
log need the version of 21 Nov 2026: an API from before answers their routes `404 not_found` and refuses the new create
fields (`400 validation_error`). `change_egress`, a create's `volumes`, a sandbox's `resize_range` and the storage
prices need the later version of 21 Nov 2026: an API from before answers the change `404 not_found`, refuses `volumes`
(`400 validation_error`), and leaves the new fields out (NULL, or a `has_` flag of 0). A sandbox's lifecycle, the
limits, ended sandboxes, templates built from container images, secrets, SSH and the terminal over the platform's
websocket need the API version of 27 Nov 2026: an API from before answers their routes `404 not_found`, refuses
`idle_pause_s` or `secrets` at create (`400 validation_error`), and opens only the web terminal. A sandbox with no end
(`timeout_s` 0), `free_sandbox` and the new fields of the limits need the API version of 1 Dec 2026: an API from before
refuses `timeout_s` 0 and `free` (`400 validation_error`), and leaves the new fields out. A create's first command
(`exec`) needs the API version of 3 Dec 2026: an API from before refuses the field (`400 validation_error`). How long a
sandbox may live is the platform's and your account's to say, never this client's: `redu_sandboxes_limits` answers it
(`max_lifetime_s`).

### Requests that answered 202

When redu has no answer within about 40 seconds, it answers 202 with a `workflow_id`, and the request goes on. A call
that can answer 202 then waits by itself: it reads `GET /v1/sandboxes/requests/{workflow_id}` every `poll_interval_ms`
(5 s by default) until the request ends, for at most `wait_timeout_ms`, by default the longest that kind of request can
run (`redu_request_limit_ms`). A wait that runs out returns `wait_timeout` with the `workflow_id` set: the request runs
on, so read it later. A request that ended in a failure comes back as the error it ended with, `workflow_id` set.

Each such call takes `redu_wait_options` (`no_wait`, `wait_timeout_ms`), or options of its own with the same two fields:
`redu_create_options` for create, take_snapshot, fork and add_public_name (which add an `idempotency_key`),
`redu_extend_options` for extend, and `redu_open_ssh_options` for open_ssh (`no_wait` only). NULL options wait. With
`no_wait` set, the call sends one request: on a 202 `*pending` gets the `redu_pending` (`status`, `workflow_id`,
`message`) and the result stays NULL; when redu answers at once, the result is set and `*pending` is NULL. `pending`
may be NULL when `no_wait` is not set; with `no_wait` it must not be (`invalid_argument`).

```c
redu_wait_options opts = {.no_wait = 1};
redu_pending *pending;
redu_error *err = redu_sandboxes_delete(client, id, &opts, &pending);
if (err) return err;
if (pending) { /* still being deleted after about 40 s */
    redu_request_state *st;
    err = redu_get_request(client, pending->workflow_id, &st); /* one read */
    if (!err) {
        const char *kind = redu_request_kind_name(st->kind);
        printf("%s %s\n", kind ? kind : "unknown", st->done ? "ended" : "running");
        redu_free(st);
        err = redu_wait_for_request(client, pending->workflow_id, 0, &st); /* until it ends */
        if (!err) redu_free(st);
    }
    redu_free(pending);
}
return err;
```

`redu_get_request` reads once: a `redu_request_state` with `done` 0 (and redu's `message`) while it runs, or `done` 1
with its `kind` and the result of that kind. `redu_wait_for_request(client, workflow_id, timeout_ms, &state)` reads
until the request ends; a `timeout_ms` of 0 or less is the longest that kind can run. The result lives in the state's
allocation: free the state when you are done with it.

| `kind` | Set when it ended |
|---|---|
| `REDU_REQUEST_CREATE`, `REDU_REQUEST_FORK`, `REDU_REQUEST_EXTEND`, `REDU_REQUEST_RESIZE` | `sandbox` |
| `REDU_REQUEST_ADD_PUBLIC_NAME` | `name` |
| `REDU_REQUEST_OPEN_TERMINAL`, `REDU_REQUEST_CLOSE_TERMINAL` | `terminal` (without its password, which came once, with the 202), `closed` |
| `REDU_REQUEST_STATE` (pause, suspend, resume) | `state` |
| `REDU_REQUEST_TAKE_SNAPSHOT` | `snapshot` |
| `REDU_REQUEST_CHANGE_EGRESS` | `changed` |
| `REDU_REQUEST_LIFECYCLE` | `lifecycle` |
| `REDU_REQUEST_SECRETS` | `secrets` |
| `REDU_REQUEST_SSH_KEYS` | `ssh` |
| `REDU_REQUEST_TEMPLATE_BUILD` | `build` |
| `REDU_REQUEST_DELETE`, `REDU_REQUEST_REMOVE_PUBLIC_NAME`, `REDU_REQUEST_DELETE_SNAPSHOT`, `REDU_REQUEST_DELETE_TEMPLATE` | nothing: the answer is in `json` |

`redu_request_kind_of(workflow_id)` tells a request's kind from its id (a terminal's open and close share one id,
`REDU_REQUEST_TERMINAL`; how it ended says which), and `redu_request_kind_name` gives its name as the other redu SDKs
write it. redu holds a read of a request for up to about 10 s while the request runs, so such a read is never cut
before 60 s (`REDU_REQUEST_READ_MIN_TIMEOUT_MS`), whatever `request_timeout_ms` says. A session through the platform
(open_ssh, and open_terminal where it opens one) answers a 202 that is not read at `/v1/sandboxes/requests`: its token
is not kept, so the client opens it again instead (see "Terminal").

### Create

```c
redu_kv env[] = {{"NODE_ENV", "test"}};
redu_create_sandbox_input in = {
    .template_name = "ubuntu-node",  /* a name or id from redu_sandboxes_templates */
    .name = "build-42",              /* optional */
    .timeout_s = REDU_INT(3600),     /* 60 up to your account's max_lifetime_s; deleted by itself when it runs out */
    .env = env, .env_count = 1,      /* optional */
    .is_public = REDU_BOOL(1),       /* optional: it can then have public names and a web terminal */
    .max_spend = REDU_NUM(2),        /* optional, GBP: see "Spend cap" */
};
redu_sandbox *sb;
redu_error *err = redu_sandboxes_create(client, &in, NULL, &sb, NULL);
if (err) return err;
printf("%s %s %s\n", sb->id, sb->status, sb->expires_at ? sb->expires_at : "no end");
redu_free(sb);
```

A field left unset (a NULL pointer, a count of 0, or a `redu_opt_*` with `set` 0) is not sent. Give `snapshot` (see
"Snapshots") instead of `template_name` to start from a snapshot: exactly one of the two, or the call returns
`invalid_argument` and sends nothing. `egress` (see "Egress rules") limits what the sandbox may connect out to.
`template_name` may also be the id or name of a template your account built (see "Templates from container images").
`idle_pause_s` pauses the sandbox by itself after that many seconds without activity (0 never pauses it; see
"Lifecycle"), and `secrets` binds secrets to hosts (see "Secrets"). `timeout_s` is its lifetime in seconds, 3600 when
not given, up to your account's `max_lifetime_s` (see "Limits and ended sandboxes"); 0 asks for a sandbox with no end
(see "No end"), and `free_sandbox` for your account's free sandbox (see "The free sandbox").

redu answers 201 once the sandbox is running. When it is still being made after about 40 seconds, redu answers 202
with a `workflow_id`, and the call waits for it (see "Requests that answered 202"). `no_wait` hands the 202 back:

```c
redu_create_sandbox_input in = {.template_name = "ubuntu-node"};
redu_create_options opts = {.no_wait = 1};
redu_sandbox *sb;
redu_pending *pending;
redu_error *err = redu_sandboxes_create(client, &in, &opts, &sb, &pending);
if (err) return err;
if (pending) {
    redu_request_state *st;
    err = redu_wait_for_request(client, pending->workflow_id, 0, &st);
    redu_free(pending);
    if (err) return err;
    printf("%s\n", st->sandbox->id); /* the sandbox lives in the state's allocation */
    redu_free(st);
} else {
    printf("%s\n", sb->id);
    redu_free(sb);
}
```

The client never sends a create twice by itself: a create whose answer was lost may still be running, and a second
one makes a second sandbox (`redu_sandboxes_list` shows the first one once it is ready).
`redu_create_options.idempotency_key` lets you repeat a create safely once the first one has answered: redu keeps that
answer for the key for 24 hours.

From a template, a create can also set the sandbox's size, each unset for the template's own: `vcpus` (1 to 4),
`memory_mb` (1024, 2048, 4096 or 8192) and `disk_gb` (at least this much disk, 1 to 10). A vCPU count or memory size
other than the template's takes the slower path (seconds rather than a fraction of one). Every read shows the sandbox's
`vcpus`, `memory_mb` and `disk_gb` (each with its `has_` flag), the size it is billed at. `400 size_unsupported` (the
template cannot be made at that size), `409 quota_exceeded` (your sandbox limits cannot hold it now). `network_id` puts
it on one of your private networks (`GET /v1/private_networks`), so it reaches your machines there; all its traffic
leaves through that network. It gets a security group of its own that lets nothing in, and it is not public (no public
names, no terminal). `404 network_not_found`, `409 network_unusable` (no IPv4 subnet), `409
security_group_quota_exceeded`. A size with `snapshot` (a sandbox made from a snapshot has the snapshot's size), and
`is_public` with `network_id`, are refused with `invalid_argument` before anything is sent.

```c
redu_create_sandbox_input sized = {
    .template_name = "ubuntu-node", .vcpus = REDU_INT(2), .memory_mb = REDU_INT(2048), .disk_gb = REDU_INT(8),
};
redu_sandbox *big;
redu_error *err = redu_sandboxes_create(client, &sized, NULL, &big, NULL);
if (err) return err;
printf("%lld %lld %lld\n", (long long)big->vcpus, (long long)big->memory_mb, (long long)big->disk_gb);
redu_free(big);

const char *network_id = "<an id from GET /v1/private_networks>";
redu_create_sandbox_input private_in = {.template_name = "ubuntu-node", .network_id = network_id};
redu_sandbox *inside;
err = redu_sandboxes_create(client, &private_in, NULL, &inside, NULL);
if (err) return err;
printf("%s %s\n", inside->network_id, inside->ip_address ? inside->ip_address : "");
redu_free(inside);
```

`volumes` attaches and mounts one or two of your volumes (`REDU_SANDBOX_VOLUMES_MAX`), from a template only: with
`snapshot` it is refused with `invalid_argument` before anything is sent. Each is a `redu_volume_input`: `id` from
`GET /v1/volumes/list`; `mount_path` an absolute path outside the system's own directories (NULL:
`/mnt/volumes/<id>`; no two at the same place or one inside the other); `format` (unset or true) formats a volume with
no filesystem, partition table or other signature, so its data is gone, and mounts one with a signature as it is
(false: a volume with none fails the create). Every read shows `volumes` (`volume_id`, `mount_path`, `status`). When
the sandbox is deleted, or ends, its volumes are detached and keep their data; a volume keeps its own price while
attached. A sandbox with volumes cannot be snapshotted, forked or suspended (`409 sandbox_has_volumes`: pause it
instead). An API key needs `volume:attach` or `volume:*` beside its sandbox scope (`403 insufficient_scope`).

```c
const char *volume_id = "<an id from GET /v1/volumes/list>";
redu_volume_input vols[] = {{.id = volume_id, .mount_path = "/work", .format = REDU_BOOL(0)}};
redu_create_sandbox_input in = {.template_name = "ubuntu-node", .volumes = vols, .volumes_count = 1};
redu_sandbox *sb;
redu_error *err = redu_sandboxes_create(client, &in, NULL, &sb, NULL);
if (err) return err;
for (size_t i = 0; i < sb->volumes_count; i++)
    printf("%s %s %s\n", sb->volumes[i].volume_id, sb->volumes[i].mount_path, sb->volumes[i].status); /* attached */
redu_free(sb);
```

| Code | What it means |
|---|---|
| `404 volume_not_found` | no such volume in your account |
| `409 volume_in_use` | it is attached to something else: a machine or another sandbox |
| `409 volume_not_available` | it is being made, changed or deleted, or it failed |
| `400 volume_unsupported` | it is encrypted, or it can be attached to several machines at once |
| `400 too_many_volumes` | the template takes fewer volumes |
| `409 volumes_unavailable` | volumes cannot be attached to sandboxes yet on this cloud |
| `502 volume_attach_failed` | they could not be attached: no sandbox was made, and the volumes stay available |

In each of them nothing was made.

#### First command (`exec`)

A create can carry the sandbox's first command, so an agent's start (a create and its first command) is one call.
`exec` takes a `redu_exec_input` with exec's rules (see "Exec"): exactly one of `argv` and `command`, checked before
anything is sent. redu runs it once the sandbox is made, from a template or a snapshot, and the sandbox it answers
carries what became of it:

- `sb->exec`: the command's result, the `redu_exec_result` exec hands back, when it ran to its end. A non-zero
  `exit_code` is a result, as with exec.
- `sb->exec_error`: when it did not run, or its result is not known, the error exec would return for it, **kept on the
  sandbox instead of returned**: the sandbox was made, and a failed create would lose it. It has redu's `code`,
  `message` and `hint`, and `ran` as on exec's errors; its `status` is the create's and it has no `idempotency_key`.

Both live in the sandbox's allocation: `redu_free(sb)` frees them, and neither is ever freed on its own.

```c
redu_exec_input first = {.command = "node -v"};
redu_create_sandbox_input in = {.template_name = "ubuntu-node", .exec = &first};
redu_sandbox *sb;
redu_error *err = redu_sandboxes_create(client, &in, NULL, &sb, NULL);
if (err) return err;
if (sb->exec) {
    printf("%lld %s", (long long)sb->exec->exit_code, sb->exec->stdout_text);
} else if (sb->exec_error && sb->exec_error->ran == REDU_RAN_NO) {
    redu_exec_result *out; /* nothing ran: run it in the sandbox that was made */
    err = redu_sandboxes_exec(client, sb->id, &first, NULL, &out);
    if (!err) redu_free(out);
}
redu_free(sb);
return err;
```

| `exec_error->code` | `ran` | What to do |
|---|---|---|
| `exec_not_started`, `sandbox_not_running`, `sandbox_busy`, `denied_by_sandbox_rules` | `REDU_RAN_NO` | nothing ran: run it with exec once the hint's reason is gone |
| `exec_result_lost` | `REDU_RAN_YES` | it ran and its result was lost: check its effects before running it again |
| `exec_outcome_unknown`, any other code, `unexpected_answer` | `REDU_RAN_UNKNOWN` | it may have run, or may still be running: check its effects first |

In every case the sandbox exists: never create it again for its command (that makes a second sandbox). The client never
runs the command again by itself. A create answered 202 runs its command once the sandbox is made, and the request's
read carries the same `exec` or `exec_error`. A repeated `idempotency_key` replays the first answer, the command's
outcome included, and runs nothing. An API key needs `sandbox:exec` (or `sandbox:*`) beside its create scope for a
create with `exec`: without it the whole create is refused, `403 insufficient_scope`, and nothing is made. The whole
create body is at most 100 KB: send a larger command (a long `stdin_text`, many long arguments) with exec.

### The free sandbox

Every account with the free tier has one free sandbox: 1 vCPU and 1 GB of memory from a template, never charged, one
at a time, with 50 hours a calendar month (UTC) of running and paused time (suspended time does not count). An account
with no card has it during its 7-day trial; an account with a card has it every month, beside its paid sandboxes. When
the month's hours are used it is deleted, and a new one can be made from the 1st of the next month. It never has no
end, and it lives at most 30 days after its create, extends included, whatever the account (`max_lifetime_s` of the
limits' `free_sandbox`).

`free_sandbox` in a create asks for it (`REDU_BOOL(1)`) or for a paid sandbox (`REDU_BOOL(0)`); unset leaves the field
out, and an account with no card then gets its free sandbox while any other gets a paid one. It takes no `snapshot`,
other `vcpus` or `memory_mb`, `disk_gb`, `is_public`, `network_id`, `volumes`, `max_spend` or `timeout_s` 0, and a
`timeout_s` above 2592000 for it is a `400 validation_error` on `timeout_s`. It is created through the redu MCP only:
a create from this client that asks for it (`free_sandbox` true, or an account with no card leaving it unset) answers
`403 free_sandbox_mcp_only` once nothing else refuses it.

Once made it is used as any sandbox, and every read shows `is_free` 1. What runs it again or keeps it (resume, extend,
set_lifecycle, set_secrets, add_ssh_key, open_ssh) answers `402 free_sandbox_hours_used` once the month's hours are
used. It keeps its size (resize answers `403 free_sandbox_size`) and costs nothing, so it takes no spend cap
(set_lifecycle with `max_spend` or `remove_max_spend` answers `403 free_sandbox_options`). Extend of it with 0 answers
`403 free_sandbox_options`, and a lifetime past its 30 days (extend, set_lifecycle) a `400 validation_error` on
`timeout_s`. The limits show whether your account can have it now and its hours this month (`free_sandbox`, see
"Limits and ended sandboxes").

| Code | What it means |
|---|---|
| `403 free_sandbox_options` | the create asked for something it does not take (one of the options above, or `timeout_s` 0); or extend of it with 0, or a spend cap for it in set_lifecycle |
| `403 free_sandbox_mcp_only` | it is created through the redu MCP only |
| `403 free_sandbox_exists` | your account has it already, one at a time: use it, or delete it to make another |
| `409 free_sandbox_creating` | it is being created: its request says how that ends |
| `402 free_sandbox_hours_used` | this month's hours are used: a new one can be made from the 1st of the next month (UTC) |
| `403 free_sandbox_size` | a resize of it: it keeps its size (a paid sandbox, or a paid fork of it, can be any size) |
| `403 free_sandbox_unavailable` | your account has no free sandbox now: its setup is not complete |

In each of them nothing was made or changed.

### Spend cap (`max_spend`)

`max_spend` is a cap in GBP for one sandbox (at least 0.10, at most 1000; a smaller one is refused with
`400 validation_error`). When what the sandbox has cost reaches it, the sandbox is deleted, and nothing is charged above
it. The sandbox can keep running past its cap for up to one usage interval of the sandbox service plus a minute before
it is deleted; that run is not charged. A sandbox made with one shows `spend` (so far, `has_spend`), `max_spend`
(`has_max_spend`) and `spend_updated_at` (when the usage `spend` comes from was read; NULL before the first read), so
`spend` can trail what the sandbox has cost.

With the same API version, each template has a `price` (`redu_sandbox_price`, in GBP): `cpu_per_vcpu_hour_busy` (an
idle CPU costs nothing), `memory_per_gb_hour` while it runs, the disk included (`included_disk_gb`), and what an hour
costs idle (`idle_per_hour`) and fully busy (`busy_per_hour`). A paused or suspended sandbox costs storage only: its
memory at the storage rate. From the later API version of 21 Nov 2026 the price also has `storage_per_gb_month` (the
storage rate), `paused_or_suspended_per_hour` and `paused_or_suspended_per_month`, each with its `has_` flag, and each
snapshot has its own `price` (`redu_snapshot_price`: `per_gb_month`, and `per_month`, a month of it at its size, with
`has_per_month` 0 while its size is not known).

```c
redu_template_list *list;
redu_error *err = redu_sandboxes_templates(client, &list);
if (err) return err;
for (size_t i = 0; i < list->count; i++) {
    const redu_template *t = &list->items[i];
    printf("%s", t->name);
    if (t->price) printf(": %.4f GBP an hour idle, %.4f busy", t->price->idle_per_hour, t->price->busy_per_hour);
    printf("\n");
}
redu_free(list);
```

`max_spend` needs the redu API version that adds sandbox spend caps. An API without it refuses the field
(`400 validation_error`, since the create's schema is strict). A key with a monthly sandbox cap that has been reached
gets `402 spend_cap_reached` on create.

### Exec

```c
const char *argv[] = {"node", "-e", "console.log(1 + 1)"};
redu_kv env[] = {{"A", "1"}};
redu_exec_input in = {
    .argv = argv, .argc = 3,      /* or .command = "echo hi" (run by /bin/sh -c) */
    .env = env, .env_count = 1,
    .cwd = "/root",
    .stdin_text = "...",
    .timeout_ms = REDU_INT(30000), /* 1000 to 30000 */
};
redu_exec_result *out;
redu_error *err = redu_sandboxes_exec(client, id, &in, NULL, &out);
if (err) return err;
if (out->has_exit_code) /* 0 when a signal ended it: has_signal and signal */
    printf("%lld\n", (long long)out->exit_code);
fwrite(out->stdout_text, 1, out->stdout_len, stdout);
fwrite(out->stderr_text, 1, out->stderr_len, stderr);
printf("%d %d %s %d\n", out->stdout_truncated, out->stderr_truncated, out->idempotency_key, out->attempts);
if (out->has_duration_ms) printf("%.1f ms\n", out->duration_ms); /* it can carry a fraction */
redu_free(out);
```

`argv` is a program and its arguments, passed unchanged (1 to 64 items); `command` is a command line run by
`/bin/sh -c` (up to 16384 characters); give exactly one of the two, or the call returns `invalid_argument` and sends
nothing. `stdin_text` is at most 64 KiB. A command runs for at most 30 seconds. Start longer work in the background
(see "Background commands"), or start it with `nohup sh -c '...' > /tmp/out.log 2>&1 &` and read its output later with
another command (`tail -c 65536 /tmp/out.log`). `stdout_text` and `stderr_text` are cut at 64 KiB each
(`stdout_truncated`, `stderr_truncated`); they are never NULL, and they may hold NUL bytes, so read them with
`stdout_len` and `stderr_len`. A non-zero exit code is a result, not an error. `resumed` is 1 when the command resumed
the sandbox from suspend before it ran.

A command is not safe to run twice, so every call carries an `Idempotency-Key` (yours, in
`redu_exec_options.idempotency_key`, or a new random one), and the answers decide what happens next:

| Answer | Did it run? | What the client does |
|---|---|---|
| 200 | yes | returns the result |
| 202 (no result after about 40 s) | may have | sends it again with the **same** key, which never runs it twice and answers from the first run |
| no answer (lost connection, timeout, a proxy's error page) | may have | the same: sends it again with the same key |
| a 2xx whose body is not JSON (`unexpected_answer`) | may have: the request got through | the same; on the last attempt it returns `ran` `REDU_RAN_UNKNOWN` |
| 502 `exec_outcome_unknown` | may have | sends it once more with the same key; a second one is final (`REDU_RAN_UNKNOWN`) |
| 502 `exec_result_lost` | yes | returns (`REDU_RAN_YES`): check its effects before running it again |
| 503 `exec_not_started`, 429 `sandbox_busy` | no | the key keeps this answer for about a day, so with its own key the client tries once more under a new key; with your key it returns (`REDU_RAN_NO`) |
| 409 `idempotency_key_reused` | no | returns: the same key was used for another command |
| any other error | no, or unknown after an earlier lost answer | returns |

At most `redu_exec_options.max_attempts` requests (default 4) are sent per call. Every exec error carries `ran` and
`idempotency_key`, so you know whether running it again is safe and under which key it was tried; a result carries the
key it ran under and its `attempts`. To repeat a command yourself after `REDU_RAN_UNKNOWN`, call exec again with the
same input and that key:

```c
redu_exec_input in = {.command = "echo hi"};
redu_exec_result *out;
redu_error *err = redu_sandboxes_exec(client, id, &in, NULL, &out);
if (err && err->ran == REDU_RAN_UNKNOWN) {
    /* check its effects first; the same key never runs it twice */
    redu_exec_options again = {.idempotency_key = err->idempotency_key};
    redu_error *err2 = redu_sandboxes_exec(client, id, &in, &again, &out);
    redu_free(err); /* only now: again.idempotency_key points into it */
    err = err2;
}
if (err) return err;
redu_free(out);
```

A sandbox's first command can also come with its create (see "First command").

### Direct commands

A sandbox this client creates on one of your private networks (`network_id`) can take its commands straight from your
other sandboxes on that network, without the API: its create answers `direct: { address, token }` (in that answer
only, and only to an API key with `sandbox:exec` or `sandbox:*`; never to a signed-in session's token), and
`redu_sandboxes_exec` then sends the command to `http://{address}/exec` with the token, on a kept connection. The
result is the same, with `direct` set to 1 (and `idempotency_key` `""`: the sandbox's endpoint takes no key). Such a
command has no audit row of the platform's, no rate limit and no key scope check; the sandbox's own audit log keeps it.

```c
redu_create_sandbox_input in = {.template_name = "ubuntu-node", .network_id = "your-network-id"};
redu_sandbox *sb;
redu_error *err = redu_sandboxes_create(client, &in, NULL, &sb, NULL);
if (err) return err;
redu_exec_input cmd = {.command = "uname -r"};
redu_exec_result *out;
err = redu_sandboxes_exec(client, sb->id, &cmd, NULL, &out); /* direct when sb->direct is set */
if (!err) {
    printf("%s (direct: %d)\n", out->stdout_text, out->direct);
    redu_free(out);
}
redu_free(sb);
return err;
```

The token is a credential: the client keeps it in memory only (wiped when the sandbox is deleted through this client
and when the client is freed), never logs it and never sends it to the API. It is on the result as `sb->direct` and
never in `sb->json`, so writing the result's JSON to a log does not show it. An answer that is not an endpoint is
dropped (`sb->direct` NULL).

| At the sandbox's endpoint | What the client does |
|---|---|
| 200 | returns the result |
| no connection (refused, unreachable, or none within `REDU_DIRECT_CONNECT_TIMEOUT_MS`, 300 ms): nothing was sent | sends this command to the API, and tries the endpoint again on a later command after 1 s, then 2 s, 4 s and so on up to 30 s; a command that reaches it resets that |
| 409 (the sandbox paused, asleep with no way to wake it from there, not running or suspended), 429, 5xx: nothing ran | sends this command to the API, and tries the endpoint again on the next one |
| 401 (a wrong, replaced or revoked token), or anything else unexpected: nothing ran | sends the command to the API, and the sandbox's next commands too |
| 400 `invalid_request`, 403 `denied_by_rule` | returns the error (`ran` `REDU_RAN_NO`), as the API would |
| the connection breaks after the command was sent, or no answer within its timeout and 15 s | returns `network_error` with `ran` `REDU_RAN_UNKNOWN`, never sends it to the API (it would run twice); the sandbox's next commands go to the API |

A command with your own `idempotency_key` goes to the API, the only place a key is kept. `.direct = REDU_BOOL(0)` in
`redu_client_options`, or `REDU_DIRECT=0` (or `false`, `off`, `no`) in the environment, sends every command through the
API. At most `REDU_DIRECT_MAX_SOCKETS` (16) requests go to one endpoint at once, from any number of threads.

#### Direct pause and resume

When the create's `direct.ops` holds `"pause"` or `"resume"` (an API key with `sandbox:pause` or `sandbox:resume`, or
`sandbox:*`), `redu_sandboxes_pause` and `redu_sandboxes_resume` go to `http://{address}/pause` or `/resume` first,
with the same token and no body: a few milliseconds instead of a round trip through the API. The sandbox applies the
same account checks as the API, so the call answers there only while they pass; anything else is simply sent to the
API, which runs every check.

| At the sandbox's endpoint | What the client does |
|---|---|
| 200 | returns the API's result (`id`, `action`, `status`, `already`, and `expires_at` as the client last saw it) with `via` `"direct"` |
| no connection within 300 ms, no answer within 2 s, a broken connection, or any refusal (403, 409, 429, 5xx) | sends the same call to the API (a pause or a resume is safe to repeat) |
| 401 | sends it to the API, and stops using the endpoint for that sandbox |
| 404 (an endpoint from before pause and resume) | sends it to the API, and sends that sandbox's pauses and resumes to the API from then on; its commands keep going direct |

A sandbox paused this way is resumed directly, or through the API; one paused through the API is resumed only there.
It still reads `running` in `redu_sandboxes_get`, `redu_sandboxes_list` and the console, as a sandbox asleep after
`idle_pause_s` does, until it is resumed, or paused through the API: keep the result of the pause (`status`
`"paused"`) if you need to know. Idle connections to an endpoint are closed after `REDU_DIRECT_IDLE_MS` (25 s; the
endpoint closes them at 30 s).

### Public names

A sandbox made with `is_public` can have one public https name per port. The program must listen on
`0.0.0.0:<port>` and keep running after the command that starts it.

```c
redu_exec_input serve = {
    .command = "nohup node -e \"require('http').createServer((q, s) => s.end('ok')).listen(8000, '0.0.0.0')\" "
               "> /tmp/http.log 2>&1 &",
};
redu_exec_result *out;
redu_error *err = redu_sandboxes_exec(client, id, &serve, NULL, &out);
if (err) return err;
redu_free(out);
redu_public_name_input in = {.port = 8000}; /* .domain: a domain verified for your account */
redu_public_name *name;
err = redu_sandboxes_add_public_name(client, id, &in, NULL, &name, NULL);
if (err) return err;
printf("%s\n", name->url); /* https://...redu.cloud */
err = redu_sandboxes_remove_public_name(client, id, name->id, NULL, NULL);
redu_free(name);
return err;
```

Without `domain` a name is generated under redu.cloud; a domain of your own must be verified for your account first.
Codes: `409 sandbox_not_public` (it was made without `is_public`), `409 port_already_named`, and on removal
`404 sandbox_dns_not_found`. A removal also works on a deleted sandbox that kept a name. Both calls wait on a 202; an
add takes `redu_create_options`, so its `idempotency_key` repeats it safely.

### Terminal

A root shell in the sandbox. `redu_sandboxes_open_terminal` answers one of two kinds, and `kind` says which.

```c
redu_terminal_input in = {.cols = REDU_INT(120), .rows = REDU_INT(40)};
redu_opened_terminal *t;
redu_error *err = redu_sandboxes_open_terminal(client, id, &in, NULL, &t, NULL);
if (err) return err;
if (t->kind == REDU_TERMINAL_WEBSOCKET) /* any live sandbox, where the platform offers it */
    printf("%s %lld\n", t->session->url, (long long)t->session->idle_timeout_s); /* open it within 60 s, once */
else /* REDU_TERMINAL_WEB: a public sandbox, elsewhere: a shell in the browser */
    printf("%s %s %s\n", t->terminal->url, t->terminal->username, t->terminal->password); /* answered only now */
redu_free(t);

redu_terminal_closed *closed;
err = redu_sandboxes_close_terminal(client, id, NULL, &closed, NULL);
if (err) return err;
printf("%s %d\n", closed->terminal, closed->stopped); /* "stopped" and 1 when a running terminal was stopped */
redu_free(closed);
```

Where the platform offers terminals over its websocket, any live sandbox gets one, private ones included:
`REDU_TERMINAL_WEBSOCKET`, with `session` (`url`, a one-time `token`, `protocol`, `subprotocols`, `expires_at`,
`idle_timeout_s`). Connect within 60 seconds, once, with a websocket client of your own: open `url` offering
`subprotocols` (or with `token` as a bearer token). `redu_terminal_input` sets its size (`cols`, `rows`, 1 to 1000; 80
and 24 by default) and how long it may sit with no byte either way (`idle_timeout_s`, 60 to 3600 seconds); a NULL
input sends no body. When redu answers 202 (a suspended sandbox is woken first), it keeps no token for later, so the
call asks again after the poll interval, up to `REDU_SESSION_OPEN_ATTEMPTS` (3) requests in all, then returns
`still_pending` (status 202): open it again in a moment. With `no_wait` it sends one request and hands that 202 back.
The client never puts the token in an error; do not log `token` or `subprotocols` yourself.

Elsewhere, a sandbox made with `is_public` gets the web terminal: `REDU_TERMINAL_WEB`, with `terminal` (`url`,
`username`, `password`, `dns_id`), a root shell in the browser at a public name of port 7681. Anyone with the url and
the password has the shell. redu answers the password once and keeps it nowhere: opening the terminal again restarts it
with a new password and keeps the url. When the open answers 202, the password comes with the 202 and the url with the
request's end; the call puts them together. If its wait ends early (`wait_timeout`), that password is lost with it;
`no_wait` hands back the 202 instead, a `redu_pending` (`redu_pending_terminal`) whose `username` and `password` are
set. The client never sends an open twice by itself, sends no `Idempotency-Key`, and never puts the password in an
error.

`redu_sandboxes_close_terminal` says what it found in `terminal`: `stopped`, `none` (no terminal was running), or
`not_stopped` (the sandbox is paused or not running: its name is removed, but the terminal may run again with its old
password, so close it again once the sandbox runs, or delete the sandbox). From the API version of 27 Nov 2026 it also
says what it did to the terminals over the websocket: `platform_terminals` is `ended` (`platform_terminals_ended` says
how many; a token handed out before no longer opens one) or `not_closed` (they end when their connection closes, after
their idle timeout, or when the sandbox is deleted). One open or close of the web terminal runs at a time per sandbox:
`409 terminal_busy`. `409 sandbox_not_public` where only the web terminal is offered and the sandbox is not public.

### Extend

```c
redu_sandbox *x;
redu_error *err = redu_sandboxes_extend(client, id, 7200, NULL, &x, NULL); /* 60 or more seconds from now */
if (err) return err;
printf("%s, was %s\n", x->expires_at ? x->expires_at : "no end",
       x->previous_expires_at ? x->previous_expires_at : "no end");
printf("extended %d, capped %d, latest end %s\n", x->extended, x->capped,
       x->max_expires_at ? x->max_expires_at : "none");
redu_free(x);
```

The sandbox then ends `timeout_s` seconds from now, never sooner than it already would (`extended` is 0 then), and
never past its longest life after it was created: the platform's (`max_expires_at`, NULL when the platform has none),
or 30 days for an account with no card and for the free sandbox. `capped` is 1 when that cut the ask. The answer is the
sandbox with `has_extend` set, its new `expires_at`, and `previous_expires_at` (NULL: it had no end, or it was not
said). `timeout_s` is 60 or more, up to `max_lifetime_s` (see "Limits and ended sandboxes"; the free sandbox's is at
most 2592000, else a `400 validation_error` on `timeout_s`); 0 takes the sandbox's end away (see "No end"), never the
free sandbox's, and a sandbox with no end keeps it. The value is sent as given: redu checks it.

Calling it again is safe, so it works as a keep-alive; leave `redu_extend_options.idempotency_key` NULL for that,
since a repeated key replays the first answer and extends nothing. The client never repeats it by itself on a lost
answer: call it again. A 202 is waited on unless `no_wait`. A sandbox costs while it lives. `409 sandbox_deleting`,
`402 max_spend_reached` or `spend_cap_reached`, and `404 sandbox_not_found` once it has ended.

### No end

```c
redu_sandbox_limits *l;
redu_error *err = redu_sandboxes_limits(client, &l);
if (err) return err;
int no_end = l->has_no_end && l->no_end; /* 0: an account with no card, or a platform that does not offer it */
redu_free(l);
if (!no_end) return NULL; /* give lifetimes in seconds instead, at most max_lifetime_s */

redu_create_sandbox_input in = {.template_name = "ubuntu-node", .timeout_s = REDU_INT(0)};
redu_sandbox *kept;
err = redu_sandboxes_create(client, &in, NULL, &kept, NULL);
if (err) return err;
printf("%d %d\n", kept->expires_at == NULL, kept->max_expires_at == NULL); /* 1 1: it runs until it is deleted */
redu_free(kept);

redu_sandbox *x;
err = redu_sandboxes_extend(client, id, 0, NULL, &x, NULL); /* 0 takes a running sandbox's end away */
if (err) return err;
redu_free(x);
```

`timeout_s` 0 at a create (`REDU_INT(0)`: an unset `timeout_s` is 3600), or extend with 0, asks for a sandbox with no
end: it runs until you delete it, or until its `max_spend`, its API key's monthly cap or a suspended account ends it,
and every read shows its `expires_at` and `max_expires_at` as NULL, which never means it has ended. It is billed by use
as any sandbox, and `idle_pause_s` still puts it to sleep. Only where the limits say `no_end`: the platform offers it
and the account has a card. Never with volumes attached, and never for the free sandbox. The client sends `timeout_s`
as given and leaves every check to redu. A fork and a lifecycle change never give no end: extend the sandbox for that.

The platform's maintenance (an update or a planned restart of the server it runs on) pauses a sandbox with no end for
a few minutes and brings it back as it was, with its address, public names and secrets: its open connections,
terminals and SSH sessions are cut, and calls to it during those minutes fail (try again after). A sandbox lives on one
server with its memory and disk, so a failure of that server can still end it: the platform then deletes it, and the
ended sandbox reads `end_reason` `lost`.

| Code | What it means |
|---|---|
| `403 no_end_needs_card` | a sandbox with no end needs a card on the account: nothing was made or changed |
| `403 free_sandbox_options` | the free sandbox never has no end (see "The free sandbox") |
| `400 validation_error` on `timeout_s` | no end is not offered on this platform yet, or the sandbox has volumes; or a lifetime above your account's `max_lifetime_s` (or the free sandbox's 30 days) |
| `503 no_end_unavailable` | no end cannot be given right now: no sandbox was kept, and an existing one keeps the end it had. A create or an extend returns it at once: the client never sends it again |

### Pause, suspend, resume

```c
redu_state_result *r;
redu_error *err = redu_sandboxes_pause(client, id, NULL, &r, NULL); /* CPUs stop, memory kept: no CPU charge */
if (err) return err;
redu_free(r);
err = redu_sandboxes_suspend(client, id, NULL, &r, NULL); /* memory saved and freed: no memory charge */
if (err) return err;
redu_free(r);
err = redu_sandboxes_resume(client, id, NULL, &r, NULL);
if (err) return err;
printf("%s %s %d\n", r->status, r->from ? r->from : "", r->already); /* running disk 0 */
redu_free(r);
```

Each answers a `redu_state_result`: `action` (`pause`, `resume` or `suspend`), `status` (`running`, `paused` or
`suspended`), `already` (1: it was in that state, nothing changed), `from` (`"disk"` after a suspend), `expires_at`
(NULL: no end) and `via` (`"direct"` when it was done at the sandbox's own endpoint, see "Direct commands"; NULL
through the API).

- **Pause**: its CPUs stop and it keeps its memory, so everything in it carries on as it was after resume. While paused
  it runs no commands (`409 sandbox_not_running`) and its public names do not answer.
- **Suspend**: its memory and disk are saved and its memory freed. Its programs stop and its names do not answer until
  resume, or its next command, which resumes it first (`resumed` on that command's result).
- **Resume**: it runs again as it was, its names answer again, and it is billed again as a running sandbox (its memory
  by the hour, and its CPU while busy). It needs an account that can pay, as a create does (402 otherwise).

A paused or suspended sandbox costs storage only: its memory at the storage rate (its template's
`price->paused_or_suspended_per_hour`), never CPU or memory by the hour. Both are still deleted at `expires_at` and
still count against your limits. A 202 is waited on unless `no_wait`. Calling one again is safe; the client never
repeats it by itself on a lost answer. Codes: `409 sandbox_suspended` (a suspended sandbox cannot be paused), `409
sandbox_cannot_suspend` (a command or file transfer runs in it, or it was just created: try again in a minute, or pause
it), `409 sandbox_resume_unavailable` (no room right now: it stays suspended with its memory and files; try again in a
few minutes), `409 sandbox_state_busy` (another pause, suspend or resume of it is under way). No `Idempotency-Key` is
ever sent with these: redu's replay cache keys on the credential and the key, whatever the route, so a reused key would
replay a pause's answer for a resume.

### Lifecycle

What puts a sandbox to sleep and what ends it, read and changed in one place.

```c
redu_lifecycle *l;
redu_error *err = redu_sandboxes_get_lifecycle(client, id, &l);
if (err) return err;
printf("%d %s %.2f\n", l->idle_pause_changeable, l->expires_at ? l->expires_at : "no end", l->spend);
redu_free(l);

redu_lifecycle_input in = {
    .idle_pause_s = REDU_INT(300), /* paused by itself after 5 minutes without activity (0: never) */
    .max_spend = REDU_NUM(5),      /* a new cap in GBP, above what it has cost so far (remove_max_spend: no cap) */
    .timeout_s = REDU_INT(7200),   /* it then lives 2 hours from now, as extend does */
};
err = redu_sandboxes_set_lifecycle(client, id, &in, NULL, &l, NULL);
if (err) {
    const redu_json *applied = redu_json_get(err->details, "applied"); /* what was applied before it failed, or NULL */
    if (applied) printf("partly applied\n");
    return err;
}
if (l->changed && l->changed->expires_at) printf("extended %d\n", l->changed->expires_at->extended);
redu_free(l);
```

`redu_sandboxes_get_lifecycle` answers its idle pause (`idle_pause_s` with `has_idle_pause_s` 0 when none was set, and
`idle_pause_changeable`, whether it can be changed on this platform now), its end (`expires_at`, `max_expires_at`:
both NULL when it has no end), and its spend (`spend`, `max_spend`, `spend_updated_at`, and `key_spend_cap`, the
monthly `cap` and `spent` of the API key that made it, or NULL). A read: a 202 or a lost answer is read again
(`still_pending` after three tries).

`redu_sandboxes_set_lifecycle` changes each field by its own rule, and a field left unset is not sent and stays as it
is: `timeout_s` as extend does (never shorter, never past your account's longest life; a sandbox with no end keeps it,
and only extend with 0 gives no end), `max_spend` a new cap above what it has cost so far (`remove_max_spend` 1 removes
it; not both), `idle_pause_s` a new idle pause (0 to 86400 seconds; 0 never pauses it and wakes a sandbox asleep for
idleness). It needs at least one; an empty change, or both `max_spend` and `remove_max_spend`, is refused with
`invalid_argument` before anything is sent. The answer is the lifecycle after the change, and `changed`, each part only
when it changed it (`idle_pause_s`, `max_spend` and `expires_at`, each with `from` and `to`; `expires_at` with
`capped` and `extended`). `as_recorded` is 1 when the change was made but the read just after it failed, so the view
is the platform's record. A 202 is waited on through `GET /v1/sandboxes/requests/sandbox-lifecycle-{id}` unless
`no_wait`. Sending the same change again is safe; the client never sends it twice by itself, and never with an
`Idempotency-Key`. A paused sandbox is billed for its memory only, and resumes on its next command. The free sandbox
costs nothing, so it takes no `max_spend` or `remove_max_spend` (`403 free_sandbox_options`), and it lives at most 30
days after its create (a `timeout_s` above 2592000 for it is a `400 validation_error` on `timeout_s`).

| Code | What it means |
|---|---|
| `409 lifecycle_busy` | a change of its lifecycle is under way: wait for it |
| `403 free_sandbox_options` | a spend cap for the free sandbox, which costs nothing |
| `409 max_spend_below_spend` | the new cap is not above what it has cost so far |
| `409 idle_pause_not_changeable`, `409 idle_pause_change_unsupported` | its idle pause cannot be changed on this platform, or on this sandbox: fork it with the fork's `idle_pause_s` |
| `409 sandbox_deleting` | its delete has begun |
| `402 max_spend_reached`, `402 spend_cap_reached` | its own cap, or the API key's monthly cap, is reached |
| `502 idle_pause_outcome_unknown` | the idle pause may have been changed: send the same change again |
| `503 usage_not_current` | its usage is not recent enough to change its cap safely: try again in a few minutes |

In each of them nothing changed, except that a change that failed after its idle pause or its cap was applied says so:
the error's `details` has `applied`, what was applied (its `idle_pause_s`, its `max_spend`).

`idle_pause_s` is also a create field and a fork field (a copy without one keeps the original's), and every read shows
it (`has_idle_pause_s`, `idle_pause_s`).

### Files

```c
const char *src = "print('hi')\n";
redu_write_file_options wo = {.mode = "644"};
redu_written_file *w;
redu_error *err = redu_sandboxes_write_file(client, id, "/root/app/main.py", src, strlen(src), &wo, &w);
if (err) return err;
printf("%s %lld\n", w->path, (long long)w->bytes);
redu_free(w);

redu_bytes *data;
err = redu_sandboxes_read_file(client, id, "/root/app/main.py", &data); /* at most 8 MiB */
if (err) return err;
fwrite(data->data, 1, data->len, stdout);
redu_free(data);

err = redu_sandboxes_read_large_file(client, id, "/root/data.bin", NULL, &data); /* any size, in 8 MiB ranges */
if (err) return err;
printf("%zu bytes\n", data->len);
redu_free(data);

redu_file_ranges *parts; /* or part by part, so a large file is never held whole */
err = redu_sandboxes_read_file_ranges(client, id, "/root/data.bin", NULL, &parts);
if (err) return err;
redu_file_range *p;
while (!(err = redu_file_ranges_next(parts, &p)) && p) { /* NULL at the end of the file */
    printf("%lld %zu %lld\n", (long long)p->offset, p->len, p->has_size ? (long long)p->size : -1LL);
    redu_free(p);
}
redu_file_ranges_free(parts);
return err;
```

Paths are absolute (at most 4096 characters; anything else is `invalid_argument`). `redu_sandboxes_read_file`
returns `413 file_too_large` for a file over 8 MiB (`REDU_FILE_READ_MAX_BYTES`; its message says the size): read it
with `redu_sandboxes_read_large_file`, or part by part with `redu_sandboxes_read_file_ranges` or
`redu_sandboxes_read_file_range(client, id, path, offset, length, &part)` (`length` 0 or less: to the end, at most
8 MiB per answer), which follows the `Content-Range` of each answer. `redu_file_read_options` sets where to start
(`offset`) and the bytes per request (`chunk_bytes`, at most and by default 8 MiB). A part has its `data`, `offset`,
`next` (where the next part starts) and `size` (`has_size` 0 while the sandbox does not know it). `416
range_not_satisfiable` at or past the end, `404 file_not_found` when the sandbox has no such file. The bytes read are
followed by a NUL that `len` does not count, so a text file can be used as a string.

`redu_sandboxes_write_file` sends at most `REDU_FILE_WRITE_MAX_BYTES` (12517376 bytes, 12 MiB less 64 KiB; a larger
file is refused with `invalid_argument` before anything is sent), replaces a file that is there, and creates missing
parent folders. `mode` is its permission bits as 3 or 4 octal digits (`"644"`, `"0755"`); NULL options or a NULL
`mode` keep the sandbox's own.

In C++ a file is a `std::string` both ways, and each part of a large file comes to a function:

```cpp
client.write_file(id, "/root/app/main.py", "print('hi')\n", "644");
std::string text = client.read_file(id, "/root/app/main.py");
std::cout << text;
client.read_file_ranges(id, "/root/data.bin", [](const redu_file_range &part) {
    std::cout << part.offset << " " << part.len << "\n";
});
```

### Background commands

```c
redu_command_input in = {.command = "npm run build", .cwd = "/root/app"};
redu_command *cmd;
redu_error *err = redu_sandboxes_start_command(client, id, &in, NULL, &cmd);
if (err) return err;

redu_command_follow *f;
if (!(err = redu_sandboxes_follow_command(client, id, cmd->id, NULL, &f))) {
    redu_command_output *o;
    while (!(err = redu_command_follow_next(f, &o)) && o) { /* NULL once it has ended and all is read */
        fwrite(o->stdout_text, 1, o->stdout_len, stdout);
        redu_free(o);
    }
    redu_command_follow_free(f);
}
redu_command_end *end = NULL;
if (!err) err = redu_sandboxes_wait_for_command(client, id, cmd->id, NULL, &end); /* or all of it at the end */
if (end) {
    printf("%lld %zu %lld\n", (long long)end->command->exit_code, end->stdout_len, (long long)end->stdout_lost);
    redu_free(end);
}
redu_command *stopped = NULL;
if (!err) err = redu_sandboxes_stop_command(client, id, cmd->id, "KILL", &stopped); /* NULL sends TERM */
redu_free(stopped);
redu_free(cmd);
return err;
```

A background command takes exec's input (`redu_command_input` is `redu_exec_input`) and runs for up to an hour
(`timeout_ms`, default and most 3600000), at most 16 at once per sandbox (`429 sandbox_busy`). Starting one follows
exec's rules for a lost answer and its `Idempotency-Key` (the table above): the same key never starts it twice, and its
errors carry `ran` and `idempotency_key`. A `redu_command` has its `id`, `status` (`running`, `exited` with
`exit_code`, or `signal` when a signal ended it, or `lost` with its `error`), `cmdline`, `pid`, `started_at`,
`ended_at`, `duration_ms` (it can carry a fraction) and how many bytes each stream has written.

`redu_sandboxes_get_command` reads the output past `stdout_offset` and `stderr_offset`
(`redu_get_command_options`), waiting up to `wait_ms` (20000 at most, `REDU_COMMAND_WAIT_MAX_MS`) for more; ask again
from `stdout_next` and `stderr_next`, at once while `stdout_more` or `stderr_more` is 1. `redu_sandboxes_follow_command`
does that until the command has ended and all its output is read: each `redu_command_follow_next` hands back the next
answer that carries output, and NULL at the end. `redu_follow_command_options.timeout_ms` stops following with
`wait_timeout` (the command runs on): its `details` hold `stdout_offset` and `stderr_offset` to follow on from, and
`redu_command_follow_offsets` says the same. `redu_sandboxes_wait_for_command` follows to the end and joins the output
into one `redu_command_end`. The sandbox keeps the last 1 MiB of each stream: what was written faster than it was read
is counted in `stdout_lost` and `stderr_lost`. `redu_sandboxes_list_commands` lists the running ones and the last 32
that ended; `404 command_not_found` once one is forgotten. `redu_sandboxes_stop_command` sends `TERM` (NULL), `KILL`,
`INT`, `HUP`, `QUIT`, `USR1` or `USR2`; any other signal is `invalid_argument`.

### Snapshots

```c
redu_take_snapshot_input in = {.name = "deps-installed"};
redu_snapshot *snap;
redu_error *err = redu_sandboxes_take_snapshot(client, id, &in, NULL, &snap, NULL);
if (err) return err;
printf("%s %s\n", snap->id, snap->status); /* "available" */
if (snap->has_size_bytes) printf("%lld bytes\n", (long long)snap->size_bytes); /* not known yet: has_size_bytes 0 */

redu_create_sandbox_input from = {.snapshot = snap->id};
redu_sandbox *sb;
if (!(err = redu_sandboxes_create(client, &from, NULL, &sb, NULL))) {
    printf("%s\n", sb->from_snapshot); /* the snapshot's id */
    redu_free(sb);
}
redu_snapshot_list *all;
if (!err && !(err = redu_sandboxes_list_snapshots(client, &all))) {
    printf("%zu snapshots\n", all->count);
    redu_free(all);
}
if (!err) err = redu_sandboxes_delete_snapshot(client, snap->id, NULL, NULL); /* sandboxes made from it keep running */
redu_free(snap);
return err;
```

A snapshot holds a running or paused sandbox's files, memory and running programs; the sandbox pauses for about a
second while it is taken. It is kept until you delete it, also after the sandbox is gone, on the server the sandbox
ran on: it is not a backup. It costs storage by its size from when it is taken until it is deleted (its `price`). A
create with `snapshot` instead of `template_name` starts a sandbox from an available one, at its size and template.
Its `status` is `REDU_SNAPSHOT_CREATING`, `REDU_SNAPSHOT_AVAILABLE`, `REDU_SNAPSHOT_DELETING` or `REDU_SNAPSHOT_ERROR`
(strings: compare with `strcmp`, and expect one a later API adds). `redu_sandboxes_list_snapshots` lists yours oldest
first, and `redu_sandboxes_get_snapshot` reads one (`404 snapshot_not_found` when it is not yours or is gone).
`redu_sandboxes_delete_snapshot` returns once it is gone, waiting on a 202 unless `no_wait`; the client never sends it
twice by itself.

Codes: `409 snapshot_in_progress` (one take at a time per sandbox; its hint names the request to wait for), `409
sandbox_busy_for_snapshot` (a command or a file transfer runs in it: take it between commands), `409
snapshot_not_possible` (it is not running or paused: resume a suspended one first), `409 snapshot_limit_reached`
(delete one first), `409 sandbox_has_volumes`, and on delete `409 snapshot_deleting` (it is still being taken, or
another delete holds it: try again in a minute). A create from a snapshot: `404 snapshot_not_found`, `409
snapshot_unavailable` (still being taken, being deleted, or failed), `503 snapshot_server_unavailable` (the server that
keeps it cannot start it now: nothing was made, try again later).

The client never sends a take twice by itself. Two answers say different things:

| Answer | Was it taken? | What to do |
|---|---|---|
| `503 snapshot_not_taken` | no, nothing was kept | take it again |
| `503 snapshot_outcome_unknown` | it may have been, and if it was it is never listed, yet it counts against your limit | wait a few minutes before you take another; the error's hint says what to do if `snapshot_limit_reached` answers while fewer snapshots are listed |
| a lost answer (`network_error`), a wait that ended (`wait_timeout`) | it may have been | list your snapshots first: one that was taken shows there |

```c
redu_snapshot *snap;
redu_error *err = redu_sandboxes_take_snapshot(client, id, NULL, NULL, &snap, NULL);
if (err && (!strcmp(err->code, "network_error") || !strcmp(err->code, "wait_timeout"))) {
    redu_snapshot_list *all; /* it may be there: do not take another yet */
    redu_error *lerr = redu_sandboxes_list_snapshots(client, &all);
    if (!lerr) { printf("%zu snapshots\n", all->count); redu_free(all); }
    redu_free(lerr);
}
if (err) return err;
redu_free(snap);
```

Take and fork take a create's options (`redu_take_snapshot_options` and `redu_fork_options` are `redu_create_options`):
its `idempotency_key` repeats one safely once it has answered. redu keeps that first answer for the key for 24 hours,
whatever the route, so give each call its own key. A call whose key was used before for another request gets that
request's answer and does nothing: create, take and fork refuse an answer that is not theirs (a create's sandbox as a
fork's copy, another sandbox's snapshot) with `unexpected_answer`, the answer in `details`.

### Fork

```c
redu_kv env[] = {{"MODE", "b"}};
redu_fork_sandbox_input in = {
    .name = "try-b",              /* optional */
    .timeout_s = REDU_INT(1800),  /* its own lifetime (default 3600) */
    .env = env, .env_count = 1,   /* the only env its commands get */
    .max_spend = REDU_NUM(1),     /* its own cap, GBP */
};
redu_sandbox *copy;
redu_error *err = redu_sandboxes_fork(client, id, &in, NULL, &copy, NULL);
if (err) return err;
printf("%s %s\n", copy->id, copy->forked_from); /* a new id, and the original's */
redu_free(copy);
```

A fork is a new sandbox: a running copy of a running or paused one as it is now (its files, memory and running
programs), at its template and size. The original goes on; it pauses a moment while its memory is copied. A NULL input
takes every default. The copy keeps the original's egress rules and idle pause (unless `idle_pause_s` is given), is
public when the original is (with no public names yet), starts without secrets, counts against your limits and is
billed as any sandbox. Programs keep running in the copy, so anything they do outside happens twice. Its `timeout_s` is
60 or more, up to your account's `max_lifetime_s`; a copy never starts with no end (extend it with 0 once it runs).
Codes: `409 fork_not_now` (a command or a file transfer runs in it: fork it between them), `409 fork_unsupported`,
`409 sandbox_not_running`, `409 sandbox_has_volumes`, `503 fork_no_room` (no room on the original's server: try again
in a few minutes). A 202 is waited on unless `no_wait`. The client never sends a fork twice by itself: a fork whose
answer was lost may still make its copy, which `redu_sandboxes_list` then shows.

### Egress rules

```c
const char *web_hosts[] = {"registry.npmjs.org", "*.github.com"};
const char *web_ports[] = {"443"};
const char *db_cidrs[] = {"198.51.100.0/24"};
const char *db_ports[] = {"5432-5433"};
redu_egress_rule rules[] = {
    {.action = "allow", .hosts = web_hosts, .hosts_count = 2, .ports = web_ports, .ports_count = 1},
    {.action = "allow", .cidrs = db_cidrs, .cidrs_count = 1, .ports = db_ports, .ports_count = 1},
};
redu_egress_policy policy = {.default_action = "deny", .rules = rules, .rules_count = 2}; /* deny what no rule allows */
redu_create_sandbox_input in = {.template_name = "ubuntu-node", .egress = &policy};
redu_sandbox *sb;
redu_error *err = redu_sandboxes_create(client, &in, NULL, &sb, NULL);
if (err) return err;
if (sb->egress)
    printf("%s %zu %s\n", sb->egress->default_action, sb->egress->rules_count,
           sb->egress->updated_at ? sb->egress->updated_at : "never");
redu_free(sb);
```

The rules are tried in order and the first that matches decides; `default_action` (`"allow"` or `"deny"`) decides the
rest. With `egress` NULL, everything is allowed. A host matches the name a TLS or HTTP connection carries: an exact
name, or `*.example.com` for every name under it (not example.com itself). `cidrs` are IPv4 networks (sandboxes have no
IPv6); a rule gives hosts or cidrs, not both (write two rules), with ports or not, or ports alone. A port is a number
(`"443"`) or a range (`"8000-8999"`). At most 32 rules, 256 host names, 128 address ranges and 32 ports per rule;
rules refused as written are `400 validation_error`, with redu's sentence. The rules are set at create, and a fork
keeps them. Every read shows them in `egress` (a `redu_sandbox_egress`, NULL before the API with egress rules), as
redu normalized them (`updated_at` NULL for a sandbox made without rules).

`redu_sandboxes_change_egress` replaces the rules of a running or paused sandbox, live: the same policy, rules and
limits as at create. Nothing restarts; the open connections the new rules refuse are closed. A policy of
`default_action` `"allow"` with no rules removes every rule.

```c
const char *hosts[] = {"pypi.org", "files.pythonhosted.org"};
const char *ports[] = {"443"};
redu_egress_rule rule = {.action = "allow", .hosts = hosts, .hosts_count = 2, .ports = ports, .ports_count = 1};
redu_egress_policy policy = {.default_action = "deny", .rules = &rule, .rules_count = 1};
redu_egress_changed *x;
redu_error *err = redu_sandboxes_change_egress(client, id, &policy, NULL, &x, NULL);
if (err) return err;
printf("%s %zu\n", x->egress.default_action, x->egress.rules_count); /* every read shows these rules from now on */
if (x->has_connections_closed) printf("%lld closed\n", (long long)x->connections_closed);
redu_free(x);
```

A 202 is waited on through `GET /v1/sandboxes/requests/sandbox-egress-rules-{id}` unless `no_wait`. Sending the same
rules again is safe; the client never sends them twice by itself.

| Code | What it means |
|---|---|
| `409 egress_change_busy` | a change of its rules is under way: wait for it, then send yours again |
| `409 egress_change_unavailable` | a running sandbox's rules cannot be changed on this platform yet: create a sandbox with the rules you need |
| `409 egress_change_unsupported` | it started before its rules could be changed while it runs: it keeps them until it ends |
| `409 egress_not_filtered` | its connections are not filtered, so rules would never apply to it |
| `409 sandbox_suspended` | resume it first |
| `409 sandbox_changing` | another change of it (a resize, a suspend or a resume) is under way: try again in a moment |
| `409 sandbox_ending`, `409 sandbox_not_running` | it is being deleted or has ended, or it does not run |
| `400 egress_rules_refused` | the rules were refused as written |
| `502 egress_change_outcome_unknown` | the change may have been made: send the same rules again; until then reads show the rules last confirmed |

Nothing changed in any of them but the last.

### Egress log

```c
redu_egress_log_options lo = {.limit = REDU_INT(100)};
redu_egress_log_page *page;
redu_error *err = redu_sandboxes_egress_log(client, id, &lo, &page);
if (err) return err;
printf("%zu %lld %d\n", page->count, (long long)page->next_since, page->more);
redu_free(page);

redu_egress_events *events; /* the whole log, page after page */
err = redu_sandboxes_egress_events(client, id, NULL, &events);
if (err) return err;
const redu_egress_event *e;
int64_t last = 0;
while (!(err = redu_egress_events_next(events, &e)) && e) { /* NULL at the log's end */
    if (e->has_seq) last = e->seq;
    if (e->type && !strcmp(e->type, "denied") && e->has_rule)
        printf("%lld denied by rule %lld\n", (long long)e->seq, (long long)e->rule);
}
redu_egress_events_free(events);
printf("read on later from since %lld\n", (long long)last);
return err;
```

Each `redu_egress_event` has a `type`, a `seq` (the log's own counter) and an `at`: `connect` (`host`,
`claimed_host`, `address`, `requested_address`, `port`, `protocol`), `denied` (`connect_seq`, and the `rule` that
denied it, numbered from 1, or `rule_default` 1 when no rule matched), `closed` (`bytes_out`, `bytes_in`,
`duration_ms`), `failed`, and `refused` (`reason`: `too_many_open`, `too_fast` or `local_address`, and `counts`). A
field the event does not have is NULL, or its `has_` flag is 0. `redu_sandboxes_egress_log` reads one page after
`since` (0, the default, for the log's start; `limit` 1 to 500, `REDU_EGRESS_LOG_MAX_LIMIT`, 200 when unset): ask
again from `next_since` while `more` is 1. A page can come back empty with `more` 1 when the records it scanned held no
connection. `redu_sandboxes_egress_events` does that for you and ends at the log's end as it is now. It never asks
twice from the same place: a page whose `next_since` does not move past the one asked from ends it, and an event is
never handed out twice. An event it hands out belongs to it: it stays valid until the next call or
`redu_egress_events_free`. After an error it stays where it was, and the next call reads the same page again. To read
on later, start from the last event's `seq`. A read changes nothing, so a 202, a lost answer or a `429
too_many_log_reads` (after its Retry-After) is read again (`still_pending` after three tries). A host name in the log
was written by a program in the sandbox: show it, never trust it.

### Resize

```c
redu_resize_input in = {.vcpus = REDU_INT(2), .memory_mb = REDU_INT(2048)};
redu_sandbox *r;
redu_error *err = redu_sandboxes_resize(client, id, &in, NULL, &r, NULL);
if (err) return err;
if (r->resize)
    printf("%lld to %lld vCPUs, %lld to %lld MB\n", (long long)r->resize->from.vcpus, (long long)r->resize->to.vcpus,
           (long long)r->resize->from.memory_mb, (long long)r->resize->to.memory_mb);
if (r->price) printf("%.4f GBP an hour busy\n", r->price->busy_per_hour); /* billed at the new size from now on */
redu_free(r);
```

A running sandbox's vCPUs (1 to 4) and memory (up to 8192 MB) change live: nothing restarts, and its files and
programs stay. Memory moves in 2 MB steps within the range its template allows. Give either field or both (neither is
`invalid_argument`). The answer is the sandbox at its new size, with `resize` (`from` and `to`) and its `price` at that
size; it is billed at the new size from then on. A 202 is waited on through
`GET /v1/sandboxes/requests/sandbox-resize-{id}` unless `no_wait`. The size is a target, not a step, so calling it
again for the same size is safe; the client never sends it twice by itself, and never with an `Idempotency-Key`. `409
resize_not_available` (its template cannot be resized), `409 resize_busy` (one is under way), `409 resize_refused` (no
room right now: try again in a minute), `409 sandbox_not_running` (resume it first), `409 quota_exceeded`, `400
resize_out_of_range`, `429 resize_limit_reached`, `502 resize_failed` (nothing changed), `502 resize_incomplete` and
`502 resize_outcome_unknown` (`redu_sandboxes_get` shows the size it has, which is what it is billed at). `403
free_sandbox_size`: the free sandbox keeps its size (a paid sandbox, or a paid fork of it, can be any size).

A sandbox's own range is in `resize_range` when `resize_range_presence` is `REDU_PRESENT` (`min_vcpus`, `max_vcpus`,
`min_memory_mb`, `max_memory_mb`, `memory_step_mb`), set by the size it was created at and fixed while it lives. Ask
inside it (memory from `min_memory_mb` in steps of `memory_step_mb`), or it is `400 resize_out_of_range`.
`REDU_ABSENT` means the platform reports nothing (the bounds above apply), and `REDU_NULL` that the sandbox cannot be
resized.

### Audit log

```c
redu_audit_log_options lo = {.limit = REDU_INT(200)}; /* since 0 (unset): the log's start */
redu_audit_log_page *page;
redu_error *err = redu_sandboxes_audit_log(client, id, &lo, &page);
if (err) return err;
for (size_t i = 0; i < page->count; i++) {
    const redu_audit_event *e = &page->events[i];
    printf("%lld %s %s%s\n", (long long)e->seq, e->kind ? e->kind : "", e->trust ? e->trust : "",
           e->withheld ? " (withheld)" : "");
}
redu_audit_chain_result *check;
err = redu_verify_audit_chain(page->raw, page->count, NULL, &check); /* the records' own texts */
if (!err) {
    printf("ok %d, checked %zu, withheld %zu\n", check->ok, check->checked, check->withheld);
    if (check->problem) printf("%s: %s\n", check->problem->reason, check->problem->message);
    redu_free(check);
}
printf("next page from since %lld (more %d)\n", (long long)page->next_since, page->more);
redu_free(page);
return err;
```

The sandbox's own event log, oldest first: each command and file read or write sent to it through the API, its
outbound connections, the programs started and ended inside it, the rule decisions that refuse something, and the
machine's own life. Never a command's env, its output or a file's content. Each `redu_audit_event` is a record as the
sandbox service wrote it, passed through unchanged: `seq`, `t_ns` and `mono_ns` (read exactly from the record's own
text: they are past 2^53), `sandbox_id`, `source` (`REDU_AUDIT_SOURCE_API`, `_NET`, `_RULE`, `_ENGINE` or `_GUEST`),
`kind` (`exec.request`, `exec.result`, `file.write`, `egress.connect`, `proc.exec`, ...), `trust`, `data` (JSON),
`prev`, `h`, and `json`. A record redu cannot answer whole comes in its place with `withheld` set
(`REDU_AUDIT_WITHHELD_PLATFORM_DETAIL`, `_TOO_LARGE` for a text over 250 KiB, or `_NOT_JSON`) and only `seq`, `at`,
`kind`, `source`, `trust`, `prev`, `h` and `bytes`. `trust` `"guest"` records come from inside the sandbox, so a
program with root there can stop or forge them; `"host"` records were written by the host from what it saw. Sources,
kinds and reasons are strings: compare with `strcmp`, and expect one a later API adds.

A page holds `events` and, in the same order, `raw`: each record's own text as redu answered it, exact, which is what
the chain check reads. `redu_audit_log_options` takes `since` (0, the default, for the log's start, or the last page's
`next_since`), `limit` (1 to `REDU_AUDIT_LOG_MAX_LIMIT`, 500; 200 when unset), and `kind` (a kind or a family of kinds:
`exec`, `exec.request`, `file`, `file.write`, `egress`, `proc`, `rule`, `vm`) or `kinds` (up to 10). Give `kind` or
`kinds`, not both (`invalid_argument`). Ask again from `next_since` while `more` is 1.

`redu_sandboxes_audit_events` does that for you, page after page, and ends at the log's end as it is now. Each
`redu_audit_events_next` hands back a `redu_audit_entry` (the `event` and its `raw` text), a result of its own that
you `redu_free`, and NULL at the end. It never asks twice from the same place: a page whose `next_since` does not move
past the one asked from ends it, and a record is never handed out twice. After an error, calling it again reads the
same page again. To read on later, start from the last event's `seq`.

A read changes nothing, so a 202, a lost answer or a `429 too_many_log_reads` (at most 2 log reads of your account at
once) is read again, the 429 after its Retry-After (`still_pending` after three tries). `502 event_log_unreadable`: the
log cannot be read past that `since`. The log is read only while the sandbox exists.

**The chain check.** `redu_verify_audit_chain(records, count, options, &result)` checks records given as their own
texts (a page's `raw`, or the `raw` of each entry) as the API describes: `seq` counts 1, 2, 3 without gaps; `prev` is
the `h` before it (`REDU_AUDIT_CHAIN_START`, 64 zeros, for seq 1); `h` is the SHA-256 of the record without `h`,
written as Python's `json.dumps(record, sort_keys=True, separators=(",", ":"))` writes it (the client writes that text
itself: keys in code point order, ASCII escapes, floats as Python writes them). It stops at the first problem, in
`problem` (`index` in what was checked, `seq`, `reason` and a `message`): `REDU_AUDIT_CHAIN_NOT_A_RECORD` (not a JSON
object with a whole `seq` and a 64-hex `h`; a NULL text too), `REDU_AUDIT_CHAIN_SEQ_GAP` (a record is missing, or they
are out of order), `REDU_AUDIT_CHAIN_PREV_MISMATCH`, or `REDU_AUDIT_CHAIN_HASH_MISMATCH` (the record was changed). The
result says whether it is `ok`, how many whole records it `checked` and how many were `withheld` (a withheld record's
own `h` cannot be checked, but the order across it is), and the `last` record it looked at (`has_last`).

Check from `since` 0, or pass `after` in `redu_audit_chain_options` (the `last` of the check of the page before, a copy
that outlives its result) to go on from a later page. For records read with `kind` or `kinds`, set `chain` to
`REDU_BOOL(0)`: the records of other kinds are not answered, so only each record's own `h` can be checked. The chain
has no key or signature: it shows a record changed or removed in the middle, not a log cut at its end or replaced as a
whole.

```c
redu_audit_events *events; /* the whole log, each record checked on from the one before */
redu_error *err = redu_sandboxes_audit_events(client, id, NULL, &events);
if (err) return err;
redu_audit_chain_point last; /* where the check stands */
int has_last = 0, ok = 1;
redu_audit_entry *entry;
while (ok && !(err = redu_audit_events_next(events, &entry)) && entry) {
    redu_audit_chain_options co = {.after = has_last ? &last : NULL};
    redu_audit_chain_result *check;
    if (!(err = redu_verify_audit_chain(&entry->raw, 1, &co, &check))) {
        ok = check->ok;
        if (!ok) printf("%s at seq %lld\n", check->problem->reason, (long long)entry->event.seq);
        if (check->has_last) { last = check->last; has_last = 1; }
        redu_free(check);
    }
    redu_free(entry);
    if (err) break;
}
redu_audit_events_free(events);
if (has_last) printf("checked to seq %lld: read on later from since %lld\n", (long long)last.seq, (long long)last.seq);
return err;
```

`redu_audit_canonical_text(raw, &text)` gives the text a record's `h` covers, and `redu_audit_record_hash(raw, &hex)`
what its `h` should be (that text's SHA-256 in lowercase hex); free each with `redu_free`. Both return
`invalid_argument` when `raw` is not a JSON object's text.

```c
const char *kinds[] = {"exec", "file"};
redu_audit_log_options lo = {.kinds = kinds, .kinds_count = 2};
redu_audit_log_page *page;
redu_error *err = redu_sandboxes_audit_log(client, id, &lo, &page);
if (err) return err;
redu_audit_chain_options own = {.chain = REDU_BOOL(0)}; /* read with kinds: each record's own h only */
redu_audit_chain_result *check;
if (!(err = redu_verify_audit_chain(page->raw, page->count, &own, &check))) {
    printf("ok %d\n", check->ok);
    redu_free(check);
}
if (!err && page->count) {
    char *h;
    if (!(err = redu_audit_record_hash(page->raw[0], &h))) {
        printf("%s %s\n", h, page->events[0].h ? page->events[0].h : ""); /* the same, for a record not changed */
        redu_free(h);
    }
}
redu_free(page);
return err;
```

In C++, `client.audit_events(id, fn)` calls `fn` with each `redu_audit_entry`, and `redu::verify_audit_chain` and
`redu::audit_record_hash` take `std::string` texts:

```cpp
std::vector<std::string> raws;
client.audit_events(id, [&](const redu_audit_entry &e) {
    std::cout << e.event.seq << " " << redu::str(e.event.kind) << "\n";
    raws.push_back(redu::str(e.raw));
});
auto check = redu::verify_audit_chain(raws);
std::cout << check->ok << " " << check->checked << " " << check->withheld << "\n";
if (!raws.empty()) std::cout << redu::audit_record_hash(raws.front()) << "\n";
```

### Limits and ended sandboxes

```c
redu_sandbox_limits *l;
redu_error *err = redu_sandboxes_limits(client, &l);
if (err) return err;
printf("%lld sandboxes, %lld vCPUs, %lld MB left; %lld running; %lld snapshots used\n",
       (long long)l->available.sandboxes, (long long)l->available.vcpus, (long long)l->available.memory_mb,
       (long long)l->by_status.running, (long long)l->snapshots.used);
if (l->has_max_lifetime_s) printf("at most %lld s\n", (long long)l->max_lifetime_s);
if (l->has_no_end) printf("no end %s\n", l->no_end ? "allowed" : "not allowed");
if (l->free_sandbox && l->free_sandbox->has_hours_left) /* the free sandbox's month */
    printf("%.1f free hours left until %s\n", l->free_sandbox->hours_left,
           l->free_sandbox->resets_at ? l->free_sandbox->resets_at : "the 1st");
redu_free(l);

redu_ended_list_options lo = {.limit = REDU_INT(20)};
redu_ended_sandbox_page *page = NULL, *next;
while (!(err = redu_sandboxes_list_ended(client, &lo, &next))) {
    redu_free(page); /* lo.cursor pointed into it: freed only once the next page is read */
    page = next;
    for (size_t i = 0; i < page->count; i++) {
        const redu_ended_sandbox *e = &page->sandboxes[i];
        /* deleted, expired, max_spend, key_spend_cap or lost */
        printf("%s %s %.2f\n", e->id, e->end_reason ? e->end_reason : "not recorded", e->spend);
    }
    if (!page->next_cursor) break;
    lo.cursor = page->next_cursor;
}
redu_free(page);
return err;
```

`redu_sandboxes_limits` is the account's sandbox limits (`limits`: sandboxes, vCPUs, memory, disk), what counts against
them now (`used`, and `by_status`: starting, running, paused, suspended), what is left (`available`, never below 0), its
snapshots (`limit`, `used`), and in redu's words what counts (`counted`) and how to have them raised (`raise`). A
sandbox asleep still counts.

It also says how long your sandboxes may live. `max_lifetime_s` is the largest lifetime in seconds you may give
(`timeout_s` at create, extend, a fork's `timeout_s`): 2592000 (30 days) for an account with no card, at most 31536000
(365 days); while `no_end` is 0 it is also the longest a sandbox lives after its start, extends included. `no_end` is 1
when your account may ask for a sandbox with no end now (see "No end"); it is never for the free sandbox.
`free_sandbox` is your account's free sandbox (see "The free sandbox"): whether you can have it now (`available`, else
`reason`, with its `code`, `message` and `hint`), its `size` (1 vCPU and 1024 MB), `hours_per_month` (50), its
`hours_used` and `hours_left` this calendar month (`month`, YYYY-MM, UTC), `resets_at` (when the hours count again),
`sandbox_id` (the live one, or NULL), `counted` and `at_limit` (what counts, and what happens at the limit, in redu's
words), and `max_lifetime_s` (its own longest life: 2592000, 30 days, whatever `no_end` says). Each of its fields is
optional: one redu does not say has its `has_` flag at 0 or is NULL. An API that does not send them leaves
`has_max_lifetime_s` and `has_no_end` 0 and `free_sandbox` NULL, and redu leaves `free_sandbox` out when it could not
read it. A read: a 202 or a lost answer is read again.

`redu_sandboxes_list_ended` pages through the sandboxes that ended in the last 7 days, newest end first, from redu's
own record: each `redu_ended_sandbox` with its size, `created_at`, `ended_at`, `end_reason` (`deleted`, `expired`,
`max_spend`, `key_spend_cap`, `lost` for a sandbox with no end that a hardware failure ended and the platform deleted,
or NULL when no reason was recorded), `spend` (what it cost in all), `max_spend`, and `readable_until`. `limit` is 1 to
`REDU_ENDED_PAGE_MAX_LIMIT` (100; 50 when unset), and `cursor` the last page's `next_cursor`, which is NULL on the last
page. `redu_sandboxes_get_ended` reads one; a sandbox that still lives is `404 sandbox_not_found` there
(`redu_sandboxes_get` reads it). Both are reads: a 202 or a lost answer is read again.

### Templates from container images

```c
#include <redu/sandbox.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int ended(const redu_template_build *b) {
    return b->status && (!strcmp(b->status, REDU_TEMPLATE_BUILD_DONE) || !strcmp(b->status, REDU_TEMPLATE_BUILD_FAILED));
}

static redu_error *build_and_use(redu_client *client) {
    redu_template_build_input in = {
        .name = "my-python",
        .image = "python:3.12",      /* or ghcr.io/owner/app:1.0, or one with @sha256:<digest> */
        .memory_mb = REDU_INT(2048), /* its sandboxes' default: 1024, 2048, 4096 or 8192 */
        /* .registry_auth = &auth,      for a private image only: {.username = ..., .password = ...} */
    };
    redu_template_build *build;
    redu_error *err = redu_sandboxes_build_template(client, &in, NULL, &build, NULL);
    if (err) return err;
    char build_id[128];
    snprintf(build_id, sizeof build_id, "%s", build->id);
    while (!ended(build)) {
        redu_free(build);
        sleep(10); /* a build takes a minute or more */
        if ((err = redu_sandboxes_get_template_build(client, build_id, &build))) return err;
    }
    if (!strcmp(build->status, REDU_TEMPLATE_BUILD_FAILED)) {
        fprintf(stderr, "the build failed: %s\n%s", build->error ? build->error : "", build->log ? build->log : "");
        redu_free(build);
        return NULL;
    }
    redu_create_sandbox_input sin = {.template_name = build->template_id};
    redu_sandbox *sb;
    if (!(err = redu_sandboxes_create(client, &sin, NULL, &sb, NULL))) {
        err = redu_sandboxes_delete(client, sb->id, NULL, NULL);
        redu_free(sb);
    }
    if (!err) err = redu_sandboxes_delete_template(client, build->template_id, NULL, NULL); /* its storage charge ends */
    redu_free(build);
    return err;
}

int main(void) {
    redu_client *client;
    redu_error *err = redu_client_new(NULL, &client);
    if (!err) {
        err = build_and_use(client);
        redu_client_free(client);
    }
    if (err) { fprintf(stderr, "%s: %s\n", err->code, err->message); redu_free(err); return 1; }
    return 0;
}
```

`redu_sandboxes_build_template` makes a private template of your account from a container image: `name` (1 to 100
letters, digits, `.`, `_` and `-`, starting with a letter or a digit), `image` (`[registry/]repository[:tag][@sha256:digest]`,
Docker Hub when no registry is named; never credentials in it), and its sandboxes' defaults (`vcpus` 1 to 4,
`memory_mb`, 1024 when unset, `disk_gb` 1 to 10, which must hold what the image unpacks to). `registry_auth` (a
`username` and a `password`, or an access token where the registry takes one) is for a private image: sent for this
one build, never stored, logged or answered by redu, and never put in a result or an error by the client; one without
both is `invalid_argument`. The answer is the build once redu accepted it (`status` `REDU_TEMPLATE_BUILD_QUEUED`); it
then goes on by itself (`_PULLING`, `_UNPACKING`, `_BUILDING`, `_UPLOADING`, `_REGISTERING`) to `_DONE`, with its
`template_id`, or `_FAILED`, with its `error`. A status is a string: compare with `strcmp`, and expect one a later API
adds. `redu_sandboxes_get_template_build` reads one as it is now, with its `log`; `redu_sandboxes_list_template_builds`
lists them newest first, as redu last recorded them. A build also has its `image`, `digest`, size (`size_bytes`, what
its template is billed for), defaults, `cancel_requested`, and when it was created, started and finished. A 202 is
waited on through `GET /v1/sandboxes/requests/sandbox-template-build-{uuid}` unless `no_wait`. One build runs at a time
per account, so a repeat never starts two; the client never repeats it by itself and sends no `Idempotency-Key`.

A create with `template_name` set to its `template_id` makes sandboxes from it. A built template is billed as stored
data, as a snapshot is (`price`: `per_gb_month`, and `per_month` at its size), from when its build is done until
`redu_sandboxes_delete_template` deletes it; the build itself costs nothing. A delete returns once the template is gone
(a 202 is waited on unless `no_wait`), and sandboxes made from it keep running.

```c
const char *build_id = "<a build's id>";
redu_template_build_cancel *x;
redu_error *err = redu_sandboxes_cancel_template_build(client, build_id, &x);
if (err) return err;
printf("%s %s\n", x->status, x->message ? x->message : ""); /* cancelling, finishing, forgotten or pending */
redu_free(x);

const char *template_id = "<a template your account built>";
err = redu_sandboxes_delete_template(client, template_id, NULL, NULL);
if (err && !strcmp(err->code, "template_in_use")) { /* snapshots need it: delete those first */
    const redu_json *snaps = redu_json_get(err->details, "snapshots");
    for (size_t i = 0; i < redu_json_size(snaps); i++) {
        const char *snap_id = redu_json_string(redu_json_get(redu_json_at(snaps, i), "id"), NULL);
        printf("%s\n", snap_id ? snap_id : "");
    }
}
return err;
```

`redu_sandboxes_cancel_template_build` answers one `redu_template_build_cancel`: `REDU_TEMPLATE_CANCEL_CANCELLING` (a
running build stops at its next step, cleans up and then reads failed; cancel it again to forget it), `_FINISHING`
(too late: it is registering its template, which will be billed until you delete it), `_FORGOTTEN` (a build that ended
is no longer listed; the template it made stays), or `_PENDING` (redu had no answer within its wait: cancel it again in
a moment; its `workflow_id` is not read at `/v1/sandboxes/requests`).

| Code | What it means |
|---|---|
| `409 template_build_in_progress` | another build of your account runs: one at a time |
| `409 template_name_taken` | your account already has a template with that name |
| `409 template_limit_reached` | your account holds the most built templates it can |
| `409 template_builds_unavailable` | templates cannot be built from images on this platform yet |
| `429 template_build_rate_limited` | the account started as many builds in 24 hours as it can (its own code: the client does not send it again) |
| `400 template_build_refused` | refused as written (an image reference, a registry, or a size) |
| `402 spend_cap_reached` | the API key's monthly cap is reached |
| `404 template_build_not_found` | no such build in your account |
| `404 template_not_found` | a delete of a template your account did not build |
| `409 template_in_use` | snapshots need the template: the error's `details` has `snapshots` (each with its `id` and `name`); delete those first |

In C++ the same calls are methods (`build_template`, `list_template_builds`, `get_template_build`,
`cancel_template_build`, `delete_template`):

```cpp
redu_template_build_input in{};
in.name = "my-python";
in.image = "python:3.12";
auto build = client.build_template(in);
std::cout << build->id << " " << redu::str(build->status) << "\n";
auto builds = client.list_template_builds();
for (size_t i = 0; i < builds->count; i++) std::cout << redu::str(builds->items[i].name) << "\n";
```

### Secrets

```c
const char *openai_hosts[] = {"api.openai.com"}; /* no wildcards, no addresses */
redu_secret_input at_create[] = {{
    .name = "OPENAI_API_KEY",           /* the sandbox sees a placeholder in this env variable */
    .value = getenv("OPENAI_API_KEY"),  /* the platform puts it into requests to these hosts only */
    .hosts = openai_hosts, .hosts_count = 1,
}};
redu_create_sandbox_input in = {.template_name = "ubuntu-node", .secrets = at_create, .secrets_count = 1};
redu_sandbox *sb;
redu_error *err = redu_sandboxes_create(client, &in, NULL, &sb, NULL);
if (err) return err;
for (size_t i = 0; i < sb->secrets_count; i++) printf("%s\n", sb->secrets[i].name); /* names and hosts, never a value */

const char *github_hosts[] = {"api.github.com"};
redu_secret_input now[] = {
    {.name = "OPENAI_API_KEY", .value = getenv("OPENAI_API_KEY"), .hosts = openai_hosts, .hosts_count = 1},
    {.name = "GITHUB_TOKEN", .value = getenv("GITHUB_TOKEN"), .hosts = github_hosts, .hosts_count = 1},
};
redu_sandbox_secrets *s = NULL; /* the whole list, values included: a value is never shown back */
if (!(err = redu_sandboxes_set_secrets(client, sb->id, now, 2, NULL, &s, NULL))) {
    printf("%zu secrets\n", s->secrets_count);
    redu_free(s);
    err = redu_sandboxes_remove_secrets(client, sb->id, NULL, &s, NULL);
    redu_free(s);
}
redu_free(sb);
return err;
```

A secret bound to hosts is an env variable name (capitals, digits and `_`, at most 64), a value (1 to 8192 printable
ASCII characters) and 1 to 16 host names. The sandbox sees a placeholder in that variable, and the platform puts the
real value into requests to those hosts only, so code in the sandbox never reads it. Up to 16 at create (`secrets`,
each name once and not also in `env`). `redu_sandboxes_set_secrets` replaces the list of a living sandbox, values
included (a value is never shown back, so each change sends them all; a count of 0 removes them), and
`redu_sandboxes_remove_secrets` removes every one, whatever the account's billing state. Both answer
`redu_sandbox_secrets`, names and hosts only, and every read shows `secrets` the same way (`has_secrets` 0 when the
platform said nothing of them).

Where a value is kept: it lives in the sandbox's own memory. To keep the sandbox through the platform's maintenance
(an update or a planned restart), it is written into the sandbox's saved state on the server it runs on, readable by
the platform only, and removed when the sandbox is brought back. A fork, and a sandbox made from a snapshot, start
without secrets: give them again. A 202 is waited on through `GET /v1/sandboxes/requests/sandbox-secrets-{id}` unless
`no_wait`. Sending the same list again is safe; the client never sends it twice by itself.

A value is never put in an error by the client: a secret with no name, no value or no host is refused with
`invalid_argument` before anything is sent, named by its place and name (`secrets[0] (name "TOKEN")`). Codes: `409
secrets_change_busy` (one change at a time), `409 secrets_unavailable` (not on this platform yet), `409
secrets_unsupported` (the sandbox started before it could have secrets: create a new one with them), `409
secrets_need_egress_filtering`, `409 sandbox_not_running`, `400 secrets_refused`, `502 secrets_failed` (nothing was
set), `502 secrets_outcome_unknown` (send the same list again).

### SSH

```c
const char *public_key = "ssh-ed25519 AAAA... me@laptop"; /* the one line of ~/.ssh/id_ed25519.pub */
redu_sandbox_ssh *ssh;
redu_error *err = redu_sandboxes_add_ssh_key(client, id, public_key, NULL, &ssh, NULL);
if (err) return err;
printf("%s\n", ssh->server); /* "running" */
if (ssh->connect.ssh_config) printf("%s\n", ssh->connect.ssh_config); /* add the block to ~/.ssh/config */
for (size_t i = 0; i < ssh->known_hosts_count; i++) printf("%s\n", ssh->known_hosts[i]); /* and to known_hosts */
if (ssh->connect.ssh) printf("%s\n", ssh->connect.ssh); /* then run this */

redu_ssh_session_input si = {.idle_timeout_s = REDU_INT(600)};
redu_ssh_session *one;
if (!(err = redu_sandboxes_open_ssh(client, id, &si, NULL, &one, NULL))) {
    printf("%s %lld\n", one->url, (long long)one->idle_timeout_s); /* one->ssh: a ready command for this connection */
    redu_free(one);
}
redu_sandbox_ssh *after = NULL;
if (!err && ssh->keys_count) err = redu_sandboxes_remove_ssh_key(client, id, ssh->keys[0].fingerprint, NULL, &after, NULL);
redu_free(after);
redu_free(ssh);
return err;
```

SSH reaches any live sandbox of yours through the platform, private ones included. `redu_sandboxes_add_ssh_key` adds
one public key (the one line of a `.pub` file; a key already there is answered as it is) and starts the sandbox's SSH
server with it (keys only, root). `redu_sandboxes_remove_ssh_key` removes one by its SHA256 fingerprint (as
`redu_sandboxes_get_ssh` lists it; the client encodes its `+` and `/`), and `redu_sandboxes_remove_all_ssh_keys`
removes every key and stops the server, which also ends the SSH sessions open through the platform; both always work,
whatever the account's billing state. Each answers a `redu_sandbox_ssh`: `server` (`running` or `stopped`), `keys`
(`type`, `fingerprint`, `comment`), `host_keys`, the `known_hosts` lines that pin them, and `connect` (an `ssh_config`
block whose ProxyCommand opens a session for each connection, and the `ssh` command). `redu_sandboxes_get_ssh` is a
read (a 202 or a lost answer is read again). A change waits on a 202 through
`GET /v1/sandboxes/requests/sandbox-ssh-keys-{id}` (`sandbox-ssh-revoke-{id}` for every key) unless `no_wait`. An API
key needs `sandbox:ssh` for the keys.

`redu_sandboxes_open_ssh` opens ONE connection: a websocket `url` and a one-time `token` (60 seconds, once), the
`known_hosts` lines, and a ready `ssh` command for that connection (it needs websocat). The sandbox's SSH server still
asks for one of its keys. `idle_timeout_s` is 60 to 3600 seconds with no byte either way; a NULL input sends no body. A
202 (a suspended sandbox is woken first) is opened again after the poll interval, up to `REDU_SESSION_OPEN_ATTEMPTS`
requests in all, then `still_pending`; with `redu_open_ssh_options.no_wait` it sends one and hands the 202 back. An API
key needs `sandbox:ssh_connect`. The client never puts the token in an error; do not log `token`, `subprotocols` or
`ssh` yourself.

Codes: `409 ssh_unavailable` (SSH is not on this platform yet), `409 ssh_unsupported` (its template has no SSH
server), `409 ssh_keys_busy` (one change of its keys at a time), `409 ssh_keys_revoked` (every key was removed while
this one was being added), `409 sandbox_not_running`, `400 ssh_key_refused`, `403 denied_by_sandbox_rules`, `502
ssh_failed`, `502 ssh_outcome_unknown` (`redu_sandboxes_get_ssh`, then add it again).

### Any other route

`redu_request` sends one request to any route of the API (its path starts with `/v1/`), with an optional JSON body,
the client's credential and its rate-limit retries. The answer is a `redu_response` with its `status`, its `body`
(NUL-terminated, `len` bytes) and the body parsed as JSON (`json`, NULL when it is empty or not JSON). A status of 400
or more comes back as a `redu_error`.

```c
redu_response *r;
redu_error *err = redu_request(client, "GET", "/v1/private_networks", NULL, &r);
if (err) return err;
printf("%d %zu items\n", r->status, redu_json_size(r->json));
redu_free(r);
```

## Errors

Every refusal or failure is a `redu_error`, which the call returns (NULL on success). Free it with `redu_free`.

```c
redu_sandbox *sb;
redu_error *err = redu_sandboxes_get(client, id, &sb);
if (err && !strcmp(err->code, "sandbox_not_found")) {
    printf("%d %s %s\n", err->status, err->message, err->hint ? err->hint : ""); /* 404, and redu's own sentences */
    redu_free(err);
    return NULL;
}
if (err) return err;
redu_free(sb);
```

| Field | Meaning |
|---|---|
| `status` | the HTTP status, or 0 when no answer came back (`network_error`) or the call was refused before anything was sent (`invalid_argument`) |
| `code` | redu's stable code (`quota_exceeded`, `sandbox_not_public`, ...), or one of the client's own: `network_error`, `wait_timeout`, `still_pending`, `unexpected_answer`, `invalid_argument`. Never NULL |
| `message`, `hint` | redu's sentences, unchanged. `message` is never NULL; `hint` may be |
| `details` | the rest of redu's error, as JSON (a validation error's issues, a scope error's `required_scope`, a lifecycle change's `applied`, a template delete's `snapshots`, the answer an `unexpected_answer` got), or NULL |
| `has_retry_after_s`, `retry_after_s` | from Retry-After |
| `workflow_id` | when the error is how a request that answered 202 ended, or a wait for it |
| `ran`, `idempotency_key` | on exec and start_command errors (see "Exec"): `REDU_RAN_YES`, `REDU_RAN_NO` or `REDU_RAN_UNKNOWN`; `REDU_RAN_UNSET` on any other error |
| `method`, `path` | the request it answers |

The client's own codes:

| Code | What it means |
|---|---|
| `invalid_argument` | an input the client refuses before sending (status 0): a missing credential, both `template_name` and `snapshot`, a file over the write limit, an empty lifecycle change. Nothing was sent |
| `network_error` | no answer came back (status 0): the request may or may not have reached redu |
| `wait_timeout` | a wait for a request that answered 202 (or for a background command) ran out: the request runs on, and `workflow_id` says which (a command's `details` hold the offsets) |
| `still_pending` | redu had no answer after the client's tries (a read three times, a session opened `REDU_SESSION_OPEN_ATTEMPTS` times): try again in a moment |
| `unexpected_answer` | an answer the client does not recognise, kept in `details` |

redu's codes, by what they are about (each section above says what its own codes mean):

| About | Codes |
|---|---|
| credentials and the account | `unauthorized`, `insufficient_scope`, `sandboxes_not_available`, `rate_limited`, `quota_exceeded`, `spend_cap_reached`, `max_spend_reached`, `validation_error`, `invalid_request` |
| sandboxes and their create | `sandbox_not_found`, `template_not_found`, `template_unavailable`, `sandbox_not_running`, `sandbox_deleting`, `sandbox_ending`, `sandboxes_unavailable`, `sandbox_request_failed`, `address_quota_exceeded`, `name_in_use`, `size_unsupported`, `network_not_found`, `network_unusable`, `security_group_quota_exceeded` |
| volumes | `volume_not_found`, `volume_in_use`, `volume_not_available`, `volume_unsupported`, `too_many_volumes`, `volumes_unavailable`, `volume_attach_failed`, `sandbox_has_volumes` |
| commands | `exec_outcome_unknown`, `exec_not_started`, `exec_result_lost`, `sandbox_busy`, `idempotency_key_reused`, `command_not_found`, `command_stop_unconfirmed`, `denied_by_sandbox_rules` |
| files | `file_not_found`, `file_too_large`, `range_not_satisfiable` |
| public names and terminals | `sandbox_not_public`, `port_already_named`, `sandbox_dns_not_found`, `DOMAIN_TAKEN`, `DOMAIN_UNVERIFIED`, `TARGET_NOT_ALLOWED`, `domain_check_failed`, `terminal_busy`, `terminal_unavailable`, `terminal_unsupported`, `terminal_not_started`, `terminal_download_failed`, `terminal_checksum_mismatch`, `terminal_port_in_use`, `sessions_not_closable` |
| pause, suspend, resume | `sandbox_suspended`, `sandbox_cannot_suspend`, `sandbox_resume_unavailable`, `sandbox_state_busy` |
| lifetime and lifecycle | `lifecycle_busy`, `idle_pause_not_changeable`, `idle_pause_change_unsupported`, `idle_pause_outcome_unknown`, `max_spend_below_spend`, `usage_not_current`, `no_end_needs_card`, `no_end_unavailable` |
| the free sandbox | `free_sandbox_options`, `free_sandbox_mcp_only`, `free_sandbox_exists`, `free_sandbox_creating`, `free_sandbox_hours_used`, `free_sandbox_size`, `free_sandbox_unavailable` |
| snapshots and forks | `snapshot_not_found`, `snapshot_limit_reached`, `sandbox_busy_for_snapshot`, `snapshot_not_possible`, `snapshot_not_taken`, `snapshot_outcome_unknown`, `snapshot_unavailable`, `snapshot_server_unavailable`, `snapshot_deleting`, `snapshot_in_progress`, `fork_not_now`, `fork_unsupported`, `fork_no_room` |
| resize | `resize_not_available`, `resize_out_of_range`, `resize_refused`, `resize_busy`, `resize_limit_reached`, `resize_failed`, `resize_incomplete`, `resize_outcome_unknown` |
| egress rules and the logs | `egress_change_unavailable`, `egress_change_unsupported`, `egress_not_filtered`, `sandbox_changing`, `egress_change_busy`, `egress_rules_refused`, `egress_change_outcome_unknown`, `event_log_unreadable`, `too_many_log_reads` |
| templates from container images | `template_build_in_progress`, `template_build_not_found`, `template_build_rate_limited`, `template_build_refused`, `template_builds_unavailable`, `template_in_use`, `template_limit_reached`, `template_name_taken` |
| secrets | `secrets_change_busy`, `secrets_unavailable`, `secrets_unsupported`, `secrets_refused`, `secrets_need_egress_filtering`, `secrets_failed`, `secrets_outcome_unknown` |
| SSH | `ssh_keys_busy`, `ssh_unavailable`, `ssh_unsupported`, `ssh_keys_revoked`, `ssh_key_refused`, `ssh_failed`, `ssh_outcome_unknown` |

An answer with no error object of redu's gets a code from its status: `bad_request`, `unauthorized`,
`payment_required`, `forbidden`, `not_found`, `method_not_allowed`, `conflict`, `payload_too_large`,
`validation_error`, `rate_limited`, `internal_error`, `bad_gateway`, `service_unavailable`, `gateway_timeout`, else
`error`.

A `429 rate_limited` is sent again by the client after its Retry-After (up to `max_rate_limit_retries`, default 2):
redu's rate limits answer before any route runs, so nothing was done. A Retry-After longer than 60 seconds is not
waited out: the error comes back with `retry_after_s`. A 429 with another code (`sandbox_busy`,
`template_build_rate_limited`) is returned, except that a read is read again after a `429 sandbox_busy` or `429
too_many_log_reads`. A 5xx with one of redu's own codes (`redu_is_sandbox_answer_code(code)` is 1, a `503
no_end_unavailable` among them) is redu's answer about the request and is returned; one without (a proxy's page, a
gateway timeout) says nothing about it, so a read is read again and a wait reads on.

## Options

```c
#include <redu/sandbox.h>
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    redu_client_options opts = {
        .api_key = getenv("REDU_API_KEY"),
        .base_url = "https://console.redu.cloud",
        .request_timeout_ms = REDU_INT(120000), /* one HTTP request; redu holds a sandbox request up to about 40 s */
        .poll_interval_ms = REDU_INT(5000),     /* between reads of a request that answered 202 */
        .max_rate_limit_retries = REDU_INT(2),
        .user_agent = "my-agent/1.0",
        .direct = REDU_BOOL(1),                 /* direct commands: see "Direct commands" */
    };
    redu_client *client;
    redu_error *err = redu_client_new(&opts, &client);
    if (err) { fprintf(stderr, "%s: %s\n", err->code, err->message); redu_free(err); return 1; }
    printf("%s\n", redu_client_base_url(client));
    redu_client_free(client);
    return 0;
}
```

| Field | Default | What it does |
|---|---|---|
| `api_key`, `token`, `token_fn`, `token_ctx` | `REDU_API_KEY` | the credential (see "Credentials") |
| `base_url` | `REDU_API_BASE`, else `https://console.redu.cloud` | where the API is |
| `request_timeout_ms` | 120000 | how long one HTTP request may take |
| `poll_interval_ms` | 5000 | how often a request that answered 202 is read again |
| `max_rate_limit_retries` | 2 | how many times a `429 rate_limited` is sent again after its Retry-After |
| `user_agent` | `redu-sandbox-sdk-c/<version>` | sent as User-Agent |
| `direct` | on, unless `REDU_DIRECT` is `0`, `false`, `off` or `no` | direct commands (see "Direct commands") |

`redu_client_new(NULL, &client)` takes every default. A negative number is refused with `invalid_argument`. redu holds
a sandbox request up to about 40 s before its 202, and a read of `GET /v1/sandboxes/requests/{workflow_id}` up to about
10 s while the request runs (it answers as soon as the request ends): keep the request timeout well above both. A read
of a request is never cut before 60 s, whatever the timeout says, and the time it took counts toward the poll
interval: the next read follows a held read at once.

The limits the API sets are constants:

| Constant | Value |
|---|---|
| `REDU_FILE_READ_MAX_BYTES` | 8 MiB: the most one file read answers |
| `REDU_FILE_WRITE_MAX_BYTES` | 12 MiB less 64 KiB: the most one file write sends |
| `REDU_COMMAND_WAIT_MAX_MS` | 20000: the longest a read of a background command waits for output |
| `REDU_EGRESS_LOG_MAX_LIMIT`, `REDU_AUDIT_LOG_MAX_LIMIT` | 500: the most events one log page holds |
| `REDU_ENDED_PAGE_MAX_LIMIT` | 100: the most ended sandboxes one page holds |
| `REDU_SANDBOX_VOLUMES_MAX` | 2: the most volumes a sandbox can have |
| `REDU_SESSION_OPEN_ATTEMPTS` | 3: the requests a session through the platform is opened with |
| `REDU_REQUEST_READ_MIN_TIMEOUT_MS` | 60000: the shortest a read of a request that answered 202 may take |

## Memory and results

Every call hands its result back through out-parameters, and each result is **one allocation**. `redu_free(result)`
frees it and everything it points to: its strings, lists, nested objects and JSON. Never free a part of a result, and
copy what you keep before you free it.

```c
redu_sandbox_list *list;
redu_error *err = redu_sandboxes_list(client, &list);
if (err) return err;
char first[128] = "";
if (list->count) snprintf(first, sizeof first, "%s", list->items[0].id); /* a copy, kept after the list is freed */
redu_free(list); /* items, their strings and their JSON go with it */
printf("%s\n", first);
```

- **Errors** are results too: free each one with `redu_free`. An error kept on a result (a create's `exec_error`) is
  part of that result and is never freed on its own.
- **On an error**, the out-parameters are NULL: nothing to free but the error.
- **`redu_free(NULL)`** does nothing. `redu_free` of a pointer this SDK did not hand back prints a line and aborts the
  program, and so does running out of memory.
- **Strings** are UTF-8 and NUL-terminated. A string that is absent or null in the answer is NULL, so check before
  printing one that may be absent. The exceptions: an error's `code` and `message` are never NULL, and command output
  (`stdout_text`, `stderr_text`) is never NULL, is `""` when there is none, and may hold NUL bytes: read it with its
  `_len`. Bytes read from a file (`redu_bytes`, `redu_file_range`) are followed by a NUL that `len` does not count.
- **Numbers** that the answer may leave out have a `has_` flag: `has_exit_code`, `has_vcpus`, `has_max_spend`. Read the
  number only when its flag is 1. A flag (`is_public`, `already`, `more`) is an `int`, 0 or 1.
- **Lists** are a pointer and a count (`items` and `count`, `volumes` and `volumes_count`), in the same allocation.
- **JSON**: every object result keeps the answer it was read from in `json`, so a field this version does not model
  can still be read with `redu_json_get`, `redu_json_at`, `redu_json_string`, `redu_json_int64`, `redu_json_number` and
  `redu_json_bool`. `redu_json_text` writes a value as JSON text, a string you free with `redu_free`.
  `redu_capabilities` hands back a `redu_json` that is itself a result.

```c
redu_sandbox *sb;
redu_error *err = redu_sandboxes_get(client, id, &sb);
if (err) return err;
const redu_json *v = redu_json_get(sb->json, "some_new_field"); /* NULL when the answer has no such field */
if (redu_json_type_of(v) == REDU_JSON_STRING) printf("%s\n", redu_json_string(v, NULL));
char *text = redu_json_text(sb->json); /* the whole answer as JSON text */
printf("%s\n", text);
redu_free(text);
redu_free(sb);
```

- **Inputs** are plain structs you own, read during the call. Zero is "not given": a NULL pointer, a count of 0, or a
  `redu_opt_int`, `redu_opt_num` or `redu_opt_bool` with `set` 0. `REDU_INT(v)`, `REDU_NUM(v)` and `REDU_BOOL(v)` make
  a given one, so 0 can be sent (`REDU_INT(0)`). A field that is not given is not sent.
- **Iterators** (`redu_command_follow`, `redu_file_ranges`, `redu_egress_events`, `redu_audit_events`) have their own
  `_free` function. A part one hands back from `_next` is a result of its own (`redu_free` it), except an egress event,
  which belongs to the iterator and stays valid until the next call. An iterator keeps its own copies of the ids it was
  given.

## The C++ wrapper

`redu/sandbox.hpp` is a header-only C++17 wrapper of the C API, in the namespace `redu`. Link the same library.

- **`redu::Client`** holds a C client. `redu::Client client;` takes every default (the key from `REDU_API_KEY`);
  `redu::Client client(opts)` takes a `redu_client_options`; `redu::Client::with_api_key(key, base_url)` a key. It can
  be moved, not copied. `client.get()` is the `redu_client *` for any C function.
- **Methods** have the C names without the `redu_sandboxes_` prefix, with the same inputs (the C input structs, where
  a value-initialized one, `redu_exec_input in{};`, sends nothing), and with a few overloads for common calls:
  `create(template_name, timeout_s)`, `exec(id, command)`, `exec(id, argv)` (a `std::vector<std::string>`),
  `start_command(id, command)`. `delete` is a keyword, so the delete of a sandbox is `remove`. Ids and paths are
  `std::string`. `read_file` and `read_large_file` give a `std::string`; `write_file` takes a `std::string_view` and a
  mode. `follow_command`, `read_file_ranges` and `egress_events` call a function of yours with each part as it comes;
  `audit_events` likewise, with each audit record. `get_request`, `wait_for_request`, `capabilities`,
  `sandboxes_enabled` and `request` are methods too, and the chain check is `redu::verify_audit_chain` and
  `redu::audit_record_hash`.
- **Results** are `redu::Ptr<T>`, a `std::unique_ptr` of the C struct that calls `redu_free` when it goes. The fields
  are the C fields; `redu::str(s)` makes a `std::string` of a string field that may be NULL.
- **Failures** are thrown as `redu::Error`, a `std::runtime_error` whose `what()` is redu's message, with `status`,
  `code`, `hint`, `workflow_id`, `ran`, `idempotency_key`, `method`, `path`, `has_retry_after_s`, `retry_after_s` and
  `details_json` (the error's `details` as JSON text, or empty). The client's own `invalid_argument` is a
  `redu::Error` too.

```cpp
redu_create_sandbox_input in{};
in.template_name = "ubuntu-node";
in.timeout_s = REDU_INT(600);
in.max_spend = REDU_NUM(1);
auto sb = client.create(in);
try {
    auto cmd = client.start_command(sb->id, "for i in 1 2 3; do echo $i; sleep 1; done");
    client.follow_command(sb->id, cmd->id, [](const redu_command_output &o) {
        std::cout.write(o.stdout_text, static_cast<std::streamsize>(o.stdout_len));
    });
    auto snap = client.take_snapshot(sb->id);
    auto copy = client.fork(sb->id);
    std::cout << copy->id << " " << redu::str(copy->forked_from) << "\n";
    client.remove(copy->id);
    client.delete_snapshot(snap->id);
} catch (const redu::Error &e) {
    std::cerr << e.code << ": " << e.what() << " " << e.hint << "\n";
    if (e.ran == REDU_RAN_UNKNOWN) std::cerr << "it may have run, under key " << e.idempotency_key << "\n";
}
client.remove(sb->id);
```

**`no_wait` through `get()`.** The methods wait on a 202. Two hand it back: `create_no_wait(in, idempotency_key)`
returns a `redu::Maybe<redu_sandbox>` (exactly one of `value` and `pending` is set), and `remove_no_wait(id)` returns
the `redu_pending` (empty when it was deleted at once). Options with `no_wait` set given to any other method throw
`std::invalid_argument`: call the C function with `client.get()` instead, and hand its error to `redu::check` (which
throws it as a `redu::Error`) and its results to `redu::take`:

```cpp
redu_wait_options opts{};
opts.no_wait = 1;
redu_state_result *raw = nullptr;
redu_pending *raw_pending = nullptr;
redu::check(redu_sandboxes_pause(client.get(), id.c_str(), &opts, &raw, &raw_pending));
auto result = redu::take(raw);          // set when redu answered at once
auto pending = redu::take(raw_pending); // or the 202
if (result) std::cout << redu::str(result->status) << "\n";
if (pending) {
    auto st = client.wait_for_request(pending->workflow_id);
    if (st->state) std::cout << redu::str(st->state->status) << "\n";
}
```

## Threads

A client is safe to use from many threads at once, in C and in C++: share one. It keeps a pool of connections, and
its requests share name lookups, TLS sessions and connections. A result belongs to the caller that got it: read it
from any thread, and free it once.

- An iterator (`redu_command_follow`, `redu_file_ranges`, `redu_egress_events`, `redu_audit_events`) is used by one
  thread at a time.
- A `token_fn` is called from the thread that sends each request, so with a shared client it must be safe to call from
  several threads at once.
- `redu_client_free` (or the end of a `redu::Client`) comes after every call on that client has returned.
- The first `redu_client_new` initialises libcurl for the process, once.

## Development

```sh
cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure
```

The tests run against the TypeScript client's own fake redu API (`tests/fake/fake-redu.ts`, served by
`tests/fake/serve.mjs`), so they need Node.js 22.6 or later; each test gets a new fake. Each `tests/test_<module>.c`
holds one test per behaviour, named after the TypeScript test it ports, and `tests/test_cpp.cpp` tests the C++ wrapper.
Add `-DREDU_SANITIZE=ON -DREDU_BUILD_SHARED=OFF` for AddressSanitizer and UndefinedBehaviorSanitizer.
`tests/readme_examples.sh` builds every C and C++ block of the README and of this reference (with `-Wall -Wextra
-Werror`), and `tests/repo_rules.sh` fails on any em dash or en dash in the repository. `tests/fixtures/audit-chain.json`
holds audit records hashed exactly as the sandbox service hashes them (the same file is in every redu sandbox SDK), and
`tests/fixtures/float-repr.json` pairs of a double and Python's repr of it. `docs/design.md` says how the SDK is built.

GitHub Actions runs every test on every push and pull request (`.github/workflows/test.yml`), in a plain build and in
one with the sanitizers.

## License

Apache-2.0: see `LICENSE`. Copyright 2026 REDU CLOUD LTD.
