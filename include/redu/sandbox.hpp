/*
 * redu sandbox SDK for C++17: a header-only wrapper of the C API (redu/sandbox.h).
 *
 *   redu::Client client;                                   // REDU_API_KEY from the environment
 *   auto sb = client.create("ubuntu-node", 600);           // redu::Ptr<redu_sandbox>, freed by itself
 *   auto out = client.exec(sb->id, "node -v");
 *   std::cout << out->stdout_text;
 *   client.remove(sb->id);
 *
 * - A failure is thrown as redu::Error (status, code, message, hint, ran, idempotency_key, workflow_id).
 * - A result is a redu::Ptr<T>: the C struct, freed with redu_free when the pointer goes. Its fields are the C fields.
 * - Every C function is reachable through the same names, without the redu_sandboxes_ prefix, as methods of Client;
 *   inputs are the C input structs (a default-constructed one sends nothing), plus a few overloads for common calls.
 * - A Client is safe to use from many threads at once, like the C client.
 */
#ifndef REDU_SANDBOX_HPP
#define REDU_SANDBOX_HPP

#include "sandbox.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace redu {

/* ---- results and errors ------------------------------------------------------------------------------------------- */

struct Free {
    void operator()(const void *p) const noexcept { redu_free(const_cast<void *>(p)); }
};
template <class T>
using Ptr = std::unique_ptr<T, Free>;

/* A refusal or a failure, as the C API's redu_error. what() is redu's message. */
class Error : public std::runtime_error {
public:
    explicit Error(const redu_error &e)
        : std::runtime_error(e.message ? e.message : ""), status(e.status), code(e.code ? e.code : ""),
          hint(e.hint ? e.hint : ""), workflow_id(e.workflow_id ? e.workflow_id : ""), ran(e.ran),
          idempotency_key(e.idempotency_key ? e.idempotency_key : ""), method(e.method ? e.method : ""),
          path(e.path ? e.path : ""), has_retry_after_s(e.has_retry_after_s != 0), retry_after_s(e.retry_after_s) {
        if (e.details) {
            char *t = redu_json_text(e.details);
            details_json = t ? t : "";
            redu_free(t);
        }
    }
    int status;
    std::string code;
    std::string hint;
    std::string workflow_id;
    redu_ran ran;
    std::string idempotency_key;
    std::string method;
    std::string path;
    bool has_retry_after_s;
    double retry_after_s;
    std::string details_json; /* the rest of redu's error object as JSON text, or "" */
};

/* Throws the error (and frees it) when there is one. */
inline void check(redu_error *e) {
    if (!e) return;
    Error err(*e);
    redu_free(e);
    throw err;
}

template <class T>
inline Ptr<T> take(T *p) { return Ptr<T>(p); }

/* A result that may be a 202 handed back (no_wait): exactly one of the two is set. */
template <class T>
struct Maybe {
    Ptr<T> value;
    Ptr<redu_pending> pending;
};

/* ---- the client -------------------------------------------------------------------------------------------------- */

class Client {
public:
    /* Every default (the key from REDU_API_KEY). */
    Client() : Client(static_cast<const redu_client_options *>(nullptr)) {}
    explicit Client(const redu_client_options &o) : Client(&o) {}
    explicit Client(const redu_client_options *o) {
        redu_client *c = nullptr;
        check(redu_client_new(o, &c));
        c_.reset(c);
    }
    /* A client with this API key (and base URL, when given). */
    static Client with_api_key(const std::string &key, const std::string &base_url = "") {
        redu_client_options o{};
        o.api_key = key.c_str();
        o.base_url = base_url.empty() ? nullptr : base_url.c_str();
        return Client(o);
    }

    redu_client *get() const { return c_.get(); }
    std::string base_url() const { return redu_client_base_url(c_.get()); }

    Ptr<redu_json> capabilities() {
        redu_json *o = nullptr;
        check(redu_capabilities(c_.get(), &o));
        return take(o);
    }
    bool sandboxes_enabled() {
        int on = 0;
        check(redu_sandboxes_enabled(c_.get(), &on));
        return on != 0;
    }
    Ptr<redu_response> request(const std::string &method, const std::string &path, const std::string &json_body = "") {
        redu_response *o = nullptr;
        check(redu_request(c_.get(), method.c_str(), path.c_str(), json_body.empty() ? nullptr : json_body.c_str(), &o));
        return take(o);
    }

    /* ---- requests that answered 202 ---- */
    Ptr<redu_request_state> get_request(const std::string &workflow_id) {
        redu_request_state *o = nullptr;
        check(redu_get_request(c_.get(), workflow_id.c_str(), &o));
        return take(o);
    }
    Ptr<redu_request_state> wait_for_request(const std::string &workflow_id, int64_t timeout_ms = 0) {
        redu_request_state *o = nullptr;
        check(redu_wait_for_request(c_.get(), workflow_id.c_str(), timeout_ms, &o));
        return take(o);
    }

    /* ---- templates and sandboxes ---- */
    Ptr<redu_template_list> templates() {
        redu_template_list *o = nullptr;
        check(redu_sandboxes_templates(c_.get(), &o));
        return take(o);
    }
    Ptr<redu_sandbox_list> list() {
        redu_sandbox_list *o = nullptr;
        check(redu_sandboxes_list(c_.get(), &o));
        return take(o);
    }
    Ptr<redu_sandbox> get(const std::string &id) {
        redu_sandbox *o = nullptr;
        check(redu_sandboxes_get(c_.get(), id.c_str(), &o));
        return take(o);
    }
    /* A sandbox, once it is running (a 202 is waited on). */
    Ptr<redu_sandbox> create(const redu_create_sandbox_input &in, const redu_create_options *opts = nullptr) {
        redu_sandbox *o = nullptr;
        if (opts && opts->no_wait) throw std::invalid_argument("create with no_wait: use create_no_wait.");
        check(redu_sandboxes_create(c_.get(), &in, opts, &o, nullptr));
        return take(o);
    }
    /* From a template, living timeout_s seconds (0: the API's default of 3600). */
    Ptr<redu_sandbox> create(const std::string &template_name, int64_t timeout_s = 0) {
        redu_create_sandbox_input in{};
        in.template_name = template_name.c_str();
        if (timeout_s > 0) in.timeout_s = REDU_INT(timeout_s);
        return create(in);
    }
    /* The sandbox, or the 202 handed back. */
    Maybe<redu_sandbox> create_no_wait(const redu_create_sandbox_input &in, const std::string &idempotency_key = "") {
        redu_create_options o{};
        o.no_wait = 1;
        if (!idempotency_key.empty()) o.idempotency_key = idempotency_key.c_str();
        redu_sandbox *s = nullptr;
        redu_pending *p = nullptr;
        check(redu_sandboxes_create(c_.get(), &in, &o, &s, &p));
        return {take(s), take(p)};
    }
    /* DELETE: returns once it is gone. (delete is a C++ keyword: remove.) */
    void remove(const std::string &id, int64_t wait_timeout_ms = 0) {
        redu_wait_options o{};
        if (wait_timeout_ms > 0) o.wait_timeout_ms = REDU_INT(wait_timeout_ms);
        check(redu_sandboxes_delete(c_.get(), id.c_str(), &o, nullptr));
    }
    Ptr<redu_pending> remove_no_wait(const std::string &id) {
        redu_wait_options o{};
        o.no_wait = 1;
        redu_pending *p = nullptr;
        check(redu_sandboxes_delete(c_.get(), id.c_str(), &o, &p));
        return take(p);
    }

    /* ---- commands ---- */
    Ptr<redu_exec_result> exec(const std::string &id, const redu_exec_input &in, const redu_exec_options *opts = nullptr) {
        redu_exec_result *o = nullptr;
        check(redu_sandboxes_exec(c_.get(), id.c_str(), &in, opts, &o));
        return take(o);
    }
    /* A command line, run by /bin/sh -c. */
    Ptr<redu_exec_result> exec(const std::string &id, const std::string &command) {
        redu_exec_input in{};
        in.command = command.c_str();
        return exec(id, in);
    }
    /* A program and its arguments, passed unchanged. */
    Ptr<redu_exec_result> exec(const std::string &id, const std::vector<std::string> &argv) {
        std::vector<const char *> a;
        a.reserve(argv.size());
        for (const auto &s : argv) a.push_back(s.c_str());
        redu_exec_input in{};
        in.argv = a.data();
        in.argc = a.size();
        return exec(id, in);
    }
    Ptr<redu_command> start_command(const std::string &id, const redu_command_input &in,
                                    const redu_exec_options *opts = nullptr) {
        redu_command *o = nullptr;
        check(redu_sandboxes_start_command(c_.get(), id.c_str(), &in, opts, &o));
        return take(o);
    }
    Ptr<redu_command> start_command(const std::string &id, const std::string &command) {
        redu_command_input in{};
        in.command = command.c_str();
        return start_command(id, in);
    }
    Ptr<redu_command_list> list_commands(const std::string &id) {
        redu_command_list *o = nullptr;
        check(redu_sandboxes_list_commands(c_.get(), id.c_str(), &o));
        return take(o);
    }
    Ptr<redu_command_output> get_command(const std::string &id, const std::string &command_id,
                                         const redu_get_command_options *opts = nullptr) {
        redu_command_output *o = nullptr;
        check(redu_sandboxes_get_command(c_.get(), id.c_str(), command_id.c_str(), opts, &o));
        return take(o);
    }
    Ptr<redu_command> stop_command(const std::string &id, const std::string &command_id,
                                   const std::string &signal = "TERM") {
        redu_command *o = nullptr;
        check(redu_sandboxes_stop_command(c_.get(), id.c_str(), command_id.c_str(), signal.c_str(), &o));
        return take(o);
    }
    Ptr<redu_command_end> wait_for_command(const std::string &id, const std::string &command_id,
                                           const redu_follow_command_options *opts = nullptr) {
        redu_command_end *o = nullptr;
        check(redu_sandboxes_wait_for_command(c_.get(), id.c_str(), command_id.c_str(), opts, &o));
        return take(o);
    }
    /* A command's output as it comes: fn(const redu_command_output &) for each answer that carries output. */
    template <class Fn>
    void follow_command(const std::string &id, const std::string &command_id, Fn fn,
                        const redu_follow_command_options *opts = nullptr) {
        redu_command_follow *f = nullptr;
        check(redu_sandboxes_follow_command(c_.get(), id.c_str(), command_id.c_str(), opts, &f));
        std::unique_ptr<redu_command_follow, void (*)(redu_command_follow *)> guard(f, redu_command_follow_free);
        for (;;) {
            redu_command_output *o = nullptr;
            check(redu_command_follow_next(f, &o));
            if (!o) return;
            Ptr<redu_command_output> p(o);
            fn(*p);
        }
    }

    /* ---- files ---- */
    std::string read_file(const std::string &id, const std::string &path) {
        redu_bytes *o = nullptr;
        check(redu_sandboxes_read_file(c_.get(), id.c_str(), path.c_str(), &o));
        Ptr<redu_bytes> p(o);
        return std::string(reinterpret_cast<const char *>(p->data), p->len);
    }
    std::string read_large_file(const std::string &id, const std::string &path,
                                const redu_file_read_options *opts = nullptr) {
        redu_bytes *o = nullptr;
        check(redu_sandboxes_read_large_file(c_.get(), id.c_str(), path.c_str(), opts, &o));
        Ptr<redu_bytes> p(o);
        return std::string(reinterpret_cast<const char *>(p->data), p->len);
    }
    Ptr<redu_file_range> read_file_range(const std::string &id, const std::string &path, int64_t offset,
                                         int64_t length = 0) {
        redu_file_range *o = nullptr;
        check(redu_sandboxes_read_file_range(c_.get(), id.c_str(), path.c_str(), offset, length, &o));
        return take(o);
    }
    /* Each part of a file as it comes: fn(const redu_file_range &). */
    template <class Fn>
    void read_file_ranges(const std::string &id, const std::string &path, Fn fn,
                          const redu_file_read_options *opts = nullptr) {
        redu_file_ranges *r = nullptr;
        check(redu_sandboxes_read_file_ranges(c_.get(), id.c_str(), path.c_str(), opts, &r));
        std::unique_ptr<redu_file_ranges, void (*)(redu_file_ranges *)> guard(r, redu_file_ranges_free);
        for (;;) {
            redu_file_range *o = nullptr;
            check(redu_file_ranges_next(r, &o));
            if (!o) return;
            Ptr<redu_file_range> p(o);
            fn(*p);
        }
    }
    Ptr<redu_written_file> write_file(const std::string &id, const std::string &path, std::string_view data,
                                      const std::string &mode = "") {
        redu_write_file_options o{};
        if (!mode.empty()) o.mode = mode.c_str();
        redu_written_file *w = nullptr;
        check(redu_sandboxes_write_file(c_.get(), id.c_str(), path.c_str(), data.data(), data.size(), &o, &w));
        return take(w);
    }

    /* ---- snapshots and fork (a call that may answer 202 waits; for no_wait, use the C function with get()) ---- */
    Ptr<redu_snapshot> take_snapshot(const std::string &id, const redu_take_snapshot_input *in = nullptr,
                                     const redu_take_snapshot_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_snapshot *o = nullptr;
        check(redu_sandboxes_take_snapshot(c_.get(), id.c_str(), in, opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_snapshot_list> list_snapshots() {
        redu_snapshot_list *o = nullptr;
        check(redu_sandboxes_list_snapshots(c_.get(), &o));
        return take(o);
    }
    Ptr<redu_snapshot> get_snapshot(const std::string &snapshot_id) {
        redu_snapshot *o = nullptr;
        check(redu_sandboxes_get_snapshot(c_.get(), snapshot_id.c_str(), &o));
        return take(o);
    }
    void delete_snapshot(const std::string &snapshot_id, const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        check(redu_sandboxes_delete_snapshot(c_.get(), snapshot_id.c_str(), opts, nullptr));
    }
    Ptr<redu_sandbox> fork(const std::string &id, const redu_fork_sandbox_input *in = nullptr,
                           const redu_fork_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_sandbox *o = nullptr;
        check(redu_sandboxes_fork(c_.get(), id.c_str(), in, opts, &o, nullptr));
        return take(o);
    }

    /* ---- public names, terminals, secrets, SSH ---- */
    Ptr<redu_public_name> add_public_name(const std::string &id, const redu_public_name_input &in,
                                          const redu_add_public_name_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_public_name *o = nullptr;
        check(redu_sandboxes_add_public_name(c_.get(), id.c_str(), &in, opts, &o, nullptr));
        return take(o);
    }
    void remove_public_name(const std::string &id, const std::string &dns_id, const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        check(redu_sandboxes_remove_public_name(c_.get(), id.c_str(), dns_id.c_str(), opts, nullptr));
    }
    Ptr<redu_opened_terminal> open_terminal(const std::string &id, const redu_terminal_input *in = nullptr,
                                            const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_opened_terminal *o = nullptr;
        check(redu_sandboxes_open_terminal(c_.get(), id.c_str(), in, opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_terminal_closed> close_terminal(const std::string &id, const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_terminal_closed *o = nullptr;
        check(redu_sandboxes_close_terminal(c_.get(), id.c_str(), opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_sandbox_secrets> set_secrets(const std::string &id, const std::vector<redu_secret_input> &secrets,
                                          const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_sandbox_secrets *o = nullptr;
        check(redu_sandboxes_set_secrets(c_.get(), id.c_str(), secrets.data(), secrets.size(), opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_sandbox_secrets> remove_secrets(const std::string &id, const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_sandbox_secrets *o = nullptr;
        check(redu_sandboxes_remove_secrets(c_.get(), id.c_str(), opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_sandbox_ssh> get_ssh(const std::string &id) {
        redu_sandbox_ssh *o = nullptr;
        check(redu_sandboxes_get_ssh(c_.get(), id.c_str(), &o));
        return take(o);
    }
    Ptr<redu_sandbox_ssh> add_ssh_key(const std::string &id, const std::string &key,
                                      const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_sandbox_ssh *o = nullptr;
        check(redu_sandboxes_add_ssh_key(c_.get(), id.c_str(), key.c_str(), opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_sandbox_ssh> remove_ssh_key(const std::string &id, const std::string &fingerprint,
                                         const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_sandbox_ssh *o = nullptr;
        check(redu_sandboxes_remove_ssh_key(c_.get(), id.c_str(), fingerprint.c_str(), opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_sandbox_ssh> remove_all_ssh_keys(const std::string &id, const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_sandbox_ssh *o = nullptr;
        check(redu_sandboxes_remove_all_ssh_keys(c_.get(), id.c_str(), opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_ssh_session> open_ssh(const std::string &id, const redu_ssh_session_input *in = nullptr) {
        redu_ssh_session *o = nullptr;
        check(redu_sandboxes_open_ssh(c_.get(), id.c_str(), in, nullptr, &o, nullptr));
        return take(o);
    }

    /* ---- egress and size ---- */
    Ptr<redu_egress_changed> change_egress(const std::string &id, const redu_egress_policy &policy,
                                           const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_egress_changed *o = nullptr;
        check(redu_sandboxes_change_egress(c_.get(), id.c_str(), &policy, opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_egress_log_page> egress_log(const std::string &id, const redu_egress_log_options *opts = nullptr) {
        redu_egress_log_page *o = nullptr;
        check(redu_sandboxes_egress_log(c_.get(), id.c_str(), opts, &o));
        return take(o);
    }
    /* Every connection event from the log's start (or opts->since), page after page: fn(const redu_egress_event &). */
    template <class Fn>
    void egress_events(const std::string &id, Fn fn, const redu_egress_log_options *opts = nullptr) {
        redu_egress_events *ev = nullptr;
        check(redu_sandboxes_egress_events(c_.get(), id.c_str(), opts, &ev));
        std::unique_ptr<redu_egress_events, void (*)(redu_egress_events *)> guard(ev, redu_egress_events_free);
        for (;;) {
            const redu_egress_event *o = nullptr;
            check(redu_egress_events_next(ev, &o));
            if (!o) return;
            fn(*o);
        }
    }
    Ptr<redu_sandbox> resize(const std::string &id, const redu_resize_input &in, const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_sandbox *o = nullptr;
        check(redu_sandboxes_resize(c_.get(), id.c_str(), &in, opts, &o, nullptr));
        return take(o);
    }

    /* ---- a sandbox's life ---- */
    Ptr<redu_state_result> pause(const std::string &id, const redu_wait_options *opts = nullptr) {
        return state(redu_sandboxes_pause, id, opts);
    }
    Ptr<redu_state_result> resume(const std::string &id, const redu_wait_options *opts = nullptr) {
        return state(redu_sandboxes_resume, id, opts);
    }
    Ptr<redu_state_result> suspend(const std::string &id, const redu_wait_options *opts = nullptr) {
        return state(redu_sandboxes_suspend, id, opts);
    }
    /* timeout_s from now (0: no end, where the account may have one). */
    Ptr<redu_sandbox> extend(const std::string &id, int64_t timeout_s, const redu_extend_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_sandbox *o = nullptr;
        check(redu_sandboxes_extend(c_.get(), id.c_str(), timeout_s, opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_lifecycle> get_lifecycle(const std::string &id) {
        redu_lifecycle *o = nullptr;
        check(redu_sandboxes_get_lifecycle(c_.get(), id.c_str(), &o));
        return take(o);
    }
    Ptr<redu_lifecycle> set_lifecycle(const std::string &id, const redu_lifecycle_input &in,
                                      const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_lifecycle *o = nullptr;
        check(redu_sandboxes_set_lifecycle(c_.get(), id.c_str(), &in, opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_sandbox_limits> limits() {
        redu_sandbox_limits *o = nullptr;
        check(redu_sandboxes_limits(c_.get(), &o));
        return take(o);
    }
    Ptr<redu_ended_sandbox_page> list_ended(const redu_ended_list_options *opts = nullptr) {
        redu_ended_sandbox_page *o = nullptr;
        check(redu_sandboxes_list_ended(c_.get(), opts, &o));
        return take(o);
    }
    Ptr<redu_ended_sandbox> get_ended(const std::string &id) {
        redu_ended_sandbox *o = nullptr;
        check(redu_sandboxes_get_ended(c_.get(), id.c_str(), &o));
        return take(o);
    }

    /* ---- the audit log ---- */
    Ptr<redu_audit_log_page> audit_log(const std::string &id, const redu_audit_log_options *opts = nullptr) {
        redu_audit_log_page *o = nullptr;
        check(redu_sandboxes_audit_log(c_.get(), id.c_str(), opts, &o));
        return take(o);
    }
    /* Every record from the log's start (or opts->since), page after page: fn(const redu_audit_entry &). */
    template <class Fn>
    void audit_events(const std::string &id, Fn fn, const redu_audit_log_options *opts = nullptr) {
        redu_audit_events *ev = nullptr;
        check(redu_sandboxes_audit_events(c_.get(), id.c_str(), opts, &ev));
        std::unique_ptr<redu_audit_events, void (*)(redu_audit_events *)> guard(ev, redu_audit_events_free);
        for (;;) {
            redu_audit_entry *o = nullptr;
            check(redu_audit_events_next(ev, &o));
            if (!o) return;
            Ptr<redu_audit_entry> p(o);
            fn(*p);
        }
    }

    /* ---- templates built from container images ---- */
    Ptr<redu_template_build> build_template(const redu_template_build_input &in, const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        redu_template_build *o = nullptr;
        check(redu_sandboxes_build_template(c_.get(), &in, opts, &o, nullptr));
        return take(o);
    }
    Ptr<redu_template_build_list> list_template_builds() {
        redu_template_build_list *o = nullptr;
        check(redu_sandboxes_list_template_builds(c_.get(), &o));
        return take(o);
    }
    Ptr<redu_template_build> get_template_build(const std::string &build_id) {
        redu_template_build *o = nullptr;
        check(redu_sandboxes_get_template_build(c_.get(), build_id.c_str(), &o));
        return take(o);
    }
    Ptr<redu_template_build_cancel> cancel_template_build(const std::string &build_id) {
        redu_template_build_cancel *o = nullptr;
        check(redu_sandboxes_cancel_template_build(c_.get(), build_id.c_str(), &o));
        return take(o);
    }
    void delete_template(const std::string &template_id, const redu_wait_options *opts = nullptr) {
        no_wait_refused(opts);
        check(redu_sandboxes_delete_template(c_.get(), template_id.c_str(), opts, nullptr));
    }


private:
    using state_fn = redu_error *(*)(redu_client *, const char *, const redu_wait_options *, redu_state_result **,
                                     redu_pending **);
    Ptr<redu_state_result> state(state_fn fn, const std::string &id, const redu_wait_options *opts) {
        no_wait_refused(opts);
        redu_state_result *o = nullptr;
        check(fn(c_.get(), id.c_str(), opts, &o, nullptr));
        return take(o);
    }

    /* The C++ methods wait on a 202; no_wait goes through the C function (get() gives the C client). */
    template <class O>
    static void no_wait_refused(const O *opts) {
        if (opts && opts->no_wait) throw std::invalid_argument("no_wait: call the C function with get() to receive the 202.");
    }

    struct ClientFree {
        void operator()(redu_client *c) const noexcept { redu_client_free(c); }
    };
    std::unique_ptr<redu_client, ClientFree> c_;
};

/* The audit chain checked from the records' own texts (redu_verify_audit_chain). */
inline Ptr<redu_audit_chain_result> verify_audit_chain(const std::vector<std::string> &records,
                                                       const redu_audit_chain_options *opts = nullptr) {
    std::vector<const char *> raw;
    raw.reserve(records.size());
    for (const auto &r : records) raw.push_back(r.c_str());
    redu_audit_chain_result *o = nullptr;
    check(redu_verify_audit_chain(raw.data(), raw.size(), opts, &o));
    return take(o);
}
inline std::string audit_record_hash(const std::string &raw) {
    char *o = nullptr;
    check(redu_audit_record_hash(raw.c_str(), &o));
    std::string h = o ? o : "";
    redu_free(o);
    return h;
}

/* A string of a result (NULL reads as ""). */
inline std::string str(const char *s) { return s ? std::string(s) : std::string(); }

} // namespace redu

#endif
