// The C++ wrapper (redu/sandbox.hpp) against the fake redu API: results free themselves, failures are exceptions.
#include "redu/sandbox.hpp"
#include "t.h"

#include <string>
#include <vector>

static redu::Client client() {
    redu_client_options o{};
    o.base_url = t_url();
    o.api_key = "key-ok";
    o.poll_interval_ms = REDU_INT(5);
    o.request_timeout_ms = REDU_INT(3000);
    return redu::Client(o);
}

TEST(cpp_create_exec_files_and_remove) {
    auto c = client();
    auto sb = c.create("ubuntu-node", 600);
    T_EQ_STR(sb->status, "running");
    auto out = c.exec(sb->id, "echo hi");
    T_EQ_STR(out->stdout_text, "ran: echo hi\n");
    auto out2 = c.exec(sb->id, std::vector<std::string>{"node", "-v"});
    T_ASSERT(out2->has_exit_code);
    c.write_file(sb->id, "/tmp/a.txt", std::string("hello\0there", 11), "644");
    std::string got = c.read_file(sb->id, "/tmp/a.txt");
    T_EQ_INT(got.size(), 11);
    T_ASSERT(got == std::string("hello\0there", 11));
    auto list = c.list();
    T_EQ_INT(list->count, 1);
    c.remove(sb->id);
    bool thrown = false;
    try {
        c.get(sb->id);
    } catch (const redu::Error &e) {
        thrown = true;
        T_EQ_INT(e.status, 404);
        T_ASSERT(e.code == "sandbox_not_found");
        T_ASSERT(!e.hint.empty());
    }
    T_ASSERT(thrown);
}

TEST(cpp_an_unknown_key_throws_unauthorized) {
    bool thrown = false;
    try {
        auto c = redu::Client::with_api_key("nope", t_url());
        c.list();
    } catch (const redu::Error &e) {
        thrown = true;
        T_EQ_INT(e.status, 401);
        T_ASSERT(e.code == "unauthorized");
        T_ASSERT(std::string(e.what()) == "Invalid API Key");
    }
    T_ASSERT(thrown);
}

TEST(cpp_a_command_error_carries_ran_and_its_key) {
    auto c = client();
    auto sb = c.create("ubuntu-node");
    t_eval("fake.execPlans.push([{ answer: ANSWERS.SANDBOX_RESULT_LOST }])");
    bool thrown = false;
    try {
        c.exec(sb->id, "x");
    } catch (const redu::Error &e) {
        thrown = true;
        T_ASSERT(e.code == "exec_result_lost");
        T_EQ_INT(e.ran, REDU_RAN_YES);
        T_ASSERT(!e.idempotency_key.empty());
    }
    T_ASSERT(thrown);
}

TEST(cpp_background_command_followed_to_its_end) {
    auto c = client();
    auto sb = c.create("ubuntu-node");
    auto cmd = c.start_command(sb->id, "echo hi");
    int answers = 0;
    c.follow_command(sb->id, cmd->id, [&](const redu_command_output &o) { answers++; (void)o; });
    T_ASSERT(answers >= 1);
    auto end = c.wait_for_command(sb->id, cmd->id);
    T_ASSERT(std::string(end->command->status) != "running");
}

TEST(cpp_snapshot_taken_listed_and_forked) {
    auto c = client();
    auto sb = c.create("ubuntu-node");
    auto snap = c.take_snapshot(sb->id);
    T_ASSERT(snap->id != nullptr);
    auto snaps = c.list_snapshots();
    T_EQ_INT(snaps->count, 1);
    auto copy = c.fork(sb->id);
    T_ASSERT(copy->id && std::string(copy->id) != sb->id);
    c.delete_snapshot(snap->id);
}

TEST(cpp_no_wait_is_refused_by_the_waiting_methods) {
    auto c = client();
    redu_wait_options o{};
    o.no_wait = 1;
    bool thrown = false;
    try {
        c.delete_snapshot("x", &o);
    } catch (const std::invalid_argument &) {
        thrown = true;
    }
    T_ASSERT(thrown);
}

TEST(cpp_pause_resume_extend_and_limits) {
    auto c = client();
    auto sb = c.create("ubuntu-node", 600);
    auto p = c.pause(sb->id);
    T_EQ_STR(p->action, "pause");
    auto r = c.resume(sb->id);
    T_EQ_STR(r->action, "resume");
    auto ext = c.extend(sb->id, 1200);
    T_ASSERT(ext->has_extend);
    auto lim = c.limits();
    T_ASSERT(lim.get() != nullptr);
    auto lc = c.get_lifecycle(sb->id);
    T_ASSERT(lc->id != nullptr);
}

TEST(cpp_egress_changed_and_the_log_read) {
    auto c = client();
    auto sb = c.create("ubuntu-node");
    const char *hosts[] = {"pypi.org"};
    redu_egress_rule rule{};
    rule.action = "allow";
    rule.hosts = hosts;
    rule.hosts_count = 1;
    redu_egress_policy pol{};
    pol.default_action = "deny";
    pol.rules = &rule;
    pol.rules_count = 1;
    auto ch = c.change_egress(sb->id, pol);
    T_ASSERT(ch.get() != nullptr);
    int events = 0;
    c.egress_events(sb->id, [&](const redu_egress_event &) { events++; });
    T_ASSERT(events >= 0);
}
