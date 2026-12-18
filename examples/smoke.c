/*
 * A live check against the redu API: one sandbox made, used and deleted. Needs REDU_API_KEY (scope sandbox:*).
 *   cc -std=c11 -Iinclude examples/smoke.c build/libredu-sandbox.a -lcurl -lpthread -lm -o smoke && ./smoke
 * Prints one line per step with its time; exits 0 when every step passed. The sandbox is always deleted.
 */
#define _POSIX_C_SOURCE 200809L
#include <redu/sandbox.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

static int failed;
static double t0;

static int step(const char *what, redu_error *e) {
    double t = now_s();
    if (e) {
        printf("FAIL %-34s %6.2f s  %d %s: %s\n", what, t - t0, e->status, e->code, e->message);
        redu_free(e);
        failed = 1;
        t0 = now_s();
        return 0;
    }
    printf("ok   %-34s %6.2f s\n", what, t - t0);
    t0 = now_s();
    return 1;
}

static int check(const char *what, int ok) {
    printf("%s %-34s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failed = 1;
    return ok;
}

int main(void) {
    redu_client *c;
    t0 = now_s();
    if (!step("client", redu_client_new(NULL, &c))) return 1;
    int on = 0;
    step("sandboxes_enabled", redu_sandboxes_enabled(c, &on));
    check("sandboxes are on", on);

    redu_template_list *tl;
    if (step("templates", redu_sandboxes_templates(c, &tl))) {
        int found = 0;
        for (size_t i = 0; i < tl->count; i++) found |= tl->items[i].name && !strcmp(tl->items[i].name, "ubuntu-node");
        check("ubuntu-node is a template", found);
        redu_free(tl);
    }

    redu_create_sandbox_input in = {.template_name = "ubuntu-node", .name = "c-sdk-smoke", .timeout_s = REDU_INT(600)};
    redu_sandbox *sb = NULL;
    if (!step("create", redu_sandboxes_create(c, &in, NULL, &sb, NULL))) {
        redu_client_free(c);
        return 1;
    }
    char id[128];
    snprintf(id, sizeof id, "%s", sb->id);
    check("created running", sb->status && !strcmp(sb->status, "running"));
    redu_free(sb);

    redu_exec_input e1 = {.command = "echo ok"};
    redu_exec_result *r;
    if (step("exec command", redu_sandboxes_exec(c, id, &e1, NULL, &r))) {
        check("exit 0 and stdout ok", r->has_exit_code && r->exit_code == 0 && !strcmp(r->stdout_text, "ok\n"));
        redu_free(r);
    }
    const char *argv[] = {"sh", "-c", "printf %s \"$X\"; exit 3"};
    redu_kv env[] = {{"X", "from env"}};
    redu_exec_input e2 = {.argv = argv, .argc = 3, .env = env, .env_count = 1};
    if (step("exec argv with env", redu_sandboxes_exec(c, id, &e2, NULL, &r))) {
        check("exit 3 is a result", r->has_exit_code && r->exit_code == 3 && !strcmp(r->stdout_text, "from env"));
        redu_free(r);
    }

    static char big[3 * 1024 * 1024];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (char)(i * 7 + 3);
    redu_written_file *w;
    if (step("write_file 3 MiB", redu_sandboxes_write_file(c, id, "/tmp/smoke/big.bin", big, sizeof big, NULL, &w))) {
        check("bytes written", w->bytes == (int64_t)sizeof big);
        redu_free(w);
    }
    redu_bytes *b;
    if (step("read_file", redu_sandboxes_read_file(c, id, "/tmp/smoke/big.bin", &b))) {
        check("same bytes back", b->len == sizeof big && !memcmp(b->data, big, sizeof big));
        redu_free(b);
    }
    redu_file_read_options ro = {.chunk_bytes = REDU_INT(1024 * 1024)};
    if (step("read_large_file in 1 MiB parts", redu_sandboxes_read_large_file(c, id, "/tmp/smoke/big.bin", &ro, &b))) {
        check("same bytes in parts", b->len == sizeof big && !memcmp(b->data, big, sizeof big));
        redu_free(b);
    }
    redu_exec_input e3 = {.command = "sha256sum /tmp/smoke/big.bin | cut -c1-16"};
    if (step("exec checks the file", redu_sandboxes_exec(c, id, &e3, NULL, &r))) {
        check("file has its 16 hex", r->stdout_len == 17);
        redu_free(r);
    }

    redu_command_input bg = {.command = "for i in 1 2 3; do echo line $i; sleep 1; done"};
    redu_command *cmd;
    if (step("start_command", redu_sandboxes_start_command(c, id, &bg, NULL, &cmd))) {
        redu_command_end *end;
        if (step("wait_for_command", redu_sandboxes_wait_for_command(c, id, cmd->id, NULL, &end))) {
            check("3 lines, exited 0", !strcmp(end->stdout_text, "line 1\nline 2\nline 3\n") &&
                  end->command->has_exit_code && end->command->exit_code == 0);
            redu_free(end);
        }
        redu_free(cmd);
    }

    redu_sandbox_list *l;
    if (step("list", redu_sandboxes_list(c, &l))) {
        int found = 0;
        for (size_t i = 0; i < l->count; i++) found |= !strcmp(l->items[i].id, id);
        check("listed", found);
        redu_free(l);
    }
    redu_sandbox *g;
    if (step("get", redu_sandboxes_get(c, id, &g))) redu_free(g);

    /* pause and resume, then a command runs again */
    redu_state_result *st;
    if (step("pause", redu_sandboxes_pause(c, id, NULL, &st, NULL))) {
        check("paused", st->status && !strcmp(st->status, "paused"));
        redu_free(st);
    }
    if (step("resume", redu_sandboxes_resume(c, id, NULL, &st, NULL))) {
        check("running again", st->status && !strcmp(st->status, "running"));
        redu_free(st);
    }
    redu_exec_input e4 = {.command = "test -f /tmp/smoke/big.bin && echo kept"};
    if (step("exec after resume", redu_sandboxes_exec(c, id, &e4, NULL, &r))) {
        check("its files kept", !strcmp(r->stdout_text, "kept\n"));
        redu_free(r);
    }
    redu_sandbox *ex;
    if (step("extend 900 s", redu_sandboxes_extend(c, id, 900, NULL, &ex, NULL))) {
        check("extend answered", ex->has_extend);
        redu_free(ex);
    }
    redu_lifecycle *lc;
    if (step("get_lifecycle", redu_sandboxes_get_lifecycle(c, id, &lc))) redu_free(lc);
    redu_sandbox_limits *lim;
    if (step("limits", redu_sandboxes_limits(c, &lim))) {
        check("one or more sandboxes used", lim->used.sandboxes >= 1);
        redu_free(lim);
    }

    /* egress rules changed while it runs, then read back; the connection log read */
    const char *hosts[] = {"pypi.org"};
    redu_egress_rule rule = {.action = "allow", .hosts = hosts, .hosts_count = 1};
    redu_egress_policy pol = {.default_action = "deny", .rules = &rule, .rules_count = 1};
    redu_egress_changed *ch;
    if (step("change_egress", redu_sandboxes_change_egress(c, id, &pol, NULL, &ch, NULL))) {
        check("deny by default now", ch->egress.default_action && !strcmp(ch->egress.default_action, "deny"));
        redu_free(ch);
    }
    redu_egress_log_page *lp;
    if (step("egress_log", redu_sandboxes_egress_log(c, id, NULL, &lp))) redu_free(lp);

    /* a snapshot taken and read, a fork made from the running sandbox and deleted, the snapshot deleted */
    redu_take_snapshot_input ti = {.name = "c-sdk-smoke"};
    redu_snapshot *snap;
    if (step("take_snapshot", redu_sandboxes_take_snapshot(c, id, &ti, NULL, &snap, NULL))) {
        char sid[128];
        snprintf(sid, sizeof sid, "%s", snap->id);
        redu_free(snap);
        if (step("get_snapshot", redu_sandboxes_get_snapshot(c, sid, &snap))) redu_free(snap);
        step("delete_snapshot", redu_sandboxes_delete_snapshot(c, sid, NULL, NULL));
    }
    redu_sandbox *copy;
    if (step("fork", redu_sandboxes_fork(c, id, NULL, NULL, &copy, NULL))) {
        char cid[128];
        snprintf(cid, sizeof cid, "%s", copy->id);
        redu_free(copy);
        if (step("exec in the fork", redu_sandboxes_exec(c, cid, &e4, NULL, &r))) {
            check("the fork has the files", !strcmp(r->stdout_text, "kept\n"));
            redu_free(r);
        }
        step("delete the fork", redu_sandboxes_delete(c, cid, NULL, NULL));
    }

    step("delete", redu_sandboxes_delete(c, id, NULL, NULL));
    redu_error *gone = redu_sandboxes_get(c, id, &g);
    check("404 after delete", gone && gone->status == 404 && !strcmp(gone->code, "sandbox_not_found"));
    redu_free(gone);
    redu_client_free(c);
    printf(failed ? "SMOKE FAILED\n" : "SMOKE PASSED\n");
    return failed;
}
