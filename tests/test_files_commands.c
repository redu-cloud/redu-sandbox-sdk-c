/* The TypeScript client's test/features.test.ts, its files and background commands tests, ported against the same fake
 * redu API. Each TEST is named after the test it ports. */
#include "t.h"

static char *new_sandbox(void) { return t_eval_str("return fake.addSandbox('proj-a').id"); }

static redu_error *refused(redu_error *e, const char *what) {
    if (!e) T_FAIL("%s succeeded, expected an error", what);
    return e;
}
#define REFUSAL(expr) refused((expr), #expr)

/* POST /v1/sandboxes/{id}/pause through the client's own route call (pause is its own module's). */
static void pause_sandbox(redu_client *c, const char *id) {
    char path[160];
    snprintf(path, sizeof path, "/v1/sandboxes/%s/pause", id);
    redu_response *r;
    T_OK(redu_request(c, "POST", path, NULL, &r));
    T_EQ_INT(r->status, 200);
    redu_free(r);
}

/* ---- files ------------------------------------------------------------------------------------------------------- */

TEST(read_file_the_whole_files_bytes_binary_kept_path_sent_url_encoded) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.putFileOf('%s', '/root/a b?.bin', Buffer.from([0, 1, 2, 255, 254, 10, 13]))", id);
    redu_bytes *b;
    T_OK(redu_sandboxes_read_file(c, id, "/root/a b?.bin", &b));
    const uint8_t want[] = {0, 1, 2, 255, 254, 10, 13};
    T_EQ_INT(b->len, sizeof want);
    T_ASSERT(memcmp(b->data, want, sizeof want) == 0);
    redu_free(b);
    char *p = t_eval_str("return fake.seen.at(-1).query.get('path')");
    T_EQ_STR(p, "/root/a b?.bin");
    free(p);
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).headers.range === undefined"));
    free(id);
}

TEST(an_empty_file_is_empty) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.putFileOf('%s', '/e', '')", id);
    redu_bytes *b;
    T_OK(redu_sandboxes_read_file(c, id, "/e", &b));
    T_EQ_INT(b->len, 0);
    T_ASSERT(b->data != NULL);
    redu_free(b);
    free(id);
}

TEST(file_not_found_404_file_too_large_413_past_one_answer_sandbox_not_found_404) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_bytes *b;
    T_ERR(redu_sandboxes_read_file(c, id, "/nope", &b), 404, "file_not_found");
    t_eval("fake.fileReadMax = 4; fake.putFileOf('%s', '/big', '0123456789')", id);
    redu_error *e = REFUSAL(redu_sandboxes_read_file(c, id, "/big", &b));
    T_EQ_INT(e->status, 413);
    T_EQ_STR(e->code, "file_too_large");
    T_CONTAINS(e->message, "10 bytes");
    redu_free(e);
    char *theirs = t_eval_str("return fake.addSandbox('proj-b').id");
    T_ERR(redu_sandboxes_read_file(c, theirs, "/big", &b), 404, "sandbox_not_found");
    free(theirs);
    free(id);
}

/* A NUL cannot be part of a C string, so that case of the TypeScript test has no C form. */
TEST(a_relative_path_or_a_path_over_4096_characters_is_refused_before_any_request) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_bytes *b;
    T_ERR(redu_sandboxes_read_file(c, id, "root/a", &b), 0, "invalid_argument");
    char long_path[4098];
    long_path[0] = '/';
    memset(long_path + 1, 'a', 4096);
    long_path[4097] = 0;
    redu_written_file *w;
    T_ERR(redu_sandboxes_write_file(c, id, long_path, "x", 1, NULL, &w), 0, "invalid_argument");
    T_ERR(redu_sandboxes_read_file(c, id, NULL, &b), 0, "invalid_argument");
    T_EQ_INT(t_eval_int("return fake.seen.length"), 0);
    free(id);
}

TEST(read_file_range_sends_range_offset_to_offset_plus_length_less_1_and_reads_206_from_content_range) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.putFileOf('%s', '/f', '0123456789')", id);
    redu_file_range *r;
    T_OK(redu_sandboxes_read_file_range(c, id, "/f", 2, 3, &r));
    char *h = t_eval_str("return fake.seen.at(-1).headers.range");
    T_EQ_STR(h, "bytes=2-4");
    free(h);
    T_EQ_INT(r->len, 3);
    T_ASSERT(memcmp(r->data, "234", 3) == 0);
    T_EQ_INT(r->offset, 2);
    T_EQ_INT(r->next, 5);
    T_ASSERT(r->has_size);
    T_EQ_INT(r->size, 10);
    redu_free(r);
    T_OK(redu_sandboxes_read_file_range(c, id, "/f", 7, 0, &r));
    h = t_eval_str("return fake.seen.at(-1).headers.range");
    T_EQ_STR(h, "bytes=7-");
    free(h);
    T_EQ_INT(r->len, 3);
    T_ASSERT(memcmp(r->data, "789", 3) == 0);
    redu_free(r);
    free(id);
}

TEST(a_range_answered_shorter_than_asked_ends_where_content_range_says) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.fileReadMax = 4; fake.putFileOf('%s', '/f', '0123456789')", id);
    redu_file_range *r;
    T_OK(redu_sandboxes_read_file_range(c, id, "/f", 0, 8, &r));
    T_EQ_INT(r->len, 4);
    T_ASSERT(memcmp(r->data, "0123", 4) == 0);
    T_EQ_INT(r->next, 4);
    redu_free(r);
    free(id);
}

TEST(range_not_satisfiable_416_at_or_past_the_end) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.putFileOf('%s', '/f', '0123')", id);
    redu_file_range *r;
    T_ERR(redu_sandboxes_read_file_range(c, id, "/f", 4, 0, &r), 416, "range_not_satisfiable");
    free(id);
}

TEST(read_large_file_reads_a_file_past_one_answer_in_ranges_following_each_content_range) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.fileReadMax = 4; fake.putFileOf('%s', '/big.bin', Buffer.from(Array.from({ length: 23 }, (_, i) => "
           "i * 7 %% 256)))", id);
    redu_bytes *b;
    T_OK(redu_sandboxes_read_large_file(c, id, "/big.bin", NULL, &b));
    T_EQ_INT(b->len, 23);
    for (size_t i = 0; i < 23; i++) T_EQ_INT(b->data[i], i * 7 % 256);
    redu_free(b);
    /* 0-3, 4-7, ..., 20-22: six parts, and no read past the end (the size is known) */
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.requestsTo('GET', /\\/files$/).map((r) => r.headers.range)) === "
                         "JSON.stringify(['bytes=0-8388607', 'bytes=4-8388611', 'bytes=8-8388615', 'bytes=12-8388619', "
                         "'bytes=16-8388623', 'bytes=20-8388627'])"));
    free(id);
}

TEST(read_file_ranges_with_chunk_bytes_and_an_offset_a_size_of_star_reads_on_until_the_416) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.unknownSize = true; fake.putFileOf('%s', '/f', 'abcdefghij')", id);
    redu_file_read_options o = {0};
    o.offset = REDU_INT(1);
    o.chunk_bytes = REDU_INT(4);
    redu_file_ranges *it;
    T_OK(redu_sandboxes_read_file_ranges(c, id, "/f", &o, &it));
    const char *want[] = {"bcde", "fghi", "j"};
    size_t n = 0;
    for (;;) {
        redu_file_range *p;
        T_OK(redu_file_ranges_next(it, &p));
        if (!p) break;
        T_ASSERT(n < 3);
        T_EQ_INT(p->len, strlen(want[n]));
        T_ASSERT(memcmp(p->data, want[n], p->len) == 0);
        T_EQ_INT(p->has_size, 0);
        redu_free(p);
        n++;
    }
    redu_file_ranges_free(it);
    T_EQ_INT(n, 3);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', /\\/files$/).length"), 4);
    free(id);
}

TEST(read_large_file_of_an_empty_file_is_empty_its_first_range_is_a_416) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.putFileOf('%s', '/e', '')", id);
    redu_bytes *b;
    T_OK(redu_sandboxes_read_large_file(c, id, "/e", NULL, &b));
    T_EQ_INT(b->len, 0);
    redu_free(b);
    free(id);
}

/* TypeScript takes the mode as a number too (0o755); here it is its octal digits. */
TEST(write_file_the_raw_bytes_as_application_octet_stream_mode_in_octal_200_path_bytes) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    const uint8_t bin[] = {0, 200, 13, 10, 0};
    redu_write_file_options o = {"755"};
    redu_written_file *w;
    T_OK(redu_sandboxes_write_file(c, id, "/root/x/y.bin", bin, sizeof bin, &o, &w));
    T_EQ_STR(w->path, "/root/x/y.bin");
    T_EQ_INT(w->bytes, 5);
    char *j = redu_json_text(w->json);
    T_EQ_STR(j, "{\"path\":\"/root/x/y.bin\",\"bytes\":5}");
    redu_free(j);
    redu_free(w);
    T_ASSERT(t_eval_bool("const r = fake.seen.at(-1); return r.method === 'PUT' && r.headers['content-type'] === "
                         "'application/octet-stream' && r.query.get('mode') === '755'"));
    T_ASSERT(t_eval_bool("const f = fake.fileOf('%s', '/root/x/y.bin'); return f.data.equals(Buffer.from([0, 200, 13, "
                         "10, 0])) && f.mode === '755'", id));
    free(id);
}

TEST(write_file_of_a_string_is_utf8_a_mode_string_is_sent_as_it_is_a_wrong_mode_is_refused_before_sending) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    const char *text = "h\xc3\xa9llo";
    redu_write_file_options o = {"0644"};
    redu_written_file *w;
    T_OK(redu_sandboxes_write_file(c, id, "/t.txt", text, strlen(text), &o, &w));
    redu_free(w);
    T_ASSERT(t_eval_bool("return fake.fileOf('%s', '/t.txt').data.toString('utf8') === 'h\\u00e9llo'", id));
    char *m = t_eval_str("return fake.seen.at(-1).query.get('mode')");
    T_EQ_STR(m, "0644");
    free(m);
    long long n = t_eval_int("return fake.seen.length");
    redu_write_file_options bad = {"rwx"};
    T_ERR(redu_sandboxes_write_file(c, id, "/t.txt", "x", 1, &bad, &w), 0, "invalid_argument");
    bad.mode = "99";
    T_ERR(redu_sandboxes_write_file(c, id, "/t.txt", "x", 1, &bad, &w), 0, "invalid_argument");
    T_EQ_INT(t_eval_int("return fake.seen.length"), n);
    free(id);
}

TEST(a_file_over_12517376_bytes_is_refused_before_anything_is_sent_that_size_itself_is_sent) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    T_EQ_INT(REDU_FILE_WRITE_MAX_BYTES, 12517376);
    uint8_t *big = calloc(1, REDU_FILE_WRITE_MAX_BYTES + 1);
    redu_written_file *w;
    redu_error *e = redu_sandboxes_write_file(c, id, "/big", big, REDU_FILE_WRITE_MAX_BYTES + 1, NULL, &w);
    if (!e) free(big);
    T_ASSERT(e != NULL);
    T_EQ_INT(e->status, 0);
    T_EQ_STR(e->code, "invalid_argument");
    redu_free(e);
    T_EQ_INT(t_eval_int("return fake.seen.length"), 0);
    e = redu_sandboxes_write_file(c, id, "/big", big, REDU_FILE_WRITE_MAX_BYTES, NULL, &w);
    free(big);
    T_OK(e);
    T_EQ_INT(w->bytes, REDU_FILE_WRITE_MAX_BYTES);
    redu_free(w);
    free(id);
}

TEST(a_file_call_on_a_paused_sandbox_is_409_sandbox_not_running) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    pause_sandbox(c, id);
    redu_written_file *w;
    T_ERR(redu_sandboxes_write_file(c, id, "/a", "x", 1, NULL, &w), 409, "sandbox_not_running");
    free(id);
}

/* ---- background commands ----------------------------------------------------------------------------------------- */

static redu_command *start(redu_client *c, const char *id, const char *command) {
    redu_command_input in = {0};
    in.command = command;
    redu_command *cmd = NULL;
    T_OK(redu_sandboxes_start_command(c, id, &in, NULL, &cmd));
    return cmd;
}

#define COMMAND_READS "fake.requestsTo('GET', /\\/commands\\/[^/]+$/)"

TEST(start_command_202_command_with_an_idempotency_key_the_body_as_given) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    const char *argv[] = {"npm", "run", "build"};
    redu_command_input in = {0};
    in.argv = argv;
    in.argc = 3;
    in.cwd = "/app";
    in.timeout_ms = REDU_INT(600000);
    redu_command *cmd;
    T_OK(redu_sandboxes_start_command(c, id, &in, NULL, &cmd));
    T_EQ_STR(cmd->status, "running");
    T_EQ_STR(cmd->cmdline, "npm run build");
    T_EQ_INT(cmd->attempts, 1);
    T_ASSERT(cmd->idempotency_key && strncmp(cmd->idempotency_key, "sdk-", 4) == 0);
    T_ASSERT(t_eval_bool("const r = fake.requestsTo('POST', /\\/commands$/)[0]; return JSON.stringify(r.body) === "
                         "JSON.stringify({ argv: ['npm', 'run', 'build'], cwd: '/app', timeout_ms: 600000 })"));
    char *k = t_eval_str("return fake.requestsTo('POST', /\\/commands$/)[0].headers['idempotency-key']");
    T_EQ_STR(k, cmd->idempotency_key);
    free(k);
    redu_free(cmd);
    free(id);
}

TEST(start_command_argv_and_command_together_or_neither_are_refused_before_any_request) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_command *cmd;
    redu_command_input none = {0};
    T_ERR(redu_sandboxes_start_command(c, id, &none, NULL, &cmd), 0, "invalid_argument");
    const char *argv[] = {"a"};
    redu_command_input both = {0};
    both.argv = argv;
    both.argc = 1;
    both.command = "a";
    T_ERR(redu_sandboxes_start_command(c, id, &both, NULL, &cmd), 0, "invalid_argument");
    T_EQ_INT(t_eval_int("return fake.seen.length"), 0);
    free(id);
}

TEST(start_command_a_lost_answer_is_sent_again_with_the_same_key_the_command_starts_once) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.inject({ method: 'POST', path: /\\/commands$/, dropAfter: true })");
    redu_command *cmd = start(c, id, "sleep 100");
    T_EQ_INT(cmd->attempts, 2);
    T_EQ_INT(t_eval_int("return fake.commandsStarted"), 1);
    T_EQ_INT(t_eval_int("return new Set(fake.requestsTo('POST', /\\/commands$/).map((r) => "
                        "r.headers['idempotency-key'])).size"), 1);
    redu_free(cmd);
    free(id);
}

TEST(start_command_a_202_pending_is_sent_again_with_the_same_key) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.startPlans.push(['pending', 'start'])");
    redu_command *cmd = start(c, id, "true");
    T_EQ_INT(cmd->attempts, 2);
    T_EQ_INT(t_eval_int("return fake.commandsStarted"), 1);
    redu_free(cmd);
    free(id);
}

TEST(start_command_429_sandbox_busy_16_running_a_new_key_once_then_thrown_with_ran_no) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    for (int i = 0; i < 16; i++) {
        char command[32];
        snprintf(command, sizeof command, "sleep %d", i);
        redu_free(start(c, id, command));
    }
    /* each command's script ends it only when it is read, so all 16 still run */
    redu_command_input in = {0};
    in.command = "one more";
    redu_command *cmd;
    redu_error *e = REFUSAL(redu_sandboxes_start_command(c, id, &in, NULL, &cmd));
    T_EQ_INT(e->status, 429);
    T_EQ_STR(e->code, "sandbox_busy");
    T_EQ_INT(e->ran, REDU_RAN_NO);
    redu_free(e);
    T_ASSERT(t_eval_bool("const k = fake.requestsTo('POST', /\\/commands$/).slice(16).map((r) => "
                         "r.headers['idempotency-key']); return k.length === 2 && k[0] !== k[1]"));
    free(id);
}

TEST(start_command_503_exec_not_started_under_the_callers_key_ran_no_and_409_sandbox_not_running_when_paused) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.startPlans.push([{ answer: ANSWERS.SANDBOX_EXEC_NOT_STARTED }])");
    redu_command_input in = {0};
    in.command = "true";
    redu_exec_options o = {0};
    o.idempotency_key = "mine-1";
    redu_command *cmd;
    redu_error *e = REFUSAL(redu_sandboxes_start_command(c, id, &in, &o, &cmd));
    T_EQ_STR(e->code, "exec_not_started");
    T_EQ_INT(e->ran, REDU_RAN_NO);
    T_EQ_STR(e->idempotency_key, "mine-1");
    redu_free(e);
    pause_sandbox(c, id);
    T_ERR(redu_sandboxes_start_command(c, id, &in, NULL, &cmd), 409, "sandbox_not_running");
    free(id);
}

TEST(get_command_offsets_and_wait_ms_in_the_query_the_answers_fields_duration_ms_with_a_fraction) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.commandScripts.push([{ stdout: 'hello\\n', stderr: 'warn\\n' }, { stdout: 'bye\\n', exit: 3 }])");
    redu_command *cmd = start(c, id, "x");
    redu_get_command_options o = {0};
    o.wait_ms = REDU_INT(1000);
    redu_command_output *o1;
    T_OK(redu_sandboxes_get_command(c, id, cmd->id, &o, &o1));
    char *q = t_eval_str("return fake.seen.at(-1).query.get('wait_ms')");
    T_EQ_STR(q, "1000");
    free(q);
    T_EQ_STR(o1->stdout_text, "hello\n");
    T_EQ_STR(o1->stderr_text, "warn\n");
    T_EQ_INT(o1->stdout_next, 6);
    T_EQ_STR(o1->command->status, "running");
    T_ASSERT(o1->command->has_pid);
    T_EQ_INT(o1->command->pid, 4242);
    redu_get_command_options o2opts = {0};
    o2opts.stdout_offset = REDU_INT(o1->stdout_next);
    o2opts.stderr_offset = REDU_INT(o1->stderr_next);
    redu_command_output *o2;
    T_OK(redu_sandboxes_get_command(c, id, cmd->id, &o2opts, &o2));
    q = t_eval_str("return fake.seen.at(-1).query.get('stdout_offset')");
    T_EQ_STR(q, "6");
    free(q);
    T_EQ_STR(o2->stdout_text, "bye\n");
    T_EQ_STR(o2->stderr_text, "");
    T_EQ_STR(o2->command->status, "exited");
    T_ASSERT(o2->command->has_exit_code);
    T_EQ_INT(o2->command->exit_code, 3);
    T_ASSERT(o2->command->has_duration_ms && o2->command->duration_ms == 1234.5);
    T_EQ_INT(o2->command->stdout_bytes, 10);
    redu_free(o1);
    redu_free(o2);
    redu_free(cmd);
    free(id);
}

TEST(list_commands_the_sandboxs_commands_404_command_not_found_for_an_unknown_id) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_command *a = start(c, id, "a");
    redu_command *b = start(c, id, "b");
    redu_command_list *l;
    T_OK(redu_sandboxes_list_commands(c, id, &l));
    T_EQ_INT(l->count, 2);
    T_EQ_STR(l->items[0].id, a->id);
    T_EQ_STR(l->items[1].id, b->id);
    redu_free(l);
    redu_command_output *o;
    T_ERR(redu_sandboxes_get_command(c, id, "6d0f2c1e-0000-4000-8000-000000000000", NULL, &o), 404, "command_not_found");
    redu_free(a);
    redu_free(b);
    free(id);
}

TEST(stop_command_delete_with_signal_term_by_default_kill_when_asked_the_command_ends_with_that_signal) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_command *cmd = start(c, id, "sleep 1000");
    redu_command *stopped;
    T_OK(redu_sandboxes_stop_command(c, id, cmd->id, NULL, &stopped));
    char *q = t_eval_str("return fake.seen.at(-1).query.get('signal')");
    T_EQ_STR(q, "TERM");
    free(q);
    T_EQ_STR(stopped->status, "exited");
    T_ASSERT(stopped->has_signal);
    T_EQ_INT(stopped->signal, 15);
    redu_free(stopped);
    redu_command *d = start(c, id, "sleep 1000");
    T_OK(redu_sandboxes_stop_command(c, id, d->id, "KILL", &stopped));
    T_EQ_INT(stopped->signal, 9);
    redu_free(stopped);
    T_ERR(redu_sandboxes_stop_command(c, id, d->id, "STOP", &stopped), 0, "invalid_argument");
    redu_free(d);
    redu_free(cmd);
    free(id);
}

TEST(follow_command_yields_the_output_as_it_comes_and_ends_once_the_command_has_ended_and_all_is_read) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.commandScripts.push([{ stdout: 'a' }, {}, { stdout: 'b', stderr: 'e' }, { stdout: 'c', exit: 0 }])");
    redu_command *cmd = start(c, id, "x");
    redu_command_follow *f;
    T_OK(redu_sandboxes_follow_command(c, id, cmd->id, NULL, &f));
    char seen[16] = {0};
    size_t n = 0;
    int ended = 0;
    for (;;) {
        redu_command_output *o;
        redu_error *e = redu_command_follow_next(f, &o);
        if (e) redu_command_follow_free(f);
        T_OK(e);
        if (!o) break;
        T_EQ_INT(o->stdout_len, 1);
        if (n < sizeof seen - 1) seen[n++] = o->stdout_text[0];
        ended = o->command->status && !strcmp(o->command->status, "exited");
        redu_free(o);
    }
    redu_command_follow_free(f);
    T_EQ_STR(seen, "abc");
    T_ASSERT(ended);
    /* four reads: the empty one is not handed back */
    T_EQ_INT(t_eval_int("return " COMMAND_READS ".length"), 4);
    char *q = t_eval_str("return " COMMAND_READS "[0].query.get('wait_ms')");
    T_EQ_STR(q, "20000");
    free(q);
    q = t_eval_str("return " COMMAND_READS "[3].query.get('stdout_offset')");
    T_EQ_STR(q, "2");
    free(q);
    redu_free(cmd);
    free(id);
}

TEST(follow_command_reads_on_at_once_while_more_says_more_is_ready_even_after_the_end) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.maxOutputBytes = 3; fake.commandScripts.push([{ stdout: '0123456789', exit: 0 }])");
    redu_command *cmd = start(c, id, "x");
    redu_command_end *end;
    T_OK(redu_sandboxes_wait_for_command(c, id, cmd->id, NULL, &end));
    T_EQ_STR(end->stdout_text, "0123456789");
    T_EQ_INT(end->stdout_len, 10);
    T_ASSERT(end->command->has_exit_code && end->command->exit_code == 0);
    T_EQ_INT(t_eval_int("return " COMMAND_READS ".length"), 4);
    redu_free(end);
    redu_free(cmd);
    free(id);
}

TEST(wait_for_command_counts_output_lost_past_the_1_mib_the_sandbox_keeps) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.keepBytes = 4; fake.commandScripts.push([{ stdout: 'abcdefgh', stderr: 'xy', exit: 1 }])");
    redu_command *cmd = start(c, id, "x");
    redu_command_end *end;
    T_OK(redu_sandboxes_wait_for_command(c, id, cmd->id, NULL, &end));
    T_EQ_STR(end->stdout_text, "efgh");
    T_EQ_INT(end->stdout_lost, 4);
    T_EQ_STR(end->stderr_text, "xy");
    T_EQ_INT(end->stderr_lost, 0);
    T_EQ_INT(end->command->exit_code, 1);
    redu_free(end);
    redu_free(cmd);
    free(id);
}

TEST(a_lost_command_ends_the_follow_with_status_lost_and_its_error) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.commandScripts.push([{ stdout: 'x', lost: 'ConnectionError: the sandbox went away' }])");
    redu_command *cmd = start(c, id, "x");
    redu_command_end *end;
    T_OK(redu_sandboxes_wait_for_command(c, id, cmd->id, NULL, &end));
    T_EQ_STR(end->command->status, "lost");
    T_CONTAINS(end->command->error, "went away");
    redu_free(end);
    redu_free(cmd);
    free(id);
}

TEST(follow_command_timeout_ms_is_wait_timeout_with_the_offsets_to_follow_on_from_while_it_runs_on) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.commandScripts.push([{ stdout: 'a' }, {}, {}, {}, {}, {}, {}, {}, {}, { exit: 0 }])");
    redu_command *cmd = start(c, id, "x");
    redu_follow_command_options o = {0};
    o.timeout_ms = REDU_INT(0);
    redu_command_end *end;
    redu_error *e = REFUSAL(redu_sandboxes_wait_for_command(c, id, cmd->id, &o, &end));
    T_EQ_STR(e->code, "wait_timeout");
    char *d = redu_json_text(e->details);
    T_EQ_STR(d, "{\"stdout_offset\":1,\"stderr_offset\":0}");
    redu_free(d);
    redu_free(e);
    char *q = t_eval_str("return fake.seen.at(-1).query.get('wait_ms')");
    T_EQ_STR(q, "0");
    free(q);
    redu_free(cmd);
    free(id);
}

TEST(follow_command_timeout_ms_bounds_each_reads_wait_ms_to_the_time_left_never_the_full_20_s_past_it) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    /* a quiet command that runs on past the follow's time (the fake answers each read at once) */
    t_eval("fake.commandScripts.push([...Array.from({ length: 2000 }, () => ({})), { exit: 0 }])");
    redu_command *cmd = start(c, id, "x");
    redu_follow_command_options o = {0};
    o.timeout_ms = REDU_INT(50);
    redu_command_end *end;
    T_ERR(redu_sandboxes_wait_for_command(c, id, cmd->id, &o, &end), 200, "wait_timeout");
    T_ASSERT(t_eval_int("return " COMMAND_READS ".length") > 0);
    T_ASSERT(t_eval_bool("return " COMMAND_READS ".every((r) => Number(r.query.get('wait_ms')) <= 50)"));
    redu_free(cmd);
    free(id);
}

TEST(a_read_answered_429_sandbox_busy_is_read_again_the_follow_goes_on) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    t_eval("fake.commandScripts.push([{ stdout: 'a' }, { stdout: 'b', exit: 0 }])");
    redu_command *cmd = start(c, id, "x");
    t_eval("fake.inject({ method: 'GET', path: /\\/commands\\/[^/]+$/, respond: { status: 429, json: { error: { code: "
           "'sandbox_busy', message: 'Too many of your commands are running or being waited on at once.', hint: "
           "'Retry in a moment, or wait on fewer commands at once (wait_ms).' } } } })");
    redu_command_end *end;
    T_OK(redu_sandboxes_wait_for_command(c, id, cmd->id, NULL, &end));
    T_EQ_STR(end->stdout_text, "ab");
    T_EQ_INT(end->command->exit_code, 0);
    redu_free(end);
    redu_free(cmd);
    free(id);
}

TEST(a_read_of_a_command_that_drops_is_read_again) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox();
    redu_command *cmd = start(c, id, "x");
    t_eval("fake.inject({ method: 'GET', path: /\\/commands\\//, drop: true })");
    redu_command_output *o;
    T_OK(redu_sandboxes_get_command(c, id, cmd->id, NULL, &o));
    T_EQ_STR(o->command->id, cmd->id);
    redu_free(o);
    redu_free(cmd);
    free(id);
}
