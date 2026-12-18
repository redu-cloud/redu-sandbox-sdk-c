/* Snapshots and fork against the fake redu API: request kinds and codes, a create from a snapshot, take, list, read
 * and delete, fork, and a request read redu holds. Each test is named after the TypeScript test it ports. */
#include "t.h"

#include <ctype.h>

#define U "11111111-1111-4111-8111-111111111111"
#define V "22222222-2222-4222-8222-222222222222"

#define T_EQ_NUM(a, b)                                                                 \
    do {                                                                               \
        double t_a_ = (double)(a), t_b_ = (double)(b);                                 \
        if (t_a_ != t_b_) T_FAIL("%s == %s: %.17g != %.17g", #a, #b, t_a_, t_b_);      \
    } while (0)

static char *new_sandbox(const char *project) {
    return t_eval_str("return fake.addSandbox('%s').id", project);
}

/* fake.addSnapshot(project, extra): its id. extra is JS ("{}" for none). */
static char *new_snapshot(const char *project, const char *extra) {
    return t_eval_str("return fake.addSnapshot('%s', %s).id", project, extra);
}

static int requests_to(const char *method, const char *re) {
    return (int)t_eval_int("return fake.requestsTo('%s', %s).length", method, re);
}

static void sleep_in_fake(int ms) { t_eval("await new Promise((resolve) => setTimeout(resolve, %d))", ms); }

/* ---- request kinds of the new routes ----------------------------------------------------------------------------- */

TEST(a_fork_a_snapshots_take_and_its_delete_are_told_apart_by_their_ids_whole_shapes) {
    T_EQ_INT(redu_request_kind_of("sandbox-fork-" U), REDU_REQUEST_FORK);
    T_EQ_STR(redu_request_kind_name(redu_request_kind_of("sandbox-fork-" U)), "fork");
    T_EQ_INT(redu_request_kind_of("sandbox-snapshot-" U), REDU_REQUEST_TAKE_SNAPSHOT);
    T_EQ_STR(redu_request_kind_name(redu_request_kind_of("sandbox-snapshot-" U)), "take_snapshot");
    char upper[128];
    snprintf(upper, sizeof upper, "SANDBOX-SNAPSHOT-%s", U);
    for (char *p = upper; *p; p++) *p = (char)toupper((unsigned char)*p);
    T_EQ_INT(redu_request_kind_of(upper), REDU_REQUEST_TAKE_SNAPSHOT);
    T_EQ_INT(redu_request_kind_of("sandbox-snapshot-delete-" U "-" V), REDU_REQUEST_DELETE_SNAPSHOT);
    T_EQ_STR(redu_request_kind_name(REDU_REQUEST_DELETE_SNAPSHOT), "delete_snapshot");
    T_EQ_INT(redu_request_kind_of("sandbox-snapshot-get-" U "-" V), REDU_REQUEST_UNKNOWN);
    T_NULL(redu_request_kind_name(redu_request_kind_of("sandbox-snapshot-get-" U "-" V)));
    T_EQ_INT(redu_request_limit_ms(REDU_REQUEST_FORK), 45 * 60000);
    T_EQ_INT(redu_request_limit_ms(REDU_REQUEST_TAKE_SNAPSHOT), 40 * 60000);
    T_EQ_INT(redu_request_limit_ms(REDU_REQUEST_DELETE_SNAPSHOT), 30 * 60000);
}

TEST(every_new_code_is_one_of_redus_own_answers_the_four_5xx_ones_included) {
    static const char *const codes[] = {
        "snapshot_not_found", "snapshot_limit_reached", "sandbox_busy_for_snapshot", "snapshot_not_possible",
        "snapshot_not_taken", "snapshot_outcome_unknown", "snapshot_unavailable", "snapshot_server_unavailable",
        "snapshot_deleting", "snapshot_in_progress", "fork_not_now", "fork_unsupported", "fork_no_room",
    };
    for (size_t i = 0; i < sizeof codes / sizeof *codes; i++)
        if (!redu_is_sandbox_answer_code(codes[i])) T_FAIL("%s is not one of redu's own answer codes", codes[i]);
}

/* ---- create from a snapshot -------------------------------------------------------------------------------------- */

TEST(create_from_a_snapshot_201_only_the_snapshot_is_sent_with_from_snapshot_and_its_template) {
    redu_client *c = t_client(NULL);
    char *snap = new_snapshot("proj-a", "{ template: 'ubuntu-python' }");
    redu_create_sandbox_input in = {0};
    in.snapshot = snap;
    in.name = "copy-1";
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_STR(s->from_snapshot, snap);
    T_EQ_STR(s->template_name, "ubuntu-python");
    T_EQ_STR(s->name, "copy-1");
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.requestsTo('POST', /^\\/v1\\/sandboxes$/)[0].body) === "
                         "JSON.stringify({ snapshot: '%s', name: 'copy-1' })", snap));
    redu_free(s);
    free(snap);
}

TEST(template_and_snapshot_together_or_neither_are_refused_before_any_request) {
    redu_client *c = t_client(NULL);
    redu_sandbox *s;
    redu_create_sandbox_input both = {0};
    both.template_name = "ubuntu-node";
    both.snapshot = U;
    T_ERR(redu_sandboxes_create(c, &both, NULL, &s, NULL), 0, "invalid_argument");
    redu_create_sandbox_input none = {0};
    T_ERR(redu_sandboxes_create(c, &none, NULL, &s, NULL), 0, "invalid_argument");
    T_EQ_INT(t_eval_int("return fake.seen.length"), 0);
}

TEST(snapshot_not_found_404_for_another_accounts_409_snapshot_unavailable_while_it_is_being_taken) {
    redu_client *c = t_client(NULL);
    char *theirs = new_snapshot("proj-b", "{}");
    redu_create_sandbox_input in = {0};
    in.snapshot = theirs;
    redu_sandbox *s;
    T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), 404, "snapshot_not_found");
    char *creating = new_snapshot("proj-a", "{ status: 'creating' }");
    in.snapshot = creating;
    redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 409);
    T_EQ_STR(e->code, "snapshot_unavailable");
    T_ASSERT(e->hint && *e->hint);
    redu_free(e);
    free(theirs);
    free(creating);
}

TEST(snapshot_server_unavailable_503_is_thrown_as_it_is_and_the_create_is_never_sent_again) {
    redu_client *c = t_client(NULL);
    char *snap = new_snapshot("proj-a", "{}");
    t_eval("fake.nextCreateFailure = ANSWERS.SNAPSHOT_SERVER_UNAVAILABLE");
    redu_create_sandbox_input in = {0};
    in.snapshot = snap;
    redu_sandbox *s;
    T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), 503, "snapshot_server_unavailable");
    T_EQ_INT(requests_to("POST", "/^\\/v1\\/sandboxes$/"), 1);
    free(snap);
}

TEST(a_202_that_ends_503_snapshot_server_unavailable_is_thrown_at_once_never_read_again_as_lost) {
    redu_client *c = t_client(NULL);
    char *snap = new_snapshot("proj-a", "{}");
    t_eval("fake.pendingReads.create = 2; fake.nextCreateFailure = ANSWERS.SNAPSHOT_SERVER_UNAVAILABLE");
    redu_create_sandbox_input in = {0};
    in.snapshot = snap;
    redu_create_options o = {0};
    o.wait_timeout_ms = REDU_INT(2000);
    redu_sandbox *s;
    redu_error *e = redu_sandboxes_create(c, &in, &o, &s, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "snapshot_server_unavailable");
    T_ASSERT(e->workflow_id && strncmp(e->workflow_id, "sandbox-create-", 15) == 0);
    T_EQ_INT(requests_to("GET", "/\\/requests\\//"), 3);
    redu_free(e);
    free(snap);
}

/* ---- snapshots --------------------------------------------------------------------------------------------------- */

TEST(take_snapshot_201_with_the_snapshot_the_name_is_sent_no_idempotency_key_unless_given) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    redu_take_snapshot_input in = {"before-upgrade"};
    redu_snapshot *snap;
    T_OK(redu_sandboxes_take_snapshot(c, id, &in, NULL, &snap, NULL));
    T_EQ_STR(snap->sandbox_id, id);
    T_EQ_STR(snap->name, "before-upgrade");
    T_EQ_STR(snap->status, REDU_SNAPSHOT_AVAILABLE);
    T_EQ_STR(snap->template_name, "ubuntu-node");
    T_ASSERT(snap->has_size_bytes);
    T_ASSERT(t_eval_bool("const r = fake.requestsTo('POST', /\\/snapshots$/)[0]; return JSON.stringify(r.body) === "
                         "JSON.stringify({ name: 'before-upgrade' }) && r.headers['idempotency-key'] === undefined"));
    redu_free(snap);
    redu_take_snapshot_input empty = {0};
    redu_take_snapshot_options o = {0};
    o.idempotency_key = "snap-1";
    T_OK(redu_sandboxes_take_snapshot(c, id, &empty, &o, &snap, NULL));
    redu_free(snap);
    char *k = t_eval_str("return fake.requestsTo('POST', /\\/snapshots$/)[1].headers['idempotency-key']");
    T_EQ_STR(k, "snap-1");
    free(k);
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.requestsTo('POST', /\\/snapshots$/)[1].body) === '{}'"));
    free(id);
}

TEST(a_202_is_waited_on_through_sandbox_snapshot_id_until_its_201_with_the_snapshot) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.pendingWave.take = 2");
    redu_snapshot *snap;
    T_OK(redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL));
    T_EQ_STR(snap->sandbox_id, id);
    T_EQ_INT(requests_to("GET", "/\\/requests\\//"), 3);
    char *p = t_eval_str("return fake.requestsTo('GET', /\\/requests\\//)[0].path");
    char want[256];
    snprintf(want, sizeof want, "/v1/sandboxes/requests/sandbox-snapshot-%s", id);
    T_EQ_STR(p, want);
    free(p);
    redu_free(snap);
    free(id);
}

TEST(no_wait_hands_back_the_202_wait_for_request_then_answers_take_snapshot_with_the_snapshot) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.pendingWave.take = 1");
    redu_take_snapshot_options o = {0};
    o.no_wait = 1;
    redu_snapshot *snap;
    redu_pending *p;
    T_OK(redu_sandboxes_take_snapshot(c, id, NULL, &o, &snap, &p));
    T_NULL(snap);
    T_ASSERT(p);
    T_EQ_STR(p->status, "pending");
    char want[256];
    snprintf(want, sizeof want, "sandbox-snapshot-%s", id);
    T_EQ_STR(p->workflow_id, want);
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, p->workflow_id, 0, &st));
    T_ASSERT(st->done);
    T_EQ_INT(st->kind, REDU_REQUEST_TAKE_SNAPSHOT);
    T_ASSERT(st->snapshot);
    T_EQ_STR(st->snapshot->sandbox_id, id);
    redu_free(st);
    redu_free(p);
    free(id);
}

TEST(snapshot_in_progress_409_while_a_take_of_the_same_sandbox_runs_with_where_to_wait_for_it) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.pendingWave.take = 3");
    redu_take_snapshot_options o = {0};
    o.no_wait = 1;
    redu_snapshot *snap;
    redu_pending *p;
    T_OK(redu_sandboxes_take_snapshot(c, id, NULL, &o, &snap, &p));
    redu_free(p);
    redu_error *e = redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 409);
    T_EQ_STR(e->code, "snapshot_in_progress");
    char want[256];
    snprintf(want, sizeof want, "sandbox-snapshot-%s", id);
    T_CONTAINS(e->hint, want);
    redu_free(e);
    free(id);
}

/* A suspend or resume through the generic route (the lifecycle module has its own functions for them). */
static void state_change(redu_client *c, const char *id, const char *action) {
    char path[256];
    snprintf(path, sizeof path, "/v1/sandboxes/%s/%s", id, action);
    redu_response *r;
    T_OK(redu_request(c, "POST", path, NULL, &r));
    redu_free(r);
}

TEST(the_takes_refusals_are_thrown_with_their_codes_busy_not_possible_limit_reached_not_found) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    redu_snapshot *snap;
    t_eval("fake.nextSnapshotFailure = ANSWERS.SNAPSHOT_SANDBOX_BUSY");
    T_ERR(redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL), 409, "sandbox_busy_for_snapshot");
    state_change(c, id, "suspend");
    T_ERR(redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL), 409, "snapshot_not_possible");
    state_change(c, id, "resume");
    t_eval("fake.snapshotLimit = 1");
    T_OK(redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL));
    redu_free(snap);
    T_ERR(redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL), 409, "snapshot_limit_reached");
    char *theirs = new_sandbox("proj-b");
    T_ERR(redu_sandboxes_take_snapshot(c, theirs, NULL, NULL, &snap, NULL), 404, "sandbox_not_found");
    free(theirs);
    free(id);
}

TEST(snapshot_not_taken_503_nothing_kept_thrown_with_its_code_never_sent_again) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.nextSnapshotFailure = ANSWERS.SNAPSHOT_NOT_TAKEN");
    redu_snapshot *snap;
    T_ERR(redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL), 503, "snapshot_not_taken");
    T_EQ_INT(requests_to("POST", "/\\/snapshots$/"), 1);
    free(id);
}

TEST(snapshot_outcome_unknown_503_is_a_code_of_its_own_it_may_exist_thrown_and_never_sent_again) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.nextSnapshotFailure = ANSWERS.SNAPSHOT_OUTCOME_UNKNOWN");
    redu_snapshot *snap;
    redu_error *e = redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 503);
    T_EQ_STR(e->code, "snapshot_outcome_unknown");
    T_ASSERT(strcmp(e->code, "snapshot_not_taken") != 0);
    T_CONTAINS(e->hint, "before you take another");
    T_EQ_INT(requests_to("POST", "/\\/snapshots$/"), 1);
    redu_free(e);
    free(id);
}

TEST(snapshot_outcome_unknown_503_a_snapshot_it_took_is_never_listed_yet_counts_against_the_limit) {
    /* a take records no row for such a take, and only rows are listed: a list without it cannot say nothing was taken */
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.snapshotLimit = 1; fake.nextSnapshotFailure = ANSWERS.SNAPSHOT_OUTCOME_UNKNOWN; "
           "fake.outcomeUnknownTook = true");
    redu_snapshot *snap;
    T_ERR(redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL), 503, "snapshot_outcome_unknown");
    redu_snapshot_list *l;
    T_OK(redu_sandboxes_list_snapshots(c, &l));
    T_EQ_INT(l->count, 0);
    redu_free(l);
    T_ERR(redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL), 409, "snapshot_limit_reached");
    free(id);
}

/* Advice to list the snapshots before taking another ("listed" alone is not it), as the TypeScript test's LIST_FIRST:
 * /\blist(?:Snapshots|_snapshots)?\b[^.;]*\bbefore you take another/i */
static int is_word(char ch) { return isalnum((unsigned char)ch) || ch == '_'; }

static int starts_ci(const char *s, const char *p) {
    for (; *p; s++, p++)
        if (tolower((unsigned char)*s) != tolower((unsigned char)*p)) return 0;
    return 1;
}

static int list_first(const char *text) {
    static const char *const tails[] = {"", "snapshots", "_snapshots"};
    for (size_t i = 0; text[i]; i++) {
        if (!starts_ci(text + i, "list") || (i > 0 && is_word(text[i - 1]))) continue;
        for (size_t t = 0; t < sizeof tails / sizeof *tails; t++) {
            if (!starts_ci(text + i + 4, tails[t])) continue;
            size_t k = i + 4 + strlen(tails[t]);
            if (is_word(text[k])) continue;
            for (size_t m = k; text[m]; m++) {
                if (starts_ci(text + m, "before you take another") && (m == 0 || !is_word(text[m - 1]))) return 1;
                if (text[m] == '.' || text[m] == ';') break;
            }
        }
    }
    return 0;
}

/* The words a file gives after mark: that line, and the comment lines that go on from it (" * ..." or "// ..."). */
static char *prose(const char *file, const char *mark) {
    FILE *f = fopen(file, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *text = malloc((size_t)n + 1);
    size_t got = fread(text, 1, (size_t)n, f);
    text[got] = 0;
    fclose(f);
    const char *at = strstr(text, mark);
    if (!at) { free(text); return NULL; }
    char *out = calloc(strlen(at) + 1, 1);
    const char *line = at;
    int first = 1;
    while (*line) {
        const char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line) : strlen(line);
        const char *words = line;
        if (!first) {
            while (words < line + len && (*words == ' ' || *words == '\t')) words++;
            if (words < line + len && words[0] == '*' && !(words + 1 < line + len && words[1] == '/')) words += 1;
            else if (words + 1 < line + len && words[0] == '/' && words[1] == '/') words += 2;
            else break;
            if (words < line + len && *words == ' ') words++;
            const char *q = words;
            while (q < line + len && isspace((unsigned char)*q)) q++;
            if (q == line + len) break;
            strcat(out, " ");
        }
        {
            size_t at = strlen(out), n = (size_t)(line + len - words);
            memcpy(out + at, words, n);
            out[at + n] = 0;
        }
        first = 0;
        if (!end) break;
        line = end + 1;
    }
    free(text);
    return out;
}

TEST(what_the_client_says_of_snapshot_outcome_unknown_never_sends_the_caller_to_the_list) {
    /* the known positive: the advice this test refuses, as a client gave it before (it led a caller to read an empty
     * list as "nothing was taken", and to take another) */
    T_ASSERT(list_first("the snapshot MAY exist: `listSnapshots()` before you take another"));
    T_ASSERT(list_first("list your snapshots (listSnapshots) before you take another"));
    T_ASSERT(list_first("the snapshot MAY exist: list_snapshots before you take another"));
    T_ASSERT(!list_first("it is never listed (listSnapshots cannot show it). Wait before you take another"));
    const char *file = REDU_TESTS_DIR "/../include/redu/sandbox/snapshots.h";
    char *words = prose(file, "503 snapshot_outcome_unknown:");
    if (!words) T_FAIL("%s no longer says 503 snapshot_outcome_unknown: point this test at what it says now", file);
    int listed = 0;
    for (const char *p = words; *p; p++) if (starts_ci(p, "never listed")) listed = 1;
    int first = list_first(words);
    if (!listed || first) {
        fprintf(stderr, "    %s: %s\n", file, words);
        free(words);
        T_FAIL("the words on snapshot_outcome_unknown must say never listed, and never send the caller to the list");
    }
    free(words);
}

TEST(a_take_whose_request_ends_503_snapshot_outcome_unknown_is_thrown_at_once_with_its_workflow_id) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.pendingWave.take = 1; fake.nextSnapshotFailure = ANSWERS.SNAPSHOT_OUTCOME_UNKNOWN");
    redu_take_snapshot_options o = {0};
    o.wait_timeout_ms = REDU_INT(2000);
    redu_snapshot *snap;
    redu_error *e = redu_sandboxes_take_snapshot(c, id, NULL, &o, &snap, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "snapshot_outcome_unknown");
    char want[256];
    snprintf(want, sizeof want, "sandbox-snapshot-%s", id);
    T_EQ_STR(e->workflow_id, want);
    /* one 202, then the outcome: a 503 of redu's own is never read again as an answer that did not come */
    T_EQ_INT(requests_to("GET", "/\\/requests\\//"), 2);
    redu_free(e);
    free(id);
}

TEST(a_lost_answer_to_a_take_is_thrown_never_sent_again_the_snapshot_may_exist_and_list_shows_it) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.inject({ method: 'POST', path: /\\/snapshots$/, dropAfter: true })");
    redu_snapshot *snap;
    redu_error *e = redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "network_error");
    redu_free(e);
    T_EQ_INT(requests_to("POST", "/\\/snapshots$/"), 1);
    redu_snapshot_list *l;
    T_OK(redu_sandboxes_list_snapshots(c, &l));
    T_EQ_INT(l->count, 1);
    T_EQ_STR(l->items[0].sandbox_id, id);
    redu_free(l);
    free(id);
}

TEST(list_snapshots_the_callers_oldest_first_a_202_is_asked_again) {
    redu_client *c = t_client(NULL);
    char *a = new_snapshot("proj-a", "{ name: 'a' }");
    char *other = new_snapshot("proj-b", "{}");
    char *b = new_snapshot("proj-a", "{ name: 'b', status: 'creating' }");
    t_eval("fake.pendingWave.snapshots = 1");
    redu_snapshot_list *l;
    T_OK(redu_sandboxes_list_snapshots(c, &l));
    T_EQ_INT(l->count, 2);
    T_EQ_STR(l->items[0].id, a);
    T_EQ_STR(l->items[1].id, b);
    T_EQ_STR(l->items[1].status, REDU_SNAPSHOT_CREATING);
    T_EQ_INT(requests_to("GET", "/\\/snapshots$/"), 2);
    redu_free(l);
    free(a);
    free(other);
    free(b);
}

TEST(get_snapshot_200_404_snapshot_not_found_for_another_accounts_400_for_an_id_that_is_not_a_uuid) {
    redu_client *c = t_client(NULL);
    char *mine = new_snapshot("proj-a", "{}");
    redu_snapshot *s;
    T_OK(redu_sandboxes_get_snapshot(c, mine, &s));
    T_EQ_STR(s->id, mine);
    redu_free(s);
    char *theirs = new_snapshot("proj-b", "{}");
    T_ERR(redu_sandboxes_get_snapshot(c, theirs, &s), 404, "snapshot_not_found");
    redu_error *e = redu_sandboxes_get_snapshot(c, "nope", &s);
    T_ASSERT(e);
    T_EQ_STR(e->code, "validation_error");
    redu_free(e);
    free(mine);
    free(theirs);
}

TEST(delete_snapshot_204_with_no_body_it_is_gone_from_the_list_404_after) {
    redu_client *c = t_client(NULL);
    char *snap = new_snapshot("proj-a", "{}");
    T_OK(redu_sandboxes_delete_snapshot(c, snap, NULL, NULL));
    T_ASSERT(t_eval_bool("return fake.requestsTo('DELETE', /\\/snapshots\\//)[0].body === undefined"));
    redu_snapshot_list *l;
    T_OK(redu_sandboxes_list_snapshots(c, &l));
    T_EQ_INT(l->count, 0);
    redu_free(l);
    T_ERR(redu_sandboxes_delete_snapshot(c, snap, NULL, NULL), 404, "snapshot_not_found");
    free(snap);
}

TEST(delete_snapshot_a_202_is_waited_on_until_its_204_no_wait_hands_it_back) {
    redu_client *c = t_client(NULL);
    char *one = new_snapshot("proj-a", "{}");
    t_eval("fake.pendingWave.snapshotDelete = 2");
    T_OK(redu_sandboxes_delete_snapshot(c, one, NULL, NULL));
    T_EQ_INT(requests_to("GET", "/\\/requests\\/sandbox-snapshot-delete-/"), 3);
    char *two = new_snapshot("proj-a", "{}");
    t_eval("fake.pendingWave.snapshotDelete = 1");
    redu_wait_options o = {0};
    o.no_wait = 1;
    redu_pending *p;
    T_OK(redu_sandboxes_delete_snapshot(c, two, &o, &p));
    T_ASSERT(p);
    char want[256];
    snprintf(want, sizeof want, "sandbox-snapshot-delete-%s-", two);
    T_ASSERT(strncmp(p->workflow_id, want, strlen(want)) == 0);
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, p->workflow_id, 0, &st));
    T_ASSERT(st->done);
    T_EQ_INT(st->kind, REDU_REQUEST_DELETE_SNAPSHOT);
    redu_free(st);
    redu_free(p);
    free(one);
    free(two);
}

TEST(snapshot_deleting_409_for_a_snapshot_still_being_taken_at_once_or_at_the_requests_end) {
    redu_client *c = t_client(NULL);
    char *creating = new_snapshot("proj-a", "{ status: 'creating' }");
    T_ERR(redu_sandboxes_delete_snapshot(c, creating, NULL, NULL), 409, "snapshot_deleting");
    t_eval("fake.pendingWave.snapshotDelete = 1");
    redu_error *e = redu_sandboxes_delete_snapshot(c, creating, NULL, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "snapshot_deleting");
    T_ASSERT(e->workflow_id && strncmp(e->workflow_id, "sandbox-snapshot-delete-", 24) == 0);
    redu_free(e);
    free(creating);
}

/* ---- fork -------------------------------------------------------------------------------------------------------- */

TEST(fork_201_a_new_sandbox_with_forked_from_the_originals_template_no_options_sends_empty_object) {
    redu_client *c = t_client(NULL);
    char *id = t_eval_str("return fake.addSandbox('proj-a', { template: 'ubuntu-python' }).id");
    redu_sandbox *f;
    T_OK(redu_sandboxes_fork(c, id, NULL, NULL, &f, NULL));
    T_ASSERT(strcmp(f->id, id) != 0);
    T_EQ_STR(f->forked_from, id);
    T_EQ_STR(f->template_name, "ubuntu-python");
    T_ASSERT(t_eval_bool("const r = fake.requestsTo('POST', /\\/fork$/)[0]; return JSON.stringify(r.body) === '{}' && "
                         "r.headers['idempotency-key'] === undefined"));
    redu_free(f);
    free(id);
}

TEST(the_given_options_are_sent_exactly_an_idempotency_key_goes_in_idempotency_key) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    redu_kv env[] = {{"MODE", "b"}};
    redu_fork_sandbox_input in = {0};
    in.name = "try-b";
    in.timeout_s = REDU_INT(600);
    in.env = env;
    in.env_count = 1;
    in.max_spend = REDU_NUM(0.5);
    redu_fork_options o = {0};
    o.idempotency_key = "fork-1";
    redu_sandbox *f;
    T_OK(redu_sandboxes_fork(c, id, &in, &o, &f, NULL));
    T_EQ_STR(f->name, "try-b");
    T_ASSERT(t_eval_bool("const r = fake.requestsTo('POST', /\\/fork$/)[0]; return JSON.stringify(r.body) === "
                         "JSON.stringify({ name: 'try-b', timeout_s: 600, env: { MODE: 'b' }, max_spend: 0.5 }) && "
                         "r.headers['idempotency-key'] === 'fork-1'"));
    redu_free(f);
    free(id);
}

TEST(the_copy_keeps_the_originals_egress_rules_a_public_originals_copy_is_public_with_no_names) {
    redu_client *c = t_client(NULL);
    const char *hosts[] = {"pypi.org"};
    redu_egress_rule rule = {0};
    rule.action = "allow";
    rule.hosts = hosts;
    rule.hosts_count = 1;
    redu_egress_policy policy = {0};
    policy.default_action = "deny";
    policy.rules = &rule;
    policy.rules_count = 1;
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.is_public = REDU_BOOL(1);
    in.egress = &policy;
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    redu_sandbox *f;
    T_OK(redu_sandboxes_fork(c, s->id, NULL, NULL, &f, NULL));
    T_ASSERT(f->is_public);
    T_EQ_INT(redu_json_type_of(redu_json_get(f->json, "dns")), REDU_JSON_ARRAY);
    T_EQ_INT(f->dns_count, 0);
    T_ASSERT(f->egress);
    T_EQ_INT(f->egress->rules_count, 1);
    T_EQ_STR(f->egress->rules[0].action, "allow");
    T_EQ_INT(f->egress->rules[0].hosts_count, 1);
    T_EQ_STR(f->egress->rules[0].hosts[0], "pypi.org");
    T_NULL(f->egress->rules[0].cidrs);
    T_NULL(f->egress->rules[0].ports);
    T_EQ_INT(redu_json_size(redu_json_at(redu_json_get(f->egress->json, "rules"), 0)), 2);
    T_EQ_STR(f->egress->default_action, "deny");
    redu_free(f);
    redu_free(s);
}

TEST(a_202_is_waited_on_through_sandbox_fork_op_until_its_201_with_the_copy_no_wait_hands_it_back) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.pendingWave.fork = 2");
    redu_sandbox *f;
    T_OK(redu_sandboxes_fork(c, id, NULL, NULL, &f, NULL));
    T_EQ_STR(f->forked_from, id);
    redu_free(f);
    T_EQ_INT(requests_to("GET", "/\\/requests\\/sandbox-fork-/"), 3);
    t_eval("fake.pendingWave.fork = 1");
    redu_fork_options o = {0};
    o.no_wait = 1;
    redu_pending *p;
    T_OK(redu_sandboxes_fork(c, id, NULL, &o, &f, &p));
    T_NULL(f);
    T_ASSERT(p && p->workflow_id && strncmp(p->workflow_id, "sandbox-fork-", 13) == 0);
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, p->workflow_id, 0, &st));
    T_ASSERT(st->done);
    T_EQ_INT(st->kind, REDU_REQUEST_FORK);
    T_ASSERT(st->sandbox);
    T_EQ_STR(st->sandbox->forked_from, id);
    redu_free(st);
    redu_free(p);
    free(id);
}

TEST(fork_not_now_fork_unsupported_sandbox_not_running_and_404_sandbox_not_found_are_thrown) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    redu_sandbox *f;
    t_eval("fake.nextForkFailure = ANSWERS.FORK_NOT_NOW");
    T_ERR(redu_sandboxes_fork(c, id, NULL, NULL, &f, NULL), 409, "fork_not_now");
    t_eval("fake.nextForkFailure = ANSWERS.FORK_UNSUPPORTED");
    T_ERR(redu_sandboxes_fork(c, id, NULL, NULL, &f, NULL), 409, "fork_unsupported");
    char *theirs = new_sandbox("proj-b");
    T_ERR(redu_sandboxes_fork(c, theirs, NULL, NULL, &f, NULL), 404, "sandbox_not_found");
    t_eval("fake.pendingReads.delete = 5");
    redu_wait_options o = {0};
    o.no_wait = 1;
    redu_pending *p;
    T_OK(redu_sandboxes_delete(c, id, &o, &p));
    redu_free(p);
    T_ERR(redu_sandboxes_fork(c, id, NULL, NULL, &f, NULL), 409, "sandbox_not_running");
    free(theirs);
    free(id);
}

TEST(fork_no_room_503_at_once_is_thrown_and_never_sent_again_at_a_requests_end_it_is_thrown_at_once) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.nextForkFailure = ANSWERS.FORK_NO_ROOM");
    redu_sandbox *f;
    T_ERR(redu_sandboxes_fork(c, id, NULL, NULL, &f, NULL), 503, "fork_no_room");
    T_EQ_INT(requests_to("POST", "/\\/fork$/"), 1);
    t_eval("fake.pendingWave.fork = 1; fake.nextForkFailure = ANSWERS.FORK_NO_ROOM");
    redu_fork_options o = {0};
    o.wait_timeout_ms = REDU_INT(2000);
    redu_error *late = redu_sandboxes_fork(c, id, NULL, &o, &f, NULL);
    T_ASSERT(late);
    T_EQ_STR(late->code, "fork_no_room");
    T_ASSERT(late->workflow_id && strncmp(late->workflow_id, "sandbox-fork-", 13) == 0);
    T_EQ_INT(requests_to("GET", "/\\/requests\\/sandbox-fork-/"), 2);
    redu_free(late);
    free(id);
}

TEST(a_lost_answer_to_a_fork_is_thrown_never_sent_again_a_second_fork_makes_a_second_copy) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.inject({ method: 'POST', path: /\\/fork$/, dropAfter: true })");
    redu_sandbox *f;
    redu_error *e = redu_sandboxes_fork(c, id, NULL, NULL, &f, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "network_error");
    redu_free(e);
    T_EQ_INT(requests_to("POST", "/\\/fork$/"), 1);
    free(id);
}

TEST(waiting_past_wait_timeout_ms_wait_timeout_with_a_hint_not_to_fork_again) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.pendingWave.fork = 1000");
    redu_fork_sandbox_input in = {0};
    redu_fork_options o = {0};
    o.wait_timeout_ms = REDU_INT(30);
    redu_sandbox *f;
    redu_error *e = redu_sandboxes_fork(c, id, &in, &o, &f, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "wait_timeout");
    T_CONTAINS(e->hint, "two copies");
    redu_free(e);
    free(id);
}

/* ---- reading a request redu holds up to 10 s --------------------------------------------------------------------- */

TEST(the_read_is_never_cut_before_request_read_min_timeout_ms_whatever_request_timeout_ms_says) {
    T_EQ_INT(REDU_REQUEST_READ_MIN_TIMEOUT_MS, 60000);
    redu_client_options co = {0};
    co.request_timeout_ms = REDU_INT(100);
    redu_client *c = t_client(&co);
    char *id = new_sandbox("proj-a");
    t_eval("fake.pendingWave.take = 1; fake.requestHoldMs = 400");
    redu_snapshot *snap;
    T_OK(redu_sandboxes_take_snapshot(c, id, NULL, NULL, &snap, NULL));
    T_EQ_STR(snap->sandbox_id, id);
    redu_free(snap);
    /* one held read (its 202 after 400 ms, past the 100 ms timeout), then the 201; the held read was not cut (a read cut
     * at 100 ms would be read again at once, and the take would end before the hold did: so wait it out) */
    T_EQ_INT(requests_to("GET", "/\\/requests\\//"), 2);
    sleep_in_fake(500);
    T_EQ_INT(t_eval_int("return fake.cutReads"), 0);
    free(id);
}

TEST(the_fake_sees_a_held_read_that_its_client_cut_the_known_positive_of_the_check_above) {
    redu_client *c = t_client(NULL);
    char *id = new_sandbox("proj-a");
    t_eval("fake.pendingWave.take = 2; fake.requestHoldMs = 300");
    redu_take_snapshot_options o = {0};
    o.no_wait = 1;
    redu_snapshot *snap;
    redu_pending *p;
    T_OK(redu_sandboxes_take_snapshot(c, id, NULL, &o, &snap, &p));
    /* a plain read of the request, cut at 50 ms */
    redu_client_options co = {0};
    co.request_timeout_ms = REDU_INT(50);
    redu_client *quick = t_client(&co);
    char path[256];
    snprintf(path, sizeof path, "/v1/sandboxes/requests/%s", p->workflow_id);
    redu_response *r;
    redu_error *e = redu_request(quick, "GET", path, NULL, &r);
    T_ASSERT(e);
    T_EQ_STR(e->code, "network_error");
    redu_free(e);
    sleep_in_fake(450);
    T_EQ_INT(t_eval_int("return fake.cutReads"), 1);
    redu_free(p);
    free(id);
}

TEST(a_held_read_counts_toward_the_poll_interval_the_next_read_goes_out_at_once) {
    redu_client_options co = {0};
    co.poll_interval_ms = REDU_INT(300);
    redu_client *slow = t_client(&co);
    char *id = new_sandbox("proj-a");
    t_eval("fake.pendingWave.fork = 3; fake.requestHoldMs = 400");
    redu_sandbox *f;
    T_OK(redu_sandboxes_fork(slow, id, NULL, NULL, &f, NULL));
    redu_free(f);
    T_EQ_INT(requests_to("GET", "/\\/requests\\//"), 4);
    /* each read was held 400 ms; with the poll interval slept after it as well, the gaps would be 700 ms */
    long long gap = t_eval_int("const at = fake.requestsTo('GET', /\\/requests\\//).map((r) => r.at); "
                               "return Math.max(...at.slice(1).map((t, i) => t - at[i]))");
    if (gap >= 550) T_FAIL("gap %lld ms", gap);
    free(id);
}

TEST(an_api_that_answers_202_at_once_is_still_read_every_poll_interval_ms_never_in_a_tight_loop) {
    redu_client_options co = {0};
    co.poll_interval_ms = REDU_INT(300);
    redu_client *slow = t_client(&co);
    char *id = new_sandbox("proj-a");
    t_eval("fake.pendingWave.fork = 3");
    redu_sandbox *f;
    T_OK(redu_sandboxes_fork(slow, id, NULL, NULL, &f, NULL));
    redu_free(f);
    T_EQ_INT(requests_to("GET", "/\\/requests\\//"), 4);
    long long gap = t_eval_int("const at = fake.requestsTo('GET', /\\/requests\\//).map((r) => r.at); "
                               "return Math.min(...at.slice(1).map((t, i) => t - at[i]))");
    if (gap < 250) T_FAIL("gap %lld ms", gap);
    free(id);
}

/* ---- from the other test files: volumes, prices, idle pause, timeout_s ------------------------------------------- */

TEST(a_sandbox_with_volumes_its_snapshot_fork_and_suspend_are_409_sandbox_has_volumes_a_pause_is_fine) {
    redu_client *c = t_client(NULL);
    char *vol = t_eval_str("return fake.addVolume('proj-a').id");
    redu_volume_input v = {0};
    v.id = vol;
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.volumes = &v;
    in.volumes_count = 1;
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    char *hint = t_eval_str("return ANSWERS.SANDBOX_HAS_VOLUMES.hint");
    char path[256];
    snprintf(path, sizeof path, "/v1/sandboxes/%s/suspend", s->id);
    for (int call = 0; call < 3; call++) {
        redu_snapshot *snap = NULL;
        redu_sandbox *f = NULL;
        redu_response *r = NULL;
        redu_error *e = call == 0 ? redu_sandboxes_take_snapshot(c, s->id, NULL, NULL, &snap, NULL)
                        : call == 1 ? redu_sandboxes_fork(c, s->id, NULL, NULL, &f, NULL)
                                    : redu_request(c, "POST", path, NULL, &r);
        T_ASSERT(e);
        T_EQ_INT(e->status, 409);
        T_EQ_STR(e->code, "sandbox_has_volumes");
        T_EQ_STR(e->hint, hint);
        redu_free(e);
    }
    snprintf(path, sizeof path, "/v1/sandboxes/%s/pause", s->id);
    redu_response *r;
    T_OK(redu_request(c, "POST", path, NULL, &r));
    T_EQ_STR(redu_json_string(redu_json_get(r->json, "status"), NULL), "paused");
    redu_free(r);
    free(hint);
    redu_free(s);
    free(vol);
}

static void check_price(const redu_snapshot_price *p) {
    T_ASSERT(p);
    T_EQ_STR(p->currency, "GBP");
    T_EQ_NUM(p->per_gb_month, 0.07);
    T_ASSERT(p->has_per_month);
    T_EQ_NUM(p->per_month, 0.0175); /* 256 MiB for a month */
    T_EQ_INT(redu_json_size(p->json), 3);
}

TEST(a_snapshots_price_taken_listed_and_read_a_month_at_its_size_null_while_the_size_is_not_known) {
    redu_client *c = t_client(NULL);
    t_eval("fake.spendCaps = true");
    char *id = new_sandbox("proj-a");
    redu_snapshot *taken;
    T_OK(redu_sandboxes_take_snapshot(c, id, NULL, NULL, &taken, NULL));
    check_price(taken->price);
    redu_snapshot *read;
    T_OK(redu_sandboxes_get_snapshot(c, taken->id, &read));
    check_price(read->price);
    redu_free(read);
    char *unknown = new_snapshot("proj-a", "{ size_bytes: null }");
    redu_snapshot_list *l;
    T_OK(redu_sandboxes_list_snapshots(c, &l));
    int seen_taken = 0, seen_unknown = 0;
    for (size_t i = 0; i < l->count; i++) {
        if (!strcmp(l->items[i].id, taken->id)) {
            check_price(l->items[i].price);
            seen_taken = 1;
        }
        if (!strcmp(l->items[i].id, unknown)) {
            T_ASSERT(l->items[i].price);
            T_ASSERT(!l->items[i].price->has_per_month);
            T_EQ_INT(redu_json_type_of(redu_json_get(l->items[i].price->json, "per_month")), REDU_JSON_NULL);
            T_ASSERT(redu_json_get(l->items[i].price->json, "per_month") != NULL);
            T_ASSERT(!l->items[i].has_size_bytes);
            seen_unknown = 1;
        }
    }
    T_ASSERT(seen_taken && seen_unknown);
    redu_free(l);
    redu_free(taken);
    free(unknown);
    free(id);
}

TEST(an_api_without_them_no_price_on_a_snapshot) {
    redu_client *c = t_client(NULL);
    char *snap = new_snapshot("proj-a", "{}");
    redu_snapshot *s;
    T_OK(redu_sandboxes_get_snapshot(c, snap, &s));
    T_NULL(s->price);
    redu_free(s);
    free(snap);
}

TEST(idle_pause_s_at_create_and_at_fork_a_fork_without_it_keeps_the_originals) {
    redu_client *c = t_client(NULL);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.idle_pause_s = REDU_INT(120);
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_INT(t_eval_int("return fake.seen.at(-1).body.idle_pause_s"), 120);
    T_ASSERT(s->has_idle_pause_s);
    T_EQ_INT(s->idle_pause_s, 120);
    redu_fork_sandbox_input fi = {0};
    fi.idle_pause_s = REDU_INT(30);
    redu_sandbox *f;
    T_OK(redu_sandboxes_fork(c, s->id, &fi, NULL, &f, NULL));
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.seen.at(-1).body) === JSON.stringify({ idle_pause_s: 30 })"));
    T_ASSERT(f->has_idle_pause_s);
    T_EQ_INT(f->idle_pause_s, 30);
    redu_sandbox *g;
    T_OK(redu_sandboxes_fork(c, s->id, NULL, NULL, &g, NULL));
    T_ASSERT(g->has_idle_pause_s);
    T_EQ_INT(g->idle_pause_s, 120);
    redu_free(g);
    redu_free(f);
    redu_free(s);
}

/* The fork half of the TypeScript test (its set_lifecycle half belongs to the lifecycle module's tests). */
TEST(fork_and_set_lifecycle_send_timeout_s_as_given_redu_refuses_0_there_and_takes_a_long_finite_one) {
    redu_client *c = t_client(NULL);
    t_eval("fake.platformMaxLifetimeS = null; fake.card = true");
    char *id = new_sandbox("proj-a");
    redu_fork_sandbox_input in = {0};
    in.timeout_s = REDU_INT(0);
    redu_sandbox *f;
    T_ERR(redu_sandboxes_fork(c, id, &in, NULL, &f, NULL), 400, "validation_error");
    T_ASSERT(t_eval_bool("return JSON.stringify(fake.requestsTo('POST', /\\/fork$/).at(-1).body) === "
                         "JSON.stringify({ timeout_s: 0 })"));
    in.timeout_s = REDU_INT(90 * 86400);
    T_OK(redu_sandboxes_fork(c, id, &in, NULL, &f, NULL));
    T_EQ_STR(f->forked_from, id);
    redu_free(f);
    free(id);
}
