/* Egress and size against the fake redu API: a change of egress rules, egress rules at create, the connection log and
 * its follow, volumes at create, a sandbox's resize range, prices, a create's size and network, and resize. Each test is
 * named after the TypeScript client's test it ports. */
#include "t.h"

#include <ctype.h>
#include <time.h>

#define U "11111111-1111-4111-8111-111111111111"
/* A deep comparison in the fake's process. */
#define EQ "const eq = process.getBuiltinModule('node:util').isDeepStrictEqual; "
/* A connection event as the log records it. */
#define CONNECT                                                                                                        \
    "const connect = (host, port = 443) => ({ type: 'connect', host, claimed_host: null, address: '198.51.100.7', "  \
    "requested_address: null, port, protocol: 'tls' }); "

static char *add_sandbox(const char *extra) {
    return t_eval_str("return fake.addSandbox('proj-a'%s%s).id", extra ? ", " : "", extra ? extra : "");
}

static long long seen(void) { return t_eval_int("return fake.seen.length"); }

static long long requests(const char *method, const char *re) {
    return t_eval_int("return fake.requestsTo('%s', %s).length", method, re);
}

static char *upper(const char *s) {
    char *u = strdup(s);
    for (char *p = u; *p; p++) *p = (char)toupper((unsigned char)*p);
    return u;
}

static char *js(const char *s) { return s ? t_js_str(s) : strdup("null"); }

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* The error is ANSWERS[name]: its status and code, and its message and hint when asked. */
static int is_answer(const redu_error *e, const char *name, int message, int hint) {
    char *code = js(e->code), *msg = js(e->message), *h = js(e->hint);
    int ok = t_eval_bool("const a = ANSWERS.%s; return a.status === %d && a.code === %s && (!%d || a.message === %s) "
                         "&& (!%d || (a.hint ?? null) === %s)",
                         name, e->status, code, message, msg, hint, h);
    free(code);
    free(msg);
    free(h);
    if (!ok) fprintf(stderr, "    not ANSWERS.%s: %d %s: %s (%s)\n", name, e->status, e->code, e->message,
                     e->hint ? e->hint : "no hint");
    return ok;
}

/* A list joined with commas (malloc'd), or NULL for no list. */
static char *join(const char *const *items, size_t n) {
    if (!items) return NULL;
    size_t len = 1;
    for (size_t i = 0; i < n; i++) len += strlen(items[i]) + 1;
    char *o = malloc(len);
    o[0] = 0;
    for (size_t i = 0; i < n; i++) {
        if (i) strcat(o, ",");
        strcat(o, items[i]);
    }
    return o;
}

static int same(const char *got, const char *want) {
    return (!got && !want) || (got && want && !strcmp(got, want));
}

/* A rule read back: its action and lists, each joined with commas (NULL: the rule has no such list). */
static int rule_is(const redu_egress_rule *r, const char *action, const char *hosts, const char *cidrs,
                   const char *ports) {
    char *h = join(r->hosts, r->hosts_count), *c = join(r->cidrs, r->cidrs_count), *p = join(r->ports, r->ports_count);
    int ok = same(r->action, action) && same(h, hosts) && same(c, cidrs) && same(p, ports);
    if (!ok)
        fprintf(stderr, "    rule: %s hosts %s cidrs %s ports %s\n", r->action ? r->action : "(null)", h ? h : "(none)",
                c ? c : "(none)", p ? p : "(none)");
    free(h);
    free(c);
    free(p);
    return ok;
}

/* Two values written as JSON are the same text. */
static int same_json(const redu_json *a, const redu_json *b) {
    char *x = redu_json_text(a), *y = redu_json_text(b);
    int ok = same(x, y);
    redu_free(x);
    redu_free(y);
    return ok;
}

/* ---- changeEgress -------------------------------------------------------------------------------------------------- */

TEST(change_egress_200_put_with_the_policy_as_given_no_idempotency_key_the_answer_and_every_read_show_the_new_rules) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval("fake.connectionsClosed = 3");
    const char *hosts[] = {"PyPI.org."}, *ports[] = {"443"}, *cidrs[] = {"203.0.113.7"};
    redu_egress_rule rules[2];
    memset(rules, 0, sizeof rules);
    rules[0].action = "allow";
    rules[0].hosts = hosts;
    rules[0].hosts_count = 1;
    rules[0].ports = ports;
    rules[0].ports_count = 1;
    rules[1].action = "allow";
    rules[1].cidrs = cidrs;
    rules[1].cidrs_count = 1;
    redu_egress_policy p = {"deny", rules, 2};
    redu_egress_changed *ch;
    T_OK(redu_sandboxes_change_egress(c, id, &p, NULL, &ch, NULL));
    T_ASSERT(t_eval_bool("const s = fake.seen.at(-1); return s.method === 'PUT' && s.path === '/v1/sandboxes/%s/egress'",
                         id));
    T_ASSERT(!t_eval_bool("return 'idempotency-key' in fake.seen.at(-1).headers"));
    /* a port written as digits is sent as a number, as create sends it: C has one type for both */
    T_ASSERT(t_eval_bool(EQ "return eq(fake.seen.at(-1).body, { default_action: 'deny', rules: [{ action: 'allow', "
                            "hosts: ['PyPI.org.'], ports: [443] }, { action: 'allow', cidrs: ['203.0.113.7'] }] })"));
    T_EQ_STR(ch->id, id);
    T_ASSERT(ch->has_connections_closed);
    T_EQ_INT(ch->connections_closed, 3);
    T_EQ_STR(ch->egress.default_action, "deny");
    T_EQ_INT(ch->egress.rules_count, 2);
    T_ASSERT(rule_is(&ch->egress.rules[0], "allow", "pypi.org", NULL, "443"));
    T_ASSERT(rule_is(&ch->egress.rules[1], "allow", NULL, "203.0.113.7/32", NULL));
    T_ASSERT(ch->egress.updated_at);
    redu_sandbox *got;
    T_OK(redu_sandboxes_get(c, id, &got));
    T_ASSERT(got->egress && same_json(got->egress->json, ch->egress.json));
    T_EQ_STR(got->egress->updated_at, ch->egress.updated_at);
    redu_free(got);
    redu_free(ch);
    free(id);
}

TEST(change_egress_allow_alone_sends_only_that_and_removes_every_rule_connections_closed_may_be_null) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox("{ egress: { default_action: 'deny', rules: [{ action: 'allow', ports: [443] }], "
                           "updated_at: new Date().toISOString() } }");
    t_eval("fake.connectionsClosed = null");
    redu_egress_policy p = {"allow", NULL, 0};
    redu_egress_changed *ch;
    T_OK(redu_sandboxes_change_egress(c, id, &p, NULL, &ch, NULL));
    T_ASSERT(t_eval_bool(EQ "return eq(fake.seen.at(-1).body, { default_action: 'allow' })"));
    T_EQ_STR(ch->egress.default_action, "allow");
    T_ASSERT(ch->egress.rules != NULL);
    T_EQ_INT(ch->egress.rules_count, 0);
    T_EQ_INT(ch->has_connections_closed, 0);
    redu_free(ch);
    free(id);
}

TEST(change_egress_a_202_is_waited_on_through_sandbox_egress_rules_id_until_its_200_no_wait_hands_it_back) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    char wf[128];
    snprintf(wf, sizeof wf, "sandbox-egress-rules-%s", id);
    T_EQ_INT(redu_request_kind_of(wf), REDU_REQUEST_CHANGE_EGRESS);
    T_EQ_STR(redu_request_kind_name(REDU_REQUEST_CHANGE_EGRESS), "change_egress");
    T_EQ_INT(redu_request_limit_ms(REDU_REQUEST_CHANGE_EGRESS), 15 * 60000);
    t_eval("fake.pendingEgress = 2");
    redu_egress_policy deny = {"deny", NULL, 0}, allow = {"allow", NULL, 0};
    redu_egress_changed *ch;
    T_OK(redu_sandboxes_change_egress(c, id, &deny, NULL, &ch, NULL));
    T_EQ_STR(ch->egress.default_action, "deny");
    redu_free(ch);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', new RegExp('/requests/%s$')).length", wf), 3);
    t_eval("fake.pendingEgress = 1");
    redu_wait_options o = {0};
    o.no_wait = 1;
    redu_pending *pd;
    T_OK(redu_sandboxes_change_egress(c, id, &allow, &o, &ch, &pd));
    T_NULL(ch);
    T_EQ_STR(pd->workflow_id, wf);
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, wf, 0, &st));
    T_ASSERT(st->done && st->kind == REDU_REQUEST_CHANGE_EGRESS && st->changed);
    T_EQ_STR(st->changed->egress.default_action, "allow");
    T_EQ_STR(st->changed->id, id);
    T_EQ_INT(requests("PUT", "/\\/egress$/"), 2);
    redu_free(st);
    redu_free(pd);
    free(id);
}

TEST(change_egress_no_default_action_refused_before_any_request) {
    redu_client *c = t_client(NULL);
    long long n = seen();
    redu_egress_policy none = {0};
    redu_egress_changed *ch;
    T_ERR(redu_sandboxes_change_egress(c, U, &none, NULL, &ch, NULL), 0, "invalid_argument");
    T_ERR(redu_sandboxes_change_egress(c, U, NULL, NULL, &ch, NULL), 0, "invalid_argument");
    T_EQ_INT(seen(), n);
}

TEST(change_egress_the_routes_refusals_are_thrown_with_their_codes_each_sent_once_busy_unavailable_suspended_ending_not_found) {
    redu_client *c = t_client(NULL);
    redu_egress_policy deny = {"deny", NULL, 0}, allow = {"allow", NULL, 0};
    redu_egress_changed *ch;
    char *id = add_sandbox(NULL);
    t_eval("fake.pendingEgress = 5");
    redu_wait_options o = {0};
    o.no_wait = 1;
    redu_pending *pd;
    T_OK(redu_sandboxes_change_egress(c, id, &deny, &o, &ch, &pd));
    redu_free(pd);
    redu_error *busy = redu_sandboxes_change_egress(c, id, &allow, NULL, &ch, NULL);
    T_ASSERT(busy && busy->status == 409);
    T_EQ_STR(busy->code, "egress_change_busy");
    char wf[128];
    snprintf(wf, sizeof wf, "sandbox-egress-rules-%s", id);
    T_CONTAINS(busy->hint, wf);
    redu_free(busy);
    t_eval("fake.egressChangeOffered = false");
    char *other = add_sandbox(NULL);
    redu_error *off = redu_sandboxes_change_egress(c, other, &deny, NULL, &ch, NULL);
    T_ASSERT(off && is_answer(off, "EGRESS_CHANGE_UNAVAILABLE", 0, 1));
    T_EQ_INT(off->status, 409);
    redu_free(off);
    t_eval("fake.egressChangeOffered = true");
    char *sus = add_sandbox("{ status: 'suspended' }");
    T_ERR(redu_sandboxes_change_egress(c, sus, &deny, NULL, &ch, NULL), 409, "sandbox_suspended");
    char *ending = add_sandbox(NULL);
    t_eval("fake.rows.get('%s').deleting = true", ending);
    T_ERR(redu_sandboxes_change_egress(c, ending, &deny, NULL, &ch, NULL), 409, "sandbox_ending");
    char *theirs = t_eval_str("return fake.addSandbox('proj-b').id");
    T_ERR(redu_sandboxes_change_egress(c, theirs, &deny, NULL, &ch, NULL), 404, "sandbox_not_found");
    T_EQ_INT(requests("PUT", "/\\/egress$/"), 6);
    free(id);
    free(other);
    free(sus);
    free(ending);
    free(theirs);
}

TEST(change_egress_a_policy_the_schema_refuses_is_400_validation_error_with_its_sentence) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    const char *hosts[] = {"a.example.com"}, *cidrs[] = {"192.0.2.0/24"};
    redu_egress_rule rule;
    memset(&rule, 0, sizeof rule);
    rule.action = "allow";
    rule.hosts = hosts;
    rule.hosts_count = 1;
    rule.cidrs = cidrs;
    rule.cidrs_count = 1;
    redu_egress_policy p = {"deny", &rule, 1};
    redu_egress_changed *ch;
    redu_error *e = redu_sandboxes_change_egress(c, id, &p, NULL, &ch, NULL);
    T_ASSERT(e && e->status == 400);
    T_EQ_STR(e->code, "validation_error");
    T_CONTAINS(e->message, "hosts or cidrs, not both");
    redu_free(e);
    free(id);
}

TEST(change_egress_unsupported_not_filtered_sandbox_changing_and_rules_refused_are_thrown_as_they_are) {
    redu_client *c = t_client(NULL);
    const char *names[] = {"EGRESS_CHANGE_UNSUPPORTED", "EGRESS_NOT_FILTERED", "SANDBOX_CHANGING", "EGRESS_REFUSED"};
    redu_egress_policy deny = {"deny", NULL, 0};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        t_eval("fake.nextEgressFailure = ANSWERS.%s", names[i]);
        char *id = add_sandbox(NULL);
        redu_egress_changed *ch;
        redu_error *e = redu_sandboxes_change_egress(c, id, &deny, NULL, &ch, NULL);
        T_ASSERT(e && is_answer(e, names[i], 1, 1));
        redu_free(e);
        free(id);
    }
}

TEST(change_egress_502_outcome_unknown_is_redus_answer_thrown_at_once_and_at_a_requests_end_never_sent_again) {
    redu_client *c = t_client(NULL);
    T_ASSERT(redu_is_sandbox_answer_code("egress_change_outcome_unknown"));
    char *id = add_sandbox(NULL);
    redu_egress_policy deny = {"deny", NULL, 0};
    redu_egress_changed *ch;
    t_eval("fake.nextEgressFailure = ANSWERS.EGRESS_OUTCOME_UNKNOWN");
    T_ERR(redu_sandboxes_change_egress(c, id, &deny, NULL, &ch, NULL), 502, "egress_change_outcome_unknown");
    t_eval("fake.nextEgressFailure = ANSWERS.EGRESS_OUTCOME_UNKNOWN; fake.pendingEgress = 1");
    long long before = requests("GET", "/\\/requests\\//");
    redu_wait_options o = {0};
    o.wait_timeout_ms = REDU_INT(2000);
    redu_error *e = redu_sandboxes_change_egress(c, id, &deny, &o, &ch, NULL);
    T_ASSERT(e && e->status == 502);
    T_EQ_STR(e->code, "egress_change_outcome_unknown");
    char wf[128];
    snprintf(wf, sizeof wf, "sandbox-egress-rules-%s", id);
    T_EQ_STR(e->workflow_id, wf);
    redu_free(e);
    T_EQ_INT(requests("GET", "/\\/requests\\//") - before, 2);
    T_EQ_INT(requests("PUT", "/\\/egress$/"), 2);
    free(id);
}

TEST(change_egress_waiting_past_the_timeout_is_wait_timeout_with_a_hint_not_to_change_the_rules_again) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval("fake.pendingEgress = 1000");
    redu_egress_policy deny = {"deny", NULL, 0};
    redu_wait_options o = {0};
    o.wait_timeout_ms = REDU_INT(30);
    redu_egress_changed *ch;
    redu_error *e = redu_sandboxes_change_egress(c, id, &deny, &o, &ch, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "wait_timeout");
    T_CONTAINS(e->hint, "egress_change_busy");
    redu_free(e);
    free(id);
}

/* ---- volumes at create --------------------------------------------------------------------------------------------- */

TEST(volumes_at_create_sent_as_given_the_sandbox_reads_its_volumes_back_mounted_where_asked_or_at_mnt_volumes_id) {
    redu_client *c = t_client(NULL);
    T_EQ_INT(REDU_SANDBOX_VOLUMES_MAX, 2);
    char *a = t_eval_str("return fake.addVolume('proj-a').id");
    char *b = t_eval_str("return fake.addVolume('proj-a').id");
    char *a_up = upper(a);
    redu_volume_input vols[2];
    memset(vols, 0, sizeof vols);
    vols[0].id = a_up;
    vols[0].mount_path = "/work/";
    vols[0].format = REDU_BOOL(0);
    vols[1].id = b;
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.volumes = vols;
    in.volumes_count = 2;
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(t_eval_bool(EQ "return eq(fake.seen.at(-1).body, { template: 'ubuntu-node', volumes: [{ id: '%s', "
                            "mount_path: '/work/', format: false }, { id: '%s' }] })",
                         a_up, b));
    T_EQ_INT(s->volumes_count, 2);
    T_EQ_STR(s->volumes[0].volume_id, a);
    T_EQ_STR(s->volumes[0].mount_path, "/work");
    T_EQ_STR(s->volumes[0].status, "attached");
    char mnt[128];
    snprintf(mnt, sizeof mnt, "/mnt/volumes/%s", b);
    T_EQ_STR(s->volumes[1].volume_id, b);
    T_EQ_STR(s->volumes[1].mount_path, mnt);
    T_EQ_STR(s->volumes[1].status, "attached");
    redu_sandbox *got;
    T_OK(redu_sandboxes_get(c, s->id, &got));
    T_ASSERT(same_json(redu_json_get(got->json, "volumes"), redu_json_get(s->json, "volumes")));
    T_EQ_INT(got->volumes_count, 2);
    redu_free(got);
    /* deleted, the sandbox lets go of them: a new sandbox can attach them */
    T_OK(redu_sandboxes_delete(c, s->id, NULL, NULL));
    redu_free(s);
    redu_volume_input one = {0};
    one.id = a;
    in.volumes = &one;
    in.volumes_count = 1;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(s->volumes_count == 1);
    T_EQ_STR(s->volumes[0].volume_id, a);
    redu_free(s);
    free(a);
    free(b);
    free(a_up);
}

TEST(volumes_with_a_snapshot_are_refused_before_any_request) {
    redu_client *c = t_client(NULL);
    long long n = seen();
    char *snap = t_eval_str("return fake.addSnapshot('proj-a').id");
    redu_volume_input v = {0};
    v.id = U;
    redu_create_sandbox_input in = {0};
    in.snapshot = snap;
    in.volumes = &v;
    in.volumes_count = 1;
    redu_sandbox *s;
    redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
    T_ASSERT(e && e->status == 0);
    T_EQ_STR(e->code, "invalid_argument");
    T_CONTAINS(e->message, "cannot be given volumes");
    redu_free(e);
    T_EQ_INT(seen(), n);
    free(snap);
}

TEST(volumes_the_schemas_refusals_more_than_2_none_a_system_directory_one_id_twice_two_paths_that_meet) {
    redu_client *c = t_client(NULL);
    char *ids[3];
    for (int i = 0; i < 3; i++) ids[i] = t_eval_str("return fake.addVolume('proj-a').id");
    char *id0_up = upper(ids[0]);
    redu_volume_input three[3], none[1], sys[1], twice[2], meet[2];
    memset(three, 0, sizeof three);
    memset(none, 0, sizeof none);
    memset(sys, 0, sizeof sys);
    memset(twice, 0, sizeof twice);
    memset(meet, 0, sizeof meet);
    for (int i = 0; i < 3; i++) three[i].id = ids[i];
    sys[0].id = ids[0];
    sys[0].mount_path = "/etc/app";
    twice[0].id = ids[0];
    twice[1].id = id0_up;
    meet[0].id = ids[0];
    meet[0].mount_path = "/data";
    meet[1].id = ids[1];
    meet[1].mount_path = "/data/b";
    struct {
        const redu_volume_input *v;
        size_t n;
        const char *message;
    } cases[] = {
        {three, 3, "At most 2 volumes"},
        {none, 0, "volumes lists at least one volume, or is left out"},
        {sys, 1, "mount_path must be outside the system's own directories (/proc, /sys, /dev, /run, /etc, /usr, /bin, "
                 "/sbin, /lib, /lib64, /boot, /var, /tmp) and not /"},
        {twice, 2, "Each volume may be given once"},
        {meet, 2, "Two volumes cannot be mounted at the same place, or one inside the other"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        redu_create_sandbox_input in = {0};
        in.template_name = "ubuntu-node";
        in.volumes = cases[i].v;
        in.volumes_count = cases[i].n;
        redu_sandbox *s;
        redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
        T_ASSERT(e && e->status == 400);
        T_EQ_STR(e->code, "validation_error");
        T_EQ_STR(e->message, cases[i].message);
        redu_free(e);
    }
    for (int i = 0; i < 3; i++) free(ids[i]);
    free(id0_up);
}

TEST(volumes_the_volume_codes_are_thrown_with_their_status_and_hint_each_create_sent_once) {
    redu_client *c = t_client(NULL);
    char *theirs = t_eval_str("return fake.addVolume('proj-b').id");
    char *busy = t_eval_str("return fake.addVolume('proj-a', { status: 'in-use' }).id");
    char *making = t_eval_str("return fake.addVolume('proj-a', { status: 'creating' }).id");
    char *locked = t_eval_str("return fake.addVolume('proj-a', { encrypted: true }).id");
    struct {
        const char *id;
        const char *answer;
    } cases[] = {
        {theirs, "VOLUME_NOT_FOUND"}, {busy, "VOLUME_IN_USE"}, {making, "VOLUME_NOT_AVAILABLE"},
        {locked, "VOLUME_UNSUPPORTED"},
    };
    redu_sandbox *s;
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        redu_volume_input v = {0};
        v.id = cases[i].id;
        redu_create_sandbox_input in = {0};
        in.template_name = "ubuntu-node";
        in.volumes = &v;
        in.volumes_count = 1;
        redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
        T_ASSERT(e && is_answer(e, cases[i].answer, 0, 1));
        redu_free(e);
    }
    t_eval("fake.templateVolumesMax = 1");
    char *v1 = t_eval_str("return fake.addVolume('proj-a').id");
    char *v2 = t_eval_str("return fake.addVolume('proj-a').id");
    redu_volume_input two[2];
    memset(two, 0, sizeof two);
    two[0].id = v1;
    two[1].id = v2;
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.volumes = two;
    in.volumes_count = 2;
    T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), 400, "too_many_volumes");
    t_eval("fake.templateVolumesMax = 2; fake.volumesOffered = false");
    char *v3 = t_eval_str("return fake.addVolume('proj-a').id");
    redu_volume_input one = {0};
    one.id = v3;
    in.volumes = &one;
    in.volumes_count = 1;
    T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), 409, "volumes_unavailable");
    T_EQ_INT(requests("POST", "/^\\/v1\\/sandboxes$/"), 6);
    T_EQ_INT(t_eval_int("return fake.rows.size"), 0);
    free(theirs);
    free(busy);
    free(making);
    free(locked);
    free(v1);
    free(v2);
    free(v3);
}

TEST(volumes_502_volume_attach_failed_is_redus_answer_thrown_at_once_and_at_a_creates_end_with_no_sandbox_made) {
    redu_client *c = t_client(NULL);
    T_ASSERT(redu_is_sandbox_answer_code("volume_attach_failed"));
    char *v = t_eval_str("return fake.addVolume('proj-a').id");
    redu_volume_input vol = {0};
    vol.id = v;
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.volumes = &vol;
    in.volumes_count = 1;
    redu_sandbox *s;
    t_eval("fake.volumeAttachFails = true");
    T_ERR(redu_sandboxes_create(c, &in, NULL, &s, NULL), 502, "volume_attach_failed");
    t_eval("fake.volumeAttachFails = true; fake.pendingReads.create = 1");
    long long before = requests("GET", "/\\/requests\\//");
    redu_create_options o = {0};
    o.wait_timeout_ms = REDU_INT(2000);
    redu_error *later = redu_sandboxes_create(c, &in, &o, &s, NULL);
    T_ASSERT(later);
    T_EQ_STR(later->code, "volume_attach_failed");
    T_ASSERT(later->workflow_id && strncmp(later->workflow_id, "sandbox-create-", 15) == 0);
    redu_free(later);
    T_EQ_INT(requests("GET", "/\\/requests\\//") - before, 2);
    T_EQ_INT(t_eval_int("return fake.rows.size"), 0);
    T_ASSERT(t_eval_bool("return fake.volumes.get('%s').status === 'available'", v));
    free(v);
}

/* ---- resize_range -------------------------------------------------------------------------------------------------- */

static int range_is(const redu_sandbox *s) {
    const redu_resize_range *r = &s->resize_range;
    return s->resize_range_presence == REDU_PRESENT && r->min_vcpus == 1 && r->max_vcpus == 2 &&
           r->min_memory_mb == 1024 && r->max_memory_mb == 2048 && r->memory_step_mb == 256;
}

TEST(resize_range_a_sandboxs_own_range_is_read_on_create_and_get_a_resize_outside_it_is_400_resize_out_of_range) {
    redu_client *c = t_client(NULL);
    t_eval("fake.resizeRange = { min_vcpus: 1, max_vcpus: 2, min_memory_mb: 1024, max_memory_mb: 2048, "
           "memory_step_mb: 256 }");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_sandbox *s, *got, *r;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(range_is(s));
    T_OK(redu_sandboxes_get(c, s->id, &got));
    T_ASSERT(range_is(got));
    redu_free(got);
    redu_resize_input asks[3];
    memset(asks, 0, sizeof asks);
    asks[0].vcpus = REDU_INT(3);
    asks[1].memory_mb = REDU_INT(4096);
    asks[2].memory_mb = REDU_INT(1100);
    for (int i = 0; i < 3; i++) T_ERR(redu_sandboxes_resize(c, s->id, &asks[i], NULL, &r, NULL), 400, "resize_out_of_range");
    redu_resize_input ok = {REDU_INT(2), REDU_INT(1280)};
    T_OK(redu_sandboxes_resize(c, s->id, &ok, NULL, &r, NULL));
    T_ASSERT(r->resize);
    T_EQ_INT(r->resize->to.vcpus, 2);
    T_EQ_INT(r->resize->to.memory_mb, 1280);
    redu_free(r);
    redu_free(s);
}

TEST(resize_range_an_explicit_null_the_platform_reports_it_cannot_be_resized_is_read_as_null_not_as_absent) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox("{ resize_range: null }");
    redu_sandbox *got;
    T_OK(redu_sandboxes_get(c, id, &got));
    T_EQ_INT(got->resize_range_presence, REDU_NULL);
    redu_free(got);
    redu_sandbox_list *l;
    T_OK(redu_sandboxes_list(c, &l));
    int found = 0;
    for (size_t i = 0; i < l->count; i++) {
        if (!strcmp(l->items[i].id, id)) {
            found = 1;
            T_EQ_INT(l->items[i].resize_range_presence, REDU_NULL);
        }
    }
    T_ASSERT(found);
    redu_free(l);
    free(id);
}

TEST(resize_range_without_one_resize_range_is_absent) {
    redu_client *c = t_client(NULL);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_sandbox *s, *got;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_EQ_INT(s->resize_range_presence, REDU_ABSENT);
    T_OK(redu_sandboxes_get(c, s->id, &got));
    T_EQ_INT(got->resize_range_presence, REDU_ABSENT);
    T_ASSERT(!redu_json_get(got->json, "resize_range"));
    redu_free(got);
    redu_free(s);
}

/* ---- storage prices ------------------------------------------------------------------------------------------------ */

TEST(storage_prices_each_templates_price_has_the_storage_rate_and_what_an_hour_and_a_month_paused_or_suspended_cost) {
    redu_client *c = t_client(NULL);
    t_eval("fake.spendCaps = true");
    redu_template_list *tl;
    T_OK(redu_sandboxes_templates(c, &tl));
    T_ASSERT(tl->count >= 1 && tl->items[0].price);
    const redu_sandbox_price *p = tl->items[0].price;
    /* a 1024 MB sandbox paused or suspended: 1 GB at GBP 0.07 per GB-month, a month of 730 hours */
    T_ASSERT(p->has_storage_per_gb_month && p->storage_per_gb_month == 0.07);
    T_ASSERT(p->has_paused_or_suspended_per_hour && p->paused_or_suspended_per_hour == 0.000095);
    T_ASSERT(p->has_paused_or_suspended_per_month && p->paused_or_suspended_per_month == 0.07);
    redu_free(tl);
    /* the resize's price is the same type, at the new size */
    char *id = add_sandbox("{ vcpus: 1, memory_mb: 1024 }");
    redu_resize_input in = {0};
    in.memory_mb = REDU_INT(2048);
    redu_sandbox *r;
    T_OK(redu_sandboxes_resize(c, id, &in, NULL, &r, NULL));
    T_ASSERT(r->price);
    T_ASSERT(r->price->has_paused_or_suspended_per_hour && r->price->paused_or_suspended_per_hour == 0.000191);
    T_ASSERT(r->price->has_paused_or_suspended_per_month && r->price->paused_or_suspended_per_month == 0.14);
    redu_free(r);
    free(id);
}

TEST(egress_volumes_prices_every_new_code_is_one_of_redus_own_answers) {
    const char *codes[] = {"egress_change_unavailable", "egress_change_unsupported", "egress_not_filtered",
                           "sandbox_changing", "egress_change_busy", "egress_rules_refused",
                           "egress_change_outcome_unknown", "volume_not_found", "volume_in_use", "volume_not_available",
                           "volume_unsupported", "too_many_volumes", "volumes_unavailable", "volume_attach_failed",
                           "sandbox_has_volumes"};
    for (size_t i = 0; i < sizeof codes / sizeof *codes; i++) {
        if (!redu_is_sandbox_answer_code(codes[i])) T_FAIL("%s is not one of redu's own answers", codes[i]);
    }
}

/* ---- prices of templates ------------------------------------------------------------------------------------------- */

TEST(templates_with_billing_each_template_has_its_price) {
    redu_client *c = t_client(NULL);
    t_eval("fake.spendCaps = true");
    redu_template_list *tl;
    T_OK(redu_sandboxes_templates(c, &tl));
    T_ASSERT(tl->count >= 1);
    const redu_sandbox_price *p = tl->items[0].price;
    T_ASSERT(p);
    T_EQ_STR(p->currency, "GBP");
    T_ASSERT(p->cpu_per_vcpu_hour_busy == 0.038);
    T_ASSERT(p->memory_per_gb_hour == 0.012);
    T_ASSERT(p->included_disk_gb == 10);
    /* a 1 vCPU / 1 GB sandbox costs GBP 0.012 an hour idle and GBP 0.05 an hour busy */
    T_ASSERT(p->idle_per_hour == 0.012);
    T_ASSERT(p->busy_per_hour == 0.05);
    redu_free(tl);
}

TEST(templates_without_billing_have_no_price) {
    redu_client *c = t_client(NULL);
    redu_template_list *tl;
    T_OK(redu_sandboxes_templates(c, &tl));
    T_ASSERT(tl->count >= 1);
    T_NULL(tl->items[0].price);
    redu_free(tl);
}

/* ---- egress rules at create ---------------------------------------------------------------------------------------- */

TEST(egress_at_create_the_policy_is_sent_as_given_and_every_read_shows_it_as_redu_normalized_it_with_when_it_was_set) {
    redu_client *c = t_client(NULL);
    const char *hosts[] = {"PyPI.org.", "*.pythonhosted.org"}, *p443[] = {"443"};
    const char *cidrs[] = {"198.51.100.0/24", "203.0.113.7"}, *range[] = {"8000-8999"};
    redu_egress_rule rules[2];
    memset(rules, 0, sizeof rules);
    rules[0].action = "allow";
    rules[0].hosts = hosts;
    rules[0].hosts_count = 2;
    rules[0].ports = p443;
    rules[0].ports_count = 1;
    rules[1].action = "allow";
    rules[1].cidrs = cidrs;
    rules[1].cidrs_count = 2;
    rules[1].ports = range;
    rules[1].ports_count = 1;
    redu_egress_policy p = {"deny", rules, 2};
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.egress = &p;
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    /* a port written as digits is sent as a number: C has one type for both */
    T_ASSERT(t_eval_bool(EQ "return eq(fake.requestsTo('POST', /^\\/v1\\/sandboxes$/)[0].body.egress, { default_action: "
                            "'deny', rules: [{ action: 'allow', hosts: ['PyPI.org.', '*.pythonhosted.org'], ports: [443] "
                            "}, { action: 'allow', cidrs: ['198.51.100.0/24', '203.0.113.7'], ports: ['8000-8999'] }] })"));
    T_ASSERT(s->egress);
    T_EQ_STR(s->egress->default_action, "deny");
    T_EQ_INT(s->egress->rules_count, 2);
    T_ASSERT(rule_is(&s->egress->rules[0], "allow", "pypi.org,*.pythonhosted.org", NULL, "443"));
    T_ASSERT(rule_is(&s->egress->rules[1], "allow", NULL, "198.51.100.0/24,203.0.113.7/32", "8000-8999"));
    T_EQ_STR(s->egress->updated_at, s->created_at);
    redu_sandbox *got;
    T_OK(redu_sandboxes_get(c, s->id, &got));
    T_ASSERT(got->egress && same_json(got->egress->json, s->egress->json));
    T_EQ_STR(got->egress->default_action, "deny");
    T_EQ_INT(got->egress->rules_count, 2);
    T_ASSERT(rule_is(&got->egress->rules[0], "allow", "pypi.org,*.pythonhosted.org", NULL, "443"));
    T_ASSERT(rule_is(&got->egress->rules[1], "allow", NULL, "198.51.100.0/24,203.0.113.7/32", "8000-8999"));
    T_EQ_STR(got->egress->updated_at, s->created_at);
    redu_free(got);
    redu_free(s);
}

TEST(egress_at_create_a_sandbox_made_without_rules_reads_allow_all_with_no_time_no_egress_field_is_sent) {
    redu_client *c = t_client(NULL);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(s->egress);
    T_EQ_STR(s->egress->default_action, "allow");
    T_EQ_INT(s->egress->rules_count, 0);
    T_NULL(s->egress->updated_at);
    T_ASSERT(!t_eval_bool("return 'egress' in fake.requestsTo('POST', /^\\/v1\\/sandboxes$/)[0].body"));
    redu_free(s);
}

TEST(egress_at_create_rules_refused_as_written_400_validation_error_with_the_schemas_own_sentence_and_where) {
    redu_client *c = t_client(NULL);
    const char *hosts[] = {"a.example"}, *cidrs[] = {"192.0.2.0/24"};
    redu_egress_rule rule;
    memset(&rule, 0, sizeof rule);
    rule.action = "deny";
    rule.hosts = hosts;
    rule.hosts_count = 1;
    rule.cidrs = cidrs;
    rule.cidrs_count = 1;
    redu_egress_policy p = {"allow", &rule, 1};
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.egress = &p;
    redu_sandbox *s;
    redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 400);
    T_EQ_STR(e->code, "validation_error");
    T_EQ_STR(e->message, "A rule gives hosts or cidrs, not both: write two rules");
    char *where = redu_json_text(redu_json_get(redu_json_at(e->details, 0), "path"));
    T_EQ_STR(where, "[\"egress\",\"rules\",0]");
    redu_free(where);
    redu_free(e);
}

TEST(egress_at_create_a_create_from_a_snapshot_takes_egress_rules_too) {
    redu_client *c = t_client(NULL);
    char *snap = t_eval_str("return fake.addSnapshot('proj-a').id");
    redu_egress_policy p = {"deny", NULL, 0};
    redu_create_sandbox_input in = {0};
    in.snapshot = snap;
    in.egress = &p;
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(s->egress);
    T_EQ_STR(s->egress->default_action, "deny");
    T_EQ_INT(s->egress->rules_count, 0);
    T_EQ_STR(s->egress->updated_at, s->created_at);
    redu_free(s);
    free(snap);
}

/* ---- the connection log -------------------------------------------------------------------------------------------- */

/* The events the follow hands out, their seqs (or hosts) joined with commas (malloc'd). */
static char *collect(redu_client *c, const char *id, const redu_egress_log_options *o, int hosts) {
    redu_egress_events *it;
    T_OK(redu_sandboxes_egress_events(c, id, o, &it));
    char *out = calloc(1, 4096);
    for (;;) {
        const redu_egress_event *ev;
        redu_error *e = redu_egress_events_next(it, &ev);
        if (e) {
            redu_egress_events_free(it);
            free(out);
            T_FAIL("egress events: %d %s: %s", e->status, e->code, e->message);
        }
        if (!ev) break;
        if (*out) strcat(out, ",");
        if (hosts) strcat(out, ev->host ? ev->host : "(null)");
        else snprintf(out + strlen(out), 4096 - strlen(out), "%lld", (long long)ev->seq);
    }
    redu_egress_events_free(it);
    return out;
}

TEST(egress_log_since_and_limit_in_the_query_one_page_as_redu_answers_it_other_records_scanned_past) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval(CONNECT "fake.logEgress('%s', [connect('pypi.org'), 'other', { type: 'denied', connect_seq: 1, rule: "
                   "'default' }, 'other'])",
           id);
    redu_egress_log_options o = {REDU_INT(0), REDU_INT(10)};
    redu_egress_log_page *page;
    T_OK(redu_sandboxes_egress_log(c, id, &o, &page));
    T_ASSERT(t_eval_bool("const q = fake.seen.at(-1).query; return q.get('since') === '0' && q.get('limit') === '10'"));
    T_EQ_INT(page->count, 2);
    T_EQ_STR(page->events[0].type, "connect");
    T_EQ_INT(page->events[0].seq, 1);
    T_EQ_STR(page->events[1].type, "denied");
    T_EQ_INT(page->events[1].seq, 3);
    T_EQ_INT(page->next_since, 4);
    T_ASSERT(page->has_more && !page->more);
    const redu_egress_event *d = &page->events[1];
    T_ASSERT(d->rule_default && !d->has_rule);
    T_ASSERT(d->has_connect_seq && d->connect_seq == 1);
    const redu_egress_event *k = &page->events[0];
    T_EQ_STR(k->host, "pypi.org");
    T_NULL(k->claimed_host);
    T_EQ_STR(k->address, "198.51.100.7");
    T_NULL(k->requested_address);
    T_ASSERT(k->has_port && k->port == 443);
    T_EQ_STR(k->protocol, "tls");
    T_ASSERT(k->at);
    redu_free(page);
    free(id);
}

TEST(egress_log_limit_cuts_a_page_more_true_the_next_page_starts_from_next_since) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval(CONNECT "fake.logEgress('%s', [connect('a.example'), connect('b.example'), connect('c.example')])", id);
    redu_egress_log_options o = {0};
    o.limit = REDU_INT(2);
    redu_egress_log_page *p1, *p2;
    T_OK(redu_sandboxes_egress_log(c, id, &o, &p1));
    T_EQ_INT(p1->count, 2);
    T_EQ_INT(p1->events[0].seq, 1);
    T_EQ_INT(p1->events[1].seq, 2);
    T_ASSERT(p1->has_more && p1->more);
    o.since = REDU_INT(p1->next_since);
    T_OK(redu_sandboxes_egress_log(c, id, &o, &p2));
    T_EQ_INT(p2->count, 1);
    T_EQ_INT(p2->events[0].seq, 3);
    T_ASSERT(p2->has_more && !p2->more);
    T_ASSERT(t_eval_bool("return fake.seen.at(-1).query.get('since') === '2'"));
    redu_free(p1);
    redu_free(p2);
    free(id);
}

TEST(egress_log_a_202_and_a_dropped_answer_are_read_again_404_sandbox_not_found_a_bad_since_is_refused_before_sending) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval("fake.pendingWave.egressLog = 1; fake.inject({ method: 'GET', path: /\\/egress\\/log$/, drop: true })");
    redu_egress_log_page *page;
    T_OK(redu_sandboxes_egress_log(c, id, NULL, &page));
    T_EQ_INT(page->count, 0);
    redu_free(page);
    T_EQ_INT(requests("GET", "/\\/egress\\/log$/"), 3);
    char *theirs = t_eval_str("return fake.addSandbox('proj-b').id");
    T_ERR(redu_sandboxes_egress_log(c, theirs, NULL, &page), 404, "sandbox_not_found");
    long long n = seen();
    redu_egress_log_options bad_since = {REDU_INT(-1), {0, 0}}, bad_limit = {{0, 0}, REDU_INT(0)};
    T_ERR(redu_sandboxes_egress_log(c, id, &bad_since, &page), 0, "invalid_argument");
    T_ERR(redu_sandboxes_egress_log(c, id, &bad_limit, &page), 0, "invalid_argument");
    T_EQ_INT(seen(), n);
    free(theirs);
    free(id);
}

/* The audit log's test of the same rule, for the connection log: both share the account's log reads. */
TEST(egress_log_a_429_too_many_log_reads_is_read_again_after_its_retry_after) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval(CONNECT "fake.logEgress('%s', [connect('a.example'), connect('b.example')])", id);
    t_eval("const a = ANSWERS.AUDIT_LOG_READS; fake.inject({ method: 'GET', path: /\\/egress\\/log$/, respond: { "
           "status: 429, headers: { 'retry-after': '1' }, json: { error: { code: a.code, message: a.message, hint: "
           "a.hint } } } })");
    long long t0 = now_ms();
    redu_egress_log_page *page;
    T_OK(redu_sandboxes_egress_log(c, id, NULL, &page));
    T_EQ_INT(page->count, 2);
    redu_free(page);
    T_ASSERT(now_ms() - t0 >= 900);
    t_eval("const a = ANSWERS.AUDIT_LOG_READS; fake.inject({ method: 'GET', path: /\\/egress\\/log$/, times: 3, "
           "respond: { status: 429, headers: { 'retry-after': '0' }, json: { error: { code: a.code, message: a.message "
           "} } } })");
    T_ERR(redu_sandboxes_egress_log(c, id, NULL, &page), 429, "too_many_log_reads");
    free(id);
}

TEST(egress_events_follows_next_since_page_after_page_every_event_once_and_in_order_to_more_false) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval(CONNECT "fake.logEgress('%s', [connect('a.example'), 'other', connect('b.example'), { type: 'closed', "
                   "connect_seq: 1, bytes_out: 10, bytes_in: 20, duration_ms: 5 }, connect('c.example')])",
           id);
    redu_egress_log_options o = {0};
    o.limit = REDU_INT(2);
    char *seqs = collect(c, id, &o, 0);
    T_EQ_STR(seqs, "1,3,4,5");
    free(seqs);
    /* the second page ends the log (more: false): no third request */
    T_ASSERT(t_eval_bool(EQ "return eq(fake.requestsTo('GET', /\\/egress\\/log$/).map((r) => r.query.get('since')), "
                            "['0', '3'])"));
    T_ASSERT(t_eval_bool("return fake.requestsTo('GET', /\\/egress\\/log$/).every((r) => r.query.get('limit') === '2')"));
    /* a closed event's own fields */
    redu_egress_log_options from3 = {REDU_INT(3), REDU_INT(1)};
    redu_egress_log_page *page;
    T_OK(redu_sandboxes_egress_log(c, id, &from3, &page));
    T_ASSERT(page->count == 1);
    const redu_egress_event *e = &page->events[0];
    T_EQ_STR(e->type, "closed");
    T_ASSERT(e->has_connect_seq && e->connect_seq == 1);
    T_ASSERT(e->has_bytes_out && e->bytes_out == 10);
    T_ASSERT(e->has_bytes_in && e->bytes_in == 20);
    T_ASSERT(e->has_duration_ms && e->duration_ms == 5);
    redu_free(page);
    free(id);
}

TEST(egress_events_an_empty_page_that_says_more_true_a_stretch_of_records_that_are_not_connections_is_followed) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval(CONNECT "fake.egressScanMax = 3; fake.logEgress('%s', ['other', 'other', 'other', 'other', "
                   "connect('late.example')])",
           id);
    char *hosts = collect(c, id, NULL, 1);
    T_EQ_STR(hosts, "late.example");
    free(hosts);
    T_EQ_INT(requests("GET", "/\\/egress\\/log$/"), 2);
    T_ASSERT(t_eval_bool(EQ "return eq(fake.requestsTo('GET', /\\/egress\\/log$/).map((r) => r.query.get('since')), "
                            "['0', '3'])"));
    free(id);
}

TEST(egress_events_an_empty_log_no_events_one_request) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    char *seqs = collect(c, id, NULL, 0);
    T_EQ_STR(seqs, "");
    free(seqs);
    T_EQ_INT(requests("GET", "/\\/egress\\/log$/"), 1);
    free(id);
}

TEST(egress_events_since_the_follow_starts_after_it) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval(CONNECT "fake.logEgress('%s', [connect('a.example'), connect('b.example'), connect('c.example')])", id);
    redu_egress_log_options o = {0};
    o.since = REDU_INT(2);
    char *seqs = collect(c, id, &o, 0);
    T_EQ_STR(seqs, "3");
    free(seqs);
    free(id);
}

TEST(egress_events_an_answer_without_more_ends_at_its_first_empty_page) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval(CONNECT "const path = new RegExp('/%s/egress/log$'); "
                   "fake.inject({ method: 'GET', path, respond: { status: 200, json: { events: [{ "
                   "...connect('a.example'), seq: 1, at: null }], next_since: 1 } } }); "
                   "fake.inject({ method: 'GET', path, respond: { status: 200, json: { events: [], next_since: 1 } } })",
           id);
    char *seqs = collect(c, id, NULL, 0);
    T_EQ_STR(seqs, "1");
    free(seqs);
    T_EQ_INT(requests("GET", "/\\/egress\\/log$/"), 2);
    free(id);
}

TEST(egress_events_the_no_loop_guard_a_next_since_that_does_not_move_past_since_ends_the_follow_with_no_event_twice) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    /* a broken answer, the same each time: more: true, and next_since stuck at 7 */
    t_eval(CONNECT "fake.inject({ method: 'GET', path: new RegExp('/%s/egress/log$'), times: 50, respond: { status: "
                   "200, json: { events: [{ ...connect('a.example'), seq: 7, at: null }], next_since: 7, more: true } "
                   "} })",
           id);
    char *seqs = collect(c, id, NULL, 0);
    T_EQ_STR(seqs, "7");
    free(seqs);
    /* since=0 answered next_since 7 (moved: asked again), since=7 answered next_since 7 again (stuck: ended) */
    T_ASSERT(t_eval_bool(EQ "return eq(fake.requestsTo('GET', /\\/egress\\/log$/).map((r) => r.query.get('since')), "
                            "['0', '7'])"));
    free(id);
}

TEST(egress_events_a_next_since_that_goes_backwards_ends_the_follow_too) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval("const path = new RegExp('/%s/egress/log$'); "
           "fake.inject({ method: 'GET', path, respond: { status: 200, json: { events: [], next_since: 3, more: true } "
           "} }); "
           "fake.inject({ method: 'GET', path, times: 50, respond: { status: 200, json: { events: [], next_since: 1, "
           "more: true } } })",
           id);
    char *seqs = collect(c, id, NULL, 0);
    T_EQ_STR(seqs, "");
    free(seqs);
    T_EQ_INT(requests("GET", "/\\/egress\\/log$/"), 2);
    free(id);
}

/* ---- create: size and private network ------------------------------------------------------------------------------ */

TEST(create_size_and_network_id_are_sent_as_given_and_the_sandbox_reads_them_back) {
    redu_client *c = t_client(NULL);
    char *net = t_eval_str("return fake.addNetwork('proj-a').id");
    char *net_up = upper(net);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.vcpus = REDU_INT(2);
    in.memory_mb = REDU_INT(2048);
    in.disk_gb = REDU_INT(8);
    in.network_id = net_up;
    redu_sandbox *s, *again;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(t_eval_bool(EQ "return eq(fake.seen.at(-1).body, { template: 'ubuntu-node', vcpus: 2, memory_mb: 2048, "
                            "disk_gb: 8, network_id: '%s' })",
                         net_up));
    T_ASSERT(s->has_vcpus && s->vcpus == 2 && s->has_memory_mb && s->memory_mb == 2048 && s->has_disk_gb &&
             s->disk_gb == 8);
    T_EQ_STR(s->network_id, net);
    T_OK(redu_sandboxes_get(c, s->id, &again));
    T_ASSERT(again->vcpus == 2 && again->memory_mb == 2048 && again->disk_gb == 8);
    T_EQ_STR(again->network_id, net);
    redu_free(again);
    redu_free(s);
    free(net);
    free(net_up);
}

TEST(create_size_left_out_nothing_more_is_sent_and_the_sandbox_has_its_templates_size) {
    redu_client *c = t_client(NULL);
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    redu_sandbox *s;
    T_OK(redu_sandboxes_create(c, &in, NULL, &s, NULL));
    T_ASSERT(t_eval_bool(EQ "return eq(fake.seen.at(-1).body, { template: 'ubuntu-node' })"));
    T_ASSERT(s->vcpus == 1 && s->memory_mb == 1024 && s->disk_gb == 4);
    T_NULL(s->network_id);
    redu_free(s);
}

TEST(create_size_a_size_with_a_snapshot_and_public_with_network_id_are_refused_before_any_request) {
    redu_client *c = t_client(NULL);
    long long n = seen();
    char *snap = t_eval_str("return fake.addSnapshot('proj-a').id");
    redu_create_sandbox_input in = {0};
    in.snapshot = snap;
    in.vcpus = REDU_INT(2);
    redu_sandbox *s;
    redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
    T_ASSERT(e && e->status == 0);
    T_CONTAINS(e->message, "snapshot's size");
    redu_free(e);
    char *net = t_eval_str("return fake.addNetwork('proj-a').id");
    redu_create_sandbox_input pub = {0};
    pub.template_name = "ubuntu-node";
    pub.is_public = REDU_BOOL(1);
    pub.network_id = net;
    e = redu_sandboxes_create(c, &pub, NULL, &s, NULL);
    T_ASSERT(e && e->status == 0);
    T_CONTAINS(e->message, "public or network_id");
    redu_free(e);
    T_EQ_INT(seen(), n);
    /* public: false with a network is the API's to take */
    char *net2 = t_eval_str("return fake.addNetwork('proj-a').id");
    pub.is_public = REDU_BOOL(0);
    pub.network_id = net2;
    T_OK(redu_sandboxes_create(c, &pub, NULL, &s, NULL));
    redu_free(s);
    free(snap);
    free(net);
    free(net2);
}

TEST(create_size_sizes_outside_the_apis_bounds_400_validation_error_with_the_schemas_own_sentence) {
    redu_client *c = t_client(NULL);
    for (int i = 0; i < 4; i++) {
        redu_create_sandbox_input in = {0};
        in.template_name = "ubuntu-node";
        const char *message = NULL;
        switch (i) {
        case 0: in.vcpus = REDU_INT(5); message = "vcpus is 1 to 4"; break;
        case 1: in.memory_mb = REDU_INT(3000); message = "memory_mb is one of 1024, 2048, 4096, 8192"; break;
        case 2: in.disk_gb = REDU_INT(11); message = "disk_gb is 1 to 10"; break;
        default:
            in.network_id = "not-a-uuid";
            message = "network_id is the id of one of your private networks (see GET /v1/private_networks)";
            break;
        }
        redu_sandbox *s;
        redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
        T_ASSERT(e);
        T_EQ_INT(e->status, 400);
        T_EQ_STR(e->code, "validation_error");
        T_EQ_STR(e->message, message);
        redu_free(e);
    }
}

TEST(create_size_404_network_not_found_409_network_unusable_and_400_size_unsupported_are_thrown_with_their_codes_sent_once) {
    redu_client *c = t_client(NULL);
    char *theirs = t_eval_str("return fake.addNetwork('proj-b').id");
    redu_create_sandbox_input in = {0};
    in.template_name = "ubuntu-node";
    in.network_id = theirs;
    redu_sandbox *s;
    redu_error *e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "network_not_found");
    redu_free(e);
    char *no_v4 = t_eval_str("return fake.addNetwork('proj-a', false).id");
    in.network_id = no_v4;
    e = redu_sandboxes_create(c, &in, NULL, &s, NULL);
    T_ASSERT(e && e->status == 409 && is_answer(e, "NETWORK_UNUSABLE", 0, 1));
    redu_free(e);
    t_eval("fake.sizeUnsupported = true");
    redu_create_sandbox_input big = {0};
    big.template_name = "ubuntu-node";
    big.vcpus = REDU_INT(4);
    e = redu_sandboxes_create(c, &big, NULL, &s, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "size_unsupported");
    redu_free(e);
    T_EQ_INT(requests("POST", "/^\\/v1\\/sandboxes$/"), 3);
    free(theirs);
    free(no_v4);
}

/* ---- resize -------------------------------------------------------------------------------------------------------- */

TEST(resize_200_the_sandbox_at_its_new_size_resize_from_and_to_the_price_at_that_size_only_the_fields_given_are_sent) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox("{ vcpus: 1, memory_mb: 1024, disk_gb: 4 }");
    redu_resize_input in = {0};
    in.vcpus = REDU_INT(2);
    redu_sandbox *r;
    T_OK(redu_sandboxes_resize(c, id, &in, NULL, &r, NULL));
    T_ASSERT(t_eval_bool(EQ "return eq(fake.seen.at(-1).body, { vcpus: 2 })"));
    T_ASSERT(!t_eval_bool("return 'idempotency-key' in fake.seen.at(-1).headers"));
    T_ASSERT(r->resize);
    T_EQ_INT(r->resize->from.vcpus, 1);
    T_EQ_INT(r->resize->from.memory_mb, 1024);
    T_EQ_INT(r->resize->to.vcpus, 2);
    T_EQ_INT(r->resize->to.memory_mb, 1024);
    T_EQ_STR(r->id, id);
    T_ASSERT(r->vcpus == 2 && r->memory_mb == 1024 && r->disk_gb == 4);
    T_ASSERT(r->price);
    T_EQ_STR(r->price->currency, "GBP");
    T_ASSERT(r->price->busy_per_hour == 0.088);
    redu_free(r);
    redu_resize_input mem = {0};
    mem.memory_mb = REDU_INT(2048);
    T_OK(redu_sandboxes_resize(c, id, &mem, NULL, &r, NULL));
    T_ASSERT(t_eval_bool(EQ "return eq(fake.seen.at(-1).body, { memory_mb: 2048 })"));
    T_ASSERT(r->resize && r->resize->to.vcpus == 2 && r->resize->to.memory_mb == 2048);
    redu_free(r);
    redu_sandbox *got;
    T_OK(redu_sandboxes_get(c, id, &got));
    T_EQ_INT(got->memory_mb, 2048);
    T_NULL(got->resize);
    redu_free(got);
    free(id);
}

TEST(resize_a_202_is_waited_on_through_sandbox_resize_id_until_its_200_no_wait_hands_it_back) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox("{ vcpus: 1, memory_mb: 1024 }");
    char wf[128];
    snprintf(wf, sizeof wf, "sandbox-resize-%s", id);
    T_EQ_INT(redu_request_kind_of(wf), REDU_REQUEST_RESIZE);
    T_EQ_INT(redu_request_limit_ms(REDU_REQUEST_RESIZE), 20 * 60000);
    t_eval("fake.pendingResize = 2");
    redu_resize_input big = {REDU_INT(4), REDU_INT(4096)};
    redu_sandbox *r;
    T_OK(redu_sandboxes_resize(c, id, &big, NULL, &r, NULL));
    T_ASSERT(r->resize && r->resize->to.vcpus == 4 && r->resize->to.memory_mb == 4096);
    T_ASSERT(r->price);
    redu_free(r);
    T_EQ_INT(t_eval_int("return fake.requestsTo('GET', new RegExp('/requests/%s$')).length", wf), 3);
    t_eval("fake.pendingResize = 1");
    redu_resize_input one = {0};
    one.vcpus = REDU_INT(1);
    redu_wait_options o = {0};
    o.no_wait = 1;
    redu_pending *pd;
    T_OK(redu_sandboxes_resize(c, id, &one, &o, &r, &pd));
    T_NULL(r);
    T_EQ_STR(pd->workflow_id, wf);
    redu_request_state *st;
    T_OK(redu_wait_for_request(c, pd->workflow_id, 0, &st));
    T_ASSERT(st->done && st->kind == REDU_REQUEST_RESIZE && st->sandbox && st->sandbox->vcpus == 1);
    redu_free(st);
    redu_free(pd);
    free(id);
}

TEST(resize_no_field_refused_before_any_request) {
    redu_client *c = t_client(NULL);
    long long n = seen();
    redu_resize_input none = {0};
    redu_sandbox *r;
    T_ERR(redu_sandboxes_resize(c, U, &none, NULL, &r, NULL), 0, "invalid_argument");
    T_ERR(redu_sandboxes_resize(c, U, NULL, NULL, &r, NULL), 0, "invalid_argument");
    T_EQ_INT(seen(), n);
}

TEST(resize_the_routes_refusals_are_thrown_with_their_codes_not_available_busy_ending_limit_out_of_bounds) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    redu_resize_input two = {0}, three = {0}, huge = {0};
    two.vcpus = REDU_INT(2);
    three.vcpus = REDU_INT(3);
    huge.memory_mb = REDU_INT(9000);
    redu_sandbox *r;
    t_eval("fake.resizeOffered = false");
    T_ERR(redu_sandboxes_resize(c, id, &two, NULL, &r, NULL), 409, "resize_not_available");
    t_eval("fake.resizeOffered = true; fake.pendingResize = 5");
    redu_wait_options o = {0};
    o.no_wait = 1;
    redu_pending *pd;
    T_OK(redu_sandboxes_resize(c, id, &two, &o, &r, &pd));
    redu_free(pd);
    redu_error *busy = redu_sandboxes_resize(c, id, &three, NULL, &r, NULL);
    T_ASSERT(busy && busy->status == 409);
    T_EQ_STR(busy->code, "resize_busy");
    char wf[128];
    snprintf(wf, sizeof wf, "sandbox-resize-%s", id);
    T_CONTAINS(busy->hint, wf);
    redu_free(busy);
    char *other = add_sandbox(NULL);
    t_eval("fake.sizeChanges.set('%s', 100)", other);
    T_ERR(redu_sandboxes_resize(c, other, &two, NULL, &r, NULL), 429, "resize_limit_reached");
    t_eval("fake.rows.get('%s').deleting = true", other);
    redu_error *e = redu_sandboxes_resize(c, other, &two, NULL, &r, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "sandbox_ending");
    redu_free(e);
    char *third = add_sandbox(NULL);
    e = redu_sandboxes_resize(c, third, &huge, NULL, &r, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "validation_error");
    T_EQ_STR(e->message, "memory_mb is 1024 to 8192");
    redu_free(e);
    free(id);
    free(other);
    free(third);
}

TEST(resize_400_resize_out_of_range_409_resize_refused_and_quota_exceeded_are_thrown_as_they_are) {
    redu_client *c = t_client(NULL);
    const char *names[] = {"RESIZE_OUT_OF_RANGE", "RESIZE_REFUSED", "SANDBOX_QUOTA_EXCEEDED"};
    redu_resize_input two = {0};
    two.vcpus = REDU_INT(2);
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        t_eval("fake.nextResizeFailure = ANSWERS.%s", names[i]);
        char *id = add_sandbox(NULL);
        redu_sandbox *r;
        redu_error *e = redu_sandboxes_resize(c, id, &two, NULL, &r, NULL);
        T_ASSERT(e && is_answer(e, names[i], 1, 0));
        redu_free(e);
        free(id);
    }
}

TEST(resize_502_failed_incomplete_and_outcome_unknown_are_redus_answers_thrown_at_once_or_at_a_requests_end) {
    redu_client *c = t_client(NULL);
    const char *names[] = {"RESIZE_FAILED", "RESIZE_INCOMPLETE", "RESIZE_OUTCOME_UNKNOWN"};
    redu_resize_input two = {0};
    two.vcpus = REDU_INT(2);
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        char *code = t_eval_str("return ANSWERS.%s.code", names[i]);
        T_ASSERT(redu_is_sandbox_answer_code(code));
        char *id = add_sandbox(NULL);
        redu_sandbox *r;
        t_eval("fake.nextResizeFailure = ANSWERS.%s", names[i]);
        redu_error *e = redu_sandboxes_resize(c, id, &two, NULL, &r, NULL);
        T_ASSERT(e);
        T_EQ_STR(e->code, code);
        redu_free(e);
        t_eval("fake.nextResizeFailure = ANSWERS.%s; fake.pendingResize = 1", names[i]);
        long long before = requests("GET", "/\\/requests\\//");
        /* a short wait: a 502 taken for a lost answer would be read again until the wait's end */
        redu_wait_options o = {0};
        o.wait_timeout_ms = REDU_INT(2000);
        e = redu_sandboxes_resize(c, id, &two, &o, &r, NULL);
        T_ASSERT(e);
        T_EQ_STR(e->code, code);
        char wf[128];
        snprintf(wf, sizeof wf, "sandbox-resize-%s", id);
        T_EQ_STR(e->workflow_id, wf);
        redu_free(e);
        /* read twice: the 202, then the failure, never again as a lost answer */
        T_EQ_INT(requests("GET", "/\\/requests\\//") - before, 2);
        free(code);
        free(id);
    }
    T_EQ_INT(requests("POST", "/\\/resize$/"), 6);
}

TEST(resize_waiting_past_the_timeout_is_wait_timeout_with_a_hint_not_to_resize_again) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox(NULL);
    t_eval("fake.pendingResize = 1000");
    redu_resize_input two = {0};
    two.vcpus = REDU_INT(2);
    redu_wait_options o = {0};
    o.wait_timeout_ms = REDU_INT(30);
    redu_sandbox *r;
    redu_error *e = redu_sandboxes_resize(c, id, &two, &o, &r, NULL);
    T_ASSERT(e);
    T_EQ_STR(e->code, "wait_timeout");
    T_CONTAINS(e->hint, "resize_busy");
    redu_free(e);
    free(id);
}

TEST(resize_every_new_code_is_one_of_redus_own_answers) {
    const char *codes[] = {"resize_not_available", "resize_out_of_range", "resize_refused", "resize_failed",
                           "resize_incomplete", "resize_outcome_unknown", "resize_limit_reached", "resize_busy",
                           "size_unsupported", "network_not_found", "network_unusable",
                           "security_group_quota_exceeded", "event_log_unreadable", "too_many_log_reads"};
    for (size_t i = 0; i < sizeof codes / sizeof *codes; i++) {
        if (!redu_is_sandbox_answer_code(codes[i])) T_FAIL("%s is not one of redu's own answers", codes[i]);
    }
}

TEST(free_sandbox_a_resize_of_it_is_403_free_sandbox_size_thrown_at_once_never_sent_again_and_its_size_stays) {
    redu_client *c = t_client(NULL);
    char *id = add_sandbox("{ free: true, vcpus: 1, memory_mb: 1024 }");
    redu_resize_input two = {0};
    two.vcpus = REDU_INT(2);
    redu_sandbox *r;
    redu_error *e = redu_sandboxes_resize(c, id, &two, NULL, &r, NULL);
    T_ASSERT(e);
    T_EQ_INT(e->status, 403);
    T_EQ_STR(e->code, "free_sandbox_size");
    T_CONTAINS(e->hint, "paid copy");
    redu_free(e);
    T_EQ_INT(requests("POST", "/\\/resize$/"), 1);
    redu_sandbox *got;
    T_OK(redu_sandboxes_get(c, id, &got));
    T_ASSERT(got->vcpus == 1 && got->memory_mb == 1024 && got->is_free);
    redu_free(got);
    free(id);
}
