#include "centre-internal.h"
#include <ctype.h>
#include <string.h>

static bool id_ok(const char *s)
{
    return s && *s && strlen(s) <= 128 &&
           strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-") ==
               strlen(s);
}

static int fetch(mongoc_collection_t *collection, const bson_t *q, const bson_t *opts, bson_t *doc)
{
    mongoc_cursor_t *cursor = mongoc_collection_find_with_opts(collection, q, opts, NULL);
    const bson_t *row;
    int rc = 0;
    if (mongoc_cursor_next(cursor, &row)) {
        bson_copy_to(row, doc);
        rc = 1;
    } else {
        bson_init(doc);
        if (mongoc_cursor_error(cursor, NULL))
            rc = -1;
    }
    mongoc_cursor_destroy(cursor);
    return rc;
}
static void nonce(char out[25])
{
    bson_oid_t id;
    bson_oid_init(&id, NULL);
    bson_oid_to_string(&id, out);
}
static bool snapshot_claim(smsf_lane_t *l, const bson_t *a)
{
    const char *id = smsf_text(a, "attemptId"), *mid = smsf_text(a, "messageId"),
               *mode = smsf_text(a, "action");
    const char *number = smsf_text(a, "recipient.digits"), *tp = smsf_text(a, "mtTpdu");
    const char *gw = smsf_text(a, "gatewayId"), *domain = smsf_text(a, "domain"),
               *sc = smsf_text(a, "scAddress.digits");
    int64_t version = smsf_int(a, "version", 0), lease, expires;
    if (!id_ok(id) || !id_ok(mid) || !gw || strcmp(gw, l->config->gateway) || !domain ||
        strcmp(domain, "nas") || !sc || strcmp(sc, l->config->sc) ||
        smsf_int(a, "scAddress.ton", -1) != 1 || smsf_int(a, "scAddress.npi", -1) != 1 || !mode ||
        (strcmp(mode, "dispatch") && strcmp(mode, "reconcile")) || version < 1 ||
        !smsf_parse_time(smsf_text(a, "leaseUntil"), &lease) ||
        !smsf_parse_time(smsf_text(a, "expiresAt"), &expires) || !tp || !*tp || strlen(tp) % 2 ||
        strlen(tp) > 464 || strspn(tp, "0123456789abcdef") != strlen(tp) || !number || !*number ||
        strlen(number) > 15 || strspn(number, "0123456789") != strlen(number))
        return false;
    char canonical[18];
    bson_snprintf(canonical, sizeof(canonical), "+%s", number);
    bson_t userq = BSON_INITIALIZER, user, opts = BSON_INITIALIZER, projection;
    BSON_APPEND_UTF8(&userq, "number", canonical);
    BSON_APPEND_BOOL(&userq, "registered", true);
    BSON_APPEND_BOOL(&userq, "mtAllowed", true);
    BSON_APPEND_DOCUMENT_BEGIN(&opts, "projection", &projection);
    BSON_APPEND_INT32(&projection, "_id", 1);
    bson_append_document_end(&opts, &projection);
    int found = fetch(l->store->users, &userq, &opts, &user);
    bson_destroy(&opts);
    bson_destroy(&userq);
    if (found < 0) {
        bson_destroy(&user);
        return false;
    }
    bson_t q = BSON_INITIALIZER, u = BSON_INITIALIZER, seed, upsert = BSON_INITIALIZER;
    BSON_APPEND_UTF8(&q, "_id", id);
    BSON_APPEND_UTF8(&q, "messageId", mid);
    BSON_APPEND_UTF8(&q, "number", canonical);
    BSON_APPEND_UTF8(&q, "tp", tp);
    char event_key[25];
    nonce(event_key);
    BSON_APPEND_DOCUMENT_BEGIN(&u, "$setOnInsert", &seed);
    BSON_APPEND_UTF8(&seed, "eventKey", event_key);
    BSON_APPEND_UTF8(&seed, "supi",
                     found && smsf_int(a, "recipient.ton", -1) == 1 &&
                             smsf_int(a, "recipient.npi", -1) == 1
                         ? smsf_text(&user, "_id")
                         : "");
    BSON_APPEND_INT64(&seed, "expires", expires);
    BSON_APPEND_INT64(&seed, "version", 0);
    bson_append_document_end(&u, &seed);
    BSON_APPEND_BOOL(&upsert, "upsert", true);
    bool ok = mongoc_collection_update_one(l->attempts, &q, &u, &upsert, NULL, NULL);
    bson_destroy(&user);
    bson_destroy(&upsert);
    bson_destroy(&u);
    if (ok) {
        bson_t older;
        BSON_APPEND_DOCUMENT_BEGIN(&q, "version", &older);
        BSON_APPEND_INT64(&older, "$lt", version);
        bson_append_document_end(&q, &older);
        bson_init(&u);
        BSON_APPEND_DOCUMENT_BEGIN(&u, "$set", &seed);
        BSON_APPEND_INT64(&seed, "version", version);
        BSON_APPEND_INT64(&seed, "lease", lease);
        BSON_APPEND_UTF8(&seed, "mode", mode);
        BSON_APPEND_UTF8(&seed, "state", "work");
        BSON_APPEND_UTF8(&seed, "ticket", "");
        BSON_APPEND_INT64(&seed, "due", 0);
        BSON_APPEND_BOOL(&seed, "uncertainReported", false);
        BSON_APPEND_BOOL(&seed, "httpReported", false);
        BSON_APPEND_BOOL(&seed, "cpReported", false);
        bson_append_document_end(&u, &seed);
        ok = mongoc_collection_update_one(l->attempts, &q, &u, NULL, NULL, NULL);
        bson_destroy(&u);
    }
    bson_destroy(&q);
    return ok;
}

bool smsf_poll_work(smsf_lane_t *l)
{
    char key[25];
    nonce(key);
    bson_t q = BSON_INITIALIZER, u = BSON_INITIALIZER, set, opts = BSON_INITIALIZER, doc;
    BSON_APPEND_UTF8(&q, "_id", l->poll_slot);
    BSON_APPEND_DOCUMENT_BEGIN(&u, "$setOnInsert", &set);
    BSON_APPEND_UTF8(&set, "claimId", key);
    bson_append_document_end(&u, &set);
    BSON_APPEND_BOOL(&opts, "upsert", true);
    bool ok = mongoc_collection_update_one(l->polls, &q, &u, &opts, NULL, NULL);
    bson_destroy(&u);
    bson_destroy(&opts);
    bool received = false;
    if (ok && fetch(l->polls, &q, NULL, &doc) == 1) {
        const char *poll = smsf_text(&doc, "claimId");
        bson_t req = BSON_INITIALIZER, resp;
        BSON_APPEND_UTF8(&req, "claimId", poll);
        long status = smsf_centre_post(l, "claims", &req, &resp);
        if (status == 204 || (status == 200 && snapshot_claim(l, &resp))) {
            BSON_APPEND_UTF8(&q, "claimId", poll);
            nonce(key);
            bson_init(&u);
            BSON_APPEND_DOCUMENT_BEGIN(&u, "$set", &set);
            BSON_APPEND_UTF8(&set, "claimId", key);
            bson_append_document_end(&u, &set);
            received =
                mongoc_collection_update_one(l->polls, &q, &u, NULL, NULL, NULL) && status == 200;
            bson_destroy(&u);
        }
        bson_destroy(&resp);
        bson_destroy(&req);
    }
    if (ok)
        bson_destroy(&doc);
    bson_destroy(&q);
    return received;
}

static int nibble(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }
static int mt_rp(const char *sc, const char *tp, int ref, uint8_t rp[255])
{
    int i, n = (int)strlen(sc), p = 0;
    rp[p++] = 1;
    rp[p++] = ref;
    rp[p++] = 1 + (n + 1) / 2;
    rp[p++] = 0x91;
    for (i = 0; i < n; i += 2)
        rp[p++] = (sc[i] - '0') | ((i + 1 < n ? sc[i + 1] - '0' : 15) << 4);
    rp[p++] = 0;
    rp[p++] = strlen(tp) / 2;
    for (i = 0; tp[i]; i += 2)
        rp[p++] = (nibble(tp[i]) << 4) | nibble(tp[i + 1]);
    return p;
}

static void outcome(const bson_t *job, bson_t *set, const char *stage, int cause, int64_t when)
{
    const char *aid = smsf_text(job, "_id");
    int64_t v = smsf_int(job, "version", 0);
    char eid[160], stamp[32];
    bson_snprintf(eid, sizeof(eid), "%s.%lld.%s", smsf_text(job, "eventKey"), (long long)v, stage);
    smsf_iso_time(when, stamp);
    bson_t event;
    BSON_APPEND_DOCUMENT_BEGIN(set, "event", &event);
    BSON_APPEND_UTF8(&event, "messageId", smsf_text(job, "messageId"));
    BSON_APPEND_UTF8(&event, "attemptId", aid);
    BSON_APPEND_UTF8(&event, "transactionId", aid);
    BSON_APPEND_UTF8(&event, "domain", "nas");
    BSON_APPEND_INT64(&event, "version", v);
    BSON_APPEND_UTF8(&event, "eventId", eid);
    BSON_APPEND_UTF8(&event, "occurredAt", stamp);
    BSON_APPEND_UTF8(&event, "stage", stage);
    if (!strcmp(stage, "rp_error"))
        BSON_APPEND_INT32(&event, "cause", cause);
    if (!strcmp(stage, "unknown") || !strcmp(stage, "not_sent"))
        BSON_APPEND_UTF8(&event, "reason", "reconciliation");
    bson_append_document_end(set, &event);
    BSON_APPEND_UTF8(set, "state", "emit");
    BSON_APPEND_INT64(set, "due", 0);
}
static void advance(smsf_lane_t *l, const bson_t *job, bson_t *set)
{
    const char *supi = smsf_text(job, "supi"), *aid = smsf_text(job, "_id");
    int64_t now = smsf_now_ms(), lease = smsf_int(job, "lease", 0),
            expires = smsf_int(job, "expires", 0);
    bool dispatch = !strcmp(smsf_text(job, "mode"), "dispatch");
    bson_t q = BSON_INITIALIZER, user, opts = BSON_INITIALIZER, projection;
    BSON_APPEND_UTF8(&q, "_id", supi);
    BSON_APPEND_DOCUMENT_BEGIN(&opts, "projection", &projection);
    const char *fields[] = {"mt", "registered", "mtAllowed", "number", "mtRefs"};
    unsigned j;
    for (j = 0; j < sizeof(fields) / sizeof(fields[0]); j++)
        BSON_APPEND_INT32(&projection, fields[j], 1);
    bson_append_document_end(&opts, &projection);
    int found = fetch(l->store->users, &q, &opts, &user);
    bson_destroy(&opts);
    bson_destroy(&q);
    if (found < 0) {
        bson_destroy(&user);
        return;
    }
    int free_tid = -1, tid;
    for (tid = 0; tid < SMSF_TIDS; tid++) {
        bson_t slot;
        char key[16];
        smsf_slot_key(key, true, tid);
        if (!smsf_child(&user, key, &slot)) {
            if (free_tid < 0)
                free_tid = tid;
            continue;
        }
        const char *token = smsf_text(&slot, "token");
        if (!token || strcmp(token, aid))
            continue;
        int result = smsf_int(&slot, "result", -1);
        if (result >= 0) {
            BSON_APPEND_INT32(set, "tid", tid);
            BSON_APPEND_INT32(set, "ref", smsf_int(&slot, "ref", -1));
            outcome(job, set, result ? "rp_error" : "rp_ack", result,
                    smsf_int(&slot, "resultAt", now));
        } else if (smsf_int(&slot, "notSentAt", 0)) {
            outcome(job, set, "not_sent", -1, smsf_int(&slot, "notSentAt", now));
        } else if (!smsf_flag(job, "httpReported") && smsf_int(&slot, "n1AcceptedAt", 0)) {
            outcome(job, set, "http_2xx", -1, smsf_int(&slot, "n1AcceptedAt", now));
        } else if (!smsf_flag(job, "cpReported") && smsf_int(&slot, "cpAckAt", 0)) {
            outcome(job, set, "cp_ack", -1, smsf_int(&slot, "cpAckAt", now));
        } else if (!dispatch && !smsf_flag(job, "uncertainReported")) {
            if (!smsf_int(&slot, "sent", 0))
                outcome(job, set, "not_sent", -1, now);
            else
                outcome(job, set, "unknown", -1, now);
        } else
            BSON_APPEND_INT64(set, "due", now + 500);
        bson_destroy(&user);
        return;
    }
    const char *number = smsf_text(&user, "number");
    if (!dispatch || lease <= now || expires <= now || !smsf_flag(&user, "registered") ||
        !smsf_flag(&user, "mtAllowed") || !number || strcmp(number, smsf_text(job, "number")) ||
        free_tid < 0) {
        if (!dispatch || now >= lease)
            outcome(job, set, "not_sent", -1, now);
        else
            BSON_APPEND_INT64(set, "due", now + 500);
    } else {
        unsigned hash = 5381;
        const char *c;
        for (c = aid; *c; c++)
            hash = hash * 33 + (unsigned char)*c;
        int ref, i;
        for (i = 0; i < 256; i++) {
            ref = (hash + i) & 255;
            char guard[48];
            bson_snprintf(guard, sizeof(guard), "mtRefs.t%d.r%d.until", free_tid, ref);
            if (smsf_int(&user, guard, 0) <= now)
                break;
        }
        if (i == 256)
            BSON_APPEND_INT64(set, "due", now + 500);
        else {
            uint8_t rp[255];
            int len = mt_rp(l->config->sc, smsf_text(job, "tp"), ref, rp);
            /* A concurrent worker can only stage this same immutable token. */
            smsf_store_stage_leased_mt(l->store, supi, free_tid, aid, rp, len, expires, lease,
                                       number);
            BSON_APPEND_INT64(set, "due", now + 250);
        }
    }
    bson_destroy(&user);
}
static bool terminal_lookup(smsf_lane_t *l, const bson_t *job)
{
    bson_t query = BSON_INITIALIZER, view;
    BSON_APPEND_UTF8(&query, "messageId", smsf_text(job, "messageId"));
    long status = smsf_centre_post(l, "lookup", &query, &view);
    const char *state = smsf_text(&view, "state");
    bool done = status == 200 && state &&
                (!strcmp(state, "delivered") || !strcmp(state, "failed") ||
                 !strcmp(state, "expired") || !strcmp(state, "retry_pending"));
    if (status == 200 && !done) {
        bson_iter_t rows, arr;
        if (bson_iter_init_find(&rows, &view, "attempts") && bson_iter_recurse(&rows, &arr)) {
            bool seen = false;
            while (bson_iter_next(&arr)) {
                if (seen) {
                    done = true;
                    break;
                }
                uint32_t n;
                const uint8_t *b;
                bson_t row;
                if (!BSON_ITER_HOLDS_DOCUMENT(&arr))
                    continue;
                bson_iter_document(&arr, &n, &b);
                bson_init_static(&row, b, n);
                const char *id = smsf_text(&row, "attemptId");
                seen = id && !strcmp(id, smsf_text(job, "_id"));
            }
        }
    }
    bson_destroy(&view);
    bson_destroy(&query);
    return done;
}
static void emit_event(smsf_lane_t *l, const bson_t *job, bson_t *set)
{
    bson_t e, resp;
    if (!smsf_child(job, "event", &e))
        return;
    long status = smsf_centre_post(l, "results", &e, &resp);
    const char *receipt = smsf_text(&resp, "disposition"), *stage = smsf_text(&e, "stage");
    if (status == 200 && receipt) {
        if (!strcmp(stage, "unknown") || !strcmp(stage, "http_2xx") || !strcmp(stage, "cp_ack")) {
            BSON_APPEND_BOOL(set,
                             !strcmp(stage, "unknown")  ? "uncertainReported"
                             : !strcmp(stage, "cp_ack") ? "cpReported"
                                                        : "httpReported",
                             true);
            BSON_APPEND_UTF8(set, "state", "work");
            BSON_APPEND_INT64(set, "due", smsf_now_ms() + 500);
        } else if (!strcmp(receipt, "applied") ||
                   (!strcmp(receipt, "duplicate") && terminal_lookup(l, job))) {
            BSON_APPEND_UTF8(set, "state", "retire");
            BSON_APPEND_INT64(set, "due", 0);
        } else {
            /* A newer claim will re-arm the immutable evidence under its lease. */
            BSON_APPEND_INT64(set, "due", SMSF_NEVER);
        }
    }
    bson_destroy(&resp);
}

bool smsf_attempt_work(smsf_lane_t *l)
{
    int64_t now = smsf_now_ms();
    char ticket[25];
    nonce(ticket);
    bson_t q = BSON_INITIALIZER, range, order = BSON_INITIALIZER, u = BSON_INITIALIZER, set, reply;
    BSON_APPEND_DOCUMENT_BEGIN(&q, "due", &range);
    BSON_APPEND_INT64(&range, "$lte", now);
    bson_append_document_end(&q, &range);
    BSON_APPEND_INT32(&order, "due", 1);
    BSON_APPEND_DOCUMENT_BEGIN(&u, "$set", &set);
    BSON_APPEND_UTF8(&set, "ticket", ticket);
    BSON_APPEND_INT64(&set, "due", now + 6000);
    bson_append_document_end(&u, &set);
    bool ok = mongoc_collection_find_and_modify(l->attempts, &q, &order, &u, NULL, false, false,
                                                true, &reply, NULL);
    bson_t job;
    bool have = ok && smsf_child(&reply, "value", &job);
    if (have) {
        const char *state = smsf_text(&job, "state");
        bson_t next = BSON_INITIALIZER, filter = BSON_INITIALIZER, update = BSON_INITIALIZER;
        if (!strcmp(state, "work"))
            advance(l, &job, &next);
        else if (!strcmp(state, "emit"))
            emit_event(l, &job, &next);
        else if (!strcmp(state, "retire")) {
            bson_t e;
            if (smsf_child(&job, "event", &e)) {
                const char *stage = smsf_text(&e, "stage");
                int cause = smsf_int(&e, "cause", 0);
                bool released =
                    !strcmp(stage, "not_sent")
                        ? smsf_store_cancel_mt(l->store, smsf_text(&job, "supi"),
                                               smsf_text(&job, "_id"))
                        : smsf_store_finish_mt(l->store, smsf_text(&job, "supi"),
                                               smsf_int(&job, "tid", -1), smsf_text(&job, "_id"),
                                               smsf_int(&job, "ref", -1), cause) == SMSF_STORE_OK;
                if (released) {
                    BSON_APPEND_UTF8(&next, "state", "done");
                    BSON_APPEND_INT64(&next, "due", SMSF_NEVER);
                }
            }
        }
        if (!bson_empty(&next)) {
            BSON_APPEND_UTF8(&filter, "_id", smsf_text(&job, "_id"));
            BSON_APPEND_UTF8(&filter, "ticket", ticket);
            BSON_APPEND_INT64(&filter, "version", smsf_int(&job, "version", 0));
            BSON_APPEND_DOCUMENT(&update, "$set", &next);
            mongoc_collection_update_one(l->attempts, &filter, &update, NULL, NULL, NULL);
        }
        bson_destroy(&update);
        bson_destroy(&filter);
        bson_destroy(&next);
    }
    bson_destroy(&reply);
    bson_destroy(&u);
    bson_destroy(&order);
    bson_destroy(&q);
    return have;
}
