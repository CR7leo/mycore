#include "mongo-internal.h"
#include "mt-record.h"
#include <string.h>

/* History is keyed by the exact attempt token. Each finalized TID/reference
 * pair owns at most one history entry, including after repeated reuse. */
static void history_key(char key[280], const char *token)
{
    static const char hex[] = "0123456789abcdef";
    strcpy(key, "mtHistory.k");
    char *p = key + strlen(key);
    while (*token) {
        unsigned char ch = (unsigned char)*token++;
        *p++ = hex[ch >> 4];
        *p++ = hex[ch & 15];
    }
    *p = 0;
}

static int read_slots(smsf_store_t *s, const char *supi, const char *history,
                      const char *guard, bson_t *doc)
{
    bson_t query = BSON_INITIALIZER, opts = BSON_INITIALIZER, projection;
    BSON_APPEND_UTF8(&query, "_id", supi);
    BSON_APPEND_DOCUMENT_BEGIN(&opts, "projection", &projection);
    BSON_APPEND_INT32(&projection, "number", 1);
    BSON_APPEND_INT32(&projection, "registered", 1);
    BSON_APPEND_INT32(&projection, "rev", 1);
    BSON_APPEND_INT32(&projection, "mo", 1);
    BSON_APPEND_INT32(&projection, "mt", 1);
    BSON_APPEND_INT32(&projection, "mtAllowed", 1);
    if (history) BSON_APPEND_INT32(&projection, history, 1);
    if (guard) BSON_APPEND_INT32(&projection, guard, 1);
    bson_append_document_end(&opts, &projection);
    int found = smsf_mongo_read(s, &query, &opts, doc);
    bson_destroy(&query);
    bson_destroy(&opts);
    return found;
}

smsf_store_result_t smsf_store_centre_reply(smsf_store_t *s, const char *supi, int tid,
                                            const char *token, const uint8_t *rp, int len,
                                            const char *message_id)
{
    if (tid < 0 || tid >= SMSF_TIDS || !token || !rp || len < 2 || len > 255 ||
        (rp[0] != 3 && rp[0] != 5)) return SMSF_STORE_INVALID;
    char key[16], field[32];
    smsf_slot_key(key, false, tid);
    int retry;
    for (retry = 0; retry < SMSF_CAS_LIMIT; ++retry) {
        bson_t doc, slot;
        int found = read_slots(s, supi, NULL, NULL, &doc);
        smsf_store_result_t result = SMSF_STORE_NOT_FOUND;
        int rc = 1;
        if (found < 0) result = SMSF_STORE_UNAVAILABLE;
        else if (smsf_child(&doc, key, &slot) &&
                 (smsf_flag(&slot, "pendingCentre") ||
                  smsf_int(&slot, "expires", 0) > smsf_now_ms()) &&
                 smsf_text(&slot, "token") && !strcmp(token, smsf_text(&slot, "token"))) {
            uint32_t n;
            const uint8_t *mo = smsf_binary(&slot, "rp", &n);
            const uint8_t *old;
            if (!mo || n < 2 || rp[1] != mo[1]) result = SMSF_STORE_INVALID;
            else if ((old = smsf_binary(&slot, "reply", &n)) != NULL)
                result = n == (uint32_t)len && !memcmp(old, rp, n) ? SMSF_STORE_OK : SMSF_STORE_INVALID;
            else {
                bson_t set = BSON_INITIALIZER;
                bson_snprintf(field, sizeof(field), "%s.reply", key);
                BSON_APPEND_BINARY(&set, field, BSON_SUBTYPE_BINARY, rp, len);
                bson_snprintf(field, sizeof(field), "%s.pendingCentre", key);
                BSON_APPEND_BOOL(&set, field, false);
                bson_snprintf(field, sizeof(field), "%s.expires", key);
                BSON_APPEND_INT64(&set, field, smsf_now_ms() + SMSF_RECORD_MS);
                if (message_id) {
                    bson_snprintf(field, sizeof(field), "%s.messageId", key);
                    BSON_APPEND_UTF8(&set, field, message_id);
                }
                bson_snprintf(field, sizeof(field), "sync.%d", tid);
                BSON_APPEND_INT64(&set, field, SMSF_NEVER);
                smsf_set_wake(&set, false, tid, smsf_now_ms());
                rc = smsf_mongo_cas(s, supi, smsf_int(&doc, "rev", 0), &set, NULL);
                bson_destroy(&set);
                result = rc > 0 ? SMSF_STORE_OK : SMSF_STORE_UNAVAILABLE;
            }
        }
        bson_destroy(&doc);
        if (rc)
            return result;
    }
    return SMSF_STORE_UNAVAILABLE;
}

smsf_store_result_t smsf_store_complete_mo(smsf_store_t *s, const char *supi, int tid,
                                           const char *token, const uint8_t *rp, int len)
{
    return smsf_store_centre_reply(s, supi, tid, token, rp, len, NULL);
}

smsf_store_result_t smsf_store_stage_leased_mt(smsf_store_t *s, const char *supi, int tid,
                                               const char *token, const uint8_t *rp, int len,
                                               int64_t expires_ms, int64_t lease_ms,
                                               const char *number)
{
    if (tid < 0 || tid >= SMSF_TIDS || !token || !*token || strlen(token) > 128 ||
        !rp || len < 2 || len > 255 || rp[0] != 1 || expires_ms <= smsf_now_ms())
        return SMSF_STORE_INVALID;
    char key[16], history[280], guard[32];
    history_key(history, token);
    bson_snprintf(guard, sizeof(guard), "mtRefs.t%d.r%u", tid, rp[1]);
    smsf_slot_key(key, true, tid);
    int retry;
    for (retry = 0; retry < SMSF_CAS_LIMIT; ++retry) {
        bson_t doc, slot;
        int found = read_slots(s, supi, history, guard, &doc);
        if (found <= 0) {
            bson_destroy(&doc);
            return found < 0 ? SMSF_STORE_UNAVAILABLE : SMSF_STORE_NOT_FOUND;
        }
        int64_t now = smsf_now_ms();
        if (lease_ms &&
            (lease_ms <= now || !smsf_flag(&doc, "registered") || !smsf_flag(&doc, "mtAllowed") ||
             !smsf_text(&doc, "number") || !number || strcmp(number, smsf_text(&doc, "number")))) {
            bson_destroy(&doc);
            return SMSF_STORE_UNAVAILABLE;
        }
        bson_t prior;
        if (smsf_child(&doc, history, &prior)) {
            uint32_t n;
            const uint8_t *old = smsf_binary(&prior, "rp", &n);
            bool same = smsf_int(&prior, "tid", -1) == tid && old && n == (uint32_t)len &&
                        !memcmp(old, rp, n) && smsf_int(&prior, "expires", 0) == expires_ms;
            bson_destroy(&doc);
            return same ? SMSF_STORE_OK : SMSF_STORE_INVALID;
        }
        if (smsf_child(&doc, guard, &prior) && smsf_int(&prior, "until", 0) > now) {
            bson_destroy(&doc);
            return SMSF_STORE_UNAVAILABLE;
        }
        int i;
        for (i = 0; i < SMSF_TIDS; ++i) {
            char other[16];
            smsf_slot_key(other, true, i);
            if (!smsf_child(&doc, other, &slot))
                continue;
            const char *owner = smsf_text(&slot, "token");
            if (owner && !strcmp(token, owner)) {
                uint32_t n;
                const uint8_t *old = smsf_binary(&slot, "rp", &n);
                bool same = i == tid && old && n == (uint32_t)len && !memcmp(old, rp, n) &&
                            smsf_int(&slot, "expires", 0) == expires_ms;
                bson_destroy(&doc);
                return same ? SMSF_STORE_OK : SMSF_STORE_INVALID;
            }
            int64_t expires = smsf_int(&slot, "expires", 0);
            bool late_reference = smsf_int(&slot, "ref", -1) == rp[1] &&
                                  expires > now - SMSF_RECORD_MS;
            if (i == tid && (smsf_int(&slot, "lease", 0) || expires > now || late_reference ||
                             smsf_int(&slot, "result", -1) >= 0)) {
                bson_destroy(&doc);
                return SMSF_STORE_UNAVAILABLE;
            }
        }
        bson_t set = BSON_INITIALIZER;
        BSON_APPEND_DOCUMENT_BEGIN(&set, key, &slot);
        BSON_APPEND_UTF8(&slot, "token", token);
        BSON_APPEND_BINARY(&slot, "rp", BSON_SUBTYPE_BINARY, rp, len);
        if (lease_ms)
            BSON_APPEND_INT64(&slot, "lease", lease_ms);
        BSON_APPEND_INT32(&slot, "ref", rp[1]);
        BSON_APPEND_INT64(&slot, "expires", expires_ms);
        bson_append_document_end(&set, &slot);
        smsf_set_wake(&set, true, tid, smsf_flag(&doc, "mtAllowed") ? now : SMSF_NEVER);
        int rc = smsf_mongo_cas_before(s, supi, smsf_int(&doc, "rev", 0), &set, NULL, lease_ms);
        bson_destroy(&set);
        bson_destroy(&doc);
        if (rc)
            return rc > 0 ? SMSF_STORE_OK : SMSF_STORE_UNAVAILABLE;
    }
    return SMSF_STORE_UNAVAILABLE;
}

smsf_store_result_t smsf_store_stage_mt(smsf_store_t *s, const char *supi, int tid,
                                        const char *token, const uint8_t *rp, int len,
                                        int64_t expires_ms)
{
    return smsf_store_stage_leased_mt(s, supi, tid, token, rp, len, expires_ms, 0, NULL);
}

static int read_due(smsf_store_t *s, int64_t now, bson_t *doc)
{
    bson_t query = BSON_INITIALIZER, range, opts = BSON_INITIALIZER, order, projection;
    BSON_APPEND_BOOL(&query, "registered", true);
    BSON_APPEND_DOCUMENT_BEGIN(&query, "wake", &range);
    BSON_APPEND_INT64(&range, "$lte", now);
    bson_append_document_end(&query, &range);
    BSON_APPEND_DOCUMENT_BEGIN(&opts, "sort", &order);
    BSON_APPEND_INT32(&order, "wake", 1);
    bson_append_document_end(&opts, &order);
    BSON_APPEND_DOCUMENT_BEGIN(&opts, "projection", &projection);
    BSON_APPEND_INT32(&projection, "recent", 0);
    BSON_APPEND_INT32(&projection, "mtHistory", 0);
    BSON_APPEND_INT32(&projection, "mtRefs", 0);
    bson_append_document_end(&opts, &projection);
    BSON_APPEND_INT32(&opts, "limit", 1);
    int found = smsf_mongo_read(s, &query, &opts, doc);
    bson_destroy(&query);
    bson_destroy(&opts);
    return found;
}

smsf_store_result_t smsf_store_next(smsf_store_t *s, smsf_transfer_t *out)
{
    int retry;
    for (retry = 0; retry < SMSF_CAS_LIMIT; ++retry) {
        bson_t doc;
        int64_t now = smsf_now_ms();
        int found = read_due(s, now, &doc);
        memset(out, 0, sizeof(*out));
        if (found <= 0) {
            bson_destroy(&doc);
            return found < 0 ? SMSF_STORE_UNAVAILABLE : SMSF_STORE_EMPTY;
        }
        int selected = -1;
        int64_t earliest = SMSF_NEVER;
        int i;
        for (i = 0; i < 2 * SMSF_TIDS; ++i) {
            char path[16];
            bson_snprintf(path, sizeof(path), "wake.%d", i);
            int64_t due = smsf_int(&doc, path, SMSF_NEVER);
            if (due <= now && due < earliest) {
                earliest = due;
                selected = i;
            }
        }
        if (selected < 0 || !smsf_copy_text(out->supi, sizeof(out->supi), smsf_text(&doc, "_id")) ||
            !smsf_copy_text(out->amf, sizeof(out->amf), smsf_text(&doc, "amf"))) {
            bson_destroy(&doc);
            return SMSF_STORE_UNAVAILABLE;
        }
        bool mt = selected >= SMSF_TIDS;
        int tid = selected % SMSF_TIDS;
        char key[16], field[32];
        bson_t slot, set = BSON_INITIALIZER;
        smsf_slot_key(key, mt, tid);
        int64_t next = SMSF_NEVER;
        if (smsf_child(&doc, key, &slot) && smsf_int(&slot, "expires", 0) > now &&
            (!mt || ((!smsf_int(&slot, "lease", 0) ||
                      (smsf_int(&slot, "lease", 0) > now && !smsf_int(&slot, "sent", 0))) &&
                     smsf_flag(&doc, "mtAllowed") && smsf_int(&slot, "result", -1) < 0))) {
            uint32_t n;
            const uint8_t *rp = smsf_binary(&slot, mt ? "rp" : "reply", &n);
            if (!rp || n < 2 || n > 255) {
                bson_destroy(&doc);
                bson_destroy(&set);
                return SMSF_STORE_UNAVAILABLE;
            }
            out->cp[0] = (tid << 4) | (mt ? 9 : 0x89);
            out->cp[1] = 1;
            out->cp[2] = n;
            memcpy(out->cp + 3, rp, n);
            out->len = (int)n + 3;
            bson_snprintf(field, sizeof(field), "%s.sent", key);
            BSON_APPEND_INT64(&set, field, smsf_int(&slot, "sent", 0) + 1);
            const char *attempt = smsf_text(&slot, "token");
            if (mt && attempt)
                smsf_copy_text(out->attempt, sizeof(out->attempt), attempt);
            out->deadline_ms = mt ? smsf_int(&slot, "lease", 0) : 0;
            if (out->deadline_ms && smsf_int(&slot, "expires", 0) < out->deadline_ms)
                out->deadline_ms = smsf_int(&slot, "expires", 0);
            next = out->deadline_ms ? SMSF_NEVER : now + (mt ? 60000 : 10000);
        }
        smsf_set_wake(&set, mt, tid, next);
        int rc = smsf_mongo_cas_before(s, out->supi, smsf_int(&doc, "rev", 0), &set, NULL,
                                       out->deadline_ms);
        bson_destroy(&set);
        bson_destroy(&doc);
        if (rc < 0)
            return SMSF_STORE_UNAVAILABLE;
        if (rc > 0 && out->len)
            return SMSF_STORE_OK;
    }
    return SMSF_STORE_UNAVAILABLE;
}

/* Release a TID only after the consumer durably accounts for this exact RP
 * outcome. Keep a reference guard so a late UE receipt cannot finish a new MT. */
smsf_store_result_t smsf_store_finish_mt(smsf_store_t *s, const char *supi, int tid,
                                        const char *token, int ref, int result)
{
    if (tid < 0 || tid >= SMSF_TIDS || !token || !*token || strlen(token) > 128 ||
        ref < 0 || ref > 255 || result < 0 || result > 127)
        return SMSF_STORE_INVALID;
    char key[16], history[280], guard[32];
    smsf_slot_key(key, true, tid);
    history_key(history, token);
    bson_snprintf(guard, sizeof(guard), "mtRefs.t%d.r%d", tid, ref);
    int retry;
    for (retry = 0; retry < SMSF_CAS_LIMIT; ++retry) {
        bson_t doc, slot, prior;
        int found = read_slots(s, supi, history, guard, &doc);
        if (found <= 0) {
            bson_destroy(&doc);
            return found < 0 ? SMSF_STORE_UNAVAILABLE : SMSF_STORE_NOT_FOUND;
        }
        if (smsf_child(&doc, history, &prior)) {
            bool same = smsf_int(&prior, "tid", -1) == tid && smsf_int(&prior, "ref", -1) == ref &&
                        smsf_int(&prior, "result", -1) == result;
            bson_destroy(&doc);
            return same ? SMSF_STORE_OK : SMSF_STORE_INVALID;
        }
        if (!smsf_child(&doc, key, &slot) || !smsf_text(&slot, "token") ||
            strcmp(token, smsf_text(&slot, "token")) || smsf_int(&slot, "ref", -1) != ref ||
            smsf_int(&slot, "result", -1) != result) {
            bson_destroy(&doc);
            return SMSF_STORE_INVALID;
        }
        bson_t set = BSON_INITIALIZER, unset = BSON_INITIALIZER, entry;
        BSON_APPEND_DOCUMENT_BEGIN(&set, history, &entry);
        bson_concat(&entry, &slot);
        BSON_APPEND_INT32(&entry, "tid", tid);
        bson_append_document_end(&set, &entry);
        int64_t until = smsf_now_ms() + SMSF_RECORD_MS;
        int64_t expires = smsf_int(&slot, "expires", 0);
        BSON_APPEND_DOCUMENT_BEGIN(&set, guard, &entry);
        BSON_APPEND_UTF8(&entry, "token", token);
        BSON_APPEND_INT64(&entry, "until", expires > until ? expires : until);
        bson_append_document_end(&set, &entry);
        if (smsf_child(&doc, guard, &prior) && smsf_text(&prior, "token")) {
            char old[280];
            const char *owner = smsf_text(&prior, "token");
            if (strlen(owner) > 128) {
                bson_destroy(&set);
                bson_destroy(&unset);
                bson_destroy(&doc);
                return SMSF_STORE_UNAVAILABLE;
            }
            history_key(old, owner);
            BSON_APPEND_INT32(&unset, old, 1);
        }
        BSON_APPEND_INT32(&unset, key, 1);
        int rc = smsf_mongo_cas(s, supi, smsf_int(&doc, "rev", 0), &set, &unset);
        bson_destroy(&set);
        bson_destroy(&unset);
        bson_destroy(&doc);
        if (rc) return rc > 0 ? SMSF_STORE_OK : SMSF_STORE_UNAVAILABLE;
    }
    return SMSF_STORE_UNAVAILABLE;
}

/* A reconciled not_sent assignment may still own an expired, unissued slot. */
bool smsf_store_cancel_mt(smsf_store_t *s, const char *supi, const char *token)
{
    bson_t doc;
    int found = read_slots(s, supi, NULL, NULL, &doc), i;
    bool ok = found >= 0;
    if (found == 1)
        for (i = 0; i < SMSF_TIDS; i++) {
            char key[16];
            bson_t slot;
            smsf_slot_key(key, true, i);
            if (!smsf_child(&doc, key, &slot) || !smsf_text(&slot, "token") ||
                strcmp(smsf_text(&slot, "token"), token))
                continue;
            if (smsf_int(&slot, "sent", 0) && !smsf_int(&slot, "notSentAt", 0)) {
                ok = false;
                break;
            }
            bson_t set = BSON_INITIALIZER, unset = BSON_INITIALIZER;
            smsf_set_wake(&set, true, i, SMSF_NEVER);
            BSON_APPEND_INT32(&unset, key, 1);
            ok = smsf_mongo_cas(s, supi, smsf_int(&doc, "rev", 0), &set, &unset) == 1;
            bson_destroy(&set);
            bson_destroy(&unset);
            break;
        }
    bson_destroy(&doc);
    return ok;
}

/* Standard MT SBI adapter: persist once, then return the UE's actual binary
 * report. Terminal evidence survives a disconnected HTTP/2 stream. */
smsf_store_result_t smsf_forward_step(smsf_store_t *s, smsf_forward_record_t *r)
{
    char history[280];
    history_key(history, r->token);
    bson_t doc, slot;
    int found = read_slots(s, r->supi, history, NULL, &doc);
    if (found <= 0) {
        bson_destroy(&doc);
        return found < 0 ? SMSF_STORE_UNAVAILABLE : SMSF_STORE_NOT_FOUND;
    }
    bool past = smsf_child(&doc, history, &slot);
    int tid = -1, free_tid = -1, i;
    if (past)
        tid = smsf_int(&slot, "tid", -1);
    else
        for (i = 0; i < SMSF_TIDS; i++) {
            char k[16];
            smsf_slot_key(k, true, i);
            if (!smsf_child(&doc, k, &slot)) {
                if (free_tid < 0 && (r->tid < 0 || r->tid == i))
                    free_tid = i;
                continue;
            }
            const char *id = smsf_text(&slot, "token");
            if (id && !strcmp(id, r->token)) {
                tid = i;
                break;
            }
        }
    smsf_store_result_t result = SMSF_STORE_UNAVAILABLE;
    if (tid >= 0) {
        uint32_t n;
        const uint8_t *original = smsf_binary(&slot, "rp", &n);
        if (!original || n != (uint32_t)r->size || memcmp(original, r->rp, n) ||
            (r->tid >= 0 && tid != r->tid)) {
            result = SMSF_STORE_INVALID;
            goto done;
        }
        const uint8_t *report = smsf_binary(&slot, "resultRp", &n);
        if (!report) {
            if (smsf_int(&slot, "notSentAt", 0)) {
                smsf_store_cancel_mt(s, r->supi, r->token);
                result = SMSF_STORE_UNAVAILABLE;
            } else
                result = SMSF_STORE_EMPTY;
            goto done;
        }
        if (n < 2 || n > 255)
            goto done;
        r->cause = smsf_int(&slot, "result", -1);
        int offset = r->cp_envelope ? 3 : 0;
        if (offset) {
            r->report[0] = 0x89 | (tid << 4);
            r->report[1] = 1;
            r->report[2] = n;
        }
        memcpy(r->report + offset, report, n);
        r->report_size = offset + (int)n;
        result = past ? SMSF_STORE_OK
                      : smsf_store_finish_mt(s, r->supi, tid, r->token, r->rp[1], r->cause);
    } else if (!smsf_flag(&doc, "registered"))
        result = SMSF_STORE_NOT_FOUND;
    else if (!smsf_flag(&doc, "mtAllowed"))
        result = SMSF_STORE_STALE;
    else if (free_tid >= 0 && smsf_now_ms() < r->deadline) {
        const char *number = smsf_text(&doc, "number");
        if (number) {
            result = smsf_store_stage_leased_mt(s, r->supi, free_tid, r->token, r->rp, r->size,
                                                r->deadline + SMSF_RECORD_MS, r->deadline, number);
            if (result == SMSF_STORE_OK)
                result = SMSF_STORE_EMPTY;
        }
    }
done:
    bson_destroy(&doc);
    return result;
}

smsf_store_result_t smsf_store_n1_evidence(smsf_store_t *s, const smsf_transfer_t *transfer,
                                           bool accepted)
{
    int tid = (transfer->cp[0] >> 4) & 7;
    if (tid >= SMSF_TIDS || !transfer->attempt[0])
        return SMSF_STORE_INVALID;
    char key[16], field[48];
    smsf_slot_key(key, true, tid);
    bson_t q = BSON_INITIALIZER, u = BSON_INITIALIZER, set, inc;
    BSON_APPEND_UTF8(&q, "_id", transfer->supi);
    bson_snprintf(field, sizeof(field), "%s.token", key);
    BSON_APPEND_UTF8(&q, field, transfer->attempt);
    BSON_APPEND_DOCUMENT_BEGIN(&u, "$set", &set);
    bson_snprintf(field, sizeof(field), "%s.%s", key, accepted ? "n1AcceptedAt" : "notSentAt");
    BSON_APPEND_INT64(&set, field, smsf_now_ms());
    bson_append_document_end(&u, &set);
    BSON_APPEND_DOCUMENT_BEGIN(&u, "$inc", &inc);
    BSON_APPEND_INT64(&inc, "rev", 1);
    bson_append_document_end(&u, &inc);
    bool ok = mongoc_collection_update_one(s->users, &q, &u, NULL, NULL, NULL);
    bson_destroy(&q);
    bson_destroy(&u);
    return ok ? SMSF_STORE_OK : SMSF_STORE_UNAVAILABLE;
}

/* A registration publication may overtake SMMA. Reissue current memory evidence
 * under a new durable version rather than acknowledging a stale centre receipt. */
bool smsf_retry_memory(smsf_store_t *s, const char *supi, int tid, const char *token)
{
    char key[16], field[32];
    smsf_slot_key(key, false, tid);
    bson_t doc, slot;
    int found = read_slots(s, supi, NULL, NULL, &doc);
    bool eligible = found == 1 && smsf_flag(&doc, "registered") && smsf_flag(&doc, "mtAllowed") &&
                    smsf_child(&doc, key, &slot) && smsf_text(&slot, "token") &&
                    !strcmp(token, smsf_text(&slot, "token")) && smsf_flag(&slot, "pendingCentre");
    if (eligible) {
        int64_t rev = smsf_int(&doc, "rev", 0), now = smsf_now_ms();
        bson_t set = BSON_INITIALIZER;
        bson_snprintf(field, sizeof(field), "%s.version", key);
        BSON_APPEND_INT64(&set, field, rev + 1);
        bson_snprintf(field, sizeof(field), "%s.created", key);
        BSON_APPEND_INT64(&set, field, now);
        bson_snprintf(field, sizeof(field), "sync.%d", tid);
        BSON_APPEND_INT64(&set, field, now);
        smsf_mongo_cas(s, supi, rev, &set, NULL);
        bson_destroy(&set);
    }
    bson_destroy(&doc);
    return found < 0 || eligible;
}
