#include "mongo-internal.h"
#include "cp.h"
#include <string.h>

/* Keys may contain dots or dollars. Encoding the exact record ID also avoids
 * digest collisions when validating a replay from another AMF connection. */
static void encode_key(const char *record, char key[257])
{
    static const char hex[] = "0123456789abcdef";
    while (*record) {
        unsigned char ch = (unsigned char)*record++;
        *key++ = hex[ch >> 4];
        *key++ = hex[ch & 15];
    }
    *key = 0;
}

static void replay_path(char path[300], int bucket, const char *key)
{
    bson_snprintf(path, 300, "recent.b%d.entries.%s", bucket, key);
}

static int load_uplink(smsf_store_t *s, const char *supi, int tid, const char *key,
                       int bucket, bson_t *doc)
{
    bson_t query = BSON_INITIALIZER, opts = BSON_INITIALIZER, projection;
    char path[300];
    BSON_APPEND_UTF8(&query, "_id", supi);
    BSON_APPEND_DOCUMENT_BEGIN(&opts, "projection", &projection);
    const char *fields[] = {"registered", "amf", "number", "moAllowed", "mtAllowed", "rev", "sync"};
    size_t f;
    for (f = 0; f < sizeof(fields)/sizeof(fields[0]); ++f)
        BSON_APPEND_INT32(&projection, fields[f], 1);
    smsf_slot_key(path, false, tid);
    BSON_APPEND_INT32(&projection, path, 1);
    smsf_slot_key(path, true, tid);
    BSON_APPEND_INT32(&projection, path, 1);
    int i;
    for (i = 0; i < 4; ++i) {
        replay_path(path, i, key);
        BSON_APPEND_INT32(&projection, path, 1);
    }
    bson_snprintf(path, sizeof(path), "recent.b%d.epoch", bucket);
    BSON_APPEND_INT32(&projection, path, 1);
    bson_snprintf(path, sizeof(path), "recent.b%d.count", bucket);
    BSON_APPEND_INT32(&projection, path, 1);
    bson_append_document_end(&opts, &projection);
    int rc = smsf_mongo_read(s, &query, &opts, doc);
    bson_destroy(&query);
    bson_destroy(&opts);
    return rc;
}

static bool existing_replay(const bson_t *doc, const char *key, int64_t now,
                            const uint8_t *cp, int len, smsf_transfer_t *out,
                            smsf_store_result_t *result)
{
    int i;
    for (i = 0; i < 4; ++i) {
        char path[300];
        bson_t entry;
        replay_path(path, i, key);
        if (!smsf_child(doc, path, &entry) || smsf_int(&entry, "expires", 0) <= now)
            continue;
        uint32_t n;
        const uint8_t *body = smsf_binary(&entry, "body", &n);
        if (!body || n != (uint32_t)len || memcmp(body, cp, n)) {
            *result = SMSF_STORE_INVALID;
            return true;
        }
        const uint8_t *reply = smsf_binary(&entry, "reply", &n);
        if (!reply || n > 3) {
            *result = SMSF_STORE_UNAVAILABLE;
            return true;
        }
        memcpy(out->cp, reply, n);
        out->len = (int)n;
        *result = SMSF_STORE_OK;
        return true;
    }
    return false;
}

static bool add_record(bson_t *set, const bson_t *doc, const char *key, int64_t now,
                       const uint8_t *cp, int len, const smsf_transfer_t *out)
{
    int64_t epoch = now / SMSF_MINUTE_MS;
    int bucket = epoch % 4;
    char path[300];
    bson_t entry = BSON_INITIALIZER;
    bson_snprintf(path, sizeof(path), "recent.b%d.epoch", bucket);
    bool rotate = smsf_int(doc, path, -1) != epoch;
    bson_snprintf(path, sizeof(path), "recent.b%d.count", bucket);
    int64_t count = smsf_int(doc, path, 0);
    if (!rotate && count >= SMSF_BUCKET_LIMIT) {
        bson_destroy(&entry);
        return false;
    }
    BSON_APPEND_BINARY(&entry, "body", BSON_SUBTYPE_BINARY, cp, len);
    BSON_APPEND_BINARY(&entry, "reply", BSON_SUBTYPE_BINARY, out->cp, out->len);
    BSON_APPEND_INT64(&entry, "expires", now + SMSF_RECORD_MS);
    if (rotate) {
        bson_t fresh, entries;
        bson_snprintf(path, sizeof(path), "recent.b%d", bucket);
        BSON_APPEND_DOCUMENT_BEGIN(set, path, &fresh);
        BSON_APPEND_INT64(&fresh, "epoch", epoch);
        BSON_APPEND_INT32(&fresh, "count", 1);
        BSON_APPEND_DOCUMENT_BEGIN(&fresh, "entries", &entries);
        BSON_APPEND_DOCUMENT(&entries, key, &entry);
        bson_append_document_end(&fresh, &entries);
        bson_append_document_end(set, &fresh);
    } else {
        BSON_APPEND_INT32(set, path, (int32_t)count + 1);
        replay_path(path, bucket, key);
        BSON_APPEND_DOCUMENT(set, path, &entry);
    }
    bson_destroy(&entry);
    return true;
}

static void apply_cp(bool with_centre, const bson_t *doc, const smsf_cp_message_t *msg, int64_t now,
                     smsf_transfer_t *out, bson_t *set, bson_t *unset)
{
    bool mt = msg->action == SMSF_CP_DELIVERY_REPORT || msg->action == SMSF_CP_MT_ACK;
    char key[16], field[32];
    bson_t slot;
    smsf_slot_key(key, mt, msg->tid);
    bool active = smsf_child(doc, key, &slot) &&
                  (smsf_flag(&slot, "pendingCentre") || smsf_int(&slot, "expires", 0) > now ||
                   (mt && smsf_int(&slot, "lease", 0)));
    switch (msg->action) {
    case SMSF_CP_NO_ACTION:
        break;
    case SMSF_CP_RELEASE_INGRESS:
        if (active && smsf_int(&slot, "sent", 0) > 0) {
            BSON_APPEND_INT32(unset, key, 1);
            smsf_set_wake(set, false, msg->tid, SMSF_NEVER);
        }
        break;
    case SMSF_CP_MT_ACK:
        if (active && smsf_int(&slot, "sent", 0) > 0 && !smsf_int(&slot, "notSentAt", 0) &&
            !smsf_int(&slot, "cpAckAt", 0)) {
            bson_snprintf(field, sizeof(field), "%s.cpAckAt", key);
            BSON_APPEND_INT64(set, field, now);
        }
        break;
    case SMSF_CP_DELIVERY_REPORT:
        if (active && !smsf_int(&slot, "notSentAt", 0) && smsf_int(&slot, "sent", 0) > 0 &&
            smsf_int(&slot, "result", -1) < 0 && smsf_int(&slot, "ref", -1) == msg->rp[1]) {
            bson_snprintf(field, sizeof(field), "%s.result", key);
            BSON_APPEND_INT32(set, field, msg->cause);
            bson_snprintf(field, sizeof(field), "%s.resultRp", key);
            BSON_APPEND_BINARY(set, field, BSON_SUBTYPE_BINARY, msg->rp, msg->rp_len);
            bson_snprintf(field, sizeof(field), "%s.resultAt", key);
            BSON_APPEND_INT64(set, field, now);
            smsf_set_wake(set, true, msg->tid, SMSF_NEVER);
        }
        break;
    case SMSF_CP_SUBMISSION:
        if (!smsf_flag(doc, msg->rp[0] == 6 ? "mtAllowed" : "moAllowed")) {
            smsf_cp_error(out, 97);
        } else if (active) {
            uint32_t n;
            const uint8_t *rp = smsf_binary(&slot, "rp", &n);
            if (!rp || n != (uint32_t)msg->rp_len || memcmp(rp, msg->rp, n))
                smsf_cp_error(out, 98);
            else if (smsf_binary(&slot, "reply", &n))
                smsf_set_wake(set, false, msg->tid, now);
        } else {
            bson_oid_t oid;
            char token[25];
            bson_oid_init(&oid, NULL);
            bson_oid_to_string(&oid, token);
            bson_t submission;
            smsf_sync_due(doc, set, msg->tid, now);
            BSON_APPEND_DOCUMENT_BEGIN(set, key, &submission);
            BSON_APPEND_INT64(&submission, "version", smsf_int(doc, "rev", 0) + 1);
            BSON_APPEND_INT64(&submission, "created", now);
            BSON_APPEND_BOOL(&submission, "pendingCentre", with_centre);
            BSON_APPEND_UTF8(&submission, "token", token);
            BSON_APPEND_UTF8(&submission, "number", smsf_text(doc, "number"));
            BSON_APPEND_BINARY(&submission, "rp", BSON_SUBTYPE_BINARY, msg->rp, msg->rp_len);
            BSON_APPEND_INT64(&submission, "expires", now + SMSF_RECORD_MS);
            bson_append_document_end(set, &submission);
            smsf_set_wake(set, false, msg->tid, SMSF_NEVER);
        }
    }
}

smsf_store_result_t smsf_store_receive(smsf_store_t *s, const char *supi, const char *record,
                                       const uint8_t *cp, int len, smsf_transfer_t *out)
{
    smsf_cp_message_t msg;
    char key[257];
    if (!record || !*record || strlen(record) > 128)
        return SMSF_STORE_INVALID;
    encode_key(record, key);
    int retry;
    for (retry = 0; retry < SMSF_CAS_LIMIT; ++retry) {
        memset(out, 0, sizeof(*out));
        if (!smsf_cp_decode(cp, len, &msg, out))
            return SMSF_STORE_INVALID;
        int64_t now = smsf_now_ms();
        bson_t doc;
        int found = load_uplink(s, supi, msg.tid, key, (now / SMSF_MINUTE_MS) % 4, &doc);
        smsf_store_result_t result;
        if (found < 0) result = SMSF_STORE_UNAVAILABLE;
        else if (!smsf_flag(&doc, "registered")) result = SMSF_STORE_NOT_FOUND;
        else if (!smsf_copy_text(out->amf, sizeof(out->amf), smsf_text(&doc, "amf")) ||
                 !smsf_text(&doc, "number")) result = SMSF_STORE_UNAVAILABLE;
        else if (!existing_replay(&doc, key, now, cp, len, out, &result)) {
            bson_t set = BSON_INITIALIZER, unset = BSON_INITIALIZER;
            apply_cp(s->centre_enabled, &doc, &msg, now, out, &set, &unset);
            int rc = -1;
            if (add_record(&set, &doc, key, now, cp, len, out))
                rc = smsf_mongo_cas(s, supi, smsf_int(&doc, "rev", 0), &set, &unset);
            bson_destroy(&set);
            bson_destroy(&unset);
            if (!rc) {
                bson_destroy(&doc);
                continue;
            }
            result = rc > 0 ? SMSF_STORE_OK : SMSF_STORE_UNAVAILABLE;
        }
        bson_destroy(&doc);
        return result;
    }
    return SMSF_STORE_UNAVAILABLE;
}
