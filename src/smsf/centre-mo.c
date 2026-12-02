#include "centre-internal.h"
#include <string.h>
#include <time.h>

static int decode_submit(const uint8_t *rp, uint32_t size, const char *sc, char tp[511])
{
    static const char hex[] = "0123456789abcdef";
    if (size < 6 || rp[0] != 0 || rp[2] != 0)
        return 96;
    size_t digits = strlen(sc), octets = (digits + 1) / 2, i;
    if (rp[3] != octets + 1 || 5 + octets >= size || rp[4] != 0x91)
        return 1;
    for (i = 0; i < octets; i++) {
        int hi = 2 * i + 1 < digits ? sc[2 * i + 1] - '0' : 15;
        if (rp[5 + i] != ((hi << 4) | (sc[2 * i] - '0')))
            return 1;
    }
    size_t pos = 5 + octets;
    unsigned len = rp[pos++];
    if (!len || pos + len != size)
        return 96;
    for (i = 0; i < len; i++) {
        tp[2 * i] = hex[rp[pos + i] >> 4];
        tp[2 * i + 1] = hex[rp[pos + i] & 15];
    }
    tp[2 * len] = 0;
    return 0;
}

static bool submit(smsf_lane_t *l, const bson_t *doc, int tid, const bson_t *slot)
{
    const char *token = smsf_text(slot, "token"), *number = smsf_text(slot, "number");
    uint32_t size;
    const uint8_t *rp = smsf_binary(slot, "rp", &size);
    if (!token || !number || number[0] != '+' || !rp || size < 2)
        return false;

    char tp[511];
    bool memory = size == 2 && rp[0] == 6;
    int cause = memory ? 0 : decode_submit(rp, size, l->config->sc, tp);
    uint8_t reply[13] = {3, rp[1]};
    int len = 2;
    bson_t request = BSON_INITIALIZER, response = BSON_INITIALIZER;
    const char *id = NULL;
    bool retry = false;
    if (!cause) {
        const char *path = memory ? "reachability" : "submissions";
        if (memory) {
            char until[32];
            smsf_iso_time(smsf_int(slot, "created", 0) + 86400000, until);
            smsf_address(&request, "subscriber", number + 1);
            BSON_APPEND_UTF8(&request, "domain", "nas");
            BSON_APPEND_UTF8(&request, "reason", "memory_available");
            BSON_APPEND_UTF8(&request, "state", "registered");
            BSON_APPEND_INT64(&request, "version", smsf_int(slot, "version", 0));
            BSON_APPEND_UTF8(&request, "validUntil", until);
        } else {
            BSON_APPEND_UTF8(&request, "submissionKey", token);
            smsf_address(&request, "sender", number + 1);
            smsf_address(&request, "scAddress", l->config->sc);
            BSON_APPEND_UTF8(&request, "submitTpdu", tp);
        }
        bson_destroy(&response);
        long status = smsf_centre_post(l, path, &request, &response);
        if (status == 200 && memory) {
            const char *receipt = smsf_text(&response, "disposition");
            if (!receipt)
                retry = true;
            else if (strcmp(receipt, "applied")) {
                retry = smsf_retry_memory(l->store, smsf_text(doc, "_id"), tid, token);
                if (!retry)
                    cause = 8;
            }
        } else if (status == 200) {
            int64_t at;
            id = smsf_text(&response, "messageId");
            retry = !id || !*id || !smsf_parse_time(smsf_text(&response, "acceptedAt"), &at);
            if (!retry) {
                time_t sec = at / 1000;
                struct tm tm;
                char digits[20];
                gmtime_r(&sec, &tm);
                strftime(digits, sizeof(digits), "%Y%m%d%H%M%S00", &tm);
                reply[2] = 0x41;
                reply[3] = 9;
                reply[4] = 1;
                reply[5] = 0;
                int i;
                for (i = 0; i < 7; i++)
                    reply[6 + i] = (digits[2 * i + 2] - '0') | ((digits[2 * i + 3] - '0') << 4);
                len = 13;
            }
        } else if (status == 403 || status == 409 || status == 422 || status == 400) {
            const char *code = smsf_text(&response, "code");
            if (!code)
                retry = true;
            else
                cause = status == 403                  ? 8
                        : !strcmp(code, "invalid_sc")  ? 1
                        : !strcmp(code, "unsupported") ? 69
                                                       : 96;
        } else
            retry = true;
    }
    if (cause) {
        reply[0] = 5;
        reply[2] = 1;
        reply[3] = cause;
        len = 4;
    }
    if (!retry)
        retry = smsf_store_centre_reply(l->store, smsf_text(doc, "_id"), tid, token, reply, len,
                                        id) != SMSF_STORE_OK;
    bson_destroy(&request);
    bson_destroy(&response);
    return !retry;
}

static void presence(smsf_lane_t *l, const bson_t *doc)
{
    const char *number = smsf_text(doc, "number");
    int64_t version = smsf_int(doc, "presenceVersion", 0),
            until = smsf_int(doc, "presenceUntil", 0);
    if (!number || number[0] != '+' || !version)
        return;
    char stamp[32];
    smsf_iso_time(until, stamp);
    bool active = smsf_flag(doc, "registered") && smsf_flag(doc, "mtAllowed");
    bson_t req = BSON_INITIALIZER, resp;
    smsf_address(&req, "subscriber", number + 1);
    BSON_APPEND_UTF8(&req, "domain", "nas");
    BSON_APPEND_UTF8(&req, "state", active ? "registered" : "deregistered");
    BSON_APPEND_UTF8(&req, "reason", active ? "registration" : "deregistration");
    BSON_APPEND_INT64(&req, "version", version);
    BSON_APPEND_UTF8(&req, "validUntil", stamp);
    long status = smsf_centre_post(l, "reachability", &req, &resp);
    if (status == 200 && smsf_text(&resp, "disposition")) {
        bson_t q = BSON_INITIALIZER, u = BSON_INITIALIZER, set, inc;
        BSON_APPEND_UTF8(&q, "_id", smsf_text(doc, "_id"));
        BSON_APPEND_INT64(&q, "presenceVersion", version);
        BSON_APPEND_DOCUMENT_BEGIN(&u, "$set", &set);
        /* Schedule a new monotonic registration publication before the old one expires. */
        int64_t next = active ? until - 43200000 : SMSF_NEVER;
        BSON_APPEND_INT64(&set, "sync.7", next);
        if (active)
            BSON_APPEND_INT64(&set, "presenceUntil", until + 43200000);
        bson_append_document_end(&u, &set);
        BSON_APPEND_DOCUMENT_BEGIN(&u, "$inc", &inc);
        BSON_APPEND_INT64(&inc, "rev", 1);
        if (active)
            BSON_APPEND_INT64(&inc, "presenceVersion", 1);
        bson_append_document_end(&u, &inc);
        mongoc_collection_update_one(l->store->users, &q, &u, NULL, NULL, NULL);
        bson_destroy(&q);
        bson_destroy(&u);
    }
    bson_destroy(&req);
    bson_destroy(&resp);
}

bool smsf_mo_work(smsf_lane_t *l)
{
    bson_t q = BSON_INITIALIZER, opts = BSON_INITIALIZER, due, order, projection, doc;
    int64_t now = smsf_now_ms();
    BSON_APPEND_DOCUMENT_BEGIN(&q, "sync", &due);
    BSON_APPEND_INT64(&due, "$lte", now);
    bson_append_document_end(&q, &due);
    BSON_APPEND_DOCUMENT_BEGIN(&opts, "sort", &order);
    BSON_APPEND_INT32(&order, "sync", 1);
    bson_append_document_end(&opts, &order);
    BSON_APPEND_DOCUMENT_BEGIN(&opts, "projection", &projection);
    const char *fields[] = {
        "mo",           "sync", "rev", "registered", "number", "mtAllowed", "presenceVersion",
        "presenceUntil"};
    unsigned i;
    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        BSON_APPEND_INT32(&projection, fields[i], 1);
    bson_append_document_end(&opts, &projection);
    BSON_APPEND_INT32(&opts, "limit", 1);
    int found = smsf_mongo_read(l->store, &q, &opts, &doc);
    bson_destroy(&q);
    bson_destroy(&opts);
    bool worked = false;
    if (found == 1) {
        int index = -1, j;
        int64_t oldest = SMSF_NEVER;
        for (j = 0; j <= SMSF_TIDS; j++) {
            char key[24];
            bson_snprintf(key, sizeof(key), "sync.%d", j);
            int64_t at = smsf_int(&doc, key, SMSF_NEVER);
            if (at <= now && at < oldest) {
                index = j;
                oldest = at;
            }
        }
        if (index >= 0) {
            bson_t set = BSON_INITIALIZER, slot;
            char key[16];
            smsf_slot_key(key, false, index);
            bool valid = index == SMSF_TIDS ||
                         (smsf_child(&doc, key, &slot) && smsf_flag(&slot, "pendingCentre"));
            smsf_sync_due(&doc, &set, index, valid ? now + 5000 : SMSF_NEVER);
            if (smsf_mongo_cas(l->store, smsf_text(&doc, "_id"), smsf_int(&doc, "rev", 0), &set,
                               NULL) == 1) {
                if (valid && index == SMSF_TIDS)
                    presence(l, &doc);
                else if (valid)
                    submit(l, &doc, index, &slot);
                worked = true;
            }
            bson_destroy(&set);
        }
    }
    bson_destroy(&doc);
    return worked;
}
