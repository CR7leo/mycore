#include "mongo-internal.h"
#include <string.h>

static int read_intent(smsf_store_t *s, const bson_t *q, bson_t *doc)
{
    bson_t opts = BSON_INITIALIZER, projection;
    BSON_APPEND_DOCUMENT_BEGIN(&opts, "projection", &projection);
    BSON_APPEND_INT32(&projection, "amf", 1);
    BSON_APPEND_INT32(&projection, "registered", 1);
    BSON_APPEND_INT32(&projection, "rev", 1);
    BSON_APPEND_INT32(&projection, "intent", 1);
    BSON_APPEND_INT32(&projection, "refreshDue", 1);
    BSON_APPEND_INT32(&projection, "contextTag", 1);
    bson_append_document_end(&opts, &projection);
    int found = smsf_mongo_read(s, q, &opts, doc);
    bson_destroy(&opts);
    return found;
}

/* Persist the desired registration before the first UDM request. A generation
 * also travels to UDR, so an earlier external write cannot undo a later one. */
smsf_store_result_t smsf_store_intent(smsf_store_t *s, const char *supi, const char *amf,
                                      const char *nf, bool activating, const char *expected_owner,
                                      int64_t match, int64_t previous, int64_t *generation)
{
    int i;
    for (i = 0; i < SMSF_CAS_LIMIT; i++) {
        bson_t q = BSON_INITIALIZER, doc;
        BSON_APPEND_UTF8(&q, "_id", supi);
        int found = read_intent(s, &q, &doc);
        bson_destroy(&q);
        if (found < 0) {
            bson_destroy(&doc);
            return SMSF_STORE_UNAVAILABLE;
        }
        const char *owner = smsf_text(&doc, "intent.amf");
        if (!owner)
            owner = smsf_text(&doc, "amf");
        int64_t tag = smsf_int(&doc, "intent.tag", smsf_int(&doc, "contextTag", 0));
        if (match && (!owner || (match > 0 && match != tag))) {
            bson_destroy(&doc);
            return SMSF_STORE_PRECONDITION;
        }
        if (expected_owner && !owner) {
            bson_destroy(&doc);
            return SMSF_STORE_NOT_FOUND;
        }
        if ((expected_owner && strcmp(owner, expected_owner)) ||
            (previous && previous != smsf_int(&doc, "intent.generation", 0)) ||
            (!activating && amf && *amf && owner && strcmp(owner, amf))) {
            bson_destroy(&doc);
            return SMSF_STORE_STALE;
        }
        int64_t rev = smsf_int(&doc, "rev", 0);
        bson_t set = BSON_INITIALIZER, intent;
        BSON_APPEND_DOCUMENT_BEGIN(&set, "intent", &intent);
        BSON_APPEND_INT64(&intent, "generation", rev + 1);
        BSON_APPEND_INT64(&intent, "tag", activating ? rev + 1 : tag);
        BSON_APPEND_INT64(&intent, "due", smsf_now_ms() + 10000);
        BSON_APPEND_UTF8(&intent, "owner", nf);
        BSON_APPEND_UTF8(&intent, "amf", amf ? amf : "");
        BSON_APPEND_BOOL(&intent, "activate", activating);
        bson_append_document_end(&set, &intent);
        int rc = smsf_mongo_cas(s, supi, rev, &set, NULL);
        bson_destroy(&doc);
        bson_destroy(&set);
        if (rc < 0)
            return SMSF_STORE_UNAVAILABLE;
        if (rc) {
            *generation = rev + 1;
            return SMSF_STORE_OK;
        }
    }
    return SMSF_STORE_UNAVAILABLE;
}

smsf_store_result_t smsf_store_recover_intent(smsf_store_t *s, const char *nf, char supi[32],
                                              char amf[37], bool *activate, int64_t *gen)
{
    bson_t q = BSON_INITIALIZER, due, doc;
    BSON_APPEND_DOCUMENT_BEGIN(&q, "intent.due", &due);
    BSON_APPEND_INT64(&due, "$lte", smsf_now_ms());
    bson_append_document_end(&q, &due);
    int found = read_intent(s, &q, &doc);
    bson_destroy(&q);
    bool refresh = false;
    if (!found) {
        bson_destroy(&doc);
        bson_init(&q);
        BSON_APPEND_BOOL(&q, "registered", true);
        BSON_APPEND_DOCUMENT_BEGIN(&q, "refreshDue", &due);
        BSON_APPEND_INT64(&due, "$lte", smsf_now_ms());
        bson_append_document_end(&q, &due);
        BSON_APPEND_DOCUMENT_BEGIN(&q, "intent", &due);
        BSON_APPEND_BOOL(&due, "$exists", false);
        bson_append_document_end(&q, &due);
        found = read_intent(s, &q, &doc);
        bson_destroy(&q);
        refresh = found == 1;
    }
    smsf_store_result_t result = found < 0 ? SMSF_STORE_UNAVAILABLE : SMSF_STORE_EMPTY;
    if (found == 1 && smsf_copy_text(supi, 32, smsf_text(&doc, "_id"))) {
        const char *a = smsf_text(&doc, refresh ? "amf" : "intent.amf");
        if (a && strlen(a) < 37) {
            strcpy(amf, a);
            *activate = refresh || smsf_flag(&doc, "intent.activate");
            *gen = smsf_int(&doc, "intent.generation", 0);
            bson_t set = BSON_INITIALIZER;
            if (refresh || strcmp(nf, smsf_text(&doc, "intent.owner"))) {
                *gen = smsf_int(&doc, "rev", 0) + 1;
                BSON_APPEND_INT64(&set, "intent.generation", *gen);
                BSON_APPEND_INT64(&set, "intent.tag",
                                  smsf_int(&doc, "intent.tag", smsf_int(&doc, "contextTag", *gen)));
                BSON_APPEND_BOOL(&set, "intent.activate", *activate);
                BSON_APPEND_UTF8(&set, "intent.owner", nf);
                BSON_APPEND_UTF8(&set, "intent.amf", a);
            }
            BSON_APPEND_INT64(&set, "intent.due", smsf_now_ms() + 10000);
            int rc = smsf_mongo_cas(s, supi, smsf_int(&doc, "rev", 0), &set, NULL);
            bson_destroy(&set);
            if (rc == 1)
                result = SMSF_STORE_OK;
        }
    }
    bson_destroy(&doc);
    return result;
}
