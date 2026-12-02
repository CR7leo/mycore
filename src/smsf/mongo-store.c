#include "mongo-internal.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static pthread_once_t driver_once = PTHREAD_ONCE_INIT;
static void init_driver(void)
{
    mongoc_init();
    atexit(mongoc_cleanup);
}

int64_t smsf_now_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static bool find(const bson_t *doc, const char *path, bson_iter_t *it)
{
    bson_iter_t root;
    return bson_iter_init(&root, doc) && bson_iter_find_descendant(&root, path, it);
}

const char *smsf_text(const bson_t *doc, const char *path)
{
    bson_iter_t it;
    return find(doc, path, &it) && BSON_ITER_HOLDS_UTF8(&it) ? bson_iter_utf8(&it, NULL) : NULL;
}

int64_t smsf_int(const bson_t *doc, const char *path, int64_t fallback)
{
    bson_iter_t it;
    if (!find(doc, path, &it) || !(BSON_ITER_HOLDS_INT32(&it) || BSON_ITER_HOLDS_INT64(&it)))
        return fallback;
    return bson_iter_as_int64(&it);
}

bool smsf_flag(const bson_t *doc, const char *path)
{
    bson_iter_t it;
    return find(doc, path, &it) && BSON_ITER_HOLDS_BOOL(&it) && bson_iter_bool(&it);
}

bool smsf_child(const bson_t *doc, const char *path, bson_t *child)
{
    bson_iter_t it;
    uint32_t len;
    const uint8_t *data;
    if (!find(doc, path, &it) || !BSON_ITER_HOLDS_DOCUMENT(&it))
        return false;
    bson_iter_document(&it, &len, &data);
    return bson_init_static(child, data, len);
}

const uint8_t *smsf_binary(const bson_t *doc, const char *path, uint32_t *len)
{
    bson_iter_t it;
    bson_subtype_t type;
    const uint8_t *data;
    *len = 0;
    if (!find(doc, path, &it) || !BSON_ITER_HOLDS_BINARY(&it))
        return NULL;
    bson_iter_binary(&it, &type, len, &data);
    return data;
}

bool smsf_copy_text(char *to, size_t size, const char *from)
{
    if (!from || !*from || strlen(from) >= size)
        return false;
    memcpy(to, from, strlen(from) + 1);
    return true;
}

void smsf_slot_key(char key[16], bool mt, int tid)
{
    bson_snprintf(key, 16, "%s.t%d", mt ? "mt" : "mo", tid);
}

void smsf_set_wake(bson_t *set, bool mt, int tid, int64_t when)
{
    char key[16];
    bson_snprintf(key, sizeof(key), "wake.%d", tid + (mt ? SMSF_TIDS : 0));
    BSON_APPEND_INT64(set, key, when);
}

int smsf_mongo_read(smsf_store_t *s, const bson_t *filter, const bson_t *opts, bson_t *doc)
{
    const bson_t *row;
    mongoc_cursor_t *cursor = mongoc_collection_find_with_opts(s->users, filter, opts, NULL);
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

int smsf_mongo_cas_before(smsf_store_t *s, const char *supi, int64_t rev, const bson_t *set,
                          const bson_t *unset, int64_t deadline)
{
    bson_t filter = BSON_INITIALIZER, update = BSON_INITIALIZER, opts = BSON_INITIALIZER;
    bson_t inc = BSON_INITIALIZER, reply;
    bson_error_t error;
    BSON_APPEND_UTF8(&filter, "_id", supi);
    if (deadline) {
        bson_t expr, values, time_expr;
        BSON_APPEND_DOCUMENT_BEGIN(&filter, "$expr", &expr);
        BSON_APPEND_ARRAY_BEGIN(&expr, "$lt", &values);
        BSON_APPEND_DOCUMENT_BEGIN(&values, "0", &time_expr);
        BSON_APPEND_UTF8(&time_expr, "$toLong", "$$NOW");
        bson_append_document_end(&values, &time_expr);
        BSON_APPEND_INT64(&values, "1", deadline);
        bson_append_array_end(&expr, &values);
        bson_append_document_end(&filter, &expr);
    }
    BSON_APPEND_INT64(&filter, "rev", rev);
    BSON_APPEND_INT64(&inc, "rev", 1);
    BSON_APPEND_DOCUMENT(&update, "$inc", &inc);
    if (set && !bson_empty(set)) BSON_APPEND_DOCUMENT(&update, "$set", set);
    if (unset && !bson_empty(unset)) BSON_APPEND_DOCUMENT(&update, "$unset", unset);
    if (!rev) BSON_APPEND_BOOL(&opts, "upsert", true);
    bool written = mongoc_collection_update_one(s->users, &filter, &update, &opts, &reply, &error);
    int rc = written ? (smsf_int(&reply, "matchedCount", 0) || smsf_int(&reply, "upsertedCount", 0))
                     : (!rev && error.code == 11000 ? 0 : -1);
    bson_destroy(&reply);
    bson_destroy(&inc);
    bson_destroy(&opts);
    bson_destroy(&update);
    bson_destroy(&filter);
    return rc;
}

int smsf_mongo_cas(smsf_store_t *s, const char *supi, int64_t rev, const bson_t *set,
                   const bson_t *unset)
{
    return smsf_mongo_cas_before(s, supi, rev, set, unset, 0);
}

/* An eighth position carries the most recent registration notification. */
void smsf_sync_due(const bson_t *doc, bson_t *set, int index, int64_t due)
{
    char key[24];
    bson_iter_t it;
    if (bson_iter_init_find(&it, doc, "sync") && BSON_ITER_HOLDS_ARRAY(&it)) {
        bson_snprintf(key, sizeof(key), "sync.%d", index);
        BSON_APPEND_INT64(set, key, due);
    } else {
        bson_t array;
        int i;
        BSON_APPEND_ARRAY_BEGIN(set, "sync", &array);
        for (i = 0; i <= SMSF_TIDS; ++i) {
            bson_snprintf(key, sizeof(key), "%d", i);
            BSON_APPEND_INT64(&array, key, i == index ? due : SMSF_NEVER);
        }
        bson_append_array_end(set, &array);
    }
}

static bool ensure_indexes(smsf_store_t *s)
{
    bson_t cmd = BSON_INITIALIZER, indexes, spec, keys, active;
    BSON_APPEND_UTF8(&cmd, "createIndexes", "ue_state");
    BSON_APPEND_ARRAY_BEGIN(&cmd, "indexes", &indexes);
    BSON_APPEND_DOCUMENT_BEGIN(&indexes, "0", &spec);
    BSON_APPEND_DOCUMENT_BEGIN(&spec, "key", &keys);
    BSON_APPEND_INT32(&keys, "registered", 1);
    BSON_APPEND_INT32(&keys, "wake", 1);
    bson_append_document_end(&spec, &keys);
    BSON_APPEND_UTF8(&spec, "name", "registered_wake");
    bson_append_document_end(&indexes, &spec);
    /* A number can move after deregistration; two active SUPIs cannot own it. */
    BSON_APPEND_DOCUMENT_BEGIN(&indexes, "1", &spec);
    BSON_APPEND_DOCUMENT_BEGIN(&spec, "key", &keys);
    BSON_APPEND_INT32(&keys, "number", 1);
    bson_append_document_end(&spec, &keys);
    BSON_APPEND_UTF8(&spec, "name", "active_number");
    BSON_APPEND_BOOL(&spec, "unique", true);
    BSON_APPEND_DOCUMENT_BEGIN(&spec, "partialFilterExpression", &active);
    BSON_APPEND_BOOL(&active, "registered", true);
    bson_append_document_end(&spec, &active);
    bson_append_document_end(&indexes, &spec);
    BSON_APPEND_DOCUMENT_BEGIN(&indexes, "2", &spec);
    BSON_APPEND_DOCUMENT_BEGIN(&spec, "key", &keys);
    BSON_APPEND_INT32(&keys, "sync", 1);
    bson_append_document_end(&spec, &keys);
    BSON_APPEND_UTF8(&spec, "name", "centre_due");
    bson_append_document_end(&indexes, &spec);
    BSON_APPEND_DOCUMENT_BEGIN(&indexes, "3", &spec);
    BSON_APPEND_DOCUMENT_BEGIN(&spec, "key", &keys);
    BSON_APPEND_INT32(&keys, "intent.due", 1);
    bson_append_document_end(&spec, &keys);
    BSON_APPEND_UTF8(&spec, "name", "registration_recovery");
    bson_append_document_end(&indexes, &spec);
    BSON_APPEND_DOCUMENT_BEGIN(&indexes, "4", &spec);
    BSON_APPEND_DOCUMENT_BEGIN(&spec, "key", &keys);
    BSON_APPEND_INT32(&keys, "refreshDue", 1);
    bson_append_document_end(&spec, &keys);
    BSON_APPEND_UTF8(&spec, "name", "subscription_refresh");
    bson_append_document_end(&indexes, &spec);
    bson_append_array_end(&cmd, &indexes);
    bool ok = mongoc_collection_write_command_with_opts(s->users, &cmd, NULL, NULL, NULL);
    bson_destroy(&cmd);
    return ok;
}

static bool ensure_schema(mongoc_client_t *client, const char *db)
{
    mongoc_collection_t *meta = mongoc_client_get_collection(client, db, "schema");
    bson_t filter = BSON_INITIALIZER, update = BSON_INITIALIZER, initial, opts = BSON_INITIALIZER;
    BSON_APPEND_UTF8(&filter, "_id", "smsf");
    BSON_APPEND_INT32(&filter, "version", 1);
    BSON_APPEND_DOCUMENT_BEGIN(&update, "$setOnInsert", &initial);
    BSON_APPEND_UTF8(&initial, "service", "open5gs-smsfd");
    bson_append_document_end(&update, &initial);
    BSON_APPEND_BOOL(&opts, "upsert", true);
    bool ok = mongoc_collection_update_one(meta, &filter, &update, &opts, NULL, NULL);
    bson_destroy(&filter);
    bson_destroy(&update);
    bson_destroy(&opts);
    mongoc_collection_destroy(meta);
    return ok;
}

smsf_store_t *smsf_store_open(const char *db_uri)
{
    if (!db_uri || !*db_uri)
        return NULL;
    pthread_once(&driver_once, init_driver);
    mongoc_uri_t *uri = mongoc_uri_new(db_uri);
    if (!uri)
        return NULL;
    const char *db = mongoc_uri_get_database(uri);
    smsf_store_t *s = calloc(1, sizeof(*s));
    if (!s || !db || !*db || !mongoc_write_concern_is_acknowledged(mongoc_uri_get_write_concern(uri)))
        goto failed;
    s->refresh_ms = 300000;
    s->client = mongoc_client_new_from_uri(uri);
    if (!s->client)
        goto failed;
    mongoc_client_set_appname(s->client, "open5gs-smsfd");
    s->users = mongoc_client_get_collection(s->client, db, "ue_state");
    if (!ensure_schema(s->client, db) || !ensure_indexes(s))
        goto failed;
    mongoc_uri_destroy(uri);
    return s;
failed:
    mongoc_uri_destroy(uri);
    smsf_store_close(s);
    return NULL;
}

void smsf_store_refresh_interval(smsf_store_t *s, unsigned seconds)
{
    s->refresh_ms = (int64_t)seconds * 1000;
}

void smsf_store_enable_centre(smsf_store_t *s, bool enabled) { s->centre_enabled = enabled; }

void smsf_store_close(smsf_store_t *s)
{
    if (!s)
        return;
    if (s->users) mongoc_collection_destroy(s->users);
    if (s->client) mongoc_client_destroy(s->client);
    free(s);
}

static smsf_store_result_t registration(smsf_store_t *s, const char *supi, const char *number,
                                        const char *amf, bool mo, bool mt, const char *expected,
                                        int64_t generation)
{
    int retry;
    for (retry = 0; retry < SMSF_CAS_LIMIT; ++retry) {
        bson_t query = BSON_INITIALIZER, opts = BSON_INITIALIZER, projection, doc;
        BSON_APPEND_UTF8(&query, "_id", supi);
        BSON_APPEND_DOCUMENT_BEGIN(&opts, "projection", &projection);
        BSON_APPEND_INT32(&projection, "recent", 0);
        BSON_APPEND_INT32(&projection, "mtHistory", 0);
        BSON_APPEND_INT32(&projection, "mtRefs", 0);
        bson_append_document_end(&opts, &projection);
        int found = smsf_mongo_read(s, &query, &opts, &doc);
        bson_destroy(&query);
        bson_destroy(&opts);
        if (found < 0 || (!found && !amf)) {
            bson_destroy(&doc);
            return found < 0 ? SMSF_STORE_UNAVAILABLE : SMSF_STORE_REMOVED;
        }
        if (generation && generation != smsf_int(&doc, "intent.generation", 0)) {
            bson_destroy(&doc);
            return SMSF_STORE_STALE;
        }
        if (expected && found && smsf_flag(&doc, "registered") &&
            (!smsf_text(&doc, "amf") || strcmp(expected, smsf_text(&doc, "amf")))) {
            bson_destroy(&doc);
            return SMSF_STORE_STALE;
        }
        bool was_active = smsf_flag(&doc, "registered");
        bson_t set = BSON_INITIALIZER, unset = BSON_INITIALIZER;
        if (amf)
            BSON_APPEND_INT64(&set, "refreshDue", smsf_now_ms() + s->refresh_ms);
        else
            BSON_APPEND_INT32(&unset, "refreshDue", 1);
        if (generation) {
            BSON_APPEND_INT32(&unset, "intent", 1);
            if (amf)
                BSON_APPEND_INT64(&set, "contextTag", smsf_int(&doc, "intent.tag", generation));
            else
                BSON_APPEND_INT32(&unset, "contextTag", 1);
        }
        BSON_APPEND_BOOL(&set, "registered", amf != NULL);
        BSON_APPEND_BOOL(&set, "moAllowed", mo);
        BSON_APPEND_BOOL(&set, "mtAllowed", mt);
        if (amf) {
            BSON_APPEND_UTF8(&set, "amf", amf);
            BSON_APPEND_UTF8(&set, "number", number);
        } else {
            BSON_APPEND_INT32(&unset, "recent", 1);
            BSON_APPEND_INT32(&unset, "amf", 1);
        }
        bson_t wake;
        int64_t now = smsf_now_ms();
        BSON_APPEND_INT64(&set, "presenceVersion", smsf_int(&doc, "rev", 0) + 1);
        BSON_APPEND_INT64(&set, "presenceUntil", now + 86400000);
        smsf_sync_due(&doc, &set, SMSF_TIDS,
                      (number || smsf_text(&doc, "number")) ? now : SMSF_NEVER);
        BSON_APPEND_ARRAY_BEGIN(&set, "wake", &wake);
        int i;
        for (i = 0; i < 2 * SMSF_TIDS; ++i) {
            char index[8], path[16];
            bson_snprintf(index, sizeof(index), "%d", i);
            bson_snprintf(path, sizeof(path), "wake.%d", i);
            int64_t due = smsf_int(&doc, path, SMSF_NEVER);
            if (i >= SMSF_TIDS) {
                char key[16];
                bson_t slot;
                smsf_slot_key(key, true, i - SMSF_TIDS);
                if (!mt) due = SMSF_NEVER;
                else if ((!was_active || !smsf_flag(&doc, "mtAllowed")) &&
                         smsf_child(&doc, key, &slot) && smsf_int(&slot, "result", -1) < 0 &&
                         !(smsf_int(&slot, "lease", 0) && smsf_int(&slot, "sent", 0)))
                    due = now;
            }
            BSON_APPEND_INT64(&wake, index, due);
        }
        bson_append_array_end(&set, &wake);
        int rc = smsf_mongo_cas(s, supi, smsf_int(&doc, "rev", 0), &set, &unset);
        bson_destroy(&set);
        bson_destroy(&unset);
        bson_destroy(&doc);
        if (rc < 0)
            return SMSF_STORE_UNAVAILABLE;
        if (rc > 0)
            return !amf ? SMSF_STORE_REMOVED : was_active ? SMSF_STORE_UPDATED : SMSF_STORE_CREATED;
    }
    return SMSF_STORE_UNAVAILABLE;
}

smsf_store_result_t smsf_store_register(smsf_store_t *s, const char *supi, const char *number,
                                        const char *amf, bool mo, bool mt)
{
    return registration(s, supi, number, amf, mo, mt, NULL, 0);
}

smsf_store_result_t smsf_store_unregister(smsf_store_t *s, const char *supi)
{
    return registration(s, supi, NULL, NULL, false, false, NULL, 0);
}

smsf_store_result_t smsf_store_unregister_owner(smsf_store_t *s, const char *supi, const char *amf)
{
    return registration(s, supi, NULL, NULL, false, false, amf, 0);
}

smsf_store_result_t smsf_store_commit_intent(smsf_store_t *s, const char *supi, const char *number,
                                             const char *amf, bool mo, bool mt, int64_t generation)
{
    if (!generation)
        return SMSF_STORE_INVALID;
    return registration(s, supi, number, amf, mo, mt, NULL, generation);
}
