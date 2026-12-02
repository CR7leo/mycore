#ifndef SMSF_MONGO_INTERNAL_H
#define SMSF_MONGO_INTERNAL_H
#include "store.h"
#include <mongoc/mongoc.h>

#define SMSF_TIDS 7
#define SMSF_CAS_LIMIT 16
#define SMSF_NEVER INT64_MAX
#define SMSF_RECORD_MS 180000
#define SMSF_MINUTE_MS 60000
#define SMSF_BUCKET_LIMIT 512

struct smsf_store_s {
    int64_t refresh_ms;
    bool centre_enabled;
    mongoc_client_t *client;
    mongoc_collection_t *users;
};

/* Returned strings/binary values borrow their parent BSON document. */
const char *smsf_text(const bson_t *doc, const char *path);
int64_t smsf_int(const bson_t *doc, const char *path, int64_t fallback);
bool smsf_flag(const bson_t *doc, const char *path);
const uint8_t *smsf_binary(const bson_t *doc, const char *path, uint32_t *len);
bool smsf_child(const bson_t *doc, const char *path, bson_t *child);
void smsf_sync_due(const bson_t *doc, bson_t *set, int index, int64_t due);
int64_t smsf_now_ms(void);
void smsf_slot_key(char key[16], bool mt, int tid);
void smsf_set_wake(bson_t *set, bool mt, int tid, int64_t when);
bool smsf_copy_text(char *to, size_t size, const char *from);

/* 1 found/committed, 0 absent/version changed, -1 database error.
 * read() always initializes doc, including on absence and errors. */
int smsf_mongo_read(smsf_store_t *, const bson_t *query, const bson_t *opts, bson_t *doc);
int smsf_mongo_cas(smsf_store_t *, const char *supi, int64_t rev, const bson_t *set,
                   const bson_t *unset);
smsf_store_result_t smsf_store_centre_reply(smsf_store_t *, const char *, int, const char *,
                                            const uint8_t *, int, const char *);
bool smsf_store_cancel_mt(smsf_store_t *, const char *, const char *);
int smsf_mongo_cas_before(smsf_store_t *, const char *, int64_t, const bson_t *, const bson_t *,
                          int64_t);
bool smsf_retry_memory(smsf_store_t *, const char *, int, const char *);
#endif
