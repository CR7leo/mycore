#ifndef SMSF_CENTRE_INTERNAL_H
#define SMSF_CENTRE_INTERNAL_H
#include "centre.h"
#include "mongo-internal.h"
#include <curl/curl.h>

typedef struct {
    const smsf_centre_config_t *config;
    smsf_store_t *store;
    char poll_slot[160];
    long previous_failure;
    CURL *http;
    struct curl_slist *headers;
    mongoc_collection_t *polls, *attempts;
} smsf_lane_t;

/* post() always initializes the response; zero denotes transport/encoding failure. */
long smsf_centre_post(smsf_lane_t *, const char *operation, const bson_t *body, bson_t *response);
bool smsf_parse_time(const char *, int64_t *);
void smsf_iso_time(int64_t, char text[32]);
void smsf_address(bson_t *, const char *key, const char *digits);
bool smsf_mo_work(smsf_lane_t *);
bool smsf_poll_work(smsf_lane_t *);
bool smsf_attempt_work(smsf_lane_t *);
#endif
