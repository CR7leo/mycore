#define _GNU_SOURCE 1
#include "centre-internal.h"
#include <ctype.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    smsf_centre_t *owner;
    smsf_lane_t lane;
    bool (*work)(smsf_lane_t *);
    pthread_t thread;
} centre_worker_t;
struct smsf_centre_s {
    atomic_bool stop;
    int started;
    centre_worker_t workers[24];
};

typedef struct {
    char data[16385];
    size_t length;
} response_t;
static size_t receive(void *data, size_t size, size_t n, void *arg)
{
    response_t *r = arg;
    size_t bytes = size * n;
    if (bytes >= sizeof(r->data) - r->length)
        return 0;
    memcpy(r->data + r->length, data, bytes);
    r->length += bytes;
    return bytes;
}

long smsf_centre_post(smsf_lane_t *l, const char *op, const bson_t *body, bson_t *out)
{
    char url[1024];
    response_t response = {0};
    long status = 0;
    size_t len;
    char *json = bson_as_relaxed_extended_json(body, &len);
    bson_init(out);
    if (!json)
        return 0;
    int n = snprintf(url, sizeof(url), "%s/v1/%s/%s", l->config->origin, l->config->home, op);
    if (n > 0 && (size_t)n < sizeof(url)) {
        curl_easy_setopt(l->http, CURLOPT_URL, url);
        curl_easy_setopt(l->http, CURLOPT_POSTFIELDS, json);
        curl_easy_setopt(l->http, CURLOPT_POSTFIELDSIZE, (long)len);
        curl_easy_setopt(l->http, CURLOPT_WRITEDATA, &response);
        if (curl_easy_perform(l->http) == CURLE_OK) {
            curl_easy_getinfo(l->http, CURLINFO_RESPONSE_CODE, &status);
            if (status != 204) {
                bson_t *parsed =
                    bson_new_from_json((uint8_t *)response.data, response.length, NULL);
                if (parsed) {
                    bson_concat(out, parsed);
                    bson_destroy(parsed);
                } else
                    status = 0;
            }
        }
    }
    bson_free(json);
    if (status != 200 && status != 204) {
        long failure = status ? status : -1;
        if (failure != l->previous_failure)
            fprintf(stderr, "SMSF centre %s deferred or rejected (HTTP %ld)\n", op, status);
        l->previous_failure = failure;
    } else
        l->previous_failure = 0;
    return status;
}

bool smsf_parse_time(const char *s, int64_t *millis)
{
    struct tm t = {0};
    if (!s || strlen(s) < 20)
        return false;
    char *p = strptime(s, "%Y-%m-%dT%H:%M:%S", &t);
    if (!p)
        return false;
    int fraction = 0, scale = 100;
    if (*p == '.') {
        if (!isdigit((unsigned char)*++p))
            return false;
        while (isdigit((unsigned char)*p)) {
            fraction += (*p++ - '0') * scale;
            scale /= 10;
        }
    }
    int offset = 0;
    if (!strcmp(p, "Z"))
        offset = 0;
    else {
        int h, m, used = 0;
        if ((*p != '+' && *p != '-') || sscanf(p + 1, "%2d:%2d%n", &h, &m, &used) != 2 ||
            used != 5 || p[6] || h > 23 || m > 59)
            return false;
        offset = (*p == '+' ? 1 : -1) * (h * 3600 + m * 60);
    }
    *millis = ((int64_t)timegm(&t) - offset) * 1000 + fraction;
    return true;
}
void smsf_iso_time(int64_t ms, char text[32])
{
    time_t seconds = ms / 1000;
    struct tm tm;
    gmtime_r(&seconds, &tm);
    strftime(text, 32, "%Y-%m-%dT%H:%M:%SZ", &tm);
}
void smsf_address(bson_t *b, const char *key, const char *digits)
{
    bson_t addr;
    BSON_APPEND_DOCUMENT_BEGIN(b, key, &addr);
    BSON_APPEND_UTF8(&addr, "digits", digits);
    BSON_APPEND_INT32(&addr, "ton", 1);
    BSON_APPEND_INT32(&addr, "npi", 1);
    bson_append_document_end(b, &addr);
}

static void *run_lane(void *arg)
{
    centre_worker_t *w = arg;
    while (!atomic_load(&w->owner->stop)) {
        if (w->work(&w->lane))
            continue;
        int i, ticks = w->work == smsf_poll_work ? 10 : 2;
        for (i = 0; i < ticks && !atomic_load(&w->owner->stop); i++)
            usleep(100000);
    }
    return NULL;
}
static bool valid_config(const smsf_centre_config_t *c)
{
    return c->origin && !strncmp(c->origin, "https://", 8) && c->origin[8] &&
           strlen(c->origin) < 768 && !strpbrk(c->origin + 8, "/@?# \t\r\n") && c->home &&
           (strlen(c->home) == 5 || strlen(c->home) == 6) &&
           strspn(c->home, "0123456789") == strlen(c->home) && c->gateway && *c->gateway &&
           strlen(c->gateway) <= 128 && c->instance && *c->instance && c->sc && *c->sc &&
           strlen(c->sc) <= 15 && strspn(c->sc, "0123456789") == strlen(c->sc) && c->ca &&
           !access(c->ca, R_OK) && c->cert && !access(c->cert, R_OK) && c->key &&
           !access(c->key, R_OK);
}

smsf_centre_t *smsf_centre_start(const smsf_centre_config_t *cfg)
{
    if (!valid_config(cfg))
        return NULL;
    smsf_centre_t *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    atomic_init(&c->stop, false);
    int i;
    for (i = 0; i < (int)(cfg->mo_workers + cfg->claim_workers + cfg->result_workers); i++) {
        centre_worker_t *w = &c->workers[i];
        smsf_lane_t *l = &w->lane;
        w->owner = c;
        if (i < (int)cfg->mo_workers)
            w->work = smsf_mo_work;
        else if (i < (int)(cfg->mo_workers + cfg->claim_workers)) {
            w->work = smsf_poll_work;
            snprintf(l->poll_slot, sizeof(l->poll_slot), "%s.%u", cfg->instance,
                     (unsigned)i - cfg->mo_workers);
        } else
            w->work = smsf_attempt_work;
        l->config = cfg;
        l->store = smsf_store_open(cfg->db_uri);
        l->http = curl_easy_init();
        l->headers = curl_slist_append(NULL, "Content-Type: application/json");
        if (!l->store || !l->http || !l->headers)
            goto failed;
        mongoc_uri_t *uri = mongoc_uri_new(cfg->db_uri);
        l->polls = mongoc_client_get_collection(l->store->client, mongoc_uri_get_database(uri),
                                                "centre_poll");
        l->attempts = mongoc_client_get_collection(l->store->client, mongoc_uri_get_database(uri),
                                                   "centre_attempt");
        mongoc_uri_destroy(uri);
        if (i == 0) {
            mongoc_collection_t *meta;
            mongoc_uri_t *binding_uri = mongoc_uri_new(cfg->db_uri);
            meta = mongoc_client_get_collection(l->store->client,
                                                mongoc_uri_get_database(binding_uri), "schema");
            mongoc_uri_destroy(binding_uri);
            bson_t q = BSON_INITIALIZER, u = BSON_INITIALIZER, set, opts = BSON_INITIALIZER;
            BSON_APPEND_UTF8(&q, "_id", "centre");
            BSON_APPEND_UTF8(&q, "home", cfg->home);
            BSON_APPEND_UTF8(&q, "gateway", cfg->gateway);
            BSON_APPEND_UTF8(&q, "sc", cfg->sc);
            BSON_APPEND_DOCUMENT_BEGIN(&u, "$setOnInsert", &set);
            BSON_APPEND_INT32(&set, "version", 1);
            bson_append_document_end(&u, &set);
            BSON_APPEND_BOOL(&opts, "upsert", true);
            bool bound = mongoc_collection_update_one(meta, &q, &u, &opts, NULL, NULL);
            mongoc_collection_destroy(meta);
            bson_destroy(&q);
            bson_destroy(&u);
            bson_destroy(&opts);
            if (!bound)
                goto failed;
        }
        if (i == 0) {
            bson_t cmd = BSON_INITIALIZER, indexes, index, keys;
            BSON_APPEND_UTF8(&cmd, "createIndexes", "centre_attempt");
            BSON_APPEND_ARRAY_BEGIN(&cmd, "indexes", &indexes);
            BSON_APPEND_DOCUMENT_BEGIN(&indexes, "0", &index);
            BSON_APPEND_DOCUMENT_BEGIN(&index, "key", &keys);
            BSON_APPEND_INT32(&keys, "due", 1);
            bson_append_document_end(&index, &keys);
            BSON_APPEND_UTF8(&index, "name", "work_due");
            bson_append_document_end(&indexes, &index);
            bson_append_array_end(&cmd, &indexes);
            bool indexed =
                mongoc_collection_write_command_with_opts(l->attempts, &cmd, NULL, NULL, NULL);
            bson_destroy(&cmd);
            if (!indexed)
                goto failed;
        }
        curl_easy_setopt(l->http, CURLOPT_HTTPHEADER, l->headers);
        curl_easy_setopt(l->http, CURLOPT_CAINFO, cfg->ca);
        curl_easy_setopt(l->http, CURLOPT_SSLCERT, cfg->cert);
        curl_easy_setopt(l->http, CURLOPT_SSLKEY, cfg->key);
        curl_easy_setopt(l->http, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(l->http, CURLOPT_SSL_VERIFYHOST, 2L);
        curl_easy_setopt(l->http, CURLOPT_PROXY, "");
        curl_easy_setopt(l->http, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(l->http, CURLOPT_CONNECTTIMEOUT_MS, 1500L);
        curl_easy_setopt(l->http, CURLOPT_TIMEOUT_MS, 4000L);
        curl_easy_setopt(l->http, CURLOPT_WRITEFUNCTION, receive);
        if (pthread_create(&w->thread, NULL, run_lane, w))
            goto failed;
        c->started++;
    }
    return c;
failed:
    smsf_centre_stop(c);
    return NULL;
}
void smsf_centre_stop(smsf_centre_t *c)
{
    if (!c)
        return;
    atomic_store(&c->stop, true);
    int i;
    for (i = 0; i < c->started; i++)
        pthread_join(c->workers[i].thread, NULL);
    for (i = 0; i < 24; i++) {
        smsf_lane_t *l = &c->workers[i].lane;
        if (l->http)
            curl_easy_cleanup(l->http);
        curl_slist_free_all(l->headers);
        if (l->attempts)
            mongoc_collection_destroy(l->attempts);
        if (l->polls)
            mongoc_collection_destroy(l->polls);
        smsf_store_close(l->store);
    }
    free(c);
}
