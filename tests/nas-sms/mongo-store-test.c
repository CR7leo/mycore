#include "store.h"
#include "store-worker.h"
#include <semaphore.h>
#include <errno.h>
#include <mongoc/mongoc.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>

#define CHECK(x)                                                                           \
    do {                                                                                   \
        if (!(x)) {                                                                        \
            fprintf(stderr, "failed at line %d: %s\n", __LINE__, #x);                      \
            exit(1);                                                                       \
        }                                                                                  \
    } while (0)

static void *replay(void *arg)
{
    smsf_store_t *connection;
    smsf_transfer_t out;
    const uint8_t cp[] = {9, 1, 2, 6, 51};
    CHECK((connection = smsf_store_open(arg)) != NULL);
    CHECK(smsf_store_receive(connection, "imsi-460880000000001", "one", cp, sizeof(cp), &out) ==
          SMSF_STORE_OK);
    CHECK(out.len == 2 && out.cp[0] == 0x89 && out.cp[1] == 4);
    smsf_store_close(connection);
    return NULL;
}

static sem_t completed_jobs;

static void notify_worker_test(void)
{
    CHECK(sem_post(&completed_jobs) == 0);
}

typedef struct {
    pthread_t owner;
    unsigned callbacks;
} worker_probe_t;

static smsf_store_result_t probe_store(smsf_store_t *store, void *data)
{
    worker_probe_t *probe = data;
    CHECK(!pthread_equal(pthread_self(), probe->owner));
    return smsf_store_unregister(store, "imsi-460880000000007");
}

static void probe_result(void *data, smsf_store_result_t status)
{
    worker_probe_t *probe = data;
    CHECK(pthread_equal(pthread_self(), probe->owner));
    CHECK(status == SMSF_STORE_REMOVED);
    probe->callbacks++;
}

static void wait_for_work(void)
{
    int rc;
    do {
        rc = sem_wait(&completed_jobs);
    } while (rc < 0 && errno == EINTR);
    CHECK(rc == 0);
}

static void test_worker_capacity(smsf_store_t *store)
{
    worker_probe_t probe = {.owner = pthread_self()};
    CHECK(sem_init(&completed_jobs, 0, 0) == 0);
    smsf_store_worker_t *worker = smsf_store_worker_open(store, 2, notify_worker_test);
    CHECK(worker);
    CHECK(smsf_store_submit(worker, probe_store, probe_result, &probe));
    CHECK(smsf_store_submit(worker, probe_store, probe_result, &probe));
    wait_for_work();
    wait_for_work();
    CHECK(!smsf_store_submit(worker, probe_store, probe_result, &probe));
    CHECK(probe.callbacks == 0);
    smsf_store_drain(worker);
    CHECK(probe.callbacks == 2);
    CHECK(smsf_store_submit(worker, probe_store, probe_result, &probe));
    wait_for_work();
    smsf_store_worker_close(worker);
    CHECK(probe.callbacks == 3);
    sem_destroy(&completed_jobs);
}

/* Independent observer, so test assertions see only acknowledged durable data. */
static void snapshot(mongoc_collection_t *users, const char *supi, bson_t *doc)
{
    bson_t q = BSON_INITIALIZER;
    const bson_t *row;
    BSON_APPEND_UTF8(&q, "_id", supi);
    mongoc_cursor_t *cur = mongoc_collection_find_with_opts(users, &q, NULL, NULL);
    CHECK(mongoc_cursor_next(cur, &row));
    bson_copy_to(row, doc);
    mongoc_cursor_destroy(cur);
    bson_destroy(&q);
}

static bool field(const bson_t *doc, const char *path, bson_iter_t *it)
{
    bson_iter_t root;
    return bson_iter_init(&root, doc) && bson_iter_find_descendant(&root, path, it);
}

int main(void)
{
    const char *uri = getenv("SMSF_TEST_MONGODB_URI");
    if (!uri || !*uri)
        return 77;
    const char *supi = "imsi-460880000000001";
    const char *amf = "a5000088-b2ad-4453-b512-000000000001";
    smsf_store_t *store = smsf_store_open(uri);
    CHECK(store);
    mongoc_uri_t *parsed = mongoc_uri_new(uri);
    mongoc_client_t *observer = mongoc_client_new_from_uri(parsed);
    mongoc_collection_t *users = mongoc_client_get_collection(observer, mongoc_uri_get_database(parsed), "ue_state");
    bson_t all = BSON_INITIALIZER, doc;
    bson_iter_t it;
    CHECK(mongoc_collection_count_documents(users, &all, NULL, NULL, NULL, NULL) == 0);
    CHECK(smsf_store_register(store, supi, "+8619200000001", amf, true, true) == SMSF_STORE_CREATED);
    CHECK(smsf_store_register(store, supi, "+8619200000001", amf, true, true) == SMSF_STORE_UPDATED);
    CHECK(smsf_store_register(store, "imsi-460880000000002", "+8619200000001",
                              amf, true, true) == SMSF_STORE_UNAVAILABLE);
    uint8_t cp[] = {9,1,2,6,51}, ack[] = {9,4}, report[] = {0xa9,1,2,2,51};
    smsf_transfer_t out;
    pthread_t writers[4];
    int i;
    for (i = 0; i < 4; ++i)
        CHECK(!pthread_create(&writers[i], NULL, replay, (void *)uri));
    for (i = 0; i < 4; ++i)
        CHECK(!pthread_join(writers[i], NULL));
    snapshot(users,supi,&doc);
    CHECK(field(&doc,"mo.t0.token",&it));
    char token[25];
    CHECK(snprintf(token,sizeof(token),"%s",bson_iter_utf8(&it,NULL)) == 24);
    CHECK(field(&doc,"rev",&it) && bson_iter_as_int64(&it)==3);
    bson_destroy(&doc);
    smsf_store_close(store);
    store=smsf_store_open(uri);
    CHECK(store && smsf_store_receive(store,supi,"one",cp,sizeof(cp),&out)==SMSF_STORE_OK);
    CHECK(out.len==2 && out.cp[0]==0x89 && out.cp[1]==4);
    cp[4]++;
    CHECK(smsf_store_receive(store,supi,"one",cp,sizeof(cp),&out)==SMSF_STORE_INVALID);
    cp[4]--;
    uint8_t reply[]={3,51};
    CHECK(smsf_store_complete_mo(store,supi,0,"old-token",reply,2)==SMSF_STORE_NOT_FOUND);
    CHECK(smsf_store_complete_mo(store,supi,0,token,reply,2)==SMSF_STORE_OK);
    CHECK(smsf_store_next(store,&out)==SMSF_STORE_OK && out.len==5 && out.cp[0]==0x89 && out.cp[3]==3);
    CHECK(smsf_store_complete_mo(store,supi,0,token,reply,2)==SMSF_STORE_OK);
    CHECK(smsf_store_next(store,&out)==SMSF_STORE_EMPTY);
    CHECK(smsf_store_receive(store,supi,"ack",ack,sizeof(ack),&out)==SMSF_STORE_OK && !out.len);
    CHECK(smsf_store_receive(store,supi,"new.$",cp,sizeof(cp),&out)==SMSF_STORE_OK);
    snapshot(users,supi,&doc);
    CHECK(field(&doc,"mo.t0.token",&it) && strcmp(token,bson_iter_utf8(&it,NULL)));
    bson_destroy(&doc);
    uint8_t mt[]={1,51};
    int64_t exp=(int64_t)time(NULL)*1000+3600000;
    CHECK(smsf_store_stage_mt(store,supi,2,"attempt1",mt,2,exp)==SMSF_STORE_OK);
    CHECK(smsf_store_stage_mt(store,supi,2,"attempt1",mt,2,exp)==SMSF_STORE_OK);
    CHECK(smsf_store_stage_mt(store,supi,2,"attempt2",mt,2,exp)==SMSF_STORE_UNAVAILABLE);
    CHECK(smsf_store_unregister(store,supi)==SMSF_STORE_REMOVED);
    CHECK(smsf_store_next(store,&out)==SMSF_STORE_EMPTY);
    CHECK(smsf_store_register(store,supi,"+8619200000001",amf,true,true)==SMSF_STORE_CREATED);
    CHECK(smsf_store_next(store,&out)==SMSF_STORE_OK && out.cp[0]==0x29 && out.cp[3]==1 && out.cp[4]==51);
    CHECK(smsf_store_receive(store,"imsi-460880000000002","bad",report,sizeof(report),&out)==SMSF_STORE_NOT_FOUND);
    report[4]++;
    CHECK(smsf_store_receive(store,supi,"wrong",report,sizeof(report),&out)==SMSF_STORE_OK);
    snapshot(users,supi,&doc);
    CHECK(!field(&doc,"mt.t2.result",&it));
    bson_destroy(&doc);
    report[4]--;
    CHECK(smsf_store_receive(store,supi,"report",report,sizeof(report),&out)==SMSF_STORE_OK);
    snapshot(users,supi,&doc);
    CHECK(field(&doc,"mt.t2.result",&it) && bson_iter_as_int64(&it)==0);
    bson_destroy(&doc);
    CHECK(smsf_store_unregister(store,supi)==SMSF_STORE_REMOVED);
    CHECK(smsf_store_finish_mt(store,supi,2,"attempt1",51,22)==SMSF_STORE_INVALID);
    CHECK(smsf_store_finish_mt(store,supi,2,"attempt1",51,0)==SMSF_STORE_OK);
    CHECK(smsf_store_finish_mt(store,supi,2,"attempt1",51,0)==SMSF_STORE_OK);
    CHECK(smsf_store_stage_mt(store,supi,2,"attempt1",mt,2,exp)==SMSF_STORE_OK);
    CHECK(smsf_store_stage_mt(store,supi,2,"new",mt,2,exp)==SMSF_STORE_UNAVAILABLE);
    mt[1]++;
    CHECK(smsf_store_stage_mt(store,supi,2,"new",mt,2,exp)==SMSF_STORE_OK);
    CHECK(smsf_store_register(store,supi,"+8619200000001",amf,true,true)==SMSF_STORE_CREATED);
    CHECK(smsf_store_next(store,&out)==SMSF_STORE_OK && out.cp[4]==52);
    CHECK(smsf_store_receive(store,supi,"late",report,sizeof(report),&out)==SMSF_STORE_OK);
    snapshot(users,supi,&doc);
    CHECK(!field(&doc,"mt.t2.result",&it));
    bson_destroy(&doc);
    CHECK(smsf_store_unregister(store,supi)==SMSF_STORE_REMOVED);
    test_worker_capacity(store);
    smsf_store_close(store);
    bson_destroy(&all);
    mongoc_collection_destroy(users);
    mongoc_client_destroy(observer);
    mongoc_uri_destroy(parsed);
    puts("PASS MongoDB register/update, concurrent replay, reopen, MO report, MT retry, offline recovery, RP correlation, bounded worker");
    return 0;
}
