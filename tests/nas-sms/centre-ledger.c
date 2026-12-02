/* Read-only barrier before stopping the SMSF in the isolated protocol-UE test. */
#include <mongoc/mongoc.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    const char *dsn = getenv("SMSF_TEST_MONGODB_URI");
    if (argc != 2 || !dsn)
        return 2;
    int expected = atoi(argv[1]), i;
    if (expected < 1)
        return 2;
    mongoc_init();
    mongoc_uri_t *uri = mongoc_uri_new(dsn);
    if (!uri || !mongoc_uri_get_database(uri))
        return 2;
    mongoc_client_t *client = mongoc_client_new_from_uri(uri);
    mongoc_collection_t *attempts =
        mongoc_client_get_collection(client, mongoc_uri_get_database(uri), "centre_attempt");
    bson_t all = BSON_INITIALIZER, done = BSON_INITIALIZER;
    BSON_APPEND_UTF8(&done, "state", "done");
    bool drained = false;
    for (i = 0; i < 150; ++i) {
        if (mongoc_collection_count_documents(attempts, &done, NULL, NULL, NULL, NULL) ==
                expected &&
            mongoc_collection_count_documents(attempts, &all, NULL, NULL, NULL, NULL) == expected) {
            drained = true;
            break;
        }
        usleep(200000);
    }
    bson_destroy(&done);
    bson_destroy(&all);
    mongoc_collection_destroy(attempts);
    mongoc_client_destroy(client);
    mongoc_uri_destroy(uri);
    mongoc_cleanup();
    if (drained)
        printf("PASS all %d centre attempts accounted for and retired\n", expected);
    return drained ? 0 : 1;
}
