#include "mt-forward.h"
#include "ogs-crypt.h"

#define WAITERS 16
typedef struct {
    bool used, busy;
    smsf_forward_record_t record;
    ogs_pool_id_t stream;
    ogs_time_t next;
} waiter_t;
struct smsf_forwarder_s {
    smsf_store_worker_t *io;
    waiter_t waiters[WAITERS];
};

smsf_forwarder_t *smsf_forwarder_open(smsf_store_worker_t *io)
{
    smsf_forwarder_t *f = ogs_calloc(1, sizeof(*f));
    if (f)
        f->io = io;
    return f;
}
void smsf_forwarder_close(smsf_forwarder_t *f) { ogs_free(f); }

static void respond(waiter_t *w, int status, const char *cause)
{
    ogs_sbi_stream_t *stream = ogs_sbi_stream_find_by_id(w->stream);
    w->used = false;
    if (!stream)
        return;
    ogs_sbi_message_t msg = {0};
    OpenAPI_problem_details_t problem = {0};
    ogs_pkbuf_t *packet = NULL;
    if (status == 200) {
        packet = ogs_pkbuf_alloc(NULL, w->record.report_size);
        if (packet) {
            ogs_pkbuf_put_data(packet, w->record.report, w->record.report_size);
            msg.NsmsfBody = cJSON_CreateObject();
            cJSON_AddStringToObject(cJSON_AddObjectToObject(msg.NsmsfBody, "smsPayload"),
                                    "contentId", "mt-report");
            msg.num_of_part = 1;
            msg.part[0].content_id = (char *)"mt-report";
            msg.part[0].content_type = (char *)"application/vnd.3gpp.sms";
            msg.part[0].pkbuf = packet;
        } else {
            status = 503;
            cause = "SYSTEM_FAILURE";
        }
    }
    if (status != 200) {
        problem.status = status;
        problem.is_status = true;
        problem.cause = (char *)cause;
        msg.ProblemDetails = &problem;
    }
    ogs_sbi_response_t *rsp = ogs_sbi_build_response(&msg, status);
    if (rsp)
        ogs_sbi_server_send_response(stream, rsp);
    if (packet)
        ogs_pkbuf_free(packet);
    cJSON_Delete(msg.NsmsfBody);
}
static smsf_store_result_t perform(smsf_store_t *s, void *arg)
{
    waiter_t *w = arg;
    return smsf_forward_step(s, &w->record);
}
static void complete(void *arg, smsf_store_result_t result)
{
    waiter_t *w = arg;
    w->busy = false;
    switch (result) {
    case SMSF_STORE_OK:
        if (w->record.cause)
            respond(w, 403, "SMS_DELIVERY_FAILED");
        else
            respond(w, 200, NULL);
        break;
    case SMSF_STORE_EMPTY:
        if (ogs_time_now() / 1000 >= w->record.deadline)
            respond(w, 504, "TIMED_OUT_REQUEST");
        else
            w->next = ogs_get_monotonic_time() + ogs_time_from_msec(200);
        break;
    case SMSF_STORE_NOT_FOUND:
        respond(w, 404, "CONTEXT_NOT_FOUND");
        break;
    case SMSF_STORE_STALE:
        respond(w, 403, "SERVICE_NOT_ALLOWED");
        break;
    case SMSF_STORE_INVALID:
        respond(w, 400, "SMS_PAYLOAD_ERROR");
        break;
    default:
        respond(w, 503, "SYSTEM_FAILURE");
    }
}
void smsf_forwarder_tick(smsf_forwarder_t *f)
{
    unsigned i;
    for (i = 0; i < WAITERS; i++) {
        waiter_t *w = &f->waiters[i];
        if (!w->used || w->busy || w->next > ogs_get_monotonic_time())
            continue;
        w->busy = smsf_store_submit(f->io, perform, complete, w);
        if (!w->busy)
            respond(w, 503, "SYSTEM_FAILURE");
    }
}
int smsf_forward_request(smsf_forwarder_t *f, ogs_sbi_stream_t *stream, const char *supi,
                         const uint8_t *bytes, size_t size, const char *peer, const char *key)
{
    int tid = -1;
    bool cp = false;
    if (size >= 3 && (bytes[0] & 15) == 9) {
        if ((bytes[0] & 128) || bytes[1] != 1 || bytes[2] != size - 3)
            return 400;
        tid = bytes[0] >> 4;
        if (tid >= 7)
            return 400;
        size -= 3;
        bytes += 3;
        cp = true;
    }
    /* Numeric network-to-MS RP-DATA: SC origin, empty RP destination, one TPDU. */
    if (size < 7 || size > 255 || bytes[0] != 1 || bytes[2] < 2 || bytes[2] > 8 ||
        (size_t)bytes[2] + 5 >= size || bytes[3 + bytes[2]] != 0 ||
        bytes[4 + bytes[2]] != size - 5 - bytes[2])
        return 400;
    if (key && (!*key || strlen(key) > 128 ||
                strspn(key, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._:") !=
                    strlen(key)))
        return 400;
    unsigned i;
    for (i = 0; i < WAITERS; i++)
        if (!f->waiters[i].used)
            break;
    if (i == WAITERS)
        return 503;
    waiter_t *w = &f->waiters[i];
    memset(w, 0, sizeof(*w));
    w->used = true;
    smsf_forward_record_t *r = &w->record;
    w->stream = ogs_sbi_id_from_stream(stream);
    ogs_cpystrn(r->supi, supi, sizeof(r->supi));
    ogs_uuid_t uuid;
    char generated[37];
    if (!key) {
        ogs_uuid_get(&uuid);
        ogs_uuid_format(generated, &uuid);
        key = generated;
    }
    char source[256];
    int n = snprintf(source, sizeof(source), "%s/%s", peer, key);
    unsigned char hash[32];
    ogs_sha256((uint8_t *)source, n, hash);
    memcpy(r->token, "sbi-", 4);
    for (i = 0; i < 32; i++)
        snprintf(r->token + 4 + 2 * i, 3, "%02x", hash[i]);
    r->deadline = ogs_time_now() / 1000 + 8000;
    r->tid = tid;
    r->cp_envelope = cp;
    r->size = (int)size;
    memcpy(r->rp, bytes, size);
    smsf_forwarder_tick(f);
    return 0;
}
