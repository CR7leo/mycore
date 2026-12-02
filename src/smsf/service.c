#include "ingress.h"
#include "mt-forward.h"
#include "store-worker.h"

#define SMSF_MAX_TRANSACTIONS 128
#define SMSF_DOWNLINK_BATCH 8

typedef struct transaction_s transaction_t;
typedef struct {
    char supi[32];
    transaction_t *head, *tail;
} mutation_lane_t;

struct smsf_service_s {
    smsf_context_t *ctx;
    smsf_store_worker_t *io;
    smsf_forwarder_t *forwarder;
    ogs_list_t pending;
    ogs_hash_t *mutations;
    unsigned count, batch_remaining;
    bool polling, recovering;
    ogs_time_t recovery_at;
};
struct transaction_s {
    ogs_lnode_t node;
    smsf_service_t *service;
    mutation_lane_t *lane;
    transaction_t *following;
    smsf_operation_t step;
    ogs_sbi_client_t *selected_amf;
    ogs_pool_id_t stream;
    char supi[32], number[20], record[129];
    smsf_transfer_t transfer;
    uint8_t uplink[258];
    int uplink_len;
    cJSON *activation;
    bool mo, mt, activating, barred;
    char expected_owner[37];
    int64_t generation, match;
};
/* Run the next SBI operation after libcurl has released the preceding handle. */
static int completed(int status, ogs_sbi_response_t *response, void *data)
{
    transaction_t *tx = data;
    if (!tx->service->ctx->stopping) {
        ogs_event_t *e = ogs_event_new(OGS_EVENT_SBI_CLIENT);
        e->sbi.state = status;
        e->sbi.response = response;
        e->sbi.data = data;
        if (ogs_queue_trypush(ogs_app()->queue, e) == OGS_OK)
            return OGS_OK;
        ogs_event_free(e);
    }
    if (response)
        ogs_sbi_response_free(response);
    smsf_client_result(OGS_ERROR, NULL, data);
    return OGS_ERROR;
}

static transaction_t *new_transaction(smsf_service_t *service, const char *supi, ogs_sbi_stream_t *stream)
{
    transaction_t *tx;
    if (service->count >= SMSF_MAX_TRANSACTIONS)
        return NULL;
    tx = ogs_calloc(1, sizeof(*tx));
    if (!tx)
        return NULL;
    if (stream)
        tx->stream = ogs_sbi_id_from_stream(stream);
    ogs_cpystrn(tx->supi, supi, sizeof(tx->supi));
    tx->service = service;
    service->count++;
    ogs_list_add(&service->pending, tx);
    return tx;
}

static void start_mutation(transaction_t *tx);

static void complete_transaction(transaction_t *tx, int status)
{
    smsf_service_t *service = tx->service;
    cJSON *record = NULL;
    if (tx->stream && !service->ctx->stopping) {
        if (status == 200 && tx->record[0]) {
            record = cJSON_CreateObject();
            cJSON_AddStringToObject(record, "smsRecordId", tx->record);
            cJSON_AddStringToObject(record, "deliveryStatus", "SMS_DELIVERY_SMSF_ACCEPTED");
        }
        smsf_respond(service->ctx, ogs_sbi_stream_find_by_id(tx->stream), status,
                     status == 201 ? tx->activation : record, tx->supi,
                     tx->activating && (status == 201 || status == 204) ? tx->generation : 0);
    } else if (status >= 400 && !service->ctx->stopping) {
        ogs_warn("SMSF downlink deferred (HTTP %d)", status);
    }
    cJSON_Delete(record);
    cJSON_Delete(tx->activation);
    ogs_list_remove(&service->pending, tx);
    service->count--;
    mutation_lane_t *lane = tx->lane;
    if (lane) {
        ogs_assert(lane->head == tx);
        lane->head = tx->following;
        if (!lane->head) {
            ogs_hash_set(service->mutations, lane->supi, OGS_HASH_KEY_STRING, NULL);
            ogs_free(lane);
        } else if (!service->ctx->stopping) {
            start_mutation(lane->head);
        }
    }
    ogs_free(tx);
}

static smsf_store_result_t n1_accepted(smsf_store_t *s, void *data)
{
    transaction_t *tx = data;
    return smsf_store_n1_evidence(s, &tx->transfer, true);
}
static smsf_store_result_t n1_not_sent(smsf_store_t *s, void *data)
{
    transaction_t *tx = data;
    return smsf_store_n1_evidence(s, &tx->transfer, false);
}
static void after_n1_evidence(void *data, smsf_store_result_t result)
{
    complete_transaction(data, result == SMSF_STORE_OK ? 200 : 503);
}
static void store_async(transaction_t *, smsf_store_work_f, smsf_store_done_f);

static void send_step(transaction_t *tx, smsf_operation_t step)
{
    tx->step = step;
    if (step == SEND_N1 && tx->transfer.deadline_ms &&
        ogs_time_now() / 1000 >= tx->transfer.deadline_ms) {
        store_async(tx, n1_not_sent, after_n1_evidence);
        return;
    }
    if (!smsf_peer_send(&tx->service->ctx->peers, tx->selected_amf, step, tx->supi, &tx->transfer,
                        tx->generation, completed, tx))
        complete_transaction(tx, 503);
}

static smsf_store_result_t commit_registration(smsf_store_t *store, void *data)
{
    transaction_t *tx = data;
    return smsf_store_commit_intent(store, tx->supi, tx->activating ? tx->number : NULL,
                                    tx->activating ? tx->transfer.amf : NULL, tx->mo, tx->mt,
                                    tx->generation);
}
static smsf_store_result_t save_intent(smsf_store_t *store, void *data)
{
    transaction_t *tx = data;
    return smsf_store_intent(store, tx->supi, tx->transfer.amf, ogs_sbi_self()->nf_instance->id,
                             tx->activating, tx->expected_owner[0] ? tx->expected_owner : NULL,
                             tx->match, tx->generation, &tx->generation);
}

static int response_status(smsf_store_result_t result)
{
    switch (result) {
    case SMSF_STORE_OK: return 200;
    case SMSF_STORE_CREATED: return 201;
    case SMSF_STORE_UPDATED:
    case SMSF_STORE_REMOVED:
    case SMSF_STORE_EMPTY: return 204;
    case SMSF_STORE_INVALID: return 400;
    case SMSF_STORE_NOT_FOUND: return 404;
    default: return 503;
    }
}

static void after_commit(void *data, smsf_store_result_t result)
{
    transaction_t *tx = data;
    int status = response_status(result);
    if (result == SMSF_STORE_STALE)
        status = tx->activating ? 409 : 204;
    if (tx->barred && result == SMSF_STORE_REMOVED)
        status = 403;
    complete_transaction(tx, status);
}
static void after_intent(void *data, smsf_store_result_t result)
{
    transaction_t *tx = data;
    if (result == SMSF_STORE_STALE)
        complete_transaction(tx, tx->activating ? 409 : 204);
    else if (result == SMSF_STORE_PRECONDITION)
        complete_transaction(tx, 412);
    else if (result == SMSF_STORE_NOT_FOUND)
        complete_transaction(tx, 404);
    else if (result != SMSF_STORE_OK || tx->service->ctx->stopping)
        complete_transaction(tx, 503);
    else
        send_step(tx, tx->activating ? READ_SUBSCRIPTION : REMOVE_UDM);
}
static void store_async(transaction_t *tx, smsf_store_work_f work, smsf_store_done_f done)
{
    if (!smsf_store_submit(tx->service->io, work, done, tx))
        complete_transaction(tx, 503);
}

static void start_mutation(transaction_t *tx) { store_async(tx, save_intent, after_intent); }

int smsf_change_registration(smsf_service_t *service, const char *supi, ogs_sbi_stream_t *stream,
                             ogs_uuid_t *amf, cJSON **activation, const char *expected_owner,
                             int64_t match)
{
    transaction_t *tx = new_transaction(service, supi, stream);
    if (!tx)
        return 503;
    if (amf)
        ogs_uuid_format(tx->transfer.amf, amf);
    tx->match = match;
    if (expected_owner)
        ogs_cpystrn(tx->expected_owner, expected_owner, sizeof(tx->expected_owner));
    tx->activating = activation != NULL;
    if (activation) {
        tx->activation = *activation;
        *activation = NULL;
    }
    mutation_lane_t *lane = ogs_hash_get(service->mutations, supi, OGS_HASH_KEY_STRING);
    if (lane) {
        /* Only the head may issue UDM mutations for this SUPI. */
        tx->lane = lane;
        lane->tail->following = tx;
        lane->tail = tx;
    } else {
        lane = ogs_calloc(1, sizeof(*lane));
        if (!lane) {
            complete_transaction(tx, 503);
            return 0;
        }
        ogs_cpystrn(lane->supi, supi, sizeof(lane->supi));
        tx->lane = lane;
        lane->head = lane->tail = tx;
        ogs_hash_set(service->mutations, lane->supi, OGS_HASH_KEY_STRING, lane);
        start_mutation(tx);
    }
    return 0;
}

static smsf_store_result_t receive_uplink(smsf_store_t *store, void *data)
{
    transaction_t *tx = data;
    return smsf_store_receive(store, tx->supi, tx->record, tx->uplink, tx->uplink_len, &tx->transfer);
}

static void after_uplink(void *data, smsf_store_result_t result)
{
    transaction_t *tx = data;
    if (result == SMSF_STORE_OK && tx->transfer.len && !tx->service->ctx->stopping)
        send_step(tx, FIND_AMF);
    else
        complete_transaction(tx, response_status(result));
}

int smsf_send_uplink(smsf_service_t *service, const char *supi, ogs_sbi_stream_t *stream,
                     const char *record, const uint8_t *cp, size_t len)
{
    transaction_t *tx;
    if (len < 2 || len > sizeof(tx->uplink))
        return 400;
    tx = new_transaction(service, supi, stream);
    if (!tx)
        return 503;
    ogs_cpystrn(tx->record, record, sizeof(tx->record));
    memcpy(tx->uplink, cp, len);
    tx->uplink_len = (int)len;
    store_async(tx, receive_uplink, after_uplink);
    return 0;
}

static bool read_number(transaction_t *tx,
                        OpenAPI_access_and_mobility_subscription_data_t *am)
{
    OpenAPI_lnode_t *node;
    if (!am)
        return false;
    OpenAPI_list_for_each(am->gpsis, node)
    {
        const char *s = node->data;
        size_t n;
        if (!s || strncmp(s, "msisdn-", 7))
            continue;
        s += 7;
        n = strlen(s);
        if (n < 6 || n > 15 || !(*s >= '1' && *s <= '9') || strspn(s, "0123456789") != n)
            continue;
        if (tx->number[0])
            return false;
        ogs_snprintf(tx->number, sizeof(tx->number), "%s%s",
                     n == 11 && *s == '1' ? "+86" : "+", s);
    }
    return tx->number[0] != 0;
}

void smsf_client_result(int transport, ogs_sbi_response_t *rsp, void *data)
{
    transaction_t *tx = data;
    ogs_sbi_message_t msg = {0};
    int status = 503;
    if (tx->service->ctx->stopping || transport != OGS_OK || !rsp)
        goto done;
    if (tx->step == READ_UDM && rsp->status == 404) {
        send_step(tx, tx->activating ? READ_SUBSCRIPTION : REMOVE_UDM);
        tx = NULL;
        goto done;
    }
    if (tx->step == READ_SUBSCRIPTION && (rsp->status == 404 || rsp->status == 403)) {
        tx->activating = false;
        tx->barred = true;
        tx->expected_owner[0] = 0;
        store_async(tx, save_intent, after_intent);
        tx = NULL;
        goto done;
    }
    if (tx->step == REMOVE_UDM && rsp->status == 404) {
        store_async(tx, commit_registration, after_commit);
        tx = NULL;
        goto done;
    }
    if (rsp->status < 200 || rsp->status >= 300)
        goto done;
    if (ogs_sbi_parse_response(&msg, rsp) != OGS_OK)
        goto done;
    switch (tx->step) {
    case READ_SUBSCRIPTION: {
        OpenAPI_sms_management_subscription_data_t *sub = msg.SmsManagementSubscriptionData;
        if (!sub)
            break;
        tx->mo = sub->mo_sms_subscribed && !sub->mo_sms_barring_all;
        tx->mt = sub->mt_sms_subscribed && !sub->mt_sms_barring_all;
        if (!tx->mo && !tx->mt) {
            tx->activating = false;
            tx->barred = true;
            tx->expected_owner[0] = 0;
            store_async(tx, save_intent, after_intent);
            tx = NULL;
            break;
        }
        send_step(tx, READ_NUMBER);
        tx = NULL;
        break;
    }
    case READ_UDM:
        if (!msg.SmsfRegistration || !msg.SmsfRegistration->smsf_instance_id)
            break;
        /* Replay the desired write under its UDR generation fence, including
         * takeover from another SMSF instance. */
        send_step(tx, tx->activating ? READ_SUBSCRIPTION : REMOVE_UDM);
        tx = NULL;
        break;
    case READ_NUMBER:
        if (!read_number(tx, msg.AccessAndMobilitySubscriptionData)) {
            status = 403;
            break;
        }
        send_step(tx, REGISTER_UDM);
        tx = NULL;
        break;
    case REGISTER_UDM:
        store_async(tx, commit_registration, after_commit);
        tx = NULL;
        break;
    case REMOVE_UDM:
        store_async(tx, commit_registration, after_commit);
        tx = NULL;
        break;
    case FIND_AMF:
        tx->selected_amf =
            smsf_serving_amf(&tx->service->ctx->peers, tx->transfer.amf, msg.SearchResult);
        if (!tx->selected_amf)
            break;
        send_step(tx, SEND_N1);
        tx = NULL;
        break;
    case SEND_N1:
        if (tx->transfer.deadline_ms) {
            store_async(tx, n1_accepted, after_n1_evidence);
            tx = NULL;
        }
        status = 200;
        break;
    }
done:
    if (tx && !tx->service->ctx->stopping && tx->step == FIND_AMF && tx->transfer.deadline_ms) {
        store_async(tx, n1_not_sent, after_n1_evidence);
        tx = NULL;
    }
    ogs_sbi_message_free(&msg);
    if (rsp)
        ogs_sbi_response_free(rsp);
    if (tx)
        complete_transaction(tx, status);
}


static void poll_next(smsf_service_t *service);
static smsf_store_result_t claim_delivery(smsf_store_t *store, void *data)
{
    transaction_t *tx = data;
    return smsf_store_next(store, &tx->transfer);
}

static void after_claim(void *data, smsf_store_result_t result)
{
    transaction_t *tx = data;
    smsf_service_t *service = tx->service;
    if (result == SMSF_STORE_OK && !service->ctx->stopping) {
        ogs_cpystrn(tx->supi, tx->transfer.supi, sizeof(tx->supi));
        send_step(tx, FIND_AMF);
        if (service->batch_remaining) {
            poll_next(service);
            return;
        }
    } else {
        complete_transaction(tx, response_status(result));
    }
    service->polling = false;
}

static void poll_next(smsf_service_t *service)
{
    transaction_t *tx = new_transaction(service, "", NULL);
    if (!tx) {
        service->polling = false;
        return;
    }
    service->batch_remaining--;
    if (!smsf_store_submit(service->io, claim_delivery, after_claim, tx)) {
        service->polling = false;
        complete_transaction(tx, 503);
    }
}

static smsf_store_result_t recover_intent(smsf_store_t *store, void *data)
{
    transaction_t *tx = data;
    return smsf_store_recover_intent(store, ogs_sbi_self()->nf_instance->id, tx->supi,
                                     tx->transfer.amf, &tx->activating, &tx->generation);
}
static void after_recover(void *data, smsf_store_result_t result)
{
    transaction_t *tx = data;
    tx->service->recovering = false;
    if (result == SMSF_STORE_OK && !tx->service->ctx->stopping &&
        !ogs_hash_get(tx->service->mutations, tx->supi, OGS_HASH_KEY_STRING))
        send_step(tx, READ_UDM);
    else
        complete_transaction(tx, result == SMSF_STORE_UNAVAILABLE ? 503 : 204);
}

smsf_forwarder_t *smsf_forwarder(smsf_service_t *service) { return service->forwarder; }

void smsf_dispatch(smsf_service_t *service)
{
    if (service->ctx->stopping)
        return;
    smsf_forwarder_tick(service->forwarder);
    ogs_time_t now = ogs_get_monotonic_time();
    if (!service->recovering && now >= service->recovery_at) {
        service->recovery_at = now + ogs_time_from_sec(1);
        transaction_t *tx = new_transaction(service, "", NULL);
        if (tx) {
            service->recovering = smsf_store_submit(service->io, recover_intent, after_recover, tx);
            if (!service->recovering)
                complete_transaction(tx, 503);
        }
    }
    if (service->polling)
        return;
    service->polling = true;
    service->batch_remaining = SMSF_DOWNLINK_BATCH;
    poll_next(service);
}

static void wake_loop(void) { ogs_pollset_notify(ogs_app()->pollset); }

smsf_service_t *smsf_service_open(smsf_context_t *ctx)
{
    smsf_service_t *service = ogs_calloc(1, sizeof(*service));
    if (!service)
        return NULL;
    service->ctx = ctx;
    service->mutations = ogs_hash_make();
    service->io = smsf_store_worker_open(ctx->store, SMSF_MAX_TRANSACTIONS, wake_loop);
    if (!service->io) {
        ogs_hash_destroy(service->mutations);
        ogs_free(service);
        return NULL;
    }
    service->forwarder = smsf_forwarder_open(service->io);
    if (!service->forwarder) {
        smsf_store_worker_close(service->io);
        ogs_hash_destroy(service->mutations);
        ogs_free(service);
        return NULL;
    }
    return service;
}

void smsf_service_drain(smsf_service_t *service) { smsf_store_drain(service->io); }
void smsf_service_stop_io(smsf_service_t *service)
{
    smsf_store_worker_close(service->io);
    service->io = NULL;
}

void smsf_service_close(smsf_service_t *service)
{
    transaction_t *tx, *next;
    ogs_list_for_each_safe(&service->pending, next, tx) complete_transaction(tx, 503);
    ogs_hash_destroy(service->mutations);
    smsf_forwarder_close(service->forwarder);
    ogs_free(service);
}
