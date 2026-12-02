#ifndef SMSF_PEER_H
#define SMSF_PEER_H
#include "ogs-sbi.h"
#include "transfer.h"

typedef struct {
    char home[7], mcc[4], mnc[4];
    ogs_sbi_client_t *nrf, *udm;
    struct {
        char uri[320];
        ogs_sbi_client_t *client;
    } routes[16];
} smsf_peers_t;

typedef enum {
    READ_SUBSCRIPTION,
    READ_NUMBER,
    READ_UDM,
    REGISTER_UDM,
    REMOVE_UDM,
    FIND_AMF,
    SEND_N1
} smsf_operation_t;

ogs_sbi_client_t *smsf_client_for_uri(const char *uri);
ogs_sbi_client_t *smsf_serving_amf(smsf_peers_t *peers, const char *id,
                                   OpenAPI_search_result_t *result);
bool smsf_peer_send(const smsf_peers_t *peers, ogs_sbi_client_t *amf, smsf_operation_t step,
                    const char *supi, const smsf_transfer_t *transfer, int64_t generation,
                    ogs_sbi_client_cb_f cb, void *data);
#endif
