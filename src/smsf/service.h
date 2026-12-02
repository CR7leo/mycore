#ifndef SMSF_SERVICE_H
#define SMSF_SERVICE_H
#include "ogs-sbi.h"
#include "store.h"
#include "peer.h"

typedef struct {
    smsf_store_t *store;
    smsf_peers_t peers;
    const char *advertise;
    ogs_sockaddr_t *trusted, *trusted_mt;
    bool stopping, require_amf_owner;
} smsf_context_t;


typedef struct smsf_service_s smsf_service_t;
smsf_service_t *smsf_service_open(smsf_context_t *ctx);
void smsf_service_drain(smsf_service_t *);
void smsf_service_stop_io(smsf_service_t *);
void smsf_service_close(smsf_service_t *);
void smsf_handle_request(smsf_service_t *, const smsf_context_t *, ogs_sbi_stream_t *, ogs_sbi_request_t *);
void smsf_client_result(int status, ogs_sbi_response_t *rsp, void *data);
void smsf_dispatch(smsf_service_t *);
#endif
