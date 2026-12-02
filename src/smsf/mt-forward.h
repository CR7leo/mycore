#ifndef SMSF_MT_FORWARD_H
#define SMSF_MT_FORWARD_H
#include "service.h"
#include "store-worker.h"

#include "mt-record.h"

typedef struct smsf_forwarder_s smsf_forwarder_t;
smsf_forwarder_t *smsf_forwarder(smsf_service_t *);
smsf_forwarder_t *smsf_forwarder_open(smsf_store_worker_t *io);
void smsf_forwarder_close(smsf_forwarder_t *);
void smsf_forwarder_tick(smsf_forwarder_t *);
int smsf_forward_request(smsf_forwarder_t *, ogs_sbi_stream_t *, const char *supi,
                         const uint8_t *bytes, size_t size, const char *peer, const char *key);
#endif
