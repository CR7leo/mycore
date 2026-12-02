#ifndef SMSF_INGRESS_H
#define SMSF_INGRESS_H
#include "service.h"
/* A zero return transfers responsibility for the response to the service. */
int smsf_change_registration(smsf_service_t *service, const char *supi, ogs_sbi_stream_t *stream,
                             ogs_uuid_t *amf, cJSON **activation, const char *expected_owner,
                             int64_t match);
int smsf_send_uplink(smsf_service_t *service, const char *supi, ogs_sbi_stream_t *stream,
                     const char *record_id, const uint8_t *cp, size_t len);
void smsf_respond(const smsf_context_t *ctx, ogs_sbi_stream_t *stream, int status, cJSON *body,
                  const char *supi, int64_t tag);
#endif
