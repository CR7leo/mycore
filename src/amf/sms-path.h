#ifndef AMF_SMS_PATH_H
#define AMF_SMS_PATH_H

#include "context.h"

void amf_sms_registration_update(amf_ue_t *ue, bool requested);
bool amf_sms_wait_for_activation(amf_ue_t *ue);
void amf_sms_deactivate(amf_ue_t *ue);
bool amf_sms_complete(ogs_sbi_xact_t *xact, ogs_sbi_message_t *reply);
int amf_sms_uplink(amf_ue_t *ue, ogs_nas_payload_container_t *payload);
int amf_sms_downlink(ogs_sbi_stream_t *stream, ogs_sbi_message_t *msg);
int amf_sms_flush(amf_ue_t *ue);

#endif
