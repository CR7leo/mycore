#include "sms-path.h"
#include "nas-path.h"
#include "ngap-path.h"
#include "nudm-build.h"
#include "gmm-build.h"

enum { SMS_SUBSCRIPTION = 0x534D01, SMS_ACTIVATE, SMS_UPLINK, SMS_DEACTIVATE };

static ogs_sbi_request_t *build_sms(amf_ue_t *ue, void *data)
{
    ogs_sbi_message_t msg = {0};
    ogs_pkbuf_t *pdu = data;
    ogs_sbi_request_t *request;
    msg.h.service.name = OpenAPI_service_name_ToString(OpenAPI_service_name_nsmsf_sms);
    msg.h.api.version = (char *)OGS_SBI_API_V2;
    msg.h.resource.component[0] = (char *)OGS_SBI_RESOURCE_NAME_UE_CONTEXTS;
    msg.h.resource.component[1] = ue->supi;
    if (pdu) {
        char ref[OGS_UUID_FORMATTED_LENGTH+1];
        ogs_uuid_t uuid;
        ogs_uuid_get(&uuid);
        ogs_uuid_format(ref, &uuid);
        msg.h.method = (char *)OGS_SBI_HTTP_METHOD_POST;
        msg.h.resource.component[2] = (char *)"sendsms";
        msg.NsmsfBody = cJSON_CreateObject();
        cJSON_AddStringToObject(msg.NsmsfBody, "smsRecordId", ref);
        cJSON_AddStringToObject(cJSON_AddObjectToObject(msg.NsmsfBody, "smsPayload"),
                "contentId", "sms");
        msg.num_of_part = 1;
        msg.part[0].content_id = (char *)"sms";
        msg.part[0].content_type = (char *)"application/vnd.3gpp.sms";
        msg.part[0].pkbuf = pdu;
    } else if (ue->sms_requested) {
        msg.h.method = (char *)OGS_SBI_HTTP_METHOD_PUT;
        msg.NsmsfBody = cJSON_CreateObject();
        cJSON_AddStringToObject(msg.NsmsfBody, "supi", ue->supi);
        cJSON_AddStringToObject(msg.NsmsfBody, "amfId", ogs_sbi_self()->nf_instance->id);
        cJSON_AddStringToObject(msg.NsmsfBody, "accessType", "3GPP_ACCESS");
    } else {
        msg.h.method = (char *)OGS_SBI_HTTP_METHOD_DELETE;
    }
    request = ogs_sbi_build_request(&msg);
    if (request && !strcmp(msg.h.method, OGS_SBI_HTTP_METHOD_DELETE))
        ogs_sbi_header_set(request->http.headers, "x-open5gs-amf-instance",
                           ogs_sbi_self()->nf_instance->id);
    if (request && !strcmp(msg.h.method, OGS_SBI_HTTP_METHOD_DELETE) && ue->sms_etag[0])
        ogs_sbi_header_set(request->http.headers, "if-match", ue->sms_etag);
    cJSON_Delete(msg.NsmsfBody);
    return request;
}

static bool send_request(amf_ue_t *ue, int state, ogs_pkbuf_t *pdu)
{
    bool sub = state == SMS_SUBSCRIPTION;
    ogs_sbi_xact_t *xact = ogs_sbi_xact_add(ue->id, &ue->sbi,
        sub ? OpenAPI_service_name_nudm_sdm : OpenAPI_service_name_nsmsf_sms, NULL,
        sub ? (ogs_sbi_build_f)amf_nudm_sdm_build_get : (ogs_sbi_build_f)build_sms,
        ue, sub ? (void *)OGS_SBI_RESOURCE_NAME_SMS_DATA : (void *)pdu);
    if (!xact) return false;
    xact->state = state;
    if (ogs_sbi_discover_and_send(xact) != OGS_OK) {
        ogs_sbi_xact_remove(xact);
        return false;
    }
    if (sub || state == SMS_ACTIVATE) ue->sms_xact = xact->id;
    return true;
}

void amf_sms_deactivate(amf_ue_t *ue)
{
    bool active = ue->sms_allowed || ue->sms_xact;
    ue->sms_requested = false;
    ue->sms_checked = true;
    ue->sms_allowed = false;
    ue->sms_xact = 0;
    if (ue->sms_pending) {
        ogs_pkbuf_free(ue->sms_pending);
        ue->sms_pending = NULL;
    }
    if (active && ue->supi) send_request(ue, SMS_DEACTIVATE, NULL);
    ue->sms_etag[0] = 0;
}

void amf_sms_registration_update(amf_ue_t *ue, bool requested)
{
    if (!requested) {
        amf_sms_deactivate(ue);
        return;
    }
    ue->sms_requested = true;
    ue->sms_checked = false;
    ue->sms_xact = 0;
}

bool amf_sms_wait_for_activation(amf_ue_t *ue)
{
    if (!ue->sms_requested || ue->sms_checked || !ue->supi || ue->t3550.pkbuf)
        return false;
    if (ue->sms_xact) return true;
    ue->sms_allowed = false;
    if (send_request(ue, SMS_SUBSCRIPTION, NULL)) return true;
    ue->sms_checked = true;
    return false;
}

bool amf_sms_complete(ogs_sbi_xact_t *xact, ogs_sbi_message_t *reply)
{
    int state = xact->state;
    ogs_pool_id_t id = xact->id;
    amf_ue_t *ue;
    if (state < SMS_SUBSCRIPTION || state > SMS_DEACTIVATE) return false;
    ue = amf_ue_find_by_id(xact->sbi_object_id);
    ogs_sbi_xact_remove(xact);
    if (!ue || ue->sms_xact != id) return true;
    ue->sms_xact = 0;
    if (!ue->sms_requested) return true;
    if (state == SMS_SUBSCRIPTION && reply && reply->res_status == 200 &&
            reply->SmsSubscriptionData && reply->SmsSubscriptionData->sms_subscribed &&
            send_request(ue, SMS_ACTIVATE, NULL))
        return true;
    ue->sms_allowed = state == SMS_ACTIVATE && reply &&
        (reply->res_status == 201 || reply->res_status == 204);
    if (ue->sms_allowed && reply->http.etag && strlen(reply->http.etag) < sizeof(ue->sms_etag))
        ogs_cpystrn(ue->sms_etag, reply->http.etag, sizeof(ue->sms_etag));
    else
        ue->sms_etag[0] = 0;
    ue->sms_checked = true;
    if (ue->nas.message_type == OGS_NAS_5GS_REGISTRATION_REQUEST && CM_CONNECTED(ue)) {
        nas_5gs_send_registration_accept(ue);
        AMF_UE_CLEAR_N2_TRANSFER(ue, pdu_session_resource_setup_request);
    }
    return true;
}

int amf_sms_uplink(amf_ue_t *ue, ogs_nas_payload_container_t *payload)
{
    if (!ue->sms_allowed || !SECURITY_CONTEXT_IS_VALID(ue) ||
            payload->length < 2 || payload->length > 258)
        return OGS_ERROR;
    ogs_pkbuf_t *pdu = ogs_pkbuf_alloc(NULL, payload->length);
    if (!pdu) return OGS_ERROR;
    ogs_pkbuf_put_data(pdu, payload->buffer, payload->length);
    bool sent = send_request(ue, SMS_UPLINK, pdu);
    ogs_pkbuf_free(pdu);
    return sent ? OGS_OK : OGS_ERROR;
}

int amf_sms_flush(amf_ue_t *ue)
{
    if (!ue->sms_pending || !ue->sms_allowed || !CM_CONNECTED(ue)) return OGS_ERROR;
    ogs_pkbuf_t *pdu = ue->sms_pending;
    ue->sms_pending = NULL;
    ogs_pkbuf_t *nas = gmm_build_dl_sms(ue, pdu);
    if (!nas) return OGS_ERROR;
    return nas_5gs_send_to_downlink_nas_transport(ran_ue_find_by_id(ue->ran_ue_id), ue, nas);
}

int amf_sms_downlink(ogs_sbi_stream_t *stream, ogs_sbi_message_t *msg)
{
    OpenAPI_n1_n2_message_transfer_req_data_t *req = msg->N1N2MessageTransferReqData;
    OpenAPI_ref_to_binary_data_t *ref = req->n1_message_container->n1_message_content;
    amf_ue_t *ue = msg->h.resource.component[1] ? amf_ue_find_by_supi(msg->h.resource.component[1]) : NULL;
    ogs_pkbuf_t *pdu = ref && ref->content_id ? ogs_sbi_find_part_by_content_id(msg, ref->content_id) : NULL;
    if (!ue || !ue->sms_allowed || !SECURITY_CONTEXT_IS_VALID(ue) || !pdu ||
            pdu->len < 2 || pdu->len > 258 || req->is_pdu_session_id || req->n2_info_container)
        return OGS_ERROR;
    bool idle = CM_IDLE(ue);
    if (ue->sms_pending || !(ue->sms_pending = ogs_pkbuf_copy(pdu))) return OGS_ERROR;
    ogs_sbi_message_t out = {0};
    OpenAPI_n1_n2_message_transfer_rsp_data_t result = {0};
    out.N1N2MessageTransferRspData = &result;
    if (idle) {
        if (ngap_send_paging(ue) != OGS_OK) {
            ogs_pkbuf_free(ue->sms_pending);
            ue->sms_pending = NULL;
            return OGS_ERROR;
        }
        result.cause = OpenAPI_n1_n2_message_transfer_cause_ATTEMPTING_TO_REACH_UE;
        ogs_sbi_header_t header = msg->h;
        header.resource.component[3] = (char *)"sms";
        out.http.location = ogs_sbi_server_uri(ogs_sbi_server_from_stream(stream), &header);
    } else {
        if (amf_sms_flush(ue) != OGS_OK) return OGS_ERROR;
        result.cause = OpenAPI_n1_n2_message_transfer_cause_N1_N2_TRANSFER_INITIATED;
    }
    ogs_sbi_response_t *response = ogs_sbi_build_response(&out, idle ? 202 : 200);
    if (out.http.location) ogs_free(out.http.location);
    return response && ogs_sbi_server_send_response(stream, response) ? OGS_OK : OGS_ERROR;
}
