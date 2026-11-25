/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "gsm-handler.h"
#include "gsm-build.h"
#include "gsmue-message.h"
#include "sbi-path.h"
#include "n26.h"

int gsm_reject_modification(smf_sess_t *sess, ogs_sbi_stream_t *stream,
        uint8_t cause, bool home)
{
    ogs_pkbuf_t *packet;
    if (home) {
        ogs_nas_5gs_message_t message;
        memset(&message, 0, sizeof(message));
        message.gsm.h.message_type = OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REJECT;
        message.gsm.pdu_session_modification_reject.gsm_cause = cause;
        packet = gsmue_encode_n1_sm_info(&message);
        ogs_assert(packet);
        smf_sbi_send_hsmf_update_error(stream, OGS_SBI_HTTP_STATUS_BAD_REQUEST,
                OGS_SBI_APP_ERRNO_NULL, cause, "Unsupported control modification",
                NULL, packet);
    } else {
        packet = gsm_build_pdu_session_modification_reject(sess, cause);
        ogs_assert(packet);
        smf_sbi_send_sm_context_update_error_n1_n2_message(stream,
                OGS_SBI_HTTP_STATUS_BAD_REQUEST, packet,
                OpenAPI_n2_sm_info_type_NULL, NULL);
    }
    return OGS_DONE;
}

static bool valid_rate(uint8_t rate)
{
    return rate == OGS_NAS_INTEGRITY_PROTECTION_MAXIMUM_DATA_RATE_64KBPS ||
        rate == OGS_NAS_INTEGRITY_PROTECTION_MAXIMUM_DATA_RATE_FULL;
}

static OpenAPI_max_integrity_protected_data_rate_e to_rate(uint8_t rate)
{
    return rate == OGS_NAS_INTEGRITY_PROTECTION_MAXIMUM_DATA_RATE_FULL ?
        OpenAPI_max_integrity_protected_data_rate_MAX_UE_RATE :
        OpenAPI_max_integrity_protected_data_rate__64_KBPS;
}

int gsm_handle_control_modification(smf_sess_t *sess, ogs_sbi_stream_t *stream,
        ogs_nas_5gs_pdu_session_modification_request_t *request, bool home)
{
    const uint64_t supported =
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_5GSM_CAPABILITY_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_MAXIMUM_NUMBER_OF_SUPPORTED_PACKET_FILTERS_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_INTEGRITY_PROTECTION_MAXIMUM_DATA_RATE_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_ALWAYS_ON_PDU_SESSION_REQUESTED_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_MAPPED_EPS_BEARER_CONTEXTS_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_5GSM_CAUSE_PRESENT |
        OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_EXTENDED_PROTOCOL_CONFIGURATION_OPTIONS_PRESENT;
    ogs_nas_5gs_message_t nas;
    ogs_nas_5gs_pdu_session_modification_command_t *command;
    ogs_pkbuf_t *packet;
    uint8_t *epco = NULL;
    int length = 0;
    uint16_t filters = 0;
    uint64_t mask = request->presencemask;
    uint8_t mapped_buffer[64];
    ogs_nas_qos_flow_description_t flow;
    bool delete_mapping = mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_MAPPED_EPS_BEARER_CONTEXTS_PRESENT;
    bool refresh_mapping = mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_5GSM_CAPABILITY_PRESENT;
    ogs_assert(sess);
    ogs_assert(stream);
    if (!mask || (mask & ~supported))
        return gsm_reject_modification(sess, stream,
                OGS_5GSM_CAUSE_SERVICE_OPTION_NOT_SUPPORTED, home);
    if ((mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_5GSM_CAUSE_PRESENT) &&
            !delete_mapping)
        return gsm_reject_modification(sess, stream,
                OGS_5GSM_CAUSE_SERVICE_OPTION_NOT_SUPPORTED, home);
    if (delete_mapping) {
        uint8_t cause = smf_n26_validate_mapped_delete(sess, &request->mapped_eps_bearer_contexts);
        if (cause) return gsm_reject_modification(sess, stream, cause, home);
    }
    if ((mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_5GSM_CAPABILITY_PRESENT) &&
            (!request->gsm_capability.length ||
             request->gsm_capability.length > sizeof(request->gsm_capability) - 1))
        return gsm_reject_modification(sess, stream,
                OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION, home);
    if (mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_MAXIMUM_NUMBER_OF_SUPPORTED_PACKET_FILTERS_PRESENT) {
        filters = (request->maximum_number_of_supported_packet_filters.max1 << 3) |
            request->maximum_number_of_supported_packet_filters.max2;
        if (filters < 17 || filters > 1024)
            return gsm_reject_modification(sess, stream,
                    OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION, home);
    }
    if ((mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_INTEGRITY_PROTECTION_MAXIMUM_DATA_RATE_PRESENT) &&
            (!valid_rate(request->integrity_protection_maximum_data_rate.ul) ||
             !valid_rate(request->integrity_protection_maximum_data_rate.dl)))
        return gsm_reject_modification(sess, stream,
                OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION, home);
    if (mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_EXTENDED_PROTOCOL_CONFIGURATION_OPTIONS_PRESENT) {
        ogs_pco_t parsed;
        int i;
        ogs_nas_extended_protocol_configuration_options_t *input =
            &request->extended_protocol_configuration_options;
        if (!input->buffer || !input->length ||
                ogs_pco_parse(&parsed, input->buffer, input->length) != input->length)
            return gsm_reject_modification(sess, stream,
                    OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION, home);
        for (i = 0; i < parsed.num_of_id; i++) {
            switch (parsed.ids[i].id) {
            case OGS_PCO_ID_DNS_SERVER_IPV4_ADDRESS_REQUEST:
            case OGS_PCO_ID_DNS_SERVER_IPV6_ADDRESS_REQUEST:
            case OGS_PCO_ID_P_CSCF_IPV4_ADDRESS_REQUEST:
            case OGS_PCO_ID_P_CSCF_IPV6_ADDRESS_REQUEST:
            case OGS_PCO_ID_IPV4_LINK_MTU_REQUEST:
                if (parsed.ids[i].len) return gsm_reject_modification(sess, stream,
                        OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION, home);
                break;
            default:
                return gsm_reject_modification(sess, stream,
                        OGS_5GSM_CAUSE_SERVICE_OPTION_NOT_SUPPORTED, home);
            }
        }
        epco = ogs_calloc(OGS_MAX_EPCO_LEN, 1);
        ogs_assert(epco);
        length = smf_pco_build(epco, input->buffer, input->length);
        if (length <= 0) {
            ogs_free(epco);
            return gsm_reject_modification(sess, stream,
                    OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION, home);
        }
    }
    memset(&nas, 0, sizeof(nas));
    nas.gsm.h.extended_protocol_discriminator = OGS_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM;
    nas.gsm.h.pdu_session_identity = sess->psi;
    nas.gsm.h.procedure_transaction_identity = sess->pti;
    nas.gsm.h.message_type = OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND;
    command = &nas.gsm.pdu_session_modification_command;
    if (delete_mapping) {
        smf_bearer_t *bearer = smf_default_bearer_in_sess(sess);
        mapped_buffer[0] = bearer->ebi << 4;
        mapped_buffer[1] = 0; mapped_buffer[2] = 1; mapped_buffer[3] = 0x80;
        command->mapped_eps_bearer_contexts.buffer = mapped_buffer;
        command->mapped_eps_bearer_contexts.length = 4;
    } else if (refresh_mapping) {
        bool was_deleted = sess->n26_mapping_deleted;
        /* An explicit capability resynchronization permits a new network
         * mapping proposal. Ordinary N26 export never resurrects a deletion. */
        sess->n26_mapping_deleted = false;
        smf_n26_mapped_eps(sess, &command->mapped_eps_bearer_contexts, mapped_buffer);
        sess->n26_mapping_deleted = was_deleted;
        if (command->mapped_eps_bearer_contexts.length && !was_deleted)
            mapped_buffer[3] = 0xc2; /* extend/update QoS and APN-AMBR; preserve TFT */
    }
    if (command->mapped_eps_bearer_contexts.length) {
        smf_bearer_t *bearer = smf_default_bearer_in_sess(sess);
        bool was_deleted = sess->n26_mapping_deleted;
        memset(&flow, 0, sizeof(flow));
        sess->n26_mapping_deleted = delete_mapping;
        gsm_encode_qos_flow_description(&flow, bearer,
                OGS_NAS_MODIFY_NEW_QOS_FLOW_DESCRIPTION);
        sess->n26_mapping_deleted = was_deleted;
        flow.code = OGS_NAS_MODIFY_NEW_QOS_FLOW_DESCRIPTION;
        /* E=1 replaces parameters, removing the EBI on mapping deletion. */
        ogs_assert(OGS_OK == ogs_nas_build_qos_flow_descriptions(
                    &command->authorized_qos_flow_descriptions, &flow, 1));
        command->presencemask |=
            OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_MAPPED_EPS_BEARER_CONTEXTS_PRESENT |
            OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_AUTHORIZED_QOS_FLOW_DESCRIPTIONS_PRESENT;
    }
    if (epco) {
        command->presencemask |= OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_EXTENDED_PROTOCOL_CONFIGURATION_OPTIONS_PRESENT;
        command->extended_protocol_configuration_options.buffer = epco;
        command->extended_protocol_configuration_options.length = length;
    }
    if (mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_ALWAYS_ON_PDU_SESSION_REQUESTED_PRESENT) {
        command->presencemask |= OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_ALWAYS_ON_PDU_SESSION_INDICATION_PRESENT;
        /* Current local policy does not grant always-on service. */
        command->always_on_pdu_session_indication.always_on_pdu_session_indication = 0;
    }
    packet = home ? gsmue_encode_n1_sm_info(&nas) : ogs_nas_5gs_plain_encode(&nas);
    if (epco) ogs_free(epco);
    if (command->authorized_qos_flow_descriptions.buffer)
        ogs_free(command->authorized_qos_flow_descriptions.buffer);
    ogs_assert(packet);
    if (command->mapped_eps_bearer_contexts.length)
        ogs_assert(smf_n26_apply_mapped_command(sess, &command->mapped_eps_bearer_contexts));
    /* All validation and response encoding completed before committing metadata. */
    if (mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_5GSM_CAPABILITY_PRESENT)
        sess->nas.gsm_capability = request->gsm_capability;
    if (filters) sess->nas.max_packet_filters = filters;
    if (mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_INTEGRITY_PROTECTION_MAXIMUM_DATA_RATE_PRESENT) {
        sess->integrity_protection.mbr_ul = to_rate(request->integrity_protection_maximum_data_rate.ul);
        sess->integrity_protection.mbr_dl = to_rate(request->integrity_protection_maximum_data_rate.dl);
    }
    if (mask & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_EXTENDED_PROTOCOL_CONFIGURATION_OPTIONS_PRESENT)
        OGS_NAS_STORE_DATA(&sess->nas.ue_epco, &request->extended_protocol_configuration_options);
    if (home) {
        ogs_sbi_message_t message;
        OpenAPI_hsmf_updated_data_t data;
        OpenAPI_ref_to_binary_data_t ref;
        ogs_sbi_response_t *response;
        memset(&message, 0, sizeof(message));
        memset(&data, 0, sizeof(data));
        memset(&ref, 0, sizeof(ref));
        ref.content_id = (char *)OGS_SBI_CONTENT_5GNAS_SM_ID;
        data.n1_sm_info_to_ue = &ref;
        data.max_integrity_protected_data_rate_ul =
            sess->integrity_protection.mbr_ul == OGS_NAS_INTEGRITY_PROTECTION_MAXIMUM_DATA_RATE_FULL ?
                OpenAPI_max_integrity_protected_data_rate_MAX_UE_RATE : sess->integrity_protection.mbr_ul;
        data.max_integrity_protected_data_rate_dl =
            sess->integrity_protection.mbr_dl == OGS_NAS_INTEGRITY_PROTECTION_MAXIMUM_DATA_RATE_FULL ?
                OpenAPI_max_integrity_protected_data_rate_MAX_UE_RATE : sess->integrity_protection.mbr_dl;
        message.HsmfUpdatedData = &data;
        message.part[0].content_id = ref.content_id;
        message.part[0].content_type = (char *)OGS_SBI_CONTENT_5GNAS_TYPE;
        message.part[0].pkbuf = packet;
        message.num_of_part = 1;
        response = ogs_sbi_build_response(&message, OGS_SBI_HTTP_STATUS_OK);
        ogs_assert(response);
        ogs_assert(ogs_sbi_server_send_response(stream, response));
        ogs_pkbuf_free(packet);
    } else {
        if (sess->control_mod_response) ogs_pkbuf_free(sess->control_mod_response);
        sess->control_mod_response = ogs_pkbuf_copy(packet);
        smf_sbi_send_sm_context_updated_data_n1_n2_message(sess, stream,
                packet, OpenAPI_n2_sm_info_type_NULL, NULL);
    }
    ogs_info("[%s:%d] Control modification accepted; anchor retained [presence:0x%llx]",
            smf_ue_find_by_id(sess->smf_ue_id)->supi, sess->psi,
            (unsigned long long)mask);
    return OGS_OK;
}
