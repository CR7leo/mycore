#include "peer.h"
#include <arpa/inet.h>

ogs_sbi_client_t *smsf_client_for_uri(const char *uri)
{
    OpenAPI_uri_scheme_e scheme = OpenAPI_uri_scheme_NULL;
    char *fqdn = NULL;
    uint16_t port = 0;
    ogs_sockaddr_t *addr = NULL, *addr6 = NULL;
    ogs_sbi_client_t *client = NULL;
    if (uri && ogs_sbi_getaddr_from_uri(&scheme, &fqdn, &port, &addr, &addr6, (char *)uri))
        client = ogs_sbi_client_add(scheme, fqdn, port, addr, addr6);
    if (fqdn)
        ogs_free(fqdn);
    if (addr)
        ogs_freeaddrinfo(addr);
    if (addr6)
        ogs_freeaddrinfo(addr6);
    return client;
}

static ogs_sbi_request_t *build_udm(const smsf_peers_t *peers, const char *supi,
                                    smsf_operation_t step)
{
    ogs_sbi_message_t msg = {0};
    OpenAPI_smsf_registration_t registration = {0};
    OpenAPI_plmn_id_t plmn = {0};
    msg.h.method = (char *)OGS_SBI_HTTP_METHOD_GET;
    msg.h.resource.component[0] = (char *)supi;
    if (step == READ_SUBSCRIPTION || step == READ_NUMBER) {
        msg.h.api.version = (char *)OGS_SBI_API_V2;
        msg.h.service.name = OpenAPI_service_name_ToString(OpenAPI_service_name_nudm_sdm);
        msg.h.resource.component[1] = step == READ_SUBSCRIPTION
                                          ? (char *)OGS_SBI_RESOURCE_NAME_SMS_MNG_DATA
                                          : (char *)OGS_SBI_RESOURCE_NAME_AM_DATA;
    } else {
        msg.h.api.version = (char *)OGS_SBI_API_V1;
        msg.h.service.name = OpenAPI_service_name_ToString(OpenAPI_service_name_nudm_uecm);
        msg.h.resource.component[1] = (char *)OGS_SBI_RESOURCE_NAME_REGISTRATIONS;
        msg.h.resource.component[2] = (char *)OGS_SBI_RESOURCE_NAME_SMSF_3GPP_ACCESS;
        msg.h.method =
            step == READ_UDM ? (char *)OGS_SBI_HTTP_METHOD_GET : (char *)OGS_SBI_HTTP_METHOD_DELETE;
        if (step == REGISTER_UDM) {
            msg.h.method = (char *)OGS_SBI_HTTP_METHOD_PUT;
            plmn.mcc = (char *)peers->mcc;
            plmn.mnc = (char *)peers->mnc;
            registration.plmn_id = &plmn;
            registration.smsf_instance_id = ogs_sbi_self()->nf_instance->id;
            msg.SmsfRegistration = &registration;
        }
    }
    return ogs_sbi_build_request(&msg);
}

static ogs_sbi_request_t *build_discovery(const char *amf)
{
    ogs_sbi_discovery_option_t *opt = ogs_sbi_discovery_option_new();
    ogs_sbi_request_t *req;
    ogs_sbi_discovery_option_set_target_nf_instance_id(opt, (char *)amf);
    ogs_sbi_discovery_option_add_service_names(opt, OpenAPI_service_name_namf_comm);
    req = ogs_nnrf_disc_build_discover(OpenAPI_nf_type_AMF, OpenAPI_nf_type_SMSF, opt);
    ogs_sbi_discovery_option_free(opt);
    return req;
}

static ogs_sbi_request_t *build_downlink(const char *supi, const smsf_transfer_t *sms)
{
    ogs_sbi_message_t msg = {0};
    OpenAPI_n1_n2_message_transfer_req_data_t transfer = {0};
    OpenAPI_n1_message_container_t n1 = {0};
    OpenAPI_ref_to_binary_data_t ref = {0};
    ogs_sbi_request_t *req;
    ogs_pkbuf_t *payload = ogs_pkbuf_alloc(NULL, sms->len);
    if (!payload)
        return NULL;
    ogs_pkbuf_put_data(payload, sms->cp, sms->len);
    msg.h.service.name = OpenAPI_service_name_ToString(OpenAPI_service_name_namf_comm);
    msg.h.api.version = (char *)OGS_SBI_API_V1;
    msg.h.method = (char *)OGS_SBI_HTTP_METHOD_POST;
    msg.h.resource.component[0] = (char *)OGS_SBI_RESOURCE_NAME_UE_CONTEXTS;
    msg.h.resource.component[1] = (char *)supi;
    msg.h.resource.component[2] = (char *)OGS_SBI_RESOURCE_NAME_N1_N2_MESSAGES;
    ref.content_id = (char *)"n1sms";
    n1.n1_message_content = &ref;
    n1.n1_message_class = OpenAPI_n1_message_class_SMS;
    transfer.n1_message_container = &n1;
    msg.N1N2MessageTransferReqData = &transfer;
    msg.part[0].content_id = ref.content_id;
    msg.part[0].content_type = (char *)OGS_SBI_CONTENT_5GNAS_TYPE;
    msg.part[0].pkbuf = payload;
    msg.num_of_part = 1;
    req = ogs_sbi_build_request(&msg);
    ogs_pkbuf_free(payload);
    return req;
}

bool smsf_peer_send(const smsf_peers_t *peers, ogs_sbi_client_t *amf, smsf_operation_t step,
                    const char *supi, const smsf_transfer_t *transfer, int64_t generation,
                    ogs_sbi_client_cb_f cb, void *data)
{
    ogs_sbi_request_t *req;
    ogs_sbi_client_t *peer;
    bool sent;
    if (step == FIND_AMF) {
        peer = peers->nrf;
        req = build_discovery(transfer->amf);
    } else if (step == SEND_N1) {
        if (!amf || (transfer->deadline_ms && ogs_time_now() / 1000 >= transfer->deadline_ms))
            return false;
        peer = amf;
        req = build_downlink(supi, transfer);
    } else {
        peer = peers->udm;
        req = build_udm(peers, supi, step);
    }
    if (!req)
        return false;
    if (generation && (step == REGISTER_UDM || step == REMOVE_UDM)) {
        char value[32];
        ogs_snprintf(value, sizeof(value), "%lld", (long long)generation);
        ogs_sbi_header_set(req->http.headers, "x-open5gs-smsf-generation", value);
    }
    sent = ogs_sbi_client_send_request(peer, cb, req, data);
    ogs_sbi_request_free(req);
    return sent;
}
