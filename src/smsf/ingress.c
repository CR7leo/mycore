#include "ingress.h"
#include "mt-forward.h"

static bool trusted(const ogs_sockaddr_t *list, const struct sockaddr *addr)
{
    const ogs_sockaddr_t *peer;
    if (!addr)
        return false;
    for (peer = list; peer; peer = peer->next)
        if (ogs_sockaddr_is_equal_addr(addr, peer))
            return true;
    return false;
}

static bool valid_supi(const char *s, const char *home)
{
    return s && strlen(s) == 20 && !strncmp(s, "imsi-", 5) && !strncmp(s + 5, home, strlen(home)) &&
           strspn(s + 5, "0123456789") == 15;
}
static const char *string_field(cJSON *object, const char *key)
{
    cJSON *value = cJSON_GetObjectItemCaseSensitive(object, key);
    return cJSON_IsString(value) ? value->valuestring : NULL;
}

void smsf_respond(const smsf_context_t *ctx, ogs_sbi_stream_t *stream, int status, cJSON *body,
                  const char *supi, int64_t tag)
{
    ogs_sbi_message_t msg = {0};
    ogs_sbi_response_t *response;
    if (!stream)
        return;
    OpenAPI_problem_details_t problem = {0};
    if (status >= 400) {
        problem.is_status = true;
        problem.status = status;
        switch (status) {
        case 403:
            problem.cause = (char *)"SERVICE_NOT_ALLOWED";
            break;
        case 404:
            problem.cause = (char *)"CONTEXT_NOT_FOUND";
            break;
        case 400:
            problem.cause = (char *)"SMS_PAYLOAD_ERROR";
            break;
        default:
            break;
        }
        msg.ProblemDetails = &problem;
    } else
        msg.NsmsfBody = body;
    if (status == 201)
        msg.http.location =
            ogs_msprintf("%s/nsmsf-sms/v2/ue-contexts/%s", ctx->advertise, supi);
    response = ogs_sbi_build_response(&msg, status);
    if (msg.http.location)
        ogs_free(msg.http.location);
    if (response && tag) {
        char etag[40];
        ogs_snprintf(etag, sizeof(etag), "\"%lld\"", (long long)tag);
        ogs_sbi_header_set(response->http.headers, "etag", etag);
    }
    if (response)
        ogs_sbi_server_send_response(stream, response);
}

static bool context_path(ogs_sbi_message_t *msg, const char *home)
{
    return msg->h.service.name && !strcmp(msg->h.service.name, "nsmsf-sms") && msg->h.api.version &&
           !strcmp(msg->h.api.version, "v2") && msg->h.resource.component[0] &&
           !strcmp(msg->h.resource.component[0], "ue-contexts") &&
           valid_supi(msg->h.resource.component[1], home) && !msg->h.resource.component[3];
}

static ogs_pkbuf_t *sms_payload(ogs_sbi_message_t *msg)
{
    const char *cid =
        string_field(cJSON_GetObjectItemCaseSensitive(msg->NsmsfBody, "smsPayload"), "contentId");
    ogs_sbi_part_t *p = &msg->part[0];
    if (!cid || !*cid || msg->num_of_part != 1 || !p->content_id || strcmp(cid, p->content_id) ||
        !p->content_type || strcmp(p->content_type, "application/vnd.3gpp.sms"))
        return NULL;
    return p->pkbuf;
}

static int route_amf(smsf_service_t *service, ogs_sbi_message_t *msg, ogs_sbi_stream_t *stream,
                     const char *owner, bool require_owner, const char *condition)
{
    char *supi = msg->h.resource.component[1], *op = msg->h.resource.component[2];
    if (!op) {
        int64_t match = 0;
        if (condition) {
            if (!strcmp(condition, "*"))
                match = -1;
            else {
                char *end = NULL;
                if (condition[0] != '"')
                    return 412;
                errno = 0;
                match = strtoll(condition + 1, &end, 10);
                if (errno || match <= 0 || !end || strcmp(end, "\""))
                    return 412;
            }
        }
        if (!strcmp(msg->h.method, "DELETE")) {
            ogs_uuid_t uuid;
            if (owner && ogs_uuid_parse(&uuid, owner) != OGS_OK)
                return 400;
            if (require_owner && !owner && !match)
                return 400;
            return smsf_change_registration(service, supi, stream, owner ? &uuid : NULL, NULL, NULL,
                                            match);
        }
        if (!strcmp(msg->h.method, "PATCH")) {
            ogs_uuid_t old_id, new_id;
            if ((!owner && !match) || (owner && ogs_uuid_parse(&old_id, owner) != OGS_OK))
                return 400;
            OpenAPI_list_t *list = msg->PatchItemList;
            if (!list || list->count != 1)
                return 422;
            OpenAPI_patch_item_t *patch = list->first->data;
            if (!patch || patch->op != OpenAPI_patch_operation_replace || !patch->path ||
                strcmp(patch->path, "/amfId") || !patch->value)
                return 422;
            const char *id = cJSON_GetStringValue(patch->value->json);
            if (!id || ogs_uuid_parse(&new_id, id) != OGS_OK)
                return 400;
            cJSON *body = cJSON_CreateObject();
            if (!body)
                return 503;
            int status =
                smsf_change_registration(service, supi, stream, &new_id, &body, owner, match);
            cJSON_Delete(body);
            return status;
        }
        if (!strcmp(msg->h.method, "PUT")) {
            ogs_uuid_t uuid;
            const char *id = string_field(msg->NsmsfBody, "amfId");
            const char *access = string_field(msg->NsmsfBody, "accessType");
            const char *requested = string_field(msg->NsmsfBody, "supi");
            if (!id || ogs_uuid_parse(&uuid, id) != OGS_OK || !access ||
                strcmp(access, "3GPP_ACCESS") || !requested || strcmp(requested, supi))
                return 400;
            return smsf_change_registration(service, supi, stream, &uuid, &msg->NsmsfBody, NULL,
                                            match);
        }
    } else if (!strcmp(op, "sendsms") && !strcmp(msg->h.method, "POST")) {
        const char *record = string_field(msg->NsmsfBody, "smsRecordId");
        ogs_pkbuf_t *payload = sms_payload(msg);
        if (!record || !*record || strlen(record) > 128 || !payload)
            return 400;
        return smsf_send_uplink(service, supi, stream, record, payload->data, payload->len);
    }
    return 405;
}

static int route_mt(smsf_service_t *service, ogs_sbi_message_t *msg, ogs_sbi_stream_t *stream,
                    ogs_sbi_request_t *request)
{
    if (strcmp(msg->h.method, "POST"))
        return 405;
    ogs_pkbuf_t *payload = sms_payload(msg);
    if (!payload)
        return 400;
    char peer[OGS_ADDRSTRLEN];
    ogs_sockaddr_t addr = {0};
    memcpy(&addr, request->peer_addr,
           request->peer_addr->sa_family == AF_INET ? sizeof(struct sockaddr_in)
                                                    : sizeof(struct sockaddr_in6));
    return smsf_forward_request(smsf_forwarder(service), stream, msg->h.resource.component[1],
                                payload->data, payload->len, OGS_ADDR(&addr, peer),
                                ogs_sbi_header_get(request->http.headers, "idempotency-key"));
}

void smsf_handle_request(smsf_service_t *service, const smsf_context_t *ctx,
                         ogs_sbi_stream_t *stream, ogs_sbi_request_t *request)
{
    ogs_sbi_message_t msg = {0};
    int status = 403;
    bool amf = trusted(ctx->trusted, request->peer_addr);
    bool mt = trusted(ctx->trusted_mt, request->peer_addr);
    if (amf || mt) {
        if (request->http.content_length > 8192)
            status = 413;
        else if (ogs_sbi_parse_request(&msg, request) != OGS_OK)
            status = 400;
        else if (!context_path(&msg, ctx->peers.home))
            status = 404;
        else if (msg.h.resource.component[2] && !strcmp(msg.h.resource.component[2], "send-mt-sms"))
            status = mt ? route_mt(service, &msg, stream, request) : 403;
        else if (amf)
            status = route_amf(service, &msg, stream,
                               ogs_sbi_header_get(request->http.headers, "x-open5gs-amf-instance"),
                               ctx->require_amf_owner,
                               ogs_sbi_header_get(request->http.headers, "if-match"));
    }
    if (status)
        smsf_respond(ctx, stream, status, NULL, NULL, 0);
    ogs_sbi_message_free(&msg);
}
