/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <curl/curl.h>

typedef struct {
    char *data;
    size_t length;
} n26_http_body_t;

static size_t n26_http_write(char *data, size_t size, size_t count, void *arg)
{
    n26_http_body_t *body = arg;
    size_t n = size * count;
    body->data = ogs_realloc(body->data, body->length + n + 1);
    ogs_assert(body->data);
    memcpy(body->data + body->length, data, n);
    body->length += n; body->data[body->length] = 0;
    return n;
}

static char *n26_http(abts_case *tc, const char *url, const char *json, long expected)
{
    CURL *curl = curl_easy_init();
    struct curl_slist *headers = NULL;
    n26_http_body_t body;
    long status;
    memset(&body, 0, sizeof(body));
    ogs_assert(curl);
    headers = curl_slist_append(headers, "Content-Type: application/json");
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 3000L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, n26_http_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
    ogs_assert(curl_easy_perform(curl) == CURLE_OK);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    ABTS_INT_EQUAL(tc, expected, status);
    /* Do not parse an error body as a successful EPS context and crash.
     * This optional probe must fail at the actual protocol mismatch. */
    ogs_assert(status == expected);
    curl_slist_free_all(headers); curl_easy_cleanup(curl);
    return body.data;
}

static void hr_negative(abts_case *tc, test_ue_t *eps, test_sess_t *sess,
        ogs_socknode_t *gtpu)
{
    static bool done;
    char *body, *wire, *encoded, *json;
    cJSON *retrieved, *base, *request, *ids, *snssai;
    ogs_pkbuf_t *p;
    ogs_gtp2_tlv_pdn_connection_t pdn;
    uint8_t fteid[13];
    int i, len;
    if (done) return;
    done = true;
    /* The first subscriber owns reference 1 in this fresh test H-SMF pool.
     * Verify the returned IP, so a different session can never be probed. */
    body = n26_http(tc, "http://127.0.0.24:7777/nsmf-pdusession/v1/sm-contexts/1/retrieve",
            "{\"smContextType\":\"EPS_PDN_CONNECTION\"}", 200);
    retrieved = cJSON_Parse(body); ogs_assert(retrieved);
    wire = cJSON_GetObjectItem(retrieved, "ueEpsPdnConnection")->valuestring;
    p = ogs_pkbuf_alloc(NULL, ogs_base64_decoded_size(wire)); ogs_assert(p);
    len = ogs_base64_decode_to_buffer(p->data, ogs_pkbuf_tailroom(p), wire);
    ogs_pkbuf_put(p, len);
    ogs_assert(ogs_gtp2_n26_unpack_pdn(&pdn, p) == OGS_OK);
    ABTS_INT_EQUAL(tc, 4, pdn.ipv4_address.len);
    ABTS_TRUE(tc, !memcmp(pdn.ipv4_address.data, &sess->ue_ip.addr, 4));
    ogs_assert(pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len == 9);
    fteid[0] = 87; fteid[1] = 0; fteid[2] = 9; fteid[3] = 0;
    memcpy(fteid + 4, pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data, 9);
    encoded = ogs_malloc(ogs_base64_encoded_size(sizeof(fteid)));
    ogs_base64_encode_from_buffer(encoded, ogs_base64_encoded_size(sizeof(fteid)), fteid, sizeof(fteid));
    base = cJSON_Parse("{\"sNssai\":{\"sst\":1,\"sd\":\"000000\"},\"epsBearerId\":[5],"
            "\"servingNetwork\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"anType\":\"3GPP_ACCESS\","
            "\"vsmfId\":\"00000000-0000-4000-8000-000000000026\","
            "\"vsmfPduSessionUri\":\"http://127.0.0.4:7777/nsmf-pdusession/v1/vsmf-pdu-sessions/rejected\","
            "\"vcnTunnelInfo\":{\"ipv4Addr\":\"127.0.0.7\",\"gtpTeid\":\"00000001\"}}");
    ogs_assert(base);
    cJSON_AddStringToObject(base, "supi", eps->supi);
    cJSON_AddStringToObject(base, "pgwS8cFteid", encoded);
    json = ogs_msprintf("%s.mnc099.mcc460.gprs", sess->apn);
    cJSON_AddStringToObject(base, "dnn", json); ogs_free(json);
    for (i = 0; i < 5; i++) {
        char tag[40];
        request = cJSON_Duplicate(base, 1); ogs_assert(request);
        switch (i) {
        case 0:
            memset(fteid + 5, 255, 4);
            ogs_base64_encode_from_buffer(encoded, ogs_base64_encoded_size(sizeof(fteid)), fteid, sizeof(fteid));
            cJSON_SetValuestring(cJSON_GetObjectItem(request, "pgwS8cFteid"), encoded);
            break;
        case 1:
            cJSON_SetValuestring(cJSON_GetObjectItem(request, "supi"), "imsi-460990000000000");
            break;
        case 2:
            ids = cJSON_GetObjectItem(request, "epsBearerId");
            cJSON_SetNumberValue(cJSON_GetArrayItem(ids, 0), 6);
            break;
        case 3:
            json = ogs_msprintf("%s.mnc088.mcc460.gprs", sess->apn);
            cJSON_SetValuestring(cJSON_GetObjectItem(request, "dnn"), json); ogs_free(json);
            break;
        case 4:
            snssai = cJSON_GetObjectItem(request, "sNssai");
            cJSON_SetValuestring(cJSON_GetObjectItem(snssai, "sd"), "000001");
            break;
        }
        json = cJSON_PrintUnformatted(request);
        wire = n26_http(tc, "http://127.0.0.24:7777/nsmf-pdusession/v1/pdu-sessions", json, 409);
        ogs_free(wire); cJSON_free(json); cJSON_Delete(request);
        ogs_snprintf(tag, sizeof(tag), "after-N16-reject-%d", i);
        tcp_exchange(tc, gtpu, test_bearer_find_by_sess_ebi(sess, 5), tag);
    }
    {
        ogs_pkbuf_t *bad;
        uint8_t *source_cp = pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data;
        memset(source_cp + 1, 255, 4);
        bad = ogs_gtp2_n26_pack_pdn(&pdn); ogs_assert(bad);
        wire = ogs_malloc(ogs_base64_encoded_size(bad->len));
        ogs_base64_encode_from_buffer(wire, ogs_base64_encoded_size(bad->len), bad->data, bad->len);
        request = cJSON_Parse("{\"sNssai\":{\"sst\":1,\"sd\":\"000000\"},"
            "\"servingNetwork\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"anType\":\"3GPP_ACCESS\",\"ratType\":\"NR\","
            "\"servingNfId\":\"00000000-0000-4000-8000-000000000026\","
            "\"guami\":{\"plmnId\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"amfId\":\"020040\"},"
            "\"ueLocation\":{\"nrLocation\":{\"tai\":{\"plmnId\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"tac\":\"000001\"},"
            "\"ncgi\":{\"plmnId\":{\"mcc\":\"460\",\"mnc\":\"88\"},\"nrCellId\":\"000040001\"}}},"
            "\"smContextStatusUri\":\"http://127.0.0.5:7777/namf-callback/v1/rejected\","
            "\"hSmfUri\":\"http://127.0.0.24:7777/nsmf-pdusession/v1/pdu-sessions\"}");
        cJSON_AddStringToObject(request, "supi", eps->supi);
        cJSON_AddStringToObject(request, "ueEpsPdnConnection", wire); ogs_free(wire);
        cJSON_AddStringToObject(request, "dnn", cJSON_GetObjectItem(base, "dnn")->valuestring);
        json = cJSON_PrintUnformatted(request);
        wire = n26_http(tc, "http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts", json, 409);
        ogs_free(wire); cJSON_free(json); cJSON_Delete(request); ogs_pkbuf_free(bad);
        tcp_exchange(tc, gtpu, test_bearer_find_by_sess_ebi(sess, 5), "after-visited-import-reject");
        ogs_msleep(50); /* Allow the asynchronous V-UPF rollback to finish. */
        fprintf(stderr, "N26 HR failed import: error returned and new visited resources removed\n");
    }
    cJSON_Delete(base); cJSON_Delete(retrieved); ogs_pkbuf_free(p);
    ogs_free(encoded); ogs_free(body);
    fprintf(stderr, "N26 HR negative: PGW/SUPI/EBI/DNN/S-NSSAI rejected; original EPS TCP retained\n");
}
