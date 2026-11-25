/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <curl/curl.h>

static size_t policy_location(void *input, size_t size, size_t count, void *data)
{
    size_t length = size * count;
    char *start = input, *end = start + length;
    if (length > 9 && !strncasecmp(start, "location:", 9)) {
        start += 9;
        while (start < end && (*start == ' ' || *start == '\t')) start++;
        while (end > start && (end[-1] == '\r' || end[-1] == '\n')) end--;
        if (end - start < 1024) {
            memcpy(data, start, end - start);
            ((char *)data)[end - start] = 0;
        }
    }
    return length;
}

static size_t policy_discard(void *data, size_t size, size_t count, void *unused)
{
    return size * count;
}

static long policy_http(const char *method, const char *url, const char *body,
        char *location)
{
    CURL *curl = curl_easy_init();
    struct curl_slist *headers = curl_slist_append(NULL,
            !strcmp(method, "PATCH") ? "Content-Type: application/merge-patch+json" :
                "Content-Type: application/json");
    long status = 0;
    ogs_assert(curl);
    curl_easy_setopt(curl, CURLOPT_NOPROXY, "*");
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 4000L);
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body : "{}");
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, policy_discard);
    if (location) {
        location[0] = 0;
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, policy_location);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, location);
    }
    if (curl_easy_perform(curl) == CURLE_OK)
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return status;
}

static void policy_signal_probe(abts_case *tc, uint32_t address);

static int policy_module_sip(const char *method, uint32_t address, unsigned int expires,
        const char *imsi)
{
    struct sockaddr_in local = {0}, remote = {0};
    socklen_t length = sizeof(local);
    struct timeval timeout = {3, 0};
    char ip[INET_ADDRSTRLEN], request[1536], response[2048];
    int fd = socket(AF_INET, SOCK_DGRAM, 0), status = 0, size;
    ogs_assert(fd >= 0);
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htobe32(INADDR_LOOPBACK);
    ogs_assert(bind(fd,(struct sockaddr *)&local,sizeof(local)) == 0);
    getsockname(fd,(struct sockaddr *)&local,&length);
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    remote.sin_family = AF_INET; remote.sin_port = htobe16(15060);
    inet_pton(AF_INET,"127.0.0.21",&remote.sin_addr);
    inet_ntop(AF_INET,&address,ip,sizeof(ip));
    size = snprintf(request,sizeof(request),"%s sip:probe@127.0.0.21:15060 SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 127.0.0.1:%u;branch=z9hG4bK-%08x;rport\r\n"
        "From: <sip:probe-%s@ims.test>;tag=test\r\nTo: <sip:probe-%s@ims.test>\r\n"
        "Call-ID: %08x@module-test\r\nCSeq: 1 %s\r\nMax-Forwards: 70\r\n"
        "X-UE-IP: %s\r\nExpires: %u\r\nX-Test-IMPI: %s@ims.test\r\nContent-Length: 0\r\n\r\n",
        method,be16toh(local.sin_port),ogs_random32(),ip,ip,ogs_random32(),method,ip,expires,imsi);
    ogs_assert(sendto(fd,request,size,0,(struct sockaddr *)&remote,sizeof(remote)) == size);
    size = recv(fd,response,sizeof(response)-1,0);
    close(fd);
    if (size > 0) { response[size]=0; sscanf(response,"SIP/2.0 %d",&status); }
    return status;
}

static void policy_api_probe(abts_case *tc, test_ue_t *ue)
{
    char body[2048], first[1024], second[1024], url[1040];
    uint32_t address;
    const char *endpoint = "http://127.0.0.13:7777/npcf-smpolicycontrol/v1/sm-policies";
    if (test_eps_voice) {
        test_sess_t *owned = ogs_list_first(&ue->sess_list);
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET,&owned->ue_ip.addr,ip,sizeof(ip));
        snprintf(body,sizeof(body),"{\"supi\":\"imsi-%s\",\"pduSessionId\":16,"
            "\"pduSessionType\":\"IPV4\",\"dnn\":\"ims.mnc%s.mcc460.3gppnetwork.org\","
            "\"notificationUri\":\"http://127.0.0.4:7777/nsmf-callback/v1/sm-policy-notify/foreign-instance\","
            "\"ipv4Address\":\"%s\",\"sliceInfo\":{\"sst\":1,\"sd\":\"000000\"}}",
            ue->imsi,test_hr ? "099" : "088",ip);
        ABTS_INT_EQUAL(tc,409,policy_http("POST",endpoint,body,NULL));
        fprintf(stderr,"FUSION N7: live original SMF prevents association takeover\n");
    }
    snprintf(body, sizeof(body), "{\"supi\":\"imsi-%s\",\"pduSessionId\":15,"
        "\"pduSessionType\":\"IPV4\",\"dnn\":\"%s\","
        "\"notificationUri\":\"http://127.0.0.4:7777/nsmf-callback/v1/sm-policy-notify/api-probe\","
        "\"ratType\":\"EUTRA\",\"accessType\":\"3GPP_ACCESS\","
        "\"servingNetwork\":{\"mcc\":\"460\",\"mnc\":\"88\"},"
        "\"ipv4Address\":\"10.45.254.250\",\"gpsi\":\"msisdn-%s\","
        "\"sliceInfo\":{\"sst\":1,\"sd\":\"000000\"}}",
        ue->imsi, test_hr ? "ims.mnc099.mcc460.3gppnetwork.org" : "ims",TEST_MSISDN);
    ABTS_INT_EQUAL(tc, 201, policy_http("POST", endpoint, body, first));
    ABTS_TRUE(tc, first[0]);
    ABTS_INT_EQUAL(tc, 201, policy_http("POST", endpoint, body, second));
    ABTS_STR_EQUAL(tc, first, second);
    snprintf(url, sizeof(url), "%s/update", first);
    ABTS_INT_EQUAL(tc, 200, policy_http("POST", url, "{\"ratType\":\"NR\"}", NULL));
    ABTS_INT_EQUAL(tc,403,policy_http("POST",
        "http://127.0.0.13:7777/npcf-policyauthorization/v1/app-sessions",
        "{\"ascReqData\":{\"supi\":\"imsi-460880000000000\","
        "\"suppFeat\":\"0\",\"notifUri\":\"http://127.0.0.21:9080/notify\","
        "\"ueIpv4\":\"10.45.254.250\",\"medComponents\":{}}}",NULL));
    ABTS_INT_EQUAL(tc, 400, policy_http("POST", url, "{\"ratType\":\"WLAN\"}", NULL));
    ABTS_INT_EQUAL(tc, 400, policy_http("POST", url,
            "{\"subsSessAmbr\":{\"uplink\":\"broken\",\"downlink\":\"1000 Kbps\"}}", NULL));
    ogs_assert(ogs_ipv4_from_string(&address, "10.45.254.250") == OGS_OK);
    policy_signal_probe(tc, address);
    if (test_ims_module) {
        ABTS_INT_EQUAL(tc,503,policy_module_sip("REGISTER",address,300,"460880000000000"));
        ABTS_INT_EQUAL(tc,403,policy_module_sip("MESSAGE",address,300,ue->imsi));
        ABTS_INT_EQUAL(tc,200,policy_module_sip("REGISTER",address,300,ue->imsi));
        ABTS_INT_EQUAL(tc,200,policy_module_sip("MESSAGE",address,300,ue->imsi));
        ABTS_INT_EQUAL(tc,200,policy_module_sip("REGISTER",address,300,TEST_MSISDN));
        ABTS_INT_EQUAL(tc,200,policy_module_sip("MESSAGE",address,300,TEST_MSISDN));
        fprintf(stderr,"FUSION native module: authenticated private identities bind both SUPI and GPSI to N7\n");
    }
    snprintf(url, sizeof(url), "%s/delete", first);
    ABTS_INT_EQUAL(tc, 204, policy_http("POST", url, "{}", NULL));
    if (test_ims_module) {
        int retry;
        for (retry=0; retry<20 && policy_module_sip("MESSAGE",address,300,ue->imsi) == 200; retry++)
            ogs_msleep(50);
        ABTS_INT_EQUAL(tc,403,policy_module_sip("MESSAGE",address,300,ue->imsi));
        fprintf(stderr,"FUSION native module: real PCF HTTP/2 termination revoked signalling authorization\n");
    }
    ABTS_INT_EQUAL(tc, 201, policy_http("POST", endpoint, body, second));
    ABTS_TRUE(tc, strcmp(first, second) != 0);
    ABTS_INT_EQUAL(tc, 404, policy_http("POST", url, "{}", NULL));
    snprintf(url, sizeof(url), "%s/update", second);
    ABTS_INT_EQUAL(tc, 200, policy_http("POST", url, "{\"ratType\":\"EUTRA\"}", NULL));
    snprintf(url, sizeof(url), "%s/delete", second);
    ABTS_INT_EQUAL(tc, 204, policy_http("POST", url, "{}", NULL));
    fprintf(stderr, "FUSION N7: replay/update/rejected-update retention/delete/IP-reuse stale-delete protection verified\n");
}

static void policy_eps_voice_probe(abts_case *tc, test_ue_t *ue,
        test_sess_t *sess, ogs_socknode_t *s1ap, ogs_socknode_t *gtpu)
{
    char ip[OGS_ADDRSTRLEN], body[2048], location[1024], url[1040];
    struct pollfd control = {s1ap->sock->fd, POLLIN, 0};
    ogs_pkbuf_t *p;
    test_bearer_t *bearer;
    int cycle;
    inet_ntop(AF_INET, &sess->ue_ip.addr, ip, sizeof(ip));
    int rounds = getenv("N26_TEST_RESOURCE_ROUNDS") ?
        atoi(getenv("N26_TEST_RESOURCE_ROUNDS")) : 30;
    ogs_assert(rounds >= 1 && rounds <= 30);
    for (cycle = 0; cycle < rounds; cycle++) {
        uint8_t voice_ebi;
        snprintf(body, sizeof(body), "{\"ascReqData\":{\"suppFeat\":\"1\","
            "\"notifUri\":\"http://127.0.0.21:9080/notify\",\"supi\":\"%s\",\"gpsi\":\"msisdn-%s\",\"ueIpv4\":\"%s\","
            "\"dnn\":\"ims\",\"sliceInfo\":{\"sst\":1,\"sd\":\"000000\"},"
            "\"medComponents\":{\"0\":{\"medCompN\":0,\"medType\":\"AUDIO\","
            "\"marBwDl\":\"80 Kbps\",\"marBwUl\":\"80 Kbps\","
            "\"mirBwDl\":\"64 Kbps\",\"mirBwUl\":\"64 Kbps\","
            "\"medSubComps\":{\"0\":{\"fNum\":0,\"flowUsage\":\"NO_INFO\","
            "\"fDescs\":[\"permit out 17 from 10.45.0.1 5000 to %s 40000\","
            "\"permit in 17 from %s 40000 to 10.45.0.1 5000\"]}}}}}}", ue->supi, TEST_MSISDN, ip, ip, ip);
        ABTS_INT_EQUAL(tc, 201, policy_http("POST",
            "http://127.0.0.13:7777/npcf-policyauthorization/v1/app-sessions", body, location));
        ogs_assert(location[0] && poll(&control, 1, 5000) == 1);
        if(getenv("N26_TEST_POST_HO_AF_RELEASE"))ogs_cpystrn(n26_test_active_af_uri,location,sizeof(n26_test_active_af_uri));
        p = testenb_s1ap_read(s1ap); ogs_assert(p); tests1ap_recv(ue, p);
        ABTS_INT_EQUAL(tc, S1AP_ProcedureCode_id_E_RABSetup, ue->s1ap_procedure_code);
        bearer = ogs_list_last(&sess->bearer_list); ogs_assert(bearer);
        ABTS_TRUE(tc, bearer->ebi != 5);
        voice_ebi = bearer->ebi;
        ABTS_INT_EQUAL(tc, 1, bearer->received_qci);
        p = test_s1ap_build_e_rab_setup_response(bearer);
        ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
        p = test_s1ap_build_uplink_nas_transport(ue,
                testesm_build_activate_dedicated_eps_bearer_context_accept(bearer));
        ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
        ogs_msleep(30);
        if (!cycle && getenv("N26_TEST_CONNECTED_PREPARATION")) {
            eps_media_probe(tc, gtpu, bearer, 40000);
            if(getenv("N26_TEST_AMF_TARGET_WIRE")) {
                native_amf_target_wire_probe(tc,ue,s1ap,gtpu,bearer);return;
            }
            if(getenv("N26_TEST_SOURCE_WIRE_CLEANUP")) {
                native_source_wire_probe(tc,ue,s1ap,gtpu,bearer);return;
            }
            connected_preparation_probe(tc, ue, s1ap, false);
            if(getenv("N26_TEST_SMF_NATIVE_PREPARE_CANCEL")) {
                if(getenv("N26_TEST_HR_HOME_PREPARE_CANCEL"))home_prepare_cancel_probe(tc,ue,gtpu,bearer);
                else native_smf_prepare_cancel_probe(tc,ue,gtpu,bearer);
            }
            if(getenv("N26_TEST_SMF_NATIVE_COMMIT")) return;
            if (getenv("N26_TEST_MME_REJECT_PEER") || getenv("N26_TEST_MME_REAL_PEER_REJECTION"))
                eps_media_probe(tc, gtpu, bearer, 40000);
            if(getenv("N26_TEST_SMF_NATIVE_PREPARE_CANCEL"))
                fprintf(stderr,"SMF_NATIVE_PREPARE_CANCEL: original EPS media after cancellation verified\n");
        } else if (!cycle) {
            eps_media_probe(tc,gtpu,bearer,40000);
            snprintf(body,sizeof(body),"{\"ascReqData\":{\"medComponents\":{\"0\":{\"medCompN\":0,"
                "\"medType\":\"AUDIO\",\"marBwDl\":\"82 Kbps\",\"marBwUl\":\"82 Kbps\","
                "\"mirBwDl\":\"64 Kbps\",\"mirBwUl\":\"64 Kbps\","
                "\"medSubComps\":{\"0\":{\"fNum\":0,\"flowUsage\":\"NO_INFO\","
                "\"fDescs\":[\"permit out 17 from 10.45.0.1 5000 to %s 40002\","
                "\"permit in 17 from %s 40002 to 10.45.0.1 5000\"]}}}}}}",ip,ip);
            ABTS_INT_EQUAL(tc,200,policy_http("PATCH",location,body,NULL));
            ogs_assert(poll(&control,1,5000) == 1);
            p=testenb_s1ap_read(s1ap); ogs_assert(p); tests1ap_recv(ue,p);
            ABTS_INT_EQUAL(tc,S1AP_ProcedureCode_id_E_RABModify,ue->s1ap_procedure_code);
            p=test_s1ap_build_e_rab_modify_response(bearer);
            ogs_assert(testenb_s1ap_send(s1ap,p) == OGS_OK);
            p=test_s1ap_build_uplink_nas_transport(ue,testesm_build_modify_eps_bearer_context_accept(bearer));
            ogs_assert(testenb_s1ap_send(s1ap,p) == OGS_OK);
            ogs_msleep(30);
            eps_media_probe(tc,gtpu,bearer,40002);
            eps_old_port_probe(tc,gtpu,bearer);
            /* Component 0 mutates the in-memory rule before component 1 is
             * rejected. A rejected PATCH must restore the complete rule. */
            snprintf(body,sizeof(body),"{\"ascReqData\":{\"medComponents\":{\"0\":{\"medCompN\":0,"
                "\"medType\":\"AUDIO\",\"marBwDl\":\"84 Kbps\",\"marBwUl\":\"84 Kbps\","
                "\"medSubComps\":{\"0\":{\"fNum\":0,\"fDescs\":["
                "\"permit out 17 from 10.45.0.1 5000 to %s 40004\","
                "\"permit in 17 from %s 40004 to 10.45.0.1 5000\"]}}},"
                "\"1\":{\"medCompN\":1,\"medType\":\"VIDEO\","
                "\"qosReference\":\"not-configured\"}}}}",ip,ip);
            ABTS_INT_EQUAL(tc,403,policy_http("PATCH",location,body,NULL));
            ABTS_INT_EQUAL(tc,0,poll(&control,1,150));
            eps_media_probe(tc,gtpu,bearer,40002);
            fprintf(stderr,"FUSION EPS rejected mixed PATCH: old media rule retained without RAN modification\n");
        }
        if (cycle > 0 && cycle == rounds - 1)
            eps_media_probe(tc,gtpu,bearer,40000);
        snprintf(url, sizeof(url), "%s/delete", location);
        ABTS_INT_EQUAL(tc, 204, policy_http("POST", url, "{}", NULL));
        ogs_assert(poll(&control, 1, 5000) == 1);
        p = testenb_s1ap_read(s1ap); ogs_assert(p); tests1ap_recv(ue, p);
        ABTS_INT_EQUAL(tc, S1AP_ProcedureCode_id_E_RABRelease, ue->s1ap_procedure_code);
        p = test_s1ap_build_e_rab_release_response(bearer);
        ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
        p = test_s1ap_build_uplink_nas_transport(ue,
                testesm_build_deactivate_eps_bearer_context_accept(bearer));
        ogs_assert(testenb_s1ap_send(s1ap, p) == OGS_OK);
        test_bearer_remove(bearer);
        ogs_msleep(30);
        fprintf(stderr, "FUSION EPS N5 AUDIO: cycle %d/%d QCI1 EBI%u create/delete complete\n", cycle + 1, rounds, voice_ebi);
    }
}

static void policy_signal_probe(abts_case *tc, uint32_t address)
{
    CURL *curl;
    struct curl_slist *headers;
    char ip[OGS_ADDRSTRLEN], body[2048], location[1024] = "", url[1040];
    long status = 0;
    if (!test_fusion || strcmp(test_dnn, "ims")) return;
    inet_ntop(AF_INET, &address, ip, sizeof(ip));
    snprintf(body, sizeof(body), "{\"ascReqData\":{\"suppFeat\":\"1\","
        "\"notifUri\":\"http://127.0.0.21:9080/notify\",\"ueIpv4\":\"%s\","
        "\"dnn\":\"ims\",\"sliceInfo\":{\"sst\":1,\"sd\":\"000000\"},"
        "\"afChargId\":\"signal-replay-probe\","
        "\"medComponents\":{\"0\":{\"medCompN\":0,\"medType\":\"CONTROL\","
        "\"medSubComps\":{\"0\":{\"fNum\":0,\"flowUsage\":\"AF_SIGNALLING\","
        "\"fDescs\":[\"permit out 17 from 10.45.0.1 5060 to %s 5060\"]}}}}}}", ip, ip);
    curl = curl_easy_init(); ogs_assert(curl);
    headers = curl_slist_append(NULL, "Content-Type: application/json");
    curl_easy_setopt(curl, CURLOPT_NOPROXY, "*");
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 4000L);
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_URL,
            "http://127.0.0.13:7777/npcf-policyauthorization/v1/app-sessions");
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, policy_discard);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, policy_location);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, location);
    ABTS_INT_EQUAL(tc, CURLE_OK, curl_easy_perform(curl));
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    ABTS_INT_EQUAL(tc, 201, status);
    ogs_assert(status == 201 && location[0]);
    {
        char replay[1024];
        ABTS_INT_EQUAL(tc,201,policy_http("POST",
            "http://127.0.0.13:7777/npcf-policyauthorization/v1/app-sessions",body,replay));
        ABTS_STR_EQUAL(tc,location,replay);
    }
    snprintf(url, sizeof(url), "%s/delete", location);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "{}");
    ABTS_INT_EQUAL(tc, CURLE_OK, curl_easy_perform(curl));
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    ABTS_INT_EQUAL(tc, 204, status);
    fprintf(stderr, "FUSION: live N5 CONTROL authorize=201 release=%ld UE=%s\n", status, ip);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
}
