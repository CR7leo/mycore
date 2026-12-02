#include "service.h"
#include <netdb.h>
#include "centre.h"

static smsf_centre_config_t centre_config = {
    .mo_workers = 2, .claim_workers = 1, .result_workers = 2};
static smsf_centre_t *centre;

static smsf_context_t smsf;
static smsf_service_t *service;
static ogs_thread_t *worker;
static ogs_timer_t *tick;
static ogs_time_t next_registration;
static bool registered, registration_pending;
static int heartbeat = 15;

/* Reuse the existing single-site JSON configuration (also valid YAML). */
static bool configure(void)
{
    ogs_yaml_iter_t it, value;
    unsigned refresh_seconds = 300;
    const char *bind = NULL, *db_uri = NULL, *id = NULL;
    char *listen_uri;
    ogs_sockaddr_t *listen_addr = NULL, *advertised = NULL, *v6 = NULL;
    OpenAPI_uri_scheme_e scheme = OpenAPI_uri_scheme_NULL;
    char *fqdn = NULL;
    uint16_t fqdn_port = 0;
    ogs_sbi_server_t *server;
    ogs_sbi_nf_instance_t *nf = ogs_sbi_self()->nf_instance;
    ogs_sbi_nf_service_t *service;
    ogs_uuid_t uuid;

    ogs_yaml_iter_init(&it, ogs_app()->document);
    while (ogs_yaml_iter_next(&it)) {
        const char *key = ogs_yaml_iter_key(&it);
        const char *s;
        ogs_yaml_iter_recurse(&it, &value);
        if (!strcmp(key, "trusted_ingress") || !strcmp(key, "trusted_mt_ingress")) {
            ogs_sockaddr_t **list =
                !strcmp(key, "trusted_mt_ingress") ? &smsf.trusted_mt : &smsf.trusted;
            if (ogs_yaml_iter_type(&value) != YAML_SEQUENCE_NODE)
                return false;
            while (ogs_yaml_iter_next(&value)) {
                ogs_yaml_iter_t addr;
                ogs_yaml_iter_recurse(&value, &addr);
                if (ogs_yaml_iter_type(&addr) != YAML_SCALAR_NODE)
                    return false;
                s = ogs_yaml_iter_value(&addr);
                if (ogs_addaddrinfo(list, AF_UNSPEC, s, 0, AI_NUMERICHOST) != OGS_OK)
                    return false;
            }
            continue;
        }
        if (ogs_yaml_iter_type(&value) != YAML_SCALAR_NODE)
            continue;
        s = ogs_yaml_iter_value(&value);
        if (!strcmp(key, "db_uri"))
            db_uri = s;
        else if (!strcmp(key, "bind"))
            bind = s;
        else if (!strcmp(key, "advertise"))
            smsf.advertise = s;
        else if (!strcmp(key, "instance_id"))
            id = s;
        else if (!strcmp(key, "nrf"))
            smsf.peers.nrf = smsf_client_for_uri(s);
        else if (!strcmp(key, "udm"))
            smsf.peers.udm = smsf_client_for_uri(s);
        else if (!strcmp(key, "subscription_refresh_seconds")) {
            char *end = NULL;
            unsigned long count = strtoul(s, &end, 10);
            if (end == s || *end || count < 1 || count > 86400)
                return false;
            refresh_seconds = (unsigned)count;
        } else if (!strcmp(key, "smsc_mo_workers") || !strcmp(key, "smsc_claim_workers") ||
                   !strcmp(key, "smsc_result_workers")) {
            char *end = NULL;
            unsigned long count = strtoul(s, &end, 10);
            if (end == s || *end || count < 1 || count > 8)
                return false;
            if (!strcmp(key, "smsc_mo_workers"))
                centre_config.mo_workers = count;
            else if (!strcmp(key, "smsc_claim_workers"))
                centre_config.claim_workers = count;
            else
                centre_config.result_workers = count;
        } else if (!strcmp(key, "smsc_origin"))
            centre_config.origin = s;
        else if (!strcmp(key, "smsc_ca"))
            centre_config.ca = s;
        else if (!strcmp(key, "smsc_cert"))
            centre_config.cert = s;
        else if (!strcmp(key, "smsc_key"))
            centre_config.key = s;
        else if (!strcmp(key, "smsc_gateway"))
            centre_config.gateway = s;
        else if (!strcmp(key, "smsc_home"))
            centre_config.home = s;
        else if (!strcmp(key, "smsc_number"))
            centre_config.sc = s;
    }
    if (!smsf.trusted || !db_uri || !bind || !smsf.advertise || !id || !smsf.peers.nrf ||
        !smsf.peers.udm || ogs_uuid_parse(&uuid, id) != OGS_OK ||
        !(smsf.store = smsf_store_open(db_uri)))
        return false;
    smsf.require_amf_owner = centre_config.origin != NULL;
    const char *home = centre_config.home ? centre_config.home : "46088";
    size_t digits = strlen(home);
    if ((digits != 5 && digits != 6) || strspn(home, "0123456789") != digits)
        return false;
    ogs_cpystrn(smsf.peers.home, home, sizeof(smsf.peers.home));
    memcpy(smsf.peers.mcc, home, 3);
    ogs_cpystrn(smsf.peers.mnc, home + 3, sizeof(smsf.peers.mnc));
    centre_config.instance = id;
    centre_config.db_uri = db_uri;
    smsf_store_refresh_interval(smsf.store, refresh_seconds);
    smsf_store_enable_centre(smsf.store, centre_config.origin != NULL);
    listen_uri = ogs_msprintf("http://%s", bind);
    bool parsed =
        ogs_sbi_getaddr_from_uri(&scheme, &fqdn, &fqdn_port, &listen_addr, &v6, listen_uri);
    ogs_free(listen_uri);
    if (parsed && fqdn)
        parsed = ogs_getaddrinfo(&listen_addr, AF_UNSPEC, fqdn, fqdn_port, 0) == OGS_OK;
    if (fqdn) {
        ogs_free(fqdn);
        fqdn = NULL;
    }
    server = parsed && (listen_addr || v6)
                 ? ogs_sbi_server_add(NULL, OpenAPI_uri_scheme_http,
                                      listen_addr ? listen_addr : v6, NULL)
                 : NULL;
    if (listen_addr)
        ogs_freeaddrinfo(listen_addr);
    if (v6) {
        ogs_freeaddrinfo(v6);
        v6 = NULL;
    }
    if (!server)
        return false;
    bool valid = ogs_sbi_getaddr_from_uri(&scheme, &fqdn, &fqdn_port, &advertised, &v6,
                                          (char *)smsf.advertise) &&
                 scheme == OpenAPI_uri_scheme_http && advertised;
    if (valid)
        ogs_sbi_server_set_advertise(server, AF_INET, advertised);
    if (advertised)
        ogs_freeaddrinfo(advertised);
    if (fqdn)
        ogs_free(fqdn);
    if (v6)
        ogs_freeaddrinfo(v6);
    if (!valid)
        return false;

    ogs_free(nf->id);
    ogs_sbi_nf_instance_set_id(nf, (char *)id);
    ogs_sbi_nf_instance_build_default(nf);
    ogs_sbi_nf_instance_add_allowed_nf_type(nf, OpenAPI_nf_type_AMF);
    ogs_sbi_nf_instance_add_allowed_nf_type(nf, OpenAPI_nf_type_UDM);
    ogs_sbi_nf_instance_add_allowed_nf_type(nf, OpenAPI_nf_type_SCP);
    service = ogs_sbi_nf_service_build_default(nf, OpenAPI_service_name_nsmsf_sms);
    if (!service)
        return false;
    ogs_sbi_nf_service_add_version(service, OGS_SBI_API_V2, OGS_SBI_API_V2_0_0, NULL);
    return true;
}

static int nrf_result(int status, ogs_sbi_response_t *response, void *data)
{
    ogs_sbi_message_t msg = {0};
    registered =
        status == OGS_OK && response && response->status >= 200 && response->status < 300;
    if (registered && response->http.content_length &&
        ogs_sbi_parse_response(&msg, response) == OGS_OK && msg.NFProfile &&
        msg.NFProfile->heart_beat_timer > 0)
        heartbeat = ogs_max(1, msg.NFProfile->heart_beat_timer / 2);
    ogs_sbi_message_free(&msg);
    if (response)
        ogs_sbi_response_free(response);
    next_registration =
        ogs_get_monotonic_time() + ogs_time_from_sec(registered ? heartbeat : 5);
    registration_pending = false;
    return OGS_OK;
}

static void maintain(void *data)
{
    ogs_sbi_request_t *req;
    if (smsf.stopping)
        return;
    if (!registration_pending && ogs_get_monotonic_time() >= next_registration) {
        req = registered ? ogs_nnrf_nfm_build_update() : ogs_nnrf_nfm_build_register();
        if (req) {
            registration_pending =
                ogs_sbi_client_send_request(smsf.peers.nrf, nrf_result, req, NULL);
            ogs_sbi_request_free(req);
        }
        next_registration = ogs_get_monotonic_time() + ogs_time_from_sec(5);
    }
    smsf_dispatch(service);
    ogs_timer_start(tick, ogs_time_from_msec(200));
}

static void process_events(void)
{
    ogs_event_t *event;
    while (ogs_queue_trypop(ogs_app()->queue, (void **)&event) == OGS_OK) {
        switch (event->id) {
        case OGS_FSM_EXIT_SIG:
            smsf.stopping = true;
            break;
        case OGS_EVENT_SBI_SERVER:
            if (!smsf.stopping) {
                ogs_sbi_stream_t *stream = ogs_sbi_stream_find_by_id(
                        OGS_POINTER_TO_UINT(event->sbi.data));
                if (stream)
                    smsf_handle_request(service, &smsf, stream, event->sbi.request);
            }
            break;
        case OGS_EVENT_SBI_CLIENT:
            smsf_client_result(event->sbi.state, event->sbi.response, event->sbi.data);
            break;
        }
        ogs_event_free(event);
    }
}

static void main_loop(void *data)
{
    while (!smsf.stopping) {
        ogs_pollset_poll(ogs_app()->pollset, ogs_timer_mgr_next(ogs_app()->timer_mgr));
        ogs_timer_mgr_expire(ogs_app()->timer_mgr);
        process_events();
        smsf_service_drain(service);
    }
}

int app_initialize(const char *const argv[])
{
    if (ogs_app_parse_local_conf("smsf") != OGS_OK)
        return OGS_ERROR;
    ogs_sbi_context_init(OpenAPI_nf_type_SMSF);
    ogs_log_config_domain(ogs_app()->logger.domain, ogs_app()->logger.level);
    if (!configure()) {
        ogs_error("Invalid SMSF configuration or unavailable MongoDB store");
        goto free_context;
    }
    service = smsf_service_open(&smsf);
    if (!service)
        goto free_context;
    tick = ogs_timer_add(ogs_app()->timer_mgr, maintain, NULL);
    if (!tick)
        goto free_service;
    if (ogs_sbi_server_start_all(ogs_sbi_server_handler) != OGS_OK)
        goto free_listener;
    ogs_timer_start(tick, ogs_time_from_msec(1));
    if (centre_config.origin) {
        centre = smsf_centre_start(&centre_config);
        if (!centre) {
            ogs_error("Cannot initialize SMSC credentials, gateway identity or store");
            goto free_listener;
        }
    }
    worker = ogs_thread_create(main_loop, NULL);
    if (worker)
        return OGS_OK;

free_listener:
    smsf_centre_stop(centre);
    ogs_sbi_server_stop_all();
    ogs_timer_delete(tick);
free_service:
    smsf.stopping = true;
    smsf_service_stop_io(service);
    smsf_service_close(service);
free_context:
    ogs_sbi_context_final();
    if (smsf.trusted)
        ogs_freeaddrinfo(smsf.trusted);
    if (smsf.trusted_mt)
        ogs_freeaddrinfo(smsf.trusted_mt);
    smsf_store_close(smsf.store);
    return OGS_ERROR;
}

void app_terminate(void)
{
    ogs_queue_push(ogs_app()->queue, ogs_event_new(OGS_FSM_EXIT_SIG));
    ogs_pollset_notify(ogs_app()->pollset);
    ogs_thread_destroy(worker);
    smsf_centre_stop(centre);
    smsf_service_stop_io(service);
    ogs_timer_delete(tick);
    ogs_sbi_server_graceful_shutdown_all();
    ogs_sbi_request_t *req = ogs_nnrf_nfm_build_de_register();
    if (req) {
        ogs_sbi_client_send_request(smsf.peers.nrf, nrf_result, req, NULL);
        ogs_sbi_request_free(req);
        ogs_time_t deadline = ogs_get_monotonic_time() + ogs_time_from_msec(300);
        while (ogs_get_monotonic_time() < deadline) {
            ogs_pollset_poll(ogs_app()->pollset, ogs_time_from_msec(20));
            ogs_timer_mgr_expire(ogs_app()->timer_mgr);
        }
    }
    ogs_sbi_client_stop_all();
    process_events();
    smsf_service_close(service);
    ogs_sbi_server_stop_all();
    ogs_sbi_context_final();
    ogs_freeaddrinfo(smsf.trusted);
    if (smsf.trusted_mt)
        ogs_freeaddrinfo(smsf.trusted_mt);
    smsf_store_close(smsf.store);
}
