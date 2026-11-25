/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "namf-handler.h"
#include "ngap-path.h"
#include "access.h"
#include "n26-target-coordinator.h"

static bool stopping;
static unsigned route_count;
static struct {uint32_t pgw;char *root,*home;} routes[OGS_MAX_NUM_OF_SESS];
enum request_kind {TARGET_CREATE,TARGET_ACK,TARGET_COMMIT,TARGET_CANCEL};
struct amf_n26_target_coordinator_s {
    amf_n26_target_coordinator_phase_t phase;
    amf_n26_handover_request_t *input;
    amf_n26_target_plan_t *plan;
    bool owns_plan;
    bool ran_release_required,ran_release_confirmed;
    ogs_pool_id_t ue_id,ran_id,gtp_id,notify_id;
    uint64_t generation;
    unsigned count,ready,acked,committed,cancelled;
    ogs_timer_t *wait_timer;
    struct {
        ogs_sbi_client_t *client;
        char *root,*home,*reference,*callback_tag;
        ogs_pool_id_t pending,sess_id;
        bool create_sent,prepared,acknowledged,committed,released,cancelled;
    } member[OGS_MAX_NUM_OF_SESS];
};
typedef struct {
    ogs_pool_id_t ue_id,ran_id,xact_id;
    uint64_t generation;
    unsigned member;
    enum request_kind kind;
    ogs_time_t deadline;
} target_token_t;

void amf_n26_target_coordinator_init(void){stopping=false;route_count=0;memset(routes,0,sizeof(routes));}
void amf_n26_target_coordinator_final(void)
{
    unsigned i;stopping=true;
    for(i=0;i<route_count;i++){ogs_free(routes[i].root);ogs_free(routes[i].home);}
    route_count=0;
}
bool amf_n26_target_add_smf_route(uint32_t pgw,const char *root)
{
    unsigned i;const char *host,*slash;size_t len;
    if(!pgw || !root || route_count>=OGS_MAX_NUM_OF_SESS || strpbrk(root,"?#@ \t\r\n"))return false;
    if(!strncmp(root,"http://",7))host=root+7;
    else if(!strncmp(root,"https://",8))host=root+8;
    else return false;
    if(!*host)return false;
    slash=strchr(host,'/');if(slash==host || (slash && slash[1]))return false;
    for(i=0;i<route_count;i++)if(routes[i].pgw==pgw)return false;
    len=strlen(root);if(slash)len--;
    routes[route_count].root=ogs_strndup(root,len);
    if(!routes[route_count].root)return false;
    routes[route_count++].pgw=pgw;return true;
}
bool amf_n26_target_add_hr_smf_route(uint32_t pgw,const char *visited,const char *home)
{
    const char *host,*slash;size_t length;
    if(!home || !visited || !strcmp(home,visited) || strpbrk(home,"?#@ \t\r\n"))return false;
    if(!strncmp(home,"http://",7))host=home+7;
    else if(!strncmp(home,"https://",8))host=home+8;
    else return false;
    if(!*host)return false;
    slash=strchr(host,'/');if(slash==host || (slash && slash[1]))return false;
    if(!amf_n26_target_add_smf_route(pgw,visited))return false;
    length=strlen(home);if(slash)length--;
    routes[route_count-1].home=ogs_strndup(home,length);return routes[route_count-1].home!=NULL;
}
bool amf_n26_target_hr_routes(const amf_n26_handover_request_t *input)
{
    unsigned i,j;ogs_gtp2_tlv_pdn_connection_t pdn;ogs_gtp2_f_teid_t pgw;
    if(!input || !input->pdn_count)return false;
    for(i=0;i<input->pdn_count;i++) {
        if(!input->pdn[i] || ogs_gtp2_n26_unpack_pdn(&pdn,input->pdn[i])!=OGS_OK ||
            !pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence || pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len!=9)return false;
        memcpy(&pgw,pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data,9);
        for(j=0;j<route_count;j++)if(routes[j].pgw==pgw.addr && routes[j].home)break;
        if(j==route_count)return false;
    }
    return true;
}
int amf_n26_target_parse_smf_routes(ogs_yaml_iter_t *parent)
{
    ogs_yaml_iter_t list,item;
    ogs_yaml_iter_recurse(parent,&list);
    if(ogs_yaml_iter_type(&list)!=YAML_SEQUENCE_NODE)return OGS_ERROR;
    while(ogs_yaml_iter_next(&list)) {
        const char *pgw=NULL,*root=NULL,*home=NULL;ogs_sockaddr_t addr={0};bool ok;
        ogs_yaml_iter_recurse(&list,&item);
        if(ogs_yaml_iter_type(&item)!=YAML_MAPPING_NODE)return OGS_ERROR;
        while(ogs_yaml_iter_next(&item)) {
            const char *key=ogs_yaml_iter_key(&item);
            if(!strcmp(key,"pgw_address"))pgw=ogs_yaml_iter_value(&item);
            else if(!strcmp(key,"api_root"))root=ogs_yaml_iter_value(&item);
            else if(!strcmp(key,"home_api_root"))home=ogs_yaml_iter_value(&item);
            else return OGS_ERROR;
        }
        if(!pgw || !root || ogs_inet_pton(AF_INET,pgw,&addr)!=OGS_OK)return OGS_ERROR;
        ok=home ? amf_n26_target_add_hr_smf_route(addr.sin.sin_addr.s_addr,root,home) : amf_n26_target_add_smf_route(addr.sin.sin_addr.s_addr,root);
        if(!ok)return OGS_ERROR;
    }
    return OGS_OK;
}
static void unknown(amf_n26_target_coordinator_t *c,const char *reason)
{
    c->phase=AMF_N26_COORD_UNKNOWN;
    if(c->wait_timer)ogs_timer_stop(c->wait_timer);
    ogs_error("N26 target coordination UNKNOWN: %s; local/remote ownership retained",reason);
}
static void wait_expired(void *data)
{
    amf_n26_target_coordinator_t *c=data;amf_ue_t *ue=amf_ue_find_by_id(c->ue_id);
    if(ue && ue->n26_coordinator==c)unknown(c,"target RAN/Notify wait expired");
}
void amf_n26_target_coordinator_free(amf_n26_target_coordinator_t *c)
{
    unsigned i;if(!c)return;
    if(c->wait_timer)ogs_timer_delete(c->wait_timer);
    for(i=0;i<c->count;i++) {
        if(c->member[i].client)ogs_sbi_client_remove(c->member[i].client);
        ogs_free(c->member[i].root);ogs_free(c->member[i].home);ogs_free(c->member[i].reference);ogs_free(c->member[i].callback_tag);
    }
    if(c->owns_plan)amf_n26_target_plan_free(c->plan);
    amf_n26_handover_request_free(c->input);ogs_free(c);
}
bool amf_n26_target_coordinator_removable(amf_ue_t *ue)
{
    amf_n26_target_coordinator_t *c=ue->n26_coordinator;
    if(!c || stopping)return true;
    if(c->phase==AMF_N26_COORD_CANCELLED && c->cancelled==c->count &&
        !ogs_list_count(&ue->sbi.xact_list))return true;
    if(c->phase==AMF_N26_COORD_ACTIVE && !ogs_list_count(&ue->sess_list) && !ogs_list_count(&ue->sbi.xact_list))return true;
    if(c->phase==AMF_N26_COORD_ACTIVE && ue->n26_departed && ue->n26_cleanup_step>=3 &&
        !ue->n26_vsmf_release_pending && !ogs_list_count(&ue->sbi.xact_list))return true;
    unknown(c,"UE removal attempted before target ownership drained");return false;
}
amf_n26_target_coordinator_phase_t amf_n26_target_coordinator_phase(const amf_ue_t *ue)
{return ue && ue->n26_coordinator ? ue->n26_coordinator->phase : AMF_N26_COORD_UNKNOWN;}
const char *amf_n26_target_coordinator_ref(const amf_ue_t *ue,unsigned i)
{return ue && ue->n26_coordinator && i<ue->n26_coordinator->count ? ue->n26_coordinator->member[i].reference : NULL;}

static ogs_sbi_client_t *route_client(const char *root)
{
    OpenAPI_uri_scheme_e scheme=OpenAPI_uri_scheme_NULL;char *fqdn=NULL;uint16_t port=0;
    ogs_sockaddr_t *addr=NULL,*addr6=NULL;ogs_sbi_client_t *client=NULL;char *canonical;
    if(!ogs_sbi_getaddr_from_uri(&scheme,&fqdn,&port,&addr,&addr6,(char *)root))goto done;
    /* Add owns one reference even if another context uses the same endpoint. */
    client=ogs_sbi_client_add(scheme,fqdn,port,addr,addr6);
    if(client) {
        canonical=ogs_sbi_client_apiroot(client);
        if(!canonical || strcmp(root,canonical)){ogs_sbi_client_remove(client);client=NULL;}
        ogs_free(canonical);
    }
done:
    ogs_free(fqdn);ogs_freeaddrinfo(addr);ogs_freeaddrinfo(addr6);return client;
}
static ogs_sbi_request_t *create_request(amf_ue_t *ue,amf_n26_target_coordinator_t *c,unsigned i)
{
    ogs_sbi_message_t m={0};ogs_sbi_header_t h={0};ogs_sbi_server_t *server=ogs_sbi_server_first();
    OpenAPI_sm_context_create_data_t *data;ogs_sbi_request_t *request=NULL;char *callback,*uri;
    if(!server)return NULL;
    h.service.name=(char *)OGS_SBI_SERVICE_NAME_NAMF_CALLBACK;h.api.version=(char *)OGS_SBI_API_V1;
    h.resource.component[0]=ue->supi;h.resource.component[1]=(char *)OGS_SBI_RESOURCE_NAME_SM_CONTEXT_STATUS;
    h.resource.component[2]=c->member[i].callback_tag;
    callback=ogs_sbi_server_uri(server,&h);if(!callback)return NULL;
    data=amf_n26_target_create_data(c->plan,i,NF_INSTANCE_ID(ogs_sbi_self()->nf_instance),ue->guami,callback);
    ogs_free(callback);if(!data)return NULL;
    if(ue->num_of_msisdn)data->gpsi=ogs_msprintf("msisdn-%s",ue->msisdn[0]);
    if(c->member[i].home) {
        data->h_smf_uri=ogs_msprintf("%s/nsmf-pdusession/v1/pdu-sessions",c->member[i].home);
        if(!ogs_dnn_oi_from_fqdn(data->dnn)) {
            char *oi=ogs_dnn_oi_from_plmn_id(&c->input->home_plmn),*full=ogs_msprintf("%s.%s",data->dnn,oi);
            ogs_free(oi);ogs_free(data->dnn);data->dnn=full;
        }
    }
    uri=ogs_msprintf("%s/nsmf-pdusession/v1/sm-contexts",c->member[i].root);
    if(uri) {
        m.h.method=(char *)OGS_SBI_HTTP_METHOD_POST;m.h.uri=uri;m.SmContextCreateData=data;
        request=ogs_sbi_build_request(&m);ogs_free(uri);
    }
    OpenAPI_sm_context_create_data_free(data);return request;
}
static ogs_sbi_request_t *commit_request(amf_ue_t *ue,amf_n26_target_coordinator_t *c,unsigned i)
{
    ogs_sbi_message_t m={0};OpenAPI_sm_context_update_data_t data={0};OpenAPI_user_location_t location={0};
    ogs_sbi_request_t *request;char *uri=ogs_msprintf("%s/modify",c->member[i].reference);
    if(!uri)return NULL;
    location.nr_location=ogs_sbi_build_nr_location(&ue->nr_tai,&ue->nr_cgi);
    if(!location.nr_location){ogs_free(uri);return NULL;}
    data.ue_location=&location;data.ho_state=OpenAPI_ho_state_COMPLETED;
    data.serving_nf_id=NF_INSTANCE_ID(ogs_sbi_self()->nf_instance);data.guami=ogs_sbi_build_guami(ue->guami);
    data.an_type=OpenAPI_access_type_3GPP_ACCESS;data.rat_type=OpenAPI_rat_type_NR;
    m.h.method=(char *)OGS_SBI_HTTP_METHOD_POST;m.h.uri=uri;m.SmContextUpdateData=&data;
    request=ogs_sbi_build_request(&m);ogs_sbi_free_nr_location(location.nr_location);
    if(data.guami)ogs_sbi_free_guami(data.guami);
    ogs_free(uri);return request;
}
static void token_free(void *data){ogs_free(data);}
static ogs_sbi_request_t *cancel_request(amf_n26_target_coordinator_t *c,unsigned i)
{
    ogs_sbi_message_t m={0};OpenAPI_sm_context_update_data_t data={0};ogs_sbi_request_t *request;
    char *uri=ogs_msprintf("%s/modify",c->member[i].reference);
    if(!uri)return NULL;
    data.ho_state=OpenAPI_ho_state_CANCELLED;
    m.h.method=(char *)OGS_SBI_HTTP_METHOD_POST;m.h.uri=uri;m.SmContextUpdateData=&data;
    request=ogs_sbi_build_request(&m);ogs_free(uri);return request;
}
static bool send_member(amf_ue_t *ue,unsigned i,enum request_kind kind)
{
    amf_n26_target_coordinator_t *c=ue->n26_coordinator;ogs_sbi_request_t *request=NULL;
    ogs_sbi_xact_t *xact;target_token_t *token;ogs_pool_id_t id;
    if(c->member[i].pending)return false;
    if(kind==TARGET_CREATE)request=create_request(ue,c,i);
    else if(kind==TARGET_ACK)request=amf_n26_target_context_ack_request(ue->n26_target,i,c->generation);
    else if(kind==TARGET_CANCEL)request=cancel_request(c,i);
    else request=commit_request(ue,c,i);
    if(!request)return false;
    xact=ogs_sbi_xact_add(ue->id,&ue->sbi,OpenAPI_service_name_nsmf_pdusession,NULL,NULL,NULL,NULL);
    if(!xact){ogs_sbi_request_free(request);return false;}
    token=ogs_calloc(1,sizeof(*token));
    if(!token){ogs_sbi_request_free(request);ogs_sbi_xact_remove(xact);return false;}
    token->ue_id=ue->id;token->ran_id=c->ran_id;token->generation=c->generation;
    token->member=i;token->kind=kind;token->xact_id=xact->id;
    token->deadline=ogs_time_now()+ogs_local_conf()->time.message.sbi.client_wait_duration;
    xact->request=request;xact->state=AMF_N26_TARGET_SMF_STATE;xact->user_data=token;xact->user_data_free=token_free;
    c->member[i].pending=id=xact->id;
    if(kind==TARGET_CREATE)c->member[i].create_sent=true;
    if(!ogs_sbi_send_request_to_client(c->member[i].client,ogs_sbi_client_handler,request,OGS_UINT_TO_POINTER(id))) {
        xact=ogs_sbi_xact_find_by_id(id);if(xact)ogs_sbi_xact_remove(xact);
        c->member[i].pending=0;return false;
    }
    return true;
}

bool amf_n26_target_coordinator_start(amf_ue_t *ue,amf_n26_handover_request_t *input,
    amf_n26_target_plan_t *plan,uint64_t generation,ogs_pool_id_t gtp_id)
{
    amf_n26_target_coordinator_t *c;unsigned i,j;ogs_gtp2_tlv_pdn_connection_t pdn;ogs_gtp2_f_teid_t pgw;
    ran_ue_t *ran;
    if(!route_count || !ue || ue->n26_coordinator || ue->n26_target || !input || !plan || !generation ||
        !ue->n26_mapped || !ogs_n26_address() || !ogs_n26_peer() || !ogs_sbi_server_first() ||
        !ogs_gtp_xact_find_by_id(gtp_id) || ogs_list_count(&ue->sess_list) ||
        !amf_n26_target_input_matches(plan,input))return false;
    /* Initial native runtime scope: ctnet + ims. Bound per-UE SBI concurrency
     * before any remote allocation; never silently omit a third PDN. */
    if(!amf_n26_target_count(plan) || amf_n26_target_count(plan)>2)return false;
    ran=ran_ue_find_by_id(ue->ran_ue_id);
    if(!ran || ran->amf_ue_id!=ue->id || ran->index>UINT16_MAX || ran->source_ue_id || ran->target_ue_id)return false;
    c=ogs_calloc(1,sizeof(*c));if(!c)return false;
    c->count=amf_n26_target_count(plan);c->ue_id=ue->id;c->ran_id=ue->ran_ue_id;c->generation=generation;c->gtp_id=gtp_id;
    for(i=0;i<c->count;i++) {
        if(ogs_gtp2_n26_unpack_pdn(&pdn,input->pdn[i])!=OGS_OK ||
            !pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence ||
            !pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data ||
            pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.len!=9)goto fail;
        memcpy(&pgw,pdn.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data,9);
        for(j=0;j<route_count;j++)if(routes[j].pgw==pgw.addr)break;
        if(j==route_count)goto fail;
        if(!!memcmp(&input->home_plmn,&input->target_plmn,OGS_PLMN_ID_LEN)!=!!routes[j].home)goto fail;
        c->member[i].root=ogs_strdup(routes[j].root);
        if(routes[j].home)c->member[i].home=ogs_strdup(routes[j].home);
        c->member[i].client=route_client(routes[j].root);
        c->member[i].callback_tag=ogs_msprintf("n26t-%llu-%u",(unsigned long long)generation,i);
        if(!c->member[i].root || !c->member[i].client || !c->member[i].callback_tag)goto fail;
    }
    c->wait_timer=ogs_timer_add(ogs_app()->timer_mgr,wait_expired,c);if(!c->wait_timer)goto fail;
    /* Separate repeated target preparations on the same RAN pool slot. The
     * marker and generation fit the NGAP 40-bit AMF identifier. */
    ran->amf_ue_ngap_id=(UINT64_C(1)<<39)|((generation&UINT64_C(0x7fffff))<<16)|ran->index;
    c->input=input;c->plan=plan;c->owns_plan=true;ue->n26_coordinator=c;
    for(i=0;i<c->count;i++)if(!send_member(ue,i,TARGET_CREATE)) {
        unknown(c,"SMF preparation dispatch unconfirmed");break;
    }
    return true;
fail:
    amf_n26_target_coordinator_free(c);return false;
}

static bool prepared_response(amf_ue_t *ue,amf_n26_target_coordinator_t *c)
{
    ogs_gtp_xact_t *xact=ogs_gtp_xact_find_by_id(c->gtp_id);ogs_gtp2_message_t *m;
    ogs_gtp2_f_teid_t sender={0};ogs_gtp2_cause_t cause={0};ogs_pkbuf_t *container,*packet;uint8_t *wire;int len,r;
    ogs_sockaddr_t *addr=ogs_n26_address();
    if(!xact || !addr)return false;
    container=amf_n26_target_context_container_copy(ue->n26_target);if(!container)return false;
    if(ogs_gtp2_sockaddr_to_f_teid(addr->ogs_sa_family==AF_INET ? addr : NULL,
        addr->ogs_sa_family==AF_INET6 ? addr : NULL,&sender,&len)!=OGS_OK){ogs_pkbuf_free(container);return false;}
    sender.interface_type=OGS_GTP2_F_TEID_N26_AMF_GTP_C;sender.teid=htobe32(ue->id);
    wire=ogs_malloc(container->len+1);if(!wire){ogs_pkbuf_free(container);return false;}
    wire[0]=3;memcpy(wire+1,container->data,container->len);
    m=ogs_calloc(1,sizeof(*m));ogs_assert(m);m->h.type=OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;
    m->h.teid=be32toh(c->input->source_mme.teid);cause.value=OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    m->forward_relocation_response.cause.presence=1;m->forward_relocation_response.cause.data=&cause;
    m->forward_relocation_response.cause.len=sizeof(cause);
    m->forward_relocation_response.sender_s_f_teid_for_control_plane.presence=1;
    m->forward_relocation_response.sender_s_f_teid_for_control_plane.data=&sender;
    m->forward_relocation_response.sender_s_f_teid_for_control_plane.len=len;
    m->forward_relocation_response.e_utran_transparent_container.presence=1;
    m->forward_relocation_response.e_utran_transparent_container.data=wire;
    m->forward_relocation_response.e_utran_transparent_container.len=container->len+1;
    packet=ogs_gtp2_build_msg(m);r=packet ? ogs_gtp_xact_update_tx(xact,&m->h,packet) : OGS_ERROR;
    if(r==OGS_OK)r=ogs_gtp_xact_commit(xact);
    ogs_free(m);ogs_free(wire);ogs_pkbuf_free(container);return r==OGS_OK;
}

static void complete_timeout(ogs_gtp_xact_t *xact,void *data)
{
    amf_ue_t *ue=amf_ue_find_by_id(OGS_POINTER_TO_UINT(data));
    if(ue && ue->n26_coordinator && ue->n26_coordinator->notify_id==xact->id)
        unknown(ue->n26_coordinator,"source completion receipt missing");
}
static bool send_complete(amf_ue_t *ue,amf_n26_target_coordinator_t *c)
{
    ogs_gtp2_message_t *m=ogs_calloc(1,sizeof(*m));ogs_pkbuf_t *packet;ogs_gtp_xact_t *xact;
    ogs_gtp2_indication_t indication={0};
    ogs_assert(m);m->h.type=OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE;
    m->h.teid=be32toh(c->input->source_mme.teid);
    m->forward_relocation_complete_notification.indication_flags.presence=1;
    m->forward_relocation_complete_notification.indication_flags.data=&indication;
    m->forward_relocation_complete_notification.indication_flags.len=sizeof(indication);
    packet=ogs_gtp2_build_msg(m);
    if(!packet){ogs_free(m);return false;}
    xact=ogs_gtp_xact_local_create(ogs_n26_peer(),&m->h,packet,complete_timeout,OGS_UINT_TO_POINTER(ue->id));
    ogs_free(m);if(!xact)return false;
    c->notify_id=xact->id;return ogs_gtp_xact_commit(xact)==OGS_OK;
}

/* Explicit target rejection, or a valid partial admission followed by confirmed
 * target RAN release, admits cancellation before any SMF ACK/commit.
 * A missing RAN release, ACK/Notify or uncertain commit retains UNKNOWN.
 * Cancel the preparation reference, never release the original EPS session. */
static void cancel_finished(amf_ue_t *ue,amf_n26_target_coordinator_t *c)
{
    ogs_gtp_xact_t *xact=ogs_gtp_xact_find_by_id(c->gtp_id);ogs_gtp2_message_t *m;
    ogs_gtp2_cause_t cause={0};ogs_pkbuf_t *packet;ran_ue_t *ran;
    ogs_pool_id_t rid=c->ran_id,uid=ue->id;int result;
    if(c->ran_release_required && !c->ran_release_confirmed) {
        unknown(c,"partial target RAN release not confirmed before cancellation");return;
    }
    if(!xact){unknown(c,"source transaction expired after confirmed target cancellation");return;}
    m=ogs_calloc(1,sizeof(*m));ogs_assert(m);
    m->h.type=OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;m->h.teid=be32toh(c->input->source_mme.teid);
    cause.value=OGS_GTP2_CAUSE_NO_RESOURCES_AVAILABLE;
    m->forward_relocation_response.cause.presence=1;m->forward_relocation_response.cause.data=&cause;
    m->forward_relocation_response.cause.len=sizeof(cause);
    packet=ogs_gtp2_build_msg(m);
    result=packet ? ogs_gtp_xact_update_tx(xact,&m->h,packet) : OGS_ERROR;
    if(result==OGS_OK)result=ogs_gtp_xact_commit(xact);
    ogs_free(m);
    if(result!=OGS_OK){unknown(c,"source rejection dispatch unconfirmed after target cancellation");return;}
    c->phase=AMF_N26_COORD_CANCELLED;
    ogs_info("N26 target RAN rejected; all SMF preparations cancelled, source EPS owner retained");
    /* Every remote cancellation has been acknowledged. Any admitted target
     * resources were explicitly released before those cancellations began. */
    amf_ue_remove(ue);
    ran=ran_ue_find_by_id(rid);if(ran && ran->amf_ue_id==uid)ran_ue_remove(ran);
}

void amf_n26_target_coordinator_sbi_result(ogs_sbi_xact_t *xact,ogs_sbi_message_t *m)
{
    target_token_t token;amf_ue_t *ue;ran_ue_t *ran;amf_n26_target_coordinator_t *c;unsigned i;
    bool accepted;OpenAPI_sm_context_updated_data_t *updated;
    if(!xact || xact->state!=AMF_N26_TARGET_SMF_STATE || !xact->user_data)return;
    token=*(target_token_t *)xact->user_data;
    if(token.xact_id!=xact->id || token.ue_id!=xact->sbi_object_id)return;
    ogs_sbi_xact_remove(xact);ue=amf_ue_find_by_id(token.ue_id);
    if(!ue || !(c=ue->n26_coordinator) || c->generation!=token.generation || token.member>=c->count ||
        c->ran_id!=token.ran_id || c->member[token.member].pending!=token.xact_id)return;
    i=token.member;c->member[i].pending=0;
    if(ogs_time_now()>token.deadline)unknown(c,"late SBI response after wait deadline");
    if(token.kind==TARGET_CREATE) {
        accepted=amf_n26_target_created(c->plan,i,m);
        if(amf_n26_target_ref(c->plan,i) && !c->member[i].reference)
            c->member[i].reference=ogs_strdup(amf_n26_target_ref(c->plan,i));
        if(c->phase==AMF_N26_COORD_UNKNOWN)return;
        if(!accepted){unknown(c,"SMF preparation or complete default/GBR N2 not confirmed");return;}
        if(!c->member[i].prepared){c->member[i].prepared=true;c->ready++;}
        if(c->ready!=c->count)return;
        if(!ogs_gtp_xact_find_by_id(c->gtp_id)){unknown(c,"source preparation transaction expired");return;}
        ran=ran_ue_find_by_id(c->ran_id);
        {
            ogs_sbi_client_t *clients[OGS_MAX_NUM_OF_SESS];
            for(i=0;i<c->count;i++)clients[i]=c->member[i].client;
            if(!amf_n26_target_context_bind(ue,ran,c->input,c->plan,clients,c->generation)) {
                unknown(c,"prepared target context binding failed");return;
            }
        }
        c->owns_plan=false;
        for(i=0;i<c->count;i++) {
            amf_sess_t *sess=amf_sess_find_by_psi(ue,amf_n26_target_psi(c->plan,i));
            c->member[i].sess_id=sess->id;
        }
        c->phase=AMF_N26_COORD_WAIT_RAN;
        if(ngap_send_handover_request(ue)!=OGS_OK){unknown(c,"NGAP request dispatch unconfirmed");return;}
        ogs_timer_start(c->wait_timer,ogs_local_conf()->time.message.duration);return;
    }
    updated=m ? m->SmContextUpdatedData : NULL;
    if(c->phase==AMF_N26_COORD_UNKNOWN)return;
    if(token.kind==TARGET_CANCEL) {
        if(c->phase!=AMF_N26_COORD_CANCEL_PENDING || !m || m->res_status!=204) {
            unknown(c,"SMF preparation cancellation not confirmed");return;
        }
        if(!c->member[i].cancelled){c->member[i].cancelled=true;c->cancelled++;}
        if(c->cancelled==c->count)cancel_finished(ue,c);
        return;
    }
    if(!m || m->res_status!=200 || !updated){unknown(c,"SMF update not confirmed");return;}
    if(token.kind==TARGET_ACK) {
        ogs_pkbuf_t *part;NGAP_HandoverCommandTransfer_t command={0};bool decoded;
        if(c->phase!=AMF_N26_COORD_ACK_PENDING || updated->ho_state!=OpenAPI_ho_state_PREPARED ||
            updated->n2_sm_info_type!=OpenAPI_n2_sm_info_type_HANDOVER_CMD || !updated->n2_sm_info ||
            !updated->n2_sm_info->content_id ||
            !ogs_sbi_find_part_by_content_id(m,updated->n2_sm_info->content_id)) {
            unknown(c,"SMF target ACK not prepared");return;
        }
        part=ogs_sbi_find_part_by_content_id(m,updated->n2_sm_info->content_id);
        decoded=ogs_asn_decode(&asn_DEF_NGAP_HandoverCommandTransfer,&command,sizeof(command),part)==OGS_OK;
        ogs_asn_free(&asn_DEF_NGAP_HandoverCommandTransfer,&command);
        if(!decoded){unknown(c,"SMF handover command transfer invalid");return;}
        if(!c->member[i].acknowledged){c->member[i].acknowledged=true;c->acked++;}
        if(c->acked!=c->count)return;
        if(!prepared_response(ue,c)){unknown(c,"source preparation response unconfirmed");return;}
        c->phase=AMF_N26_COORD_PREPARED;ogs_timer_start(c->wait_timer,ogs_local_conf()->time.message.duration);return;
    }
    if(c->phase!=AMF_N26_COORD_COMMIT_PENDING || updated->ho_state!=OpenAPI_ho_state_COMPLETED ||
        updated->up_cnx_state!=OpenAPI_up_cnx_state_ACTIVATED){unknown(c,"SMF commit not active");return;}
    if(!c->member[i].committed){c->member[i].committed=true;c->committed++;}
    if(c->committed!=c->count)return;
    ran=ran_ue_find_by_id(c->ran_id);
    if(!ran || ran->amf_ue_id!=ue->id){unknown(c,"target RAN owner disappeared");return;}
    for(i=0;i<c->count;i++) {
        amf_sess_t *sess=amf_sess_find_by_id(c->member[i].sess_id);
        if(!sess){unknown(c,"target session owner disappeared");return;}
        amf_access_own(ran,sess);
    }
    c->phase=AMF_N26_COORD_WAIT_SOURCE;
    if(!send_complete(ue,c))unknown(c,"source completion notification unconfirmed");
}

bool amf_n26_target_coordinator_ack(amf_ue_t *ue,amf_gnb_t *gnb,const NGAP_HandoverRequestAcknowledge_t *ack)
{
    amf_n26_target_coordinator_t *c=ue->n26_coordinator;unsigned i;
    if(!c || c->phase!=AMF_N26_COORD_WAIT_RAN)return false;
    if(amf_n26_target_context_partial_ack(ue->n26_target,gnb,ack,c->generation)) {
        ran_ue_t *ran=ran_ue_find_by_id(c->ran_id);
        if(!ran || ran->amf_ue_id!=ue->id || c->ready!=c->count || c->acked || c->committed ||
            !ogs_gtp_xact_find_by_id(c->gtp_id)) {
            unknown(c,"partial target admission no longer has cancellable owners");return false;
        }
        ogs_timer_stop(c->wait_timer);c->ran_release_required=true;c->phase=AMF_N26_COORD_RAN_RELEASE_PENDING;
        ogs_timer_start(c->wait_timer,ogs_local_conf()->time.message.sbi.client_wait_duration);
        if(ngap_send_ran_ue_context_release_command(ran,NGAP_Cause_PR_radioNetwork,
            NGAP_CauseRadioNetwork_handover_cancelled,NGAP_UE_CTX_REL_N26_TARGET_CANCEL,0)!=OGS_OK) {
            unknown(c,"partial target RAN release dispatch unconfirmed");return false;
        }
        ogs_info("N26 partial target admission: explicit RAN release pending before any SMF cancellation");return true;
    }
    if(!amf_n26_target_context_ack(ue->n26_target,gnb,ack,c->generation)) {
        unknown(c,"target RAN did not admit all prepared PDNs/QFIs");return false;
    }
    ogs_timer_stop(c->wait_timer);c->phase=AMF_N26_COORD_ACK_PENDING;
    for(i=0;i<c->count;i++)if(!send_member(ue,i,TARGET_ACK)) {
        unknown(c,"target ACK update dispatch unconfirmed");return false;
    }
    return true;
}

bool amf_n26_target_coordinator_notify(amf_ue_t *ue,amf_gnb_t *gnb,const NGAP_HandoverNotify_t *notify)
{
    amf_n26_target_coordinator_t *c=ue->n26_coordinator;ran_ue_t *ran;int i;
    NGAP_AMF_UE_NGAP_ID_t *id=NULL;NGAP_RAN_UE_NGAP_ID_t *rid=NULL;NGAP_UserLocationInformation_t *location=NULL;
    ogs_5gs_tai_t tai={0};ogs_nr_cgi_t cgi={0};uint64_t amf_id;unsigned member;
    if(!c || c->phase!=AMF_N26_COORD_PREPARED || !notify || !gnb)return false;
    ran=ran_ue_find_by_id(c->ran_id);
    if(!ran || ran->gnb_id!=gnb->id || ran->amf_ue_id!=ue->id)return false;
    for(i=0;i<OGS_ASN_LIST_COUNT(notify->protocolIEs);i++) {
        NGAP_HandoverNotifyIEs_t *ie=OGS_ASN_LIST_GET(notify->protocolIEs,i);
        if(ie->id==NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID){if(id)goto invalid;id=ie->value.choice.AMF_UE_NGAP_ID;}
        if(ie->id==NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID){if(rid)goto invalid;rid=ie->value.choice.RAN_UE_NGAP_ID;}
        if(ie->id==NGAP_ProtocolIE_ID_id_UserLocationInformation){if(location)goto invalid;location=ie->value.choice.UserLocationInformation;}
    }
    if(!id || asn_INTEGER2uint64(id,&amf_id) || amf_id!=ran->amf_ue_ngap_id || !rid || *rid!=ran->ran_ue_ngap_id ||
        !location || location->present!=NGAP_UserLocationInformation_PR_userLocationInformationNR ||
        !location->choice.userLocationInformationNR || !location->choice.userLocationInformationNR->tAI ||
        !location->choice.userLocationInformationNR->nR_CGI)goto invalid;
    ogs_ngap_ASN_to_5gs_tai(location->choice.userLocationInformationNR->tAI,&tai);
    ogs_ngap_ASN_to_nr_cgi(location->choice.userLocationInformationNR->nR_CGI,&cgi);
    if(memcmp(&tai.plmn_id,&c->input->target_plmn,OGS_PLMN_ID_LEN) || tai.tac.v!=c->input->target_tac ||
        memcmp(&cgi.plmn_id,&tai.plmn_id,OGS_PLMN_ID_LEN) ||
        (cgi.cell_id>>(36-c->input->target_gnb_bits))!=c->input->target_gnb_id)goto invalid;
    ue->nr_tai=ran->saved.nr_tai=tai;ue->nr_cgi=ran->saved.nr_cgi=cgi;
    ue->nr_cgi_gnb_id_length=ran->saved.nr_cgi_gnb_id_length=gnb->gnb_id_length;
    ogs_timer_stop(c->wait_timer);c->phase=AMF_N26_COORD_COMMIT_PENDING;
    for(member=0;member<c->count;member++)if(!send_member(ue,member,TARGET_COMMIT)) {
        unknown(c,"Notify commit dispatch unconfirmed");return false;
    }
    return true;
invalid:
    unknown(c,"target Notify identity/location did not match preparation");return false;
}
static void cancel_prepared_members(amf_ue_t *ue)
{
    amf_n26_target_coordinator_t *c;unsigned i;
    if(!ue || !(c=ue->n26_coordinator))return;
    if(c->phase==AMF_N26_COORD_CANCEL_PENDING)return; /* duplicate rejection */
    if((c->phase!=AMF_N26_COORD_WAIT_RAN &&
        !(c->phase==AMF_N26_COORD_RAN_RELEASE_PENDING && c->ran_release_confirmed)) || c->ready!=c->count ||
        c->acked || c->committed || !ogs_gtp_xact_find_by_id(c->gtp_id)) {
        unknown(c,"target RAN failure outside cancellable preparation");return;
    }
    for(i=0;i<c->count;i++)if(!c->member[i].prepared || !c->member[i].reference || c->member[i].pending) {
        unknown(c,"target RAN rejection has incomplete preparation ownership");return;
    }
    ogs_timer_stop(c->wait_timer);c->phase=AMF_N26_COORD_CANCEL_PENDING;
    for(i=0;i<c->count;i++)if(!send_member(ue,i,TARGET_CANCEL)) {
        unknown(c,"SMF cancellation dispatch unconfirmed");return;
    }
}
void amf_n26_target_coordinator_ran_failure(amf_ue_t *ue)
{
    if(ue && ue->n26_coordinator && ue->n26_coordinator->ran_release_required) {
        /* A later failure is not a release receipt and must not disturb an
         * already owned release/cancellation sequence. */
        return;
    }
    cancel_prepared_members(ue);
}
void amf_n26_target_coordinator_ran_released(ran_ue_t *ran,bool confirmed)
{
    amf_ue_t *ue;amf_n26_target_coordinator_t *c;
    if(!ran || !(ue=amf_ue_find_by_id(ran->amf_ue_id)) || !(c=ue->n26_coordinator) ||
        c->ran_id!=ran->id || ue->ran_ue_id!=ran->id || ran_ue_find_by_id(c->ran_id)!=ran ||
        c->phase!=AMF_N26_COORD_RAN_RELEASE_PENDING || !c->ran_release_required)return;
    if(!confirmed){unknown(c,"partial target RAN release receipt missing; preparation owners retained");return;}
    ogs_timer_stop(ran->t_ng_holding);c->ran_release_confirmed=true;
    ogs_info("N26 partial target RAN release confirmed; all prepared SMF members may now cancel");
    cancel_prepared_members(ue);
}
void amf_n26_target_coordinator_complete_response(ogs_gtp_xact_t *xact,
    const ogs_gtp2_forward_relocation_complete_acknowledge_t *response)
{
    amf_ue_t *ue=amf_ue_find_by_id(OGS_POINTER_TO_UINT(xact->data));amf_n26_target_coordinator_t *c;
    bool accepted=response && response->cause.presence && response->cause.len>=2 && response->cause.data &&
        ((ogs_gtp2_cause_t *)response->cause.data)->value==OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    ogs_pool_id_t id=xact->id;ogs_gtp_xact_commit(xact);
    if(!ue || !(c=ue->n26_coordinator) || c->phase!=AMF_N26_COORD_WAIT_SOURCE || c->notify_id!=id)return;
    if(!accepted){unknown(c,"source rejected completion receipt");return;}
    {
        ran_ue_t *ran=ran_ue_find_by_id(c->ran_id);
        if(!ran || ue->ran_ue_id!=c->ran_id || ran->amf_ue_id!=ue->id) {
            unknown(c,"confirmed target RAN context owner no longer matches");return;
        }
        /* Real Handover ACK/Notify and all-member SMF commits established
         * this context. Do not invent an Initial Context Setup Response. */
        ran->handover_context_setup_confirmed=true;
    }
    c->phase=AMF_N26_COORD_ACTIVE;
    ogs_info("N26 target committed; source completion receipt accepted, source cleanup completion is separate");
}
int amf_n26_target_coordinator_status(ogs_sbi_stream_t *stream,ogs_sbi_message_t *m)
{
    amf_ue_t *ue=m->h.resource.component[0] ? amf_ue_find_by_supi(m->h.resource.component[0]) : NULL;
    amf_n26_target_coordinator_t *c;
    unsigned i;char *original,*psi;int result;
    if(!ue || !(c=ue->n26_coordinator) || !m->h.resource.component[2])goto missing;
    for(i=0;i<c->count;i++)if(!strcmp(c->member[i].callback_tag,m->h.resource.component[2]))break;
    if(i==c->count)goto missing;
    if(!m->SmContextStatusNotification || !m->SmContextStatusNotification->status_info)
        return ogs_sbi_server_send_error(stream,400,m,"Missing target SM status",NULL,NULL) ? OGS_OK : OGS_ERROR;
    if(m->SmContextStatusNotification->status_info->resource_status==OpenAPI_resource_status_RELEASED)c->member[i].released=true;
    if(c->phase!=AMF_N26_COORD_ACTIVE) {
        unknown(c,"SMF status notification arrived during coordination");
        return ogs_sbi_send_http_status_no_content(stream) ? OGS_OK : OGS_ERROR;
    }
    original=m->h.resource.component[2];psi=ogs_msprintf("%u",amf_n26_target_psi(c->plan,i));
    if(!psi)return OGS_ERROR;
    m->h.resource.component[2]=psi;
    result=amf_namf_callback_handle_sm_context_status(stream,m);
    m->h.resource.component[2]=original;ogs_free(psi);return result;
missing:
    return ogs_sbi_server_send_error(stream,404,m,"Target operation reference not found",NULL,NULL) ? OGS_OK : OGS_ERROR;
}
