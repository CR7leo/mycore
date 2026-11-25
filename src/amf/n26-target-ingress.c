/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "nudm-build.h"
#include "n26-target-ingress.h"
#include "n26-mapped.h"
#include "n26-target-coordinator.h"

struct amf_n26_target_ingress_s {
    amf_n26_target_ingress_phase_t phase;
    amf_n26_handover_request_t *input;
    amf_n26_target_plan_t *plan;
    ogs_pool_id_t ue_id,ran_id,gtp_id,pending;
    uint64_t generation;
    ogs_time_t deadline;
};
typedef struct {
    ogs_pool_id_t ue_id,ran_id,xact_id;
    uint64_t generation;
    amf_n26_target_ingress_phase_t phase;
} ingress_token_t;
static uint64_t next_generation;

amf_n26_target_ingress_phase_t amf_n26_target_ingress_phase(const amf_n26_target_ingress_t *c)
{return c ? c->phase : AMF_N26_INGRESS_AM_DATA;}

void amf_n26_target_ingress_free(amf_n26_target_ingress_t *c)
{
    if(!c)return;
    amf_n26_target_plan_free(c->plan);
    amf_n26_handover_request_free(c->input);ogs_free(c);
}

static void finish(amf_ue_t *ue,uint8_t status)
{
    amf_n26_target_ingress_t *c=ue->n26_ingress;ogs_gtp_xact_t *xact;
    ogs_gtp2_message_t *m;ogs_gtp2_cause_t cause={0};ogs_pkbuf_t *packet;
    ran_ue_t *ran;ogs_pool_id_t ran_id,ue_id;
    ogs_assert(c && status!=OGS_GTP2_CAUSE_REQUEST_ACCEPTED);
    ran_id=c->ran_id;ue_id=ue->id;xact=ogs_gtp_xact_find_by_id(c->gtp_id);
    if(xact) {
        m=ogs_calloc(1,sizeof(*m));ogs_assert(m);
        m->h.type=OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;
        m->h.teid=be32toh(c->input->source_mme.teid);cause.value=status;
        m->forward_relocation_response.cause.presence=1;
        m->forward_relocation_response.cause.data=&cause;
        m->forward_relocation_response.cause.len=sizeof(cause);
        packet=ogs_gtp2_build_msg(m);
        if(packet && ogs_gtp_xact_update_tx(xact,&m->h,packet)==OGS_OK)ogs_gtp_xact_commit(xact);
        ogs_free(m);
    }
    /* Only local quarantine state exists: no UECM registration, SMF prepare,
     * PFCP operation or NGAP request has been sent by this admission leg. */
    amf_ue_remove(ue);
    ran=ran_ue_find_by_id(ran_id);if(ran && ran->amf_ue_id==ue_id)ran_ue_remove(ran);
}

static void token_free(void *data){ogs_free(data);}

static bool dispatch(amf_ue_t *ue,const char *resource)
{
    amf_n26_target_ingress_t *c=ue->n26_ingress;ogs_sbi_xact_t *xact;ingress_token_t *token;
    ogs_pool_id_t id;ogs_sbi_discovery_option_t *option=ogs_sbi_discovery_option_new();
    if(!option)return false;
    ogs_sbi_discovery_option_add_target_plmn_list(option,&ue->home_plmn_id);
    ogs_sbi_discovery_option_add_requester_plmn_list(option,&ue->nr_tai.plmn_id);
    xact=ogs_sbi_xact_add(ue->id,&ue->sbi,OpenAPI_service_name_nudm_sdm,option,
        (ogs_sbi_build_f)amf_nudm_sdm_build_get,ue,(void *)resource);
    if(!xact){ogs_sbi_discovery_option_free(option);return false;}
    token=ogs_calloc(1,sizeof(*token));
    if(!token){ogs_sbi_xact_remove(xact);return false;}
    token->ue_id=c->ue_id;token->ran_id=c->ran_id;token->generation=c->generation;
    token->phase=c->phase;token->xact_id=xact->id;
    xact->state=AMF_N26_TARGET_SDM_STATE;xact->user_data=token;xact->user_data_free=token_free;
    c->pending=id=xact->id;
    c->deadline=ogs_time_now()+ogs_local_conf()->time.message.sbi.client_wait_duration;
    if(ogs_sbi_discover_and_send(xact)!=OGS_OK) {
        xact=ogs_sbi_xact_find_by_id(id);if(xact)ogs_sbi_xact_remove(xact);
        c->pending=0;return false;
    }
    return true;
}

static bool target_ta(amf_gnb_t *gnb,const amf_n26_handover_request_t *input)
{
    int i,j;
    for(i=0;i<gnb->num_of_supported_ta_list;i++) {
        if(gnb->supported_ta_list[i].tac.v!=input->target_tac)continue;
        for(j=0;j<gnb->supported_ta_list[i].num_of_bplmn_list;j++)
            if(!memcmp(&gnb->supported_ta_list[i].bplmn_list[j].plmn_id,&input->target_plmn,OGS_PLMN_ID_LEN))return true;
    }
    return false;
}

bool amf_n26_target_ingress_start(ogs_gtp_xact_t *xact,amf_n26_handover_request_t *input)
{
    amf_gnb_t *gnb;ran_ue_t *ran;amf_ue_t *ue;amf_n26_target_ingress_t *c;
    ogs_5gs_tai_t tai={0};int i,guami=-1;char *supi;bool access=false;
    if(!xact || !input || (memcmp(&input->home_plmn,&input->target_plmn,OGS_PLMN_ID_LEN) && !amf_n26_target_hr_routes(input)))return false;
    gnb=amf_gnb_find_by_gnb_id(input->target_gnb_id);
    if(!gnb || !gnb->state.ng_setup_success || gnb->gnb_id_length!=input->target_gnb_bits ||
        gnb->rat_type!=OpenAPI_rat_type_NR || memcmp(&gnb->plmn_id,&input->target_plmn,OGS_PLMN_ID_LEN) ||
        !target_ta(gnb,input))return false;
    tai.plmn_id=input->target_plmn;tai.tac.v=input->target_tac;
    if(amf_find_served_tai(&tai)<0)return false;
    for(i=0;i<amf_self()->num_of_served_guami;i++)
        if(!memcmp(&amf_self()->served_guami[i].plmn_id,&input->target_plmn,OGS_PLMN_ID_LEN)){guami=i;break;}
    if(guami<0)return false;
    for(i=0;i<amf_self()->num_of_access_control;i++)
        if(!memcmp(&amf_self()->access_control[i].plmn_id,&input->home_plmn,OGS_PLMN_ID_LEN)) {
            if(amf_self()->access_control[i].reject_cause)return false;
            access=true;break;
        }
    if(!access && amf_self()->default_reject_cause)return false;
    supi=ogs_msprintf("imsi-%s",input->imsi);if(!supi)return false;
    if(amf_ue_find_by_supi(supi)){ogs_free(supi);return false;}
    c=ogs_calloc(1,sizeof(*c));if(!c){ogs_free(supi);return false;}
    ran=ran_ue_add(gnb,INVALID_UE_NGAP_ID);
    if(!ran){ogs_free(c);ogs_free(supi);return false;}
    ran->saved.nr_tai=tai;ran->saved.nr_cgi_gnb_id_length=input->target_gnb_bits;
    ue=amf_ue_add(ran);
    if(!ue){ran_ue_remove(ran);ogs_free(c);ogs_free(supi);return false;}
    amf_ue_associate_ran_ue(ue,ran);amf_ue_set_supi(ue,supi);ogs_free(supi);
    ue->home_plmn_id=input->home_plmn;ue->guami=&amf_self()->served_guami[guami];
    if(++next_generation==0)++next_generation;
    c->generation=next_generation;c->input=input;c->ue_id=ue->id;c->ran_id=ran->id;c->gtp_id=xact->id;
    ue->n26_ingress=c;
    if(!dispatch(ue,OGS_SBI_RESOURCE_NAME_AM_DATA))finish(ue,OGS_GTP2_CAUSE_SYSTEM_FAILURE);
    return true;
}

static bool apply_am_data(amf_ue_t *ue,OpenAPI_access_and_mobility_subscription_data_t *d)
{
    OpenAPI_lnode_t *node;OpenAPI_list_t *lists[2];int i,j;
    if(!d || !d->subscribed_ue_ambr || !d->subscribed_ue_ambr->uplink || !d->subscribed_ue_ambr->downlink ||
        !d->nssai || !d->nssai->default_single_nssais || d->service_area_restriction ||
        (d->forbidden_areas && d->forbidden_areas->count) ||
        (d->core_network_type_restrictions && d->core_network_type_restrictions->count) ||
        (d->access_type_restrictions && d->access_type_restrictions->count))return false;
    OpenAPI_list_for_each(d->rat_restrictions,node)
        if((OpenAPI_rat_type_e)(intptr_t)node->data==OpenAPI_rat_type_NR)return false;
    ue->ue_ambr.uplink=ogs_sbi_bitrate_from_string(d->subscribed_ue_ambr->uplink);
    ue->ue_ambr.downlink=ogs_sbi_bitrate_from_string(d->subscribed_ue_ambr->downlink);
    if(!ue->ue_ambr.uplink || !ue->ue_ambr.downlink)return false;
    lists[0]=d->nssai->default_single_nssais;lists[1]=d->nssai->single_nssais;
    for(i=0;i<2;i++)OpenAPI_list_for_each(lists[i],node) {
        OpenAPI_snssai_t *s=node->data;ogs_slice_data_t *slice;
        if(!s || !s->sst || s->sst>255 || ue->num_of_slice>=OGS_MAX_NUM_OF_SLICE)return false;
        for(j=0;j<ue->num_of_slice;j++)if(ue->slice[j].s_nssai.sst==s->sst &&
            ue->slice[j].s_nssai.sd.v==ogs_s_nssai_sd_from_string(s->sd).v)return false;
        slice=&ue->slice[ue->num_of_slice++];slice->s_nssai.sst=s->sst;
        slice->s_nssai.sd=ogs_s_nssai_sd_from_string(s->sd);slice->default_indicator=i==0;
    }
    OpenAPI_list_for_each(d->gpsis,node) {
        char *value=node->data;
        if(value && !strncmp(value,"msisdn-",7) && ue->num_of_msisdn<OGS_MAX_NUM_OF_MSISDN)
            ue->msisdn[ue->num_of_msisdn++]=ogs_strdup(value+7);
    }
    return amf_update_allowed_nssai(ue);
}

static bool apply_selection(amf_ue_t *ue,OpenAPI_smf_selection_subscription_data_t *d)
{
    OpenAPI_lnode_t *node,*item;amf_n26_target_ingress_t *c=ue->n26_ingress;
    ogs_s_nssai_t slices[OGS_MAX_NUM_OF_SESS];unsigned p;int i,j,k;
    if(!d || !d->subscribed_snssai_infos)return false;
    OpenAPI_list_for_each(d->subscribed_snssai_infos,node) {
        OpenAPI_map_t *map=node->data;OpenAPI_snssai_info_t *info;ogs_s_nssai_t slice;ogs_slice_data_t *entry;
        if(!map || !map->key || !(info=map->value) || !ogs_sbi_s_nssai_from_string(&slice,map->key))return false;
        entry=ogs_slice_find_by_s_nssai(ue->slice,ue->num_of_slice,&slice);if(!entry)continue;
        OpenAPI_list_for_each(info->dnn_infos,item) {
            OpenAPI_dnn_info_t *dnn=item->data;ogs_session_t *session;
            if(!dnn || !dnn->dnn || !*dnn->dnn || entry->num_of_session>=OGS_MAX_NUM_OF_SESS)return false;
            for(i=0;i<entry->num_of_session;i++)if(!strcmp(entry->session[i].name,dnn->dnn))return false;
            session=&entry->session[entry->num_of_session++];session->name=ogs_strdup(dnn->dnn);
            session->lbo_roaming_allowed=dnn->is_lbo_roaming_allowed && dnn->lbo_roaming_allowed;
        }
    }
    for(p=0;p<c->input->pdn_count;p++) {
        ogs_gtp2_tlv_pdn_connection_t pdn;char apn[OGS_MAX_APN_LEN+1];int matched=0;
        if(ogs_gtp2_n26_unpack_pdn(&pdn,c->input->pdn[p])!=OGS_OK ||
            ogs_fqdn_parse(apn,pdn.apn.data,pdn.apn.len)<=0)return false;
        for(i=0;i<ue->num_of_slice;i++)for(j=0;j<ue->slice[i].num_of_session;j++) {
            if(strcmp(ue->slice[i].session[j].name,apn))continue;
            for(k=0;k<ue->allowed_nssai.num_of_s_nssai;k++)
                if(ue->allowed_nssai.s_nssai[k].sst==ue->slice[i].s_nssai.sst &&
                    ue->allowed_nssai.s_nssai[k].sd.v==ue->slice[i].s_nssai.sd.v) {
                    slices[p]=ue->slice[i].s_nssai;matched++;break;
                }
        }
        /* EPS does not identify a 5G slice. Ambiguous authorized mappings need
         * the subsequent selection path; do not guess an arbitrary first one. */
        if(matched!=1)return false;
    }
    c->plan=amf_n26_target_plan_new(c->input,slices);return c->plan!=NULL;
}

void amf_n26_target_ingress_sbi_result(ogs_sbi_xact_t *xact,ogs_sbi_message_t *m)
{
    ingress_token_t token;amf_ue_t *ue;ran_ue_t *ran;amf_n26_target_ingress_t *c;bool valid=false;
    amf_n26_mapped_t *mapped;
    if(!xact)return;
    if(xact->state!=AMF_N26_TARGET_SDM_STATE || !xact->user_data)return;
    token=*(ingress_token_t *)xact->user_data;
    if(token.xact_id!=xact->id || token.ue_id!=xact->sbi_object_id)return;
    ogs_sbi_xact_remove(xact);
    ue=amf_ue_find_by_id(token.ue_id);if(!ue || !(c=ue->n26_ingress))return;
    if(c->generation!=token.generation || c->pending!=token.xact_id || c->phase!=token.phase || c->ran_id!=token.ran_id)return;
    c->pending=0;ran=ran_ue_find_by_id(c->ran_id);
    if(!ran || ue->ran_ue_id!=ran->id || ran->amf_ue_id!=ue->id ||
        !ogs_gtp_xact_find_by_id(c->gtp_id) || ogs_time_now()>c->deadline) {
        finish(ue,OGS_GTP2_CAUSE_SYSTEM_FAILURE);return;
    }
    if(m && m->res_status==200 && m->h.method && !strcmp(m->h.method,OGS_SBI_HTTP_METHOD_GET) &&
        m->h.service.name && !strcmp(m->h.service.name,OpenAPI_service_name_ToString(OpenAPI_service_name_nudm_sdm)) &&
        m->h.api.version && !strcmp(m->h.api.version,OGS_SBI_API_V2) &&
        m->h.resource.component[0] && !strcmp(m->h.resource.component[0],ue->supi) && m->h.resource.component[1]) {
        if(c->phase==AMF_N26_INGRESS_AM_DATA && !strcmp(m->h.resource.component[1],OGS_SBI_RESOURCE_NAME_AM_DATA))
            valid=apply_am_data(ue,m->AccessAndMobilitySubscriptionData);
        else if(c->phase==AMF_N26_INGRESS_SMF_SELECT && !strcmp(m->h.resource.component[1],OGS_SBI_RESOURCE_NAME_SMF_SELECT_DATA))
            valid=apply_selection(ue,m->SmfSelectionSubscriptionData);
    }
    if(!valid){finish(ue,OGS_GTP2_CAUSE_SYSTEM_FAILURE);return;}
    if(c->phase==AMF_N26_INGRESS_AM_DATA) {
        c->phase=AMF_N26_INGRESS_SMF_SELECT;
        if(!dispatch(ue,OGS_SBI_RESOURCE_NAME_SMF_SELECT_DATA))finish(ue,OGS_GTP2_CAUSE_SYSTEM_FAILURE);
        return;
    }
    mapped=amf_n26_mapped_new(&c->input->security,amf_self());
    if(!mapped || !amf_n26_mapped_install(ue,mapped)) {
        amf_n26_mapped_free(mapped);finish(ue,OGS_GTP2_CAUSE_SYSTEM_FAILURE);return;
    }
    c->phase=AMF_N26_INGRESS_SUBSCRIBED;
    if(amf_n26_target_coordinator_start(ue,c->input,c->plan,c->generation,c->gtp_id)) {
        c->input=NULL;c->plan=NULL;ue->n26_ingress=NULL;
        amf_n26_target_ingress_free(c);return;
    }
    ogs_info("N26 target SDM/mapped NAS ready: PDNs[%u], SMF/NGAP preparation still pending",c->input->pdn_count);
    finish(ue,OGS_GTP2_CAUSE_SERVICE_NOT_SUPPORTED);
}
