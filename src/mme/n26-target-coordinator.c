/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Reverse target preparation. Source PGW access remains NR until a later
 * explicitly implemented commit; S1 failure rolls back only target resources. */
#include "n26-target.h"
#include "mme-sm.h"
#include "mme-fd-path.h"
#include "mme-gtp-path.h"
#include "s1ap-path.h"
#include "s1ap-build.h"
#include "S1AP_E-RABFailedToSetupItemHOReqAck.h"

enum target_phase {T_SUBSCRIBING,T_SGW_CREATING,T_WAIT_RAN,T_WAIT_RAN_RELEASE,T_WAIT_NOTIFY,T_SGW_COMMITTING,T_WAIT_SOURCE,T_COMMITTED,T_ROLLBACK,T_REJECTED,T_UNKNOWN};
struct mme_n26_target_coordinator_s {
    enum target_phase phase;
    uint64_t generation;
    uint32_t s1_id;
    ogs_pool_id_t modify_id,complete_id;
    unsigned committed;
    ogs_pool_id_t ue_id,ran_id,n26_id;
    mme_n26_target_request_t *input;
    ogs_timer_t *timer;
    unsigned count,created,pending_delete;
    bool hss_registered,purge_sent,purged;
    bool guti_issued;
    ogs_nas_eps_guti_t target_guti;
    struct {ogs_pool_id_t sess_id,create_id,delete_id;bool created,deleted;} member[2];
};
static ogs_hash_t *s1_targets;
static bool stopping;
static uint64_t generation;

void mme_n26_target_init(void){stopping=false;s1_targets=ogs_hash_make();}
void mme_n26_target_final(void)
{
    stopping=true;
    if(s1_targets && !ogs_hash_count(s1_targets)){ogs_hash_destroy(s1_targets);s1_targets=NULL;}
}
static void target_unknown(struct mme_n26_target_coordinator_s *c,const char *reason)
{
    c->phase=T_UNKNOWN;if(c->timer)ogs_timer_stop(c->timer);
    ogs_error("N26 reverse target UNKNOWN: %s; target/subscription cleanup responsibility retained",reason);
}
static void target_expired(void *data)
{
    struct mme_n26_target_coordinator_s *c=data;mme_ue_t *ue=mme_ue_find_by_id(c->ue_id);
    if(ue && ue->n26_target==c)target_unknown(c,"preparation/rollback deadline expired");
}
bool mme_n26_target_removable(mme_ue_t *ue)
{
    if(!ue || !ue->n26_target || stopping || ue->n26_target->phase==T_REJECTED || ue->n26_target->phase==T_COMMITTED)return true;
    target_unknown(ue->n26_target,"UE removal attempted before rollback confirmation");return false;
}
void mme_n26_target_coordinator_free(mme_ue_t *ue)
{
    struct mme_n26_target_coordinator_s *c=ue->n26_target;if(!c)return;
    if(c->timer)ogs_timer_delete(c->timer);
    if(s1_targets)ogs_hash_set(s1_targets,&c->s1_id,sizeof(c->s1_id),NULL);
    mme_n26_target_free(c->input);ogs_free(c);ue->n26_target=NULL;
    if(stopping && s1_targets && !ogs_hash_count(s1_targets)){ogs_hash_destroy(s1_targets);s1_targets=NULL;}
}
enb_ue_t *mme_n26_target_find_s1(uint32_t id)
{
    struct mme_n26_target_coordinator_s *c=s1_targets ? ogs_hash_get(s1_targets,&id,sizeof(id)) : NULL;
    mme_ue_t *ue;enb_ue_t *ran;
    if(!c || !(ue=mme_ue_find_by_id(c->ue_id)) || ue->n26_target!=c || !(ran=enb_ue_find_by_id(c->ran_id)) ||
        ran->mme_ue_id!=ue->id || ran->mme_ue_s1ap_id!=id)return NULL;
    return ran;
}
static void target_try_reject(mme_ue_t *ue)
{
    struct mme_n26_target_coordinator_s *c=ue->n26_target;ogs_gtp_xact_t *xact;
    ogs_gtp2_message_t *reply;ogs_gtp2_cause_t cause={0};ogs_pkbuf_t *packet;enb_ue_t *ran;
    ogs_pool_id_t uid=ue->id,rid=c->ran_id;int result;
    if(c->phase!=T_ROLLBACK || c->pending_delete || !c->purged)return;
    xact=ogs_gtp_xact_find_by_id(c->n26_id);
    if(!xact){target_unknown(c,"source transaction expired after target cleanup");return;}
    reply=ogs_calloc(1,sizeof(*reply));reply->h.type=OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;
    reply->h.teid=be32toh(c->input->source_amf.teid);cause.value=OGS_GTP2_CAUSE_NO_RESOURCES_AVAILABLE;
    reply->forward_relocation_response.cause.presence=1;reply->forward_relocation_response.cause.data=&cause;
    reply->forward_relocation_response.cause.len=sizeof(cause);packet=ogs_gtp2_build_msg(reply);
    result=packet ? ogs_gtp_xact_update_tx(xact,&reply->h,packet) : OGS_ERROR;
    if(result==OGS_OK)result=ogs_gtp_xact_commit(xact);
    ogs_free(reply);
    if(result!=OGS_OK){target_unknown(c,"source rejection dispatch unconfirmed after rollback");return;}
    c->phase=T_REJECTED;
    ogs_info("N26 reverse target SGW and speculative HSS registration rollback confirmed; source PGW preparation remains source-owned");
    mme_ue_remove(ue);ran=enb_ue_find_by_id(rid);if(ran && ran->mme_ue_id==uid)enb_ue_remove(ran);
}
static void target_rollback(mme_ue_t *ue)
{
    struct mme_n26_target_coordinator_s *c=ue->n26_target;enb_ue_t *ran=enb_ue_find_by_id(c->ran_id);
    sgw_ue_t *sgw=sgw_ue_find_by_id(ue->sgw_ue_id);unsigned i;
    if(c->phase==T_ROLLBACK || c->phase==T_REJECTED || c->phase==T_UNKNOWN)return;
    c->phase=T_ROLLBACK;c->pending_delete=c->created;
    ogs_timer_start(c->timer,ogs_local_conf()->time.message.duration);
    for(i=0;i<c->count;i++)if(c->member[i].created && !c->member[i].deleted) {
        mme_sess_t *sess=mme_sess_find_by_id(c->member[i].sess_id);
        if(!sess || !sgw || mme_gtp_send_delete_session_request(ran,sgw,sess,OGS_GTP_DELETE_N26_TARGET_PREPARATION)!=OGS_OK) {
            target_unknown(c,"target SGW cleanup dispatch unconfirmed");return;
        }
    }
    if(c->hss_registered && !c->purge_sent){c->purge_sent=true;mme_s6a_send_pur(ran,ue);}
    else if(!c->hss_registered)c->purged=true;
    target_try_reject(ue);
}
static bool algorithms_supported(const mme_n26_target_request_t *r)
{
    int i;bool cipher=false,integrity=false;
    for(i=0;i<mme_self()->num_of_ciphering_order;i++)if(mme_self()->ciphering_order[i]==r->security.cipher_algorithm)cipher=true;
    for(i=0;i<mme_self()->num_of_integrity_order;i++)if(mme_self()->integrity_order[i]==r->security.integrity_algorithm)integrity=true;
    return cipher && integrity;
}
bool mme_n26_target_begin(ogs_gtp_xact_t *xact,mme_n26_target_request_t *r,uint8_t *cause)
{
    struct mme_n26_target_coordinator_s *c;mme_enb_t *enb;enb_ue_t *ran;mme_ue_t *ue;ogs_eps_tai_t tai={0};
    if(!r || !xact || !cause || !s1_targets || r->pdn_count>2 || !algorithms_supported(r))return false;
    /* A new source transaction may not cancel an existing owner implicitly. */
    if(mme_ue_find_by_imsi_bcd(r->imsi)){*cause=OGS_GTP2_CAUSE_TEMPORARILY_REJECTED_DUE_TO_HANDOVER_IN_PROGRESS;return false;}
    tai.plmn_id=r->target_plmn;tai.tac=r->target_tac;enb=mme_enb_find_by_enb_id(r->target_enb_id);
    if(!enb || !enb->state.s1_setup_success || mme_find_served_tai(&tai)<0 || !mme_n26_target_local_capacity(r->pdn_count,r->bearer_count,false))return false;
    c=ogs_calloc(1,sizeof(*c));if(!c)return false;
    ran=enb_ue_add(enb,INVALID_UE_S1AP_ID);if(!ran){ogs_free(c);return false;}
    ran->saved.tai=tai;ran->saved.e_cgi.plmn_id=r->target_plmn;ran->saved.e_cgi.cell_id=(r->target_enb_id<<8)|1;
    ue=mme_ue_add(ran);if(!ue){enb_ue_remove(ran);ogs_free(c);return false;}
    enb_ue_associate_mme_ue(ran,ue);
    if(mme_ue_set_imsi(ue,r->imsi)!=OGS_OK){mme_ue_remove(ue);enb_ue_remove(ran);ogs_free(c);return false;}
    c->ue_id=ue->id;c->ran_id=ran->id;c->n26_id=xact->id;c->input=r;c->count=r->pdn_count;c->generation=++generation;
    c->s1_id=UINT32_C(0x80000000)|(c->generation&UINT32_C(0x7fffffff));
    while(ogs_hash_get(s1_targets,&c->s1_id,sizeof(c->s1_id))) {
        c->generation=++generation;c->s1_id=UINT32_C(0x80000000)|(c->generation&UINT32_C(0x7fffffff));
    }
    ran->mme_ue_s1ap_id=c->s1_id;ue->n26_target=c;ogs_hash_set(s1_targets,&c->s1_id,sizeof(c->s1_id),c);
    c->timer=ogs_timer_add(ogs_app()->timer_mgr,target_expired,c);
    if(!c->timer){target_unknown(c,"target coordination timer unavailable");return true;}
    ue->tai=tai;ue->e_cgi=ran->saved.e_cgi;ue->security_context_available=1;ue->mac_failed=0;
    ue->nas_eps.mme.tsc=ue->nas_eps.ue.tsc=1;ue->nas_eps.mme.ksi=ue->nas_eps.ue.ksi=r->security.ksi;
    ue->selected_int_algorithm=r->security.integrity_algorithm;ue->selected_enc_algorithm=r->security.cipher_algorithm;
    memcpy(ue->kasme,r->security.kasme,32);memcpy(ue->nh,r->security.nh,32);ue->nhcc=r->security.ncc;
    ue->ul_count.i32=r->security.ul_count;ue->dl_count=r->security.dl_count;
    ogs_kdf_nas_eps(OGS_KDF_NAS_INT_ALG,ue->selected_int_algorithm,ue->kasme,ue->knas_int);
    ogs_kdf_nas_eps(OGS_KDF_NAS_ENC_ALG,ue->selected_enc_algorithm,ue->kasme,ue->knas_enc);
    ue->ue_network_capability.length=2;ue->ue_network_capability.eea=r->security.ue_capability[0];ue->ue_network_capability.eia=r->security.ue_capability[1];
    ogs_timer_start(c->timer,ogs_local_conf()->time.message.duration);mme_s6a_send_ulr(ran,ue,0);return true;
}
static void target_create_next(mme_ue_t *ue)
{
    struct mme_n26_target_coordinator_s *c=ue->n26_target;mme_sess_t *sess=mme_sess_find_by_id(c->member[c->created].sess_id);
    enb_ue_t *ran=enb_ue_find_by_id(c->ran_id);
    if(!sess || !ran || mme_gtp_send_create_session_request(ran,sess,OGS_GTP_CREATE_N26_CONNECTED_TARGET)!=OGS_OK)
        target_unknown(c,"target SGW preparation dispatch unconfirmed");
}
void mme_n26_target_subscribed(mme_ue_t *ue,ogs_diam_s6a_message_t *message,uint8_t cause)
{
    struct mme_n26_target_coordinator_s *c=ue->n26_target;unsigned i,j;
    if(!c)return;
    if(message->result_code==ER_DIAMETER_SUCCESS)c->hss_registered=true;
    if(c->phase==T_UNKNOWN)return;
    if(c->phase!=T_SUBSCRIBING)return;
    if(message->result_code!=ER_DIAMETER_SUCCESS){target_unknown(c,"HSS registration/subscription result unconfirmed");return;}
    if(cause!=OGS_NAS_EMM_CAUSE_REQUEST_ACCEPTED || !ue->ambr.uplink || !ue->ambr.downlink ||
        !mme_n26_target_local_capacity(c->input->pdn_count,c->input->bearer_count,true)){target_rollback(ue);return;}
    for(i=0;i<c->count;i++) {
        ogs_gtp2_tlv_pdn_connection_t p;ogs_gtp2_f_teid_t cp;ogs_session_t *sub;char apn[OGS_MAX_APN_LEN+1];
        if(ogs_gtp2_n26_unpack_pdn(&p,c->input->pdn[i])!=OGS_OK || ogs_fqdn_parse(apn,p.apn.data,p.apn.len)<=0 ||
            !(sub=mme_session_find_by_apn(ue,apn)) ||
            (sub->session_type!=OGS_PDU_SESSION_TYPE_IPV4 && sub->session_type!=OGS_PDU_SESSION_TYPE_IPV4V6)){target_rollback(ue);return;}
        memcpy(&cp,p.pgw_s5_s8_ip_address_for_control_plane_or_pmip.data,9);
        {mme_sess_t *sess=mme_sess_add(ue,i+1);mme_bearer_t *b;
            c->member[i].sess_id=sess->id;sess->session=sub;sess->pgw_s5c_teid=be32toh(cp.teid);
            ogs_gtp2_f_teid_to_ip(&cp,&sess->pgw_s5c_ip);sub->smf_ip=sess->pgw_s5c_ip;
            sess->paa.session_type=OGS_PDU_SESSION_TYPE_IPV4;memcpy(&sess->paa.addr,p.ipv4_address.data,4);
            sess->ue_request_type.type=OGS_NAS_EPS_PDN_TYPE_IPV4;sess->ue_request_type.value=OGS_NAS_EPS_REQUEST_TYPE_HANDOVER;
            for(j=0;j<OGS_BEARER_PER_UE && p.bearer_contexts[j].presence;j++) {
                ogs_gtp2_tlv_bearer_context_t *bc=&p.bearer_contexts[j];ogs_gtp2_f_teid_t up;ogs_gtp2_bearer_qos_t qos;ogs_tlv_octet_t q=bc->bearer_level_qos;
                b=j ? mme_bearer_add(sess) : mme_default_bearer_in_sess(sess);mme_ebi_free(ue,b->ebi);
                if(mme_ebi_reserve(ue,bc->eps_bearer_id.u8)!=OGS_OK){target_rollback(ue);return;}b->ebi=bc->eps_bearer_id.u8;
                memcpy(&up,bc->s5_s8_u_pgw_f_teid.data,9);b->pgw_s5u_teid=be32toh(up.teid);ogs_gtp2_f_teid_to_ip(&up,&b->pgw_s5u_ip);
                if(ogs_gtp2_parse_bearer_qos(&qos,&q)!=GTP2_BEARER_QOS_LEN){target_rollback(ue);return;}
                if(!j && qos.qci!=sub->qos.index){target_rollback(ue);return;}
                b->qos.index=qos.qci;b->qos.arp.priority_level=qos.priority_level;b->qos.arp.pre_emption_capability=qos.pre_emption_capability;
                b->qos.arp.pre_emption_vulnerability=qos.pre_emption_vulnerability;b->qos.mbr.uplink=qos.ul_mbr;b->qos.mbr.downlink=qos.dl_mbr;
                b->qos.gbr.uplink=qos.ul_gbr;b->qos.gbr.downlink=qos.dl_gbr;
                if(bc->tft.presence)OGS_TLV_STORE_DATA(&b->tft,&bc->tft);
            }
        }
    }
    c->phase=T_SGW_CREATING;ogs_timer_start(c->timer,ogs_local_conf()->time.message.duration);target_create_next(ue);
}
void mme_n26_target_purged(mme_ue_t *ue,ogs_diam_s6a_message_t *message)
{
    struct mme_n26_target_coordinator_s *c=ue->n26_target;if(!c)return;
    if(message->result_code!=ER_DIAMETER_SUCCESS){target_unknown(c,"speculative HSS registration purge not confirmed");return;}
    c->purged=true;target_try_reject(ue);
}
void mme_n26_target_create_sent(mme_sess_t *sess,ogs_pool_id_t id)
{
    mme_ue_t *ue=mme_ue_find_by_id(sess->mme_ue_id);unsigned i;struct mme_n26_target_coordinator_s *c=ue ? ue->n26_target : NULL;
    if(c)for(i=0;i<c->count;i++)if(c->member[i].sess_id==sess->id){c->member[i].create_id=id;return;}
}
void mme_n26_target_delete_sent(mme_sess_t *sess,ogs_pool_id_t id)
{
    mme_ue_t *ue=mme_ue_find_by_id(sess->mme_ue_id);unsigned i;struct mme_n26_target_coordinator_s *c=ue ? ue->n26_target : NULL;
    if(c)for(i=0;i<c->count;i++)if(c->member[i].sess_id==sess->id){c->member[i].delete_id=id;return;}
}
void mme_n26_target_created(mme_sess_t *sess,ogs_pool_id_t id,const ogs_gtp2_create_session_response_t *r,bool matched)
{
    mme_ue_t *ue=mme_ue_find_by_id(sess->mme_ue_id);struct mme_n26_target_coordinator_s *c=ue ? ue->n26_target : NULL;
    ogs_gtp2_f_teid_t control;unsigned i,j,seen=0;sgw_ue_t *sgw;mme_bearer_t *b;
    if(!c)return;
    for(i=0;i<c->count;i++)if(c->member[i].sess_id==sess->id)break;
    if(i==c->count || c->member[i].create_id!=id || c->member[i].created)return;
    if(!matched || !r || !r->cause.presence || !r->cause.data || r->cause.len<2 || ((ogs_gtp2_cause_t *)r->cause.data)->value!=16 ||
        !r->sender_f_teid_for_control_plane.presence || !r->sender_f_teid_for_control_plane.data || r->sender_f_teid_for_control_plane.len!=9)goto invalid;
    memcpy(&control,r->sender_f_teid_for_control_plane.data,9);
    if(!control.ipv4 || control.ipv6 || !control.teid || !control.addr || control.interface_type!=OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C)goto invalid;
    sgw=sgw_ue_find_by_id(ue->sgw_ue_id);if(!sgw)goto invalid;
    if(sgw->sgw_s11_teid && sgw->sgw_s11_teid!=be32toh(control.teid))goto invalid;
    sgw->sgw_s11_teid=be32toh(control.teid);
    for(j=0;j<OGS_BEARER_PER_UE && r->bearer_contexts_created[j].presence;j++) {
        const ogs_gtp2_tlv_bearer_context_t *bc=&r->bearer_contexts_created[j];ogs_gtp2_f_teid_t up;
        if(!bc->eps_bearer_id.presence || bc->eps_bearer_id.u8<5 || bc->eps_bearer_id.u8>15 ||
            (seen&(1u<<bc->eps_bearer_id.u8)) || !(b=mme_bearer_find_by_sess_ebi(sess,bc->eps_bearer_id.u8)) ||
            !bc->cause.presence || !bc->cause.data || bc->cause.len<2 || ((ogs_gtp2_cause_t *)bc->cause.data)->value!=16 ||
            !bc->s1_u_enodeb_f_teid.presence || !bc->s1_u_enodeb_f_teid.data || bc->s1_u_enodeb_f_teid.len!=9)goto invalid;
        memcpy(&up,bc->s1_u_enodeb_f_teid.data,9);
        if(!up.ipv4 || up.ipv6 || !up.addr || !up.teid || up.interface_type!=OGS_GTP2_F_TEID_S1_U_SGW_GTP_U)goto invalid;
        b->sgw_s1u_teid=be32toh(up.teid);ogs_gtp2_f_teid_to_ip(&up,&b->sgw_s1u_ip);seen|=1u<<b->ebi;
    }
    ogs_list_for_each(&sess->bearer_list,b)if(!(seen&(1u<<b->ebi)))goto invalid;
    c->member[i].created=true;c->created++;
    if(c->phase==T_UNKNOWN)return;
    if(c->phase!=T_SGW_CREATING)goto invalid;
    if(c->created<c->count){target_create_next(ue);return;}
    {
        mme_n26_target_s1_bearer_t target[11];unsigned count=0;ogs_pkbuf_t *packet;enb_ue_t *ran=enb_ue_find_by_id(c->ran_id);
        mme_sess_t *member;
        ogs_list_for_each(&ue->sess_list,member)ogs_list_for_each(&member->bearer_list,b) {
            if(count>=11)goto invalid;
            memset(&target[count],0,sizeof(target[count]));target[count].ebi=b->ebi;
            target[count].uplink.interface_type=OGS_GTP2_F_TEID_S1_U_SGW_GTP_U;target[count].uplink.teid=htobe32(b->sgw_s1u_teid);
            target[count].uplink.ipv4=1;target[count].uplink.addr=b->sgw_s1u_ip.addr;count++;
        }
        c->input->ambr_ul=ogs_min(c->input->ambr_ul,ue->ambr.uplink);c->input->ambr_dl=ogs_min(c->input->ambr_dl,ue->ambr.downlink);
        if(!ran)goto invalid;
        packet=mme_n26_target_s1_request(c->input,c->s1_id,target,count);
        if(!packet || s1ap_send_to_enb_ue(ran,packet)!=OGS_OK)goto invalid;
        c->phase=T_WAIT_RAN;ogs_timer_start(c->timer,ogs_local_conf()->time.message.duration);
        ogs_info("N26 reverse target all SGW default/GBR resources prepared; S1 request sent before PGW access commit");return;
    }
invalid:target_unknown(c,"target SGW preparation response or S1 request not confirmed");
}
void mme_n26_target_deleted(mme_sess_t *sess,ogs_pool_id_t id,bool accepted)
{
    mme_ue_t *ue=mme_ue_find_by_id(sess->mme_ue_id);struct mme_n26_target_coordinator_s *c=ue ? ue->n26_target : NULL;unsigned i;
    if(!c)return;
    for(i=0;i<c->count;i++)if(c->member[i].sess_id==sess->id)break;
    if(i==c->count || c->member[i].delete_id!=id || c->member[i].deleted)return;
    if(!accepted || !c->pending_delete){target_unknown(c,"target SGW deletion not confirmed");return;}
    c->member[i].deleted=true;c->pending_delete--;mme_sess_remove(sess);target_try_reject(ue);
}
void mme_n26_target_gtp_timeout(mme_sess_t *sess)
{mme_ue_t *ue=mme_ue_find_by_id(sess->mme_ue_id);if(ue && ue->n26_target)target_unknown(ue->n26_target,"target S11 result timed out");}
void mme_n26_target_ran_failure(mme_ue_t *ue)
{if(ue && ue->n26_target && ue->n26_target->phase==T_WAIT_RAN)target_rollback(ue);}
bool mme_n26_target_ran_released(mme_ue_t *ue,mme_enb_t *enb,
        uint32_t mme_id,uint32_t enb_id)
{
    struct mme_n26_target_coordinator_s *c=ue ? ue->n26_target : NULL;
    enb_ue_t *ran=c ? enb_ue_find_by_id(c->ran_id) : NULL;
    if(!c || c->phase==T_COMMITTED)return false;
    if(c->phase!=T_WAIT_RAN_RELEASE || !enb || !ran ||
        ran->enb_id!=enb->id || ran->mme_ue_id!=ue->id ||
        c->s1_id!=mme_id || ran->mme_ue_s1ap_id!=mme_id ||
        ran->enb_ue_s1ap_id!=enb_id)return true;
    ogs_info("N26 reverse partial target RAN release confirmed; member rollback begins");
    target_rollback(ue);
    return true;
}
void mme_n26_target_unimplemented_ack(mme_ue_t *ue)
{if(ue && ue->n26_target)target_unknown(ue->n26_target,"target RAN ACK/Notify commit coordination not enabled");}

void mme_n26_target_ack(mme_ue_t *ue,mme_enb_t *enb,ogs_s1ap_message_t *message)
{
    struct mme_n26_target_coordinator_s *c=ue->n26_target;enb_ue_t *ran=enb_ue_find_by_id(c->ran_id);
    S1AP_HandoverRequestAcknowledge_t *ack=message->choice.successfulOutcome->value.choice.HandoverRequestAcknowledge;
    S1AP_ENB_UE_S1AP_ID_t *eid=NULL;S1AP_MME_UE_S1AP_ID_t *mid=NULL;struct S1AP_E_RABAdmittedList *list=NULL;
    S1AP_Target_ToSource_TransparentContainer_t *container=NULL;void *failed=NULL;
    unsigned i,seen=0,failed_seen=0;ogs_ip_t ip[16];uint32_t teid[16]={0};
    ogs_gtp_xact_t *xact;ogs_gtp2_message_t *reply;ogs_gtp2_f_teid_t sender={0};ogs_gtp2_cause_t cause={0};
    ogs_sockaddr_t *address;uint8_t *wire;ogs_pkbuf_t *packet;int len,result;mme_sess_t *sess;mme_bearer_t *b;
    if(!ran || ran->enb_id!=enb->id || ran->mme_ue_id!=ue->id || c->phase!=T_WAIT_RAN)return;
    for(i=0;i<OGS_ASN_LIST_COUNT(ack->protocolIEs);i++) {
        S1AP_HandoverRequestAcknowledgeIEs_t *ie=OGS_ASN_LIST_GET(ack->protocolIEs,i);
        switch(ie->id) {
        case S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID:if(mid)goto invalid;mid=ie->value.choice.MME_UE_S1AP_ID;break;
        case S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID:if(eid)goto invalid;eid=ie->value.choice.ENB_UE_S1AP_ID;break;
        case S1AP_ProtocolIE_ID_id_E_RABAdmittedList:if(list)goto invalid;list=ie->value.choice.E_RABAdmittedList;break;
        case S1AP_ProtocolIE_ID_id_Target_ToSource_TransparentContainer:if(container)goto invalid;container=ie->value.choice.Target_ToSource_TransparentContainer;break;
        case S1AP_ProtocolIE_ID_id_E_RABFailedToSetupListHOReqAck:
            if(failed)goto invalid;
            failed=ie->value.choice.E_RABFailedtoSetupListHOReqAck;break;
        default:break;
        }
    }
    if(!mid || *mid!=c->s1_id || !eid || *eid>0xffffff || !list ||
        !OGS_ASN_LIST_COUNT(list) || OGS_ASN_LIST_COUNT(list)>c->input->bearer_count ||
        !container || !container->buf || !container->size || container->size>=OGS_MAX_SDU_LEN)goto invalid;
    memset(ip,0,sizeof(ip));
    for(i=0;i<OGS_ASN_LIST_COUNT(list);i++) {
        S1AP_E_RABAdmittedItemIEs_t *item=OGS_ASN_LIST_GET(list,i);S1AP_E_RABAdmittedItem_t *e=item ? item->value.choice.E_RABAdmittedItem : NULL;
        if(!e || e->e_RAB_ID<5 || e->e_RAB_ID>15 || (seen&(1u<<e->e_RAB_ID)) ||
            !mme_bearer_find_by_ue_ebi(ue,e->e_RAB_ID) || !e->gTP_TEID.buf || e->gTP_TEID.size!=4 ||
            ogs_asn_BIT_STRING_to_ip(&e->transportLayerAddress,&ip[e->e_RAB_ID])!=OGS_OK ||
            !ip[e->e_RAB_ID].ipv4 || ip[e->e_RAB_ID].ipv6 || !ip[e->e_RAB_ID].addr ||
            e->dL_gTP_TEID || e->uL_GTP_TEID)goto invalid;
        memcpy(&teid[e->e_RAB_ID],e->gTP_TEID.buf,4);teid[e->e_RAB_ID]=be32toh(teid[e->e_RAB_ID]);
        if(!teid[e->e_RAB_ID])goto invalid;
        seen|=1u<<e->e_RAB_ID;
    }
    if(failed) {
        if(!OGS_ASN_LIST_COUNT(failed) ||
            OGS_ASN_LIST_COUNT(list)+OGS_ASN_LIST_COUNT(failed)!=c->input->bearer_count)goto invalid;
        for(i=0;i<OGS_ASN_LIST_COUNT(failed);i++) {
            S1AP_E_RABFailedtoSetupItemHOReqAckIEs_t *item=OGS_ASN_LIST_GET(failed,i);
            S1AP_E_RABFailedToSetupItemHOReqAck_t *e=item ? item->value.choice.E_RABFailedToSetupItemHOReqAck : NULL;
            if(!item || item->id!=S1AP_ProtocolIE_ID_id_E_RABFailedtoSetupItemHOReqAck ||
                item->value.present!=S1AP_E_RABFailedtoSetupItemHOReqAckIEs__value_PR_E_RABFailedToSetupItemHOReqAck ||
                !e || e->e_RAB_ID<5 || e->e_RAB_ID>15 || ((seen|failed_seen)&(1u<<e->e_RAB_ID)) ||
                !mme_bearer_find_by_ue_ebi(ue,e->e_RAB_ID) || !e->cause ||
                e->cause->present<S1AP_Cause_PR_radioNetwork || e->cause->present>S1AP_Cause_PR_misc)goto invalid;
            failed_seen|=1u<<e->e_RAB_ID;
        }
    }
    ogs_list_for_each(&ue->sess_list,sess)ogs_list_for_each(&sess->bearer_list,b)if(!((seen|failed_seen)&(1u<<b->ebi)))goto invalid;
    if(failed_seen) {
        /* These endpoints are only evidence of target RAN allocation. They
         * never authorize S11/S5 commit or a successful N26 response. Avoid
         * the ordinary S1 holding timer, whose expiry is not a RAN ACK. */
        ran->enb_ue_s1ap_id=*eid;c->phase=T_WAIT_RAN_RELEASE;
        packet=s1ap_build_ue_context_release_command(ran,S1AP_Cause_PR_radioNetwork,
            S1AP_CauseRadioNetwork_no_radio_resources_available_in_target_cell);
        ogs_timer_start(c->timer,ogs_local_conf()->time.message.duration);
        if(!packet || s1ap_send_to_enb_ue(ran,packet)!=OGS_OK) {
            target_unknown(c,"partial target RAN release dispatch unconfirmed");return;
        }
        ogs_info("N26 reverse partial target admitted resources; awaiting actual RAN release before member rollback");return;
    }
    xact=ogs_gtp_xact_find_by_id(c->n26_id);address=ogs_n26_address();
    if(!xact || !address || address->ogs_sa_family!=AF_INET ||
        ogs_gtp2_sockaddr_to_f_teid(address,NULL,&sender,&len)!=OGS_OK || len!=9)goto invalid;
    sender.interface_type=OGS_GTP2_F_TEID_S10_MME_GTP_C;sender.teid=htobe32(ue->id);
    wire=ogs_malloc(container->size+1);wire[0]=3;memcpy(wire+1,container->buf,container->size);
    reply=ogs_calloc(1,sizeof(*reply));reply->h.type=OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;reply->h.teid=be32toh(c->input->source_amf.teid);
    cause.value=16;reply->forward_relocation_response.cause.presence=1;reply->forward_relocation_response.cause.data=&cause;reply->forward_relocation_response.cause.len=sizeof(cause);
    reply->forward_relocation_response.sender_s_f_teid_for_control_plane.presence=1;reply->forward_relocation_response.sender_s_f_teid_for_control_plane.data=&sender;reply->forward_relocation_response.sender_s_f_teid_for_control_plane.len=len;
    reply->forward_relocation_response.e_utran_transparent_container.presence=1;reply->forward_relocation_response.e_utran_transparent_container.data=wire;reply->forward_relocation_response.e_utran_transparent_container.len=container->size+1;
    packet=ogs_gtp2_build_msg(reply);result=packet ? ogs_gtp_xact_update_tx(xact,&reply->h,packet) : OGS_ERROR;
    if(result==OGS_OK)result=ogs_gtp_xact_commit(xact);
    ogs_free(wire);ogs_free(reply);if(result!=OGS_OK)goto invalid;
    ran->enb_ue_s1ap_id=*eid;
    ogs_list_for_each(&ue->sess_list,sess)ogs_list_for_each(&sess->bearer_list,b) {
        b->target_s1u_ip=ip[b->ebi];b->target_s1u_teid=teid[b->ebi];
    }
    c->phase=T_WAIT_NOTIFY;ogs_timer_start(c->timer,ogs_local_conf()->time.message.duration);
    ogs_info("N26 reverse target all E-RAB admission confirmed; prepared response sent without PGW access commit");return;
invalid:target_unknown(c,"incomplete/invalid target RAN admission or source response dispatch");
}
static void target_modify_next(mme_ue_t *ue)
{
    struct mme_n26_target_coordinator_s *c=ue->n26_target;mme_sess_t *sess=mme_sess_find_by_id(c->member[c->committed].sess_id);
    enb_ue_t *ran=enb_ue_find_by_id(c->ran_id);mme_bearer_t *b;
    if(!sess || !ran){target_unknown(c,"target owner changed before commit");return;}
    ogs_list_init(&ue->bearer_to_modify_list);
    ogs_list_for_each(&sess->bearer_list,b) {
        b->enb_s1u_ip=b->target_s1u_ip;b->enb_s1u_teid=b->target_s1u_teid;
        ogs_list_add(&ue->bearer_to_modify_list,&b->to_modify_node);
    }
    if(mme_gtp_send_modify_bearer_request(ran,ue,1,OGS_GTP_MODIFY_N26_TARGET_COMMIT)!=OGS_OK)
        target_unknown(c,"target S11 commit dispatch unconfirmed");
}
void mme_n26_target_notify(mme_ue_t *ue,mme_enb_t *enb,ogs_s1ap_message_t *message)
{
    struct mme_n26_target_coordinator_s *c=ue->n26_target;enb_ue_t *ran=enb_ue_find_by_id(c->ran_id);
    S1AP_HandoverNotify_t *n=message->choice.initiatingMessage->value.choice.HandoverNotify;
    S1AP_ENB_UE_S1AP_ID_t *eid=NULL;S1AP_MME_UE_S1AP_ID_t *mid=NULL;S1AP_TAI_t *tai=NULL;S1AP_EUTRAN_CGI_t *cgi=NULL;
    unsigned i;uint32_t cell,tac;
    if(!ran || ran->enb_id!=enb->id || ran->mme_ue_id!=ue->id || c->phase!=T_WAIT_NOTIFY)return;
    for(i=0;i<OGS_ASN_LIST_COUNT(n->protocolIEs);i++) {
        S1AP_HandoverNotifyIEs_t *ie=OGS_ASN_LIST_GET(n->protocolIEs,i);
        switch(ie->id) {
        case S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID:if(mid)goto invalid;mid=ie->value.choice.MME_UE_S1AP_ID;break;
        case S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID:if(eid)goto invalid;eid=ie->value.choice.ENB_UE_S1AP_ID;break;
        case S1AP_ProtocolIE_ID_id_TAI:if(tai)goto invalid;tai=ie->value.choice.TAI;break;
        case S1AP_ProtocolIE_ID_id_EUTRAN_CGI:if(cgi)goto invalid;cgi=ie->value.choice.EUTRAN_CGI;break;
        default:break;
        }
    }
    if(!mid || *mid!=c->s1_id || !eid || *eid!=ran->enb_ue_s1ap_id || !tai || !cgi ||
        tai->pLMNidentity.size!=3 || !tai->pLMNidentity.buf || memcmp(tai->pLMNidentity.buf,&c->input->target_plmn,3) ||
        tai->tAC.size!=2 || !tai->tAC.buf || cgi->pLMNidentity.size!=3 || !cgi->pLMNidentity.buf ||
        memcmp(cgi->pLMNidentity.buf,&c->input->target_plmn,3) || !cgi->cell_ID.buf || cgi->cell_ID.size!=4 || cgi->cell_ID.bits_unused!=4)goto invalid;
    tac=((uint32_t)tai->tAC.buf[0]<<8)|tai->tAC.buf[1];ogs_asn_BIT_STRING_to_uint32(&cgi->cell_ID,&cell);
    if(tac!=c->input->target_tac || (cell>>8)!=c->input->target_enb_id)goto invalid;
    ue->tai=ran->saved.tai;ue->e_cgi.plmn_id=c->input->target_plmn;ue->e_cgi.cell_id=cell;
    ran->saved.e_cgi=ue->e_cgi;ue->ue_location_timestamp=ogs_time_now();c->phase=T_SGW_COMMITTING;
    ogs_timer_start(c->timer,ogs_local_conf()->time.message.duration);
    ogs_info("N26 reverse target real S1 Notify confirmed; home access commit begins");target_modify_next(ue);return;
invalid:target_unknown(c,"target Notify identity/location does not match prepared owner");
}
void mme_n26_target_modify_sent(mme_ue_t *ue,ogs_pool_id_t id)
{if(ue && ue->n26_target)ue->n26_target->modify_id=id;}
void mme_n26_target_modify_timeout(mme_ue_t *ue)
{if(ue && ue->n26_target)target_unknown(ue->n26_target,"target S11 home commit timed out");}
static void target_complete_timeout(ogs_gtp_xact_t *xact,void *data)
{
    mme_ue_t *ue=mme_ue_find_by_id(OGS_POINTER_TO_UINT(data));
    if(ue && ue->n26_target && ue->n26_target->complete_id==xact->id)target_unknown(ue->n26_target,"source completion receipt unconfirmed");
}
void mme_n26_target_modified(mme_ue_t *ue,ogs_pool_id_t id,const ogs_gtp2_modify_bearer_response_t *r,bool matched)
{
    struct mme_n26_target_coordinator_s *c=ue->n26_target;mme_sess_t *sess;mme_bearer_t *b;unsigned i,seen=0;
    ogs_gtp2_message_t *m;ogs_gtp2_header_t h={0};ogs_pkbuf_t *packet;ogs_gtp_xact_t *xact;ogs_gtp2_indication_t indication={0};
    if(!c || c->modify_id!=id || c->phase!=T_SGW_COMMITTING)return;
    sess=mme_sess_find_by_id(c->member[c->committed].sess_id);
    if(!matched || !sess || !r || !r->cause.presence || !r->cause.data || r->cause.len<2 || ((ogs_gtp2_cause_t *)r->cause.data)->value!=16)goto invalid;
    for(i=0;i<OGS_BEARER_PER_UE;i++)if(r->bearer_contexts_modified[i].presence) {
        const ogs_gtp2_tlv_bearer_context_t *bc=&r->bearer_contexts_modified[i];
        if(!bc->eps_bearer_id.presence || bc->eps_bearer_id.u8<5 || bc->eps_bearer_id.u8>15 || (seen&(1u<<bc->eps_bearer_id.u8)) ||
            !mme_bearer_find_by_sess_ebi(sess,bc->eps_bearer_id.u8) || !bc->cause.presence || !bc->cause.data || bc->cause.len<2 ||
            ((ogs_gtp2_cause_t *)bc->cause.data)->value!=16)goto invalid;
        seen|=1u<<bc->eps_bearer_id.u8;
    }
    ogs_list_for_each(&sess->bearer_list,b)if(!(seen&(1u<<b->ebi)))goto invalid;
    if(++c->committed<c->count){target_modify_next(ue);return;}
    m=ogs_calloc(1,sizeof(*m));m->h.type=OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE;
    m->forward_relocation_complete_notification.indication_flags.presence=1;
    m->forward_relocation_complete_notification.indication_flags.data=&indication;
    m->forward_relocation_complete_notification.indication_flags.len=sizeof(indication);
    packet=ogs_gtp2_build_msg(m);ogs_free(m);if(!packet)goto invalid;
    h.type=OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE;h.teid=be32toh(c->input->source_amf.teid);
    xact=ogs_gtp_xact_local_create(ogs_n26_peer(),&h,packet,target_complete_timeout,OGS_UINT_TO_POINTER(ue->id));
    if(!xact)goto invalid;
    c->complete_id=xact->id;c->phase=T_WAIT_SOURCE;
    if(ogs_gtp_xact_commit(xact)!=OGS_OK)goto invalid;
    ogs_info("N26 reverse target all home PDNs committed; source completion notification sent");return;
invalid:target_unknown(c,"target home commit confirmation incomplete; source owner retained");
}
void mme_n26_target_complete_response(ogs_gtp_xact_t *xact,const ogs_gtp2_forward_relocation_complete_acknowledge_t *r)
{
    mme_ue_t *ue=mme_ue_find_by_id(OGS_POINTER_TO_UINT(xact->data));struct mme_n26_target_coordinator_s *c=ue ? ue->n26_target : NULL;
    mme_sess_t *sess;mme_bearer_t *b;ogs_pool_id_t id=xact->id;ogs_gtp_xact_commit(xact);
    if(!c || c->complete_id!=id || c->phase!=T_WAIT_SOURCE)return;
    if(!r || !r->cause.presence || !r->cause.data || r->cause.len<2 || ((ogs_gtp2_cause_t *)r->cause.data)->value!=16) {
        target_unknown(c,"source completion receipt not accepted");return;
    }
    c->phase=T_COMMITTED;ogs_timer_stop(c->timer);OGS_FSM_TRAN(&ue->sm,emm_state_registered);
    ogs_list_for_each(&ue->sess_list,sess) {
        sess->ue_request_type.value=OGS_NAS_EPS_REQUEST_TYPE_INITIAL;
        ogs_list_for_each(&sess->bearer_list,b)OGS_FSM_TRAN(&b->sm,esm_state_active);
    }
    ogs_info("N26 reverse target handover committed; ordinary EPS NAS/release enabled");
}
bool mme_n26_target_tau_identity(mme_ue_t *ue)
{
    struct mme_n26_target_coordinator_s *c=ue ? ue->n26_target : NULL;
    if(!c || c->phase!=T_COMMITTED || MME_CURRENT_GUTI_IS_AVAILABLE(ue))return false;
    if(!c->guti_issued) {
        mme_ue_new_guti(ue);if(!MME_NEXT_GUTI_IS_AVAILABLE(ue))return false;
        c->target_guti=ue->next.guti;c->guti_issued=true;
        ogs_info("N26 reverse target new MME GUTI reserved; waiting for protected TAU Complete");
    } else ue->next.guti=c->target_guti; /* Retransmitted old TAU must not overwrite the reserved target GUTI. */
    return true;
}
