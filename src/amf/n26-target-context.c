/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26-target-context.h"
#include "ngap-build.h"
#include "ngap-path.h"

struct amf_n26_target_context_s {
    amf_n26_target_context_phase_t phase;
    amf_n26_target_plan_t *plan;
    ogs_pool_id_t ue_id,ran_id,gnb_id;
    uint64_t generation;
    unsigned count;
    ogs_pkbuf_t *target_container;
    struct {
        ogs_pool_id_t sess_id;
        uint64_t qfis;
        ogs_pkbuf_t *ack;
    } member[OGS_MAX_NUM_OF_SESS];
};

static bool same_slice(const ogs_s_nssai_t *a,const ogs_s_nssai_t *b)
{
    return a->sst==b->sst && a->sd.v==b->sd.v;
}

static bool subscribed(amf_ue_t *ue,const char *dnn,const ogs_s_nssai_t *slice)
{
    int i,j;bool allowed=false;
    for(i=0;i<ue->allowed_nssai.num_of_s_nssai;i++)
        if(ue->allowed_nssai.s_nssai[i].sst==slice->sst &&
            ue->allowed_nssai.s_nssai[i].sd.v==slice->sd.v)allowed=true;
    if(!allowed)return false;
    for(i=0;i<ue->num_of_slice;i++) {
        if(!same_slice(&ue->slice[i].s_nssai,slice))continue;
        for(j=0;j<ue->slice[i].num_of_session;j++)
            if(ue->slice[i].session[j].name && !strcmp(ue->slice[i].session[j].name,dnn))return true;
    }
    return false;
}

static bool ran_slice(amf_gnb_t *gnb,const ogs_5gs_tai_t *tai,const ogs_s_nssai_t *slice)
{
    int i,j,k;
    for(i=0;i<gnb->num_of_supported_ta_list;i++) {
        if(gnb->supported_ta_list[i].tac.v!=tai->tac.v)continue;
        for(j=0;j<gnb->supported_ta_list[i].num_of_bplmn_list;j++) {
            if(memcmp(&gnb->supported_ta_list[i].bplmn_list[j].plmn_id,&tai->plmn_id,OGS_PLMN_ID_LEN))continue;
            for(k=0;k<gnb->supported_ta_list[i].bplmn_list[j].num_of_s_nssai;k++)
                if(same_slice(&gnb->supported_ta_list[i].bplmn_list[j].s_nssai[k],slice))return true;
        }
    }
    return false;
}

static uint64_t requested_qfis(ogs_pkbuf_t *packet)
{
    NGAP_PDUSessionResourceSetupRequestTransfer_t transfer={0};uint64_t mask=0;int i,j;
    if(ogs_asn_decode(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,
        &transfer,sizeof(transfer),packet)!=OGS_OK)goto done;
    for(i=0;i<OGS_ASN_LIST_COUNT(transfer.protocolIEs);i++) {
        NGAP_PDUSessionResourceSetupRequestTransferIEs_t *ie=OGS_ASN_LIST_GET(transfer.protocolIEs,i);
        if(ie->id!=NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList)continue;
        if(mask || !ie->value.choice.QosFlowSetupRequestList) {mask=0;goto done;}
        for(j=0;j<OGS_ASN_LIST_COUNT(ie->value.choice.QosFlowSetupRequestList);j++) {
            NGAP_QosFlowSetupRequestItem_t *flow=OGS_ASN_LIST_GET(ie->value.choice.QosFlowSetupRequestList,j);
            if(!flow || flow->qosFlowIdentifier<1 || flow->qosFlowIdentifier>63 ||
                (mask&(UINT64_C(1)<<flow->qosFlowIdentifier))) {mask=0;goto done;}
            mask|=UINT64_C(1)<<flow->qosFlowIdentifier;
        }
    }
done:
    ogs_asn_free(&asn_DEF_NGAP_PDUSessionResourceSetupRequestTransfer,&transfer);
    return mask;
}

static bool current(amf_n26_target_context_t *c,amf_ue_t **ue,ran_ue_t **ran)
{
    unsigned i;
    if(!c)return false;
    *ue=amf_ue_find_by_id(c->ue_id);*ran=ran_ue_find_by_id(c->ran_id);
    if(!*ue || !*ran || (*ue)->n26_target!=c || (*ue)->ran_ue_id!=c->ran_id ||
        (*ran)->amf_ue_id!=c->ue_id || (*ran)->gnb_id!=c->gnb_id)return false;
    for(i=0;i<c->count;i++) {
        amf_sess_t *s=amf_sess_find_by_id(c->member[i].sess_id);
        if(!s || s->amf_ue_id!=c->ue_id || s->ran_ue_id!=c->ran_id ||
            s->psi!=amf_n26_target_psi(c->plan,i) || !s->sm_context_resource_uri ||
            strcmp(s->sm_context_resource_uri,amf_n26_target_ref(c->plan,i)))return false;
    }
    return true;
}

amf_n26_target_context_t *amf_n26_target_context_bind(amf_ue_t *ue,ran_ue_t *ran,
        const amf_n26_handover_request_t *input,amf_n26_target_plan_t *plan,
        ogs_sbi_client_t *const *smf,uint64_t generation)
{
    amf_n26_target_context_t *c=NULL;amf_gnb_t *gnb;unsigned i,count;
    ogs_pkbuf_t *n2[OGS_MAX_NUM_OF_SESS]={0};uint8_t zero[32]={0};
    if(!ue || !ran || !input || !smf || !generation || ue->n26_target ||
        ue->ran_ue_id!=ran->id || ran->amf_ue_id!=ue->id || ran->source_ue_id || ran->target_ue_id ||
        ogs_list_count(&ue->sess_list) || ue->handover.container.buf ||
        !SECURITY_CONTEXT_IS_VALID(ue) || ue->nas.amf.tsc!=1 || ue->nas.ue.tsc!=1 ||
        !ue->ue_ambr.uplink || !ue->ue_ambr.downlink ||
        ue->nhcc>7 || !memcmp(ue->nh,zero,sizeof(zero)) || !ue->guami ||
        amf_n26_target_phase(plan)!=AMF_N26_TARGET_READY || !amf_n26_target_input_matches(plan,input) ||
        !input->transparent || !input->transparent->len || !ue->supi || strncmp(ue->supi,"imsi-",5) ||
        strcmp(ue->supi+5,input->imsi) || memcmp(&ue->home_plmn_id,&input->home_plmn,OGS_PLMN_ID_LEN) ||
        memcmp(&ue->guami->plmn_id,&input->target_plmn,OGS_PLMN_ID_LEN) ||
        memcmp(&ue->nr_tai.plmn_id,&input->target_plmn,OGS_PLMN_ID_LEN) ||
        ue->nr_tai.tac.v!=input->target_tac || amf_find_served_tai(&ue->nr_tai)<0)return NULL;
    gnb=amf_gnb_find_by_id(ran->gnb_id);
    if(!gnb || !gnb->state.ng_setup_success || !gnb->gnb_id_presence ||
        gnb->gnb_id!=input->target_gnb_id || gnb->gnb_id_length!=input->target_gnb_bits ||
        gnb->rat_type!=OpenAPI_rat_type_NR || memcmp(&gnb->plmn_id,&input->target_plmn,OGS_PLMN_ID_LEN))return NULL;
    count=amf_n26_target_count(plan);
    if(!count || count>OGS_MAX_NUM_OF_SESS || amf_sess_available()<count)return NULL;
    c=ogs_calloc(1,sizeof(*c));if(!c)return NULL;
    c->ue_id=ue->id;c->ran_id=ran->id;c->gnb_id=gnb->id;c->generation=generation;c->count=count;
    /* Finish every ordinary compatibility/ownership check before publishing a
     * single session. There is no PSI-by-index fallback or partial PDN list. */
    for(i=0;i<count;i++) {
        const ogs_s_nssai_t *slice=amf_n26_target_slice(plan,i);
        const char *ref=amf_n26_target_ref(plan,i);char *root,*prefix;bool owner;
        if(!smf[i] || !ref || !subscribed(ue,amf_n26_target_dnn(plan,i),slice) ||
            !ran_slice(gnb,&ue->nr_tai,slice))goto fail;
        root=ogs_sbi_client_apiroot(smf[i]);if(!root)goto fail;
        prefix=ogs_msprintf("%s/nsmf-pdusession/v1/sm-contexts/",root);ogs_free(root);
        if(!prefix)goto fail;
        owner=!strncmp(ref,prefix,strlen(prefix));ogs_free(prefix);if(!owner)goto fail;
        n2[i]=amf_n26_target_n2_copy(plan,i);if(!n2[i])goto fail;
        c->member[i].qfis=requested_qfis(n2[i]);if(!c->member[i].qfis)goto fail;
    }
    /* AMF event processing is serialized; the capacity check above and the
     * allocations below contain no asynchronous dispatch/yield. */
    for(i=0;i<count;i++) {
        amf_sess_t *s=amf_sess_add(ue,amf_n26_target_psi(plan,i));
        s->dnn=ogs_strdup(amf_n26_target_dnn(plan,i));s->s_nssai=*amf_n26_target_slice(plan,i);
        s->ran_ue_id=ran->id;
        STORE_SESSION_CONTEXT(s,amf_n26_target_ref(plan,i),strrchr(amf_n26_target_ref(plan,i),'/')+1);
        OGS_SBI_SETUP_CLIENT(&s->sm_context,smf[i]);
        AMF_SESS_STORE_N2_TRANSFER(s,handover_request,n2[i]);n2[i]=NULL;
        c->member[i].sess_id=s->id;
    }
    ue->handover.type=NGAP_HandoverType_eps_to_5gs;
    ue->handover.group=NGAP_Cause_PR_radioNetwork;
    ue->handover.cause=NGAP_CauseRadioNetwork_handover_desirable_for_radio_reason;
    ogs_asn_buffer_to_OCTET_STRING(input->transparent->data,input->transparent->len,&ue->handover.container);
    c->plan=plan;ue->n26_target=c;
    return c;
fail:
    for(i=0;i<count;i++)if(n2[i])ogs_pkbuf_free(n2[i]);
    ogs_free(c);return NULL;
}

void amf_n26_target_context_free(amf_n26_target_context_t *c)
{
    unsigned i;amf_ue_t *ue;
    if(!c)return;
    ue=amf_ue_find_by_id(c->ue_id);
    if(ue && ue->n26_target==c)ue->n26_target=NULL;
    for(i=0;i<c->count;i++)if(c->member[i].ack)ogs_pkbuf_free(c->member[i].ack);
    if(c->target_container)ogs_pkbuf_free(c->target_container);
    amf_n26_target_plan_free(c->plan);ogs_free(c);
}

amf_n26_target_context_phase_t amf_n26_target_context_phase(const amf_n26_target_context_t *c)
{return c ? c->phase : AMF_N26_TARGET_CONTEXT_UNKNOWN;}

int amf_n26_target_context_send(amf_n26_target_context_t *c)
{
    amf_ue_t *ue;ran_ue_t *ran;ogs_pkbuf_t *packet;int r;
    if(!c || c->phase!=AMF_N26_TARGET_BOUND || !current(c,&ue,&ran))return OGS_ERROR;
    packet=ngap_build_handover_request(ran);if(!packet)return OGS_ERROR;
    c->phase=AMF_N26_TARGET_NGAP_SENT;
    r=ngap_send_to_ran_ue(ran,packet);
    if(r!=OGS_OK)c->phase=AMF_N26_TARGET_CONTEXT_UNKNOWN;
    return r;
}

static bool admitted_transfer(ogs_pkbuf_t *packet,uint64_t expected,uint32_t *address,uint32_t *tunnel_id)
{
    NGAP_HandoverRequestAcknowledgeTransfer_t t={0};ogs_ip_t ip={0};uint32_t teid=0;
    uint64_t qfis=0;int i;bool ok=false;NGAP_GTPTunnel_t *gtp;
    if(ogs_asn_decode(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,&t,sizeof(t),packet)!=OGS_OK ||
        !t.dL_NGU_UP_TNLInformation || t.dL_NGU_UP_TNLInformation->present!=NGAP_UPTransportLayerInformation_PR_gTPTunnel ||
        !(gtp=t.dL_NGU_UP_TNLInformation->choice.gTPTunnel) || gtp->gTP_TEID.size!=4 || !gtp->gTP_TEID.buf ||
        ogs_asn_BIT_STRING_to_ip(&gtp->transportLayerAddress,&ip)!=OGS_OK || !ip.ipv4 || ip.ipv6 || !ip.addr ||
        !t.qosFlowSetupResponseList || (t.qosFlowFailedToSetupList && OGS_ASN_LIST_COUNT(t.qosFlowFailedToSetupList)))goto done;
    ogs_asn_OCTET_STRING_to_uint32(&gtp->gTP_TEID,&teid);if(!teid)goto done;
    for(i=0;i<OGS_ASN_LIST_COUNT(t.qosFlowSetupResponseList);i++) {
        NGAP_QosFlowItemWithDataForwarding_t *f=OGS_ASN_LIST_GET(t.qosFlowSetupResponseList,i);
        if(!f || f->qosFlowIdentifier<1 || f->qosFlowIdentifier>63 ||
            (qfis&(UINT64_C(1)<<f->qosFlowIdentifier)))goto done;
        qfis|=UINT64_C(1)<<f->qosFlowIdentifier;
    }
    ok=qfis==expected;
    if(ok){*address=ip.addr;*tunnel_id=teid;}
done:
    ogs_asn_free(&asn_DEF_NGAP_HandoverRequestAcknowledgeTransfer,&t);return ok;
}

/* Fully accounted partial admission owns only a RAN release obligation.
 * Do not publish SMF ACKs, source success or user-plane activation here. */
bool amf_n26_target_context_partial_ack(amf_n26_target_context_t *c,
    amf_gnb_t *gnb,const NGAP_HandoverRequestAcknowledge_t *ack,uint64_t generation)
{
    amf_ue_t *ue;ran_ue_t *ran;int i;unsigned j,k,seen=0;uint64_t amf_id;
    NGAP_AMF_UE_NGAP_ID_t *id=NULL;NGAP_RAN_UE_NGAP_ID_t *rid=NULL;
    NGAP_PDUSessionResourceAdmittedList_t *admitted=NULL;
    NGAP_PDUSessionResourceFailedToSetupListHOAck_t *failed=NULL;
    OCTET_STRING_t *container=NULL;
    uint32_t address[OGS_MAX_NUM_OF_SESS]={0},teid[OGS_MAX_NUM_OF_SESS]={0};
    if(!c || !gnb || !ack || generation!=c->generation || gnb->id!=c->gnb_id ||
        c->phase!=AMF_N26_TARGET_NGAP_SENT || !current(c,&ue,&ran))return false;
    for(i=0;i<OGS_ASN_LIST_COUNT(ack->protocolIEs);i++) {
        NGAP_HandoverRequestAcknowledgeIEs_t *ie=OGS_ASN_LIST_GET(ack->protocolIEs,i);
        if(!ie)return false;
        switch(ie->id) {
        case NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID:
            if(id)return false;
            id=ie->value.choice.AMF_UE_NGAP_ID;break;
        case NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID:
            if(rid)return false;
            rid=ie->value.choice.RAN_UE_NGAP_ID;break;
        case NGAP_ProtocolIE_ID_id_PDUSessionResourceAdmittedList:
            if(admitted)return false;
            admitted=ie->value.choice.PDUSessionResourceAdmittedList;break;
        case NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToSetupListHOAck:
            if(failed)return false;
            failed=ie->value.choice.PDUSessionResourceFailedToSetupListHOAck;break;
        case NGAP_ProtocolIE_ID_id_TargetToSource_TransparentContainer:
            if(container)return false;
            container=ie->value.choice.TargetToSource_TransparentContainer;break;
        default:break;
        }
    }
    if(!id || asn_INTEGER2uint64(id,&amf_id) || amf_id!=ran->amf_ue_ngap_id ||
        !rid || *rid>UINT32_MAX || !container || !container->buf || !container->size ||
        container->size>OGS_MAX_SDU_LEN || !admitted || !failed ||
        OGS_ASN_LIST_COUNT(admitted)<1 || OGS_ASN_LIST_COUNT(failed)<1 ||
        OGS_ASN_LIST_COUNT(admitted)+OGS_ASN_LIST_COUNT(failed)!=(int)c->count)return false;
    for(i=0;i<OGS_ASN_LIST_COUNT(admitted);i++) {
        NGAP_PDUSessionResourceAdmittedItem_t *item=OGS_ASN_LIST_GET(admitted,i);
        ogs_pkbuf_t *packet;OCTET_STRING_t *encoded;bool valid;
        if(!item)return false;
        for(j=0;j<c->count;j++)if(item->pDUSessionID==amf_n26_target_psi(c->plan,j))break;
        if(j==c->count || seen&(1u<<j))return false;
        encoded=&item->handoverRequestAcknowledgeTransfer;
        if(!encoded->buf || !encoded->size || encoded->size>OGS_MAX_SDU_LEN)return false;
        packet=ogs_pkbuf_alloc(NULL,encoded->size);if(!packet)return false;
        ogs_pkbuf_put_data(packet,encoded->buf,encoded->size);
        valid=admitted_transfer(packet,c->member[j].qfis,&address[j],&teid[j]);ogs_pkbuf_free(packet);
        if(!valid)return false;
        for(k=0;k<c->count;k++)if((seen&(1u<<k)) && address[k]==address[j] && teid[k]==teid[j])return false;
        seen|=1u<<j;
    }
    for(i=0;i<OGS_ASN_LIST_COUNT(failed);i++) {
        NGAP_PDUSessionResourceFailedToSetupItemHOAck_t *item=OGS_ASN_LIST_GET(failed,i);
        NGAP_HandoverResourceAllocationUnsuccessfulTransfer_t transfer={0};
        ogs_pkbuf_t *packet;OCTET_STRING_t *encoded;bool valid;
        if(!item)return false;
        for(j=0;j<c->count;j++)if(item->pDUSessionID==amf_n26_target_psi(c->plan,j))break;
        if(j==c->count || seen&(1u<<j))return false;
        encoded=&item->handoverResourceAllocationUnsuccessfulTransfer;
        if(!encoded->buf || !encoded->size || encoded->size>OGS_MAX_SDU_LEN)return false;
        packet=ogs_pkbuf_alloc(NULL,encoded->size);if(!packet)return false;
        ogs_pkbuf_put_data(packet,encoded->buf,encoded->size);
        valid=ogs_asn_decode(&asn_DEF_NGAP_HandoverResourceAllocationUnsuccessfulTransfer,
            &transfer,sizeof(transfer),packet)==OGS_OK && transfer.cause &&
            transfer.cause->present>=NGAP_Cause_PR_radioNetwork && transfer.cause->present<=NGAP_Cause_PR_misc;
        ogs_pkbuf_free(packet);ogs_asn_free(&asn_DEF_NGAP_HandoverResourceAllocationUnsuccessfulTransfer,&transfer);
        if(!valid)return false;
        seen|=1u<<j;
    }
    if(seen!=((1u<<c->count)-1))return false;
    /* Publish the owned RAN ID solely for its explicit release. No SMF ACK,
     * target-to-source success or target user-plane activation is implied. */
    ran->ran_ue_ngap_id=*rid;c->phase=AMF_N26_TARGET_RAN_PARTIAL;
    return true;
}


bool amf_n26_target_context_ack(amf_n26_target_context_t *c,amf_gnb_t *gnb,
        const NGAP_HandoverRequestAcknowledge_t *ack,uint64_t generation)
{
    amf_ue_t *ue;ran_ue_t *ran;int i;unsigned j,k,seen=0;uint64_t amf_id=0;
    uint32_t address[OGS_MAX_NUM_OF_SESS]={0},teid[OGS_MAX_NUM_OF_SESS]={0};
    NGAP_RAN_UE_NGAP_ID_t *ran_id=NULL;NGAP_AMF_UE_NGAP_ID_t *id=NULL;
    NGAP_PDUSessionResourceAdmittedList_t *list=NULL;OCTET_STRING_t *container=NULL;
    ogs_pkbuf_t *copies[OGS_MAX_NUM_OF_SESS]={0};
    if(!c || generation!=c->generation || c->phase!=AMF_N26_TARGET_NGAP_SENT || !gnb ||
        gnb->id!=c->gnb_id || !ack || !current(c,&ue,&ran))return false;
    for(i=0;i<OGS_ASN_LIST_COUNT(ack->protocolIEs);i++) {
        NGAP_HandoverRequestAcknowledgeIEs_t *ie=OGS_ASN_LIST_GET(ack->protocolIEs,i);
        if(!ie)goto fail;
        switch(ie->id) {
        case NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID:
            if(ran_id)goto fail;
            ran_id=ie->value.choice.RAN_UE_NGAP_ID;break;
        case NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID:
            if(id)goto fail;
            id=ie->value.choice.AMF_UE_NGAP_ID;break;
        case NGAP_ProtocolIE_ID_id_PDUSessionResourceAdmittedList:
            if(list)goto fail;
            list=ie->value.choice.PDUSessionResourceAdmittedList;break;
        case NGAP_ProtocolIE_ID_id_TargetToSource_TransparentContainer:
            if(container)goto fail;
            container=ie->value.choice.TargetToSource_TransparentContainer;break;
        case NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToSetupListHOAck:
            if(ie->value.choice.PDUSessionResourceFailedToSetupListHOAck &&
                OGS_ASN_LIST_COUNT(ie->value.choice.PDUSessionResourceFailedToSetupListHOAck))goto fail;
            break;
        default:break;
        }
    }
    if(!id || asn_INTEGER2uint64(id,&amf_id) || amf_id!=ran->amf_ue_ngap_id ||
        !ran_id || *ran_id>UINT32_MAX || !container || !container->buf || !container->size ||
        container->size>OGS_MAX_SDU_LEN || !list || OGS_ASN_LIST_COUNT(list)!=(int)c->count)goto fail;
    for(i=0;i<OGS_ASN_LIST_COUNT(list);i++) {
        NGAP_PDUSessionResourceAdmittedItem_t *item=OGS_ASN_LIST_GET(list,i);OCTET_STRING_t *t;
        if(!item)goto fail;
        for(j=0;j<c->count;j++)if(item->pDUSessionID==amf_n26_target_psi(c->plan,j))break;
        if(j==c->count || (seen&(1u<<j)))goto fail;
        t=&item->handoverRequestAcknowledgeTransfer;
        if(!t->buf || !t->size || t->size>OGS_MAX_SDU_LEN)goto fail;
        copies[j]=ogs_pkbuf_alloc(NULL,t->size);if(!copies[j])goto fail;
        ogs_pkbuf_put_data(copies[j],t->buf,t->size);
        if(!admitted_transfer(copies[j],c->member[j].qfis,&address[j],&teid[j]))goto fail;
        for(k=0;k<c->count;k++)if((seen&(1u<<k)) && address[k]==address[j] && teid[k]==teid[j])goto fail;
        seen|=1u<<j;
    }
    c->target_container=ogs_pkbuf_alloc(NULL,container->size);if(!c->target_container)goto fail;
    ogs_pkbuf_put_data(c->target_container,container->buf,container->size);
    for(j=0;j<c->count;j++)c->member[j].ack=copies[j];
    ran->ran_ue_ngap_id=*ran_id;c->phase=AMF_N26_TARGET_RAN_ADMITTED;
    return true;
fail:
    for(j=0;j<c->count;j++)if(copies[j])ogs_pkbuf_free(copies[j]);
    c->phase=AMF_N26_TARGET_CONTEXT_UNKNOWN;return false;
}

ogs_sbi_request_t *amf_n26_target_context_ack_request(amf_n26_target_context_t *c,unsigned i,uint64_t generation)
{
    amf_ue_t *ue;ran_ue_t *ran;ogs_sbi_message_t m={0};OpenAPI_sm_context_update_data_t data={0};
    OpenAPI_ref_to_binary_data_t binary={0};ogs_sbi_request_t *request;char *uri;
    if(!c || i>=c->count || generation!=c->generation || c->phase!=AMF_N26_TARGET_RAN_ADMITTED ||
        !current(c,&ue,&ran))return NULL;
    uri=ogs_msprintf("%s/modify",amf_n26_target_ref(c->plan,i));if(!uri)return NULL;
    m.h.method=(char *)OGS_SBI_HTTP_METHOD_POST;m.h.uri=uri;
    data.ho_state=OpenAPI_ho_state_PREPARED;data.n2_sm_info_type=OpenAPI_n2_sm_info_type_HANDOVER_REQ_ACK;
    binary.content_id=(char *)OGS_SBI_CONTENT_NGAP_SM_ID;data.n2_sm_info=&binary;m.SmContextUpdateData=&data;
    m.num_of_part=1;m.part[0].content_id=binary.content_id;
    m.part[0].content_type=(char *)OGS_SBI_CONTENT_NGAP_TYPE;m.part[0].pkbuf=c->member[i].ack;
    request=ogs_sbi_build_request(&m);ogs_free(uri);return request;
}

ogs_pkbuf_t *amf_n26_target_context_container_copy(const amf_n26_target_context_t *c)
{
    return c && c->phase==AMF_N26_TARGET_RAN_ADMITTED && c->target_container ? ogs_pkbuf_copy(c->target_container) : NULL;
}
