/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26-target.h"
bool sgwc_n26_preparation_indicated(const ogs_gtp2_create_session_request_t *r)
{
    ogs_gtp2_indication_t indication={0};
    if(!r || !r->indication_flags.presence || !r->indication_flags.data || !r->indication_flags.len)return false;
    memcpy(&indication,r->indication_flags.data,ogs_min(r->indication_flags.len,sizeof(indication)));
    return indication.handover_indication && indication._5gs_interworking_indication &&
        !indication._5gs_interworking_without_n26_indication && !indication.operation_indication;
}
static bool prepared_fteid(const ogs_tlv_octet_t *ie,uint8_t type,ogs_gtp2_f_teid_t *f)
{
    if(!ie->presence || !ie->data || ie->len!=9)return false;
    memset(f,0,sizeof(*f));memcpy(f,ie->data,9);
    return f->ipv4 && !f->ipv6 && f->addr && f->teid && f->interface_type==type;
}
bool sgwc_n26_preparation_valid(const ogs_gtp2_create_session_request_t *r)
{
    unsigned i,j,count=0,used=0;bool ended=false;ogs_gtp2_f_teid_t control,up[OGS_BEARER_PER_UE];
    if(!sgwc_n26_preparation_indicated(r) || !r->rat_type.presence || r->rat_type.u8!=OGS_GTP2_RAT_TYPE_EUTRAN ||
        !prepared_fteid(&r->pgw_s5_s8_address_for_control_plane_or_pmip,OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C,&control))return false;
    for(i=0;i<OGS_BEARER_PER_UE;i++) {
        const ogs_gtp2_tlv_bearer_context_t *b=&r->bearer_contexts_to_be_created[i];ogs_tlv_octet_t q=b->bearer_level_qos;ogs_gtp2_bearer_qos_t qos;
        if(!b->presence){ended=true;continue;}
        if(ended || ++count>11 || !b->eps_bearer_id.presence || b->eps_bearer_id.u8<5 || b->eps_bearer_id.u8>15 ||
            (used&(1u<<b->eps_bearer_id.u8)) || !prepared_fteid(&b->s5_s8_u_sgw_f_teid,OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U,&up[i]) ||
            !q.presence || !q.data || ogs_gtp2_parse_bearer_qos(&qos,&q)!=GTP2_BEARER_QOS_LEN || !qos.qci ||
            !qos.priority_level || qos.priority_level>15 || qos.ul_mbr<qos.ul_gbr || qos.dl_mbr<qos.dl_gbr ||
            (qos.qci<=4 && (!qos.ul_gbr || !qos.dl_gbr)))return false;
        for(j=0;j<i;j++)if(up[j].addr==up[i].addr && up[j].teid==up[i].teid)return false;
        used|=1u<<b->eps_bearer_id.u8;
    }
    return count>0;
}
