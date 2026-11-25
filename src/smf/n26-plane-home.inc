/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Included by n26-plane.c: build N16 data from the owned prepared snapshot.
 * EPS -> N9 preparation only. All returned fields have independent ownership. */
static char *plane_base64(const void *bytes, unsigned length)
{
    int size=ogs_base64_encoded_size(length);char *out=ogs_malloc(size);
    if(out)ogs_base64_encode_from_buffer(out,size,bytes,length);
    return out;
}
static char *plane_ie(uint8_t type,const void *bytes,unsigned length)
{
    uint8_t buffer[GTP2_BEARER_QOS_LEN+4];uint16_t network=htobe16(length);
    if(length>sizeof(buffer)-4)return NULL;
    buffer[0]=type;memcpy(buffer+1,&network,2);buffer[3]=0;memcpy(buffer+4,bytes,length);
    return plane_base64(buffer,length+4);
}
OpenAPI_pdu_session_created_data_t *smf_n26_plane_home_created(
        smf_sess_t *sess,smf_n26_plane_t *p,const char *home_id)
{
    OpenAPI_pdu_session_created_data_t *data;ogs_gtp2_f_teid_t cp={0};int length;unsigned i;
    if(!plane_owner(sess,p) || p->to_eps || p->target_interface!=OGS_PFCP_3GPP_INTERFACE_TYPE_N9_FOR_ROAMING ||
        p->phase!=PLANE_PREPARED || sess->n26_operation->phase!=SMF_N26_OP_N4_PENDING ||
        HOME_ROUTED_ROAMING_IN_VSMF(sess) || !home_id || !*home_id ||
        !ogs_gtp_self()->gtpc_addr || ogs_gtp_self()->gtpc_addr6 || !sess->smf_n4_teid ||
        !p->session_addr || !p->source_ipv4 || !sess->psi ||
        sess->session.session_type!=OGS_PDU_SESSION_TYPE_IPV4 ||
        ogs_gtp2_sockaddr_to_f_teid(ogs_gtp_self()->gtpc_addr,NULL,&cp,&length)!=OGS_OK || length!=9)return NULL;
    cp.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;cp.teid=htobe32(sess->smf_n4_teid);
    data=ogs_calloc(1,sizeof(*data));
    data->is_pdu_session_id=true;data->pdu_session_id=sess->psi;
    data->pdu_session_type=OpenAPI_pdu_session_type_IPV4;data->ssc_mode=ogs_strdup("1");
    data->h_smf_instance_id=ogs_strdup(home_id);data->ue_ipv4_address=ogs_ipv4_to_string(p->source_ipv4);
    data->hcn_tunnel_info=ogs_calloc(1,sizeof(*data->hcn_tunnel_info));
    data->hcn_tunnel_info->ipv4_addr=ogs_ipstrdup(p->session_addr);
    data->hcn_tunnel_info->gtp_teid=ogs_uint32_to_0string(p->member[0].target->f_teid.teid);
    data->session_ambr=ogs_calloc(1,sizeof(*data->session_ambr));
    data->session_ambr->uplink=ogs_sbi_bitrate_to_string(p->source_ambr.uplink,OGS_SBI_BITRATE_BPS);
    data->session_ambr->downlink=ogs_sbi_bitrate_to_string(p->source_ambr.downlink,OGS_SBI_BITRATE_BPS);
    data->eps_pdn_cnx_info=OpenAPI_eps_pdn_cnx_info_create(plane_ie(87,&cp,9),NULL,NULL,true,p->member[0].ebi);
    data->eps_bearer_info=OpenAPI_list_create();data->qos_flows_setup_list=OpenAPI_list_create();
    for(i=0;i<p->count;i++) {
        smf_bearer_t *source=plane_member(sess,p,i),*view=ogs_malloc(sizeof(*view));
        OpenAPI_qos_flow_setup_item_t *item;OpenAPI_qos_flow_profile_t *profile;
        ogs_nas_qos_rule_t *rule=ogs_calloc(1,sizeof(*rule));
        ogs_nas_qos_flow_description_t description={0};ogs_nas_qos_rules_t rules={0};
        ogs_nas_qos_flow_descriptions_t descriptions={0};ogs_gtp2_f_teid_t up={0};
        ogs_gtp2_bearer_qos_t qos={0};ogs_tlv_octet_t encoded={0};uint8_t qosbuf[GTP2_BEARER_QOS_LEN];
        uint8_t tft[OGS_GTP2_MAX_TRAFFIC_FLOW_TEMPLATE];unsigned tft_len;
        *view=*source;view->qfi=p->member[i].target_qfi;
        if(i) {
            tft_len=smf_n26_bearer_tft(source,tft);
            if(!tft_len || tft_len!=p->member[i].source_tft_len || memcmp(tft,p->member[i].source_tft,tft_len))goto member_fail;
            gsm_encode_qos_rule(rule,view,OGS_NAS_QOS_CODE_CREATE_NEW_QOS_RULE);
            gsm_encode_qos_flow_description(&description,view,OGS_NAS_CREATE_NEW_QOS_FLOW_DESCRIPTION);
        } else {
            gsm_encode_default_qos_rule(rule,view);
            gsm_encode_default_qos_flow_description(&description,view);
        }
        if(ogs_nas_build_qos_rules(&rules,rule,1)!=OGS_OK || !rules.length ||
            ogs_nas_build_qos_flow_descriptions(&descriptions,&description,1)!=OGS_OK || !descriptions.length)
            goto member_fail;
        item=ogs_calloc(1,sizeof(*item));OpenAPI_list_add(data->qos_flows_setup_list,item);
        item->qfi=view->qfi;item->is_ebi=true;item->ebi=view->ebi;
        item->is_default_qos_rule_ind=true;item->default_qos_rule_ind=!i;
        item->qos_rules=plane_base64(rules.buffer,rules.length);
        item->qos_flow_description=plane_base64(descriptions.buffer,descriptions.length);
        profile=item->qos_flow_profile=ogs_calloc(1,sizeof(*profile));
        profile->_5qi=view->qos.index;profile->arp=ogs_calloc(1,sizeof(*profile->arp));
        profile->arp->priority_level=view->qos.arp.priority_level;
        profile->arp->preempt_cap=view->qos.arp.pre_emption_capability==OGS_5GC_PRE_EMPTION_ENABLED ?
            OpenAPI_preemption_capability_MAY_PREEMPT : OpenAPI_preemption_capability_NOT_PREEMPT;
        profile->arp->preempt_vuln=view->qos.arp.pre_emption_vulnerability==OGS_5GC_PRE_EMPTION_ENABLED ?
            OpenAPI_preemption_vulnerability_PREEMPTABLE : OpenAPI_preemption_vulnerability_NOT_PREEMPTABLE;
        if(view->qos.gbr.uplink || view->qos.gbr.downlink) {
            OpenAPI_gbr_qos_flow_information_t *g=profile->gbr_qos_flow_info=ogs_calloc(1,sizeof(*g));
            g->max_fbr_ul=ogs_sbi_bitrate_to_string(view->qos.mbr.uplink,OGS_SBI_BITRATE_BPS);
            g->max_fbr_dl=ogs_sbi_bitrate_to_string(view->qos.mbr.downlink,OGS_SBI_BITRATE_BPS);
            g->gua_fbr_ul=ogs_sbi_bitrate_to_string(view->qos.gbr.uplink,OGS_SBI_BITRATE_BPS);
            g->gua_fbr_dl=ogs_sbi_bitrate_to_string(view->qos.gbr.downlink,OGS_SBI_BITRATE_BPS);
        }
        /* EPS metadata describes the still-live source S8 resource. */
        if(!source->pgw_s5u_addr || source->pgw_s5u_addr6 || !source->pgw_s5u_teid ||
            ogs_gtp2_sockaddr_to_f_teid(source->pgw_s5u_addr,NULL,&up,&length)!=OGS_OK || length!=9)goto member_fail;
        up.interface_type=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;up.teid=htobe32(source->pgw_s5u_teid);
        qos.qci=view->qos.index;qos.priority_level=view->qos.arp.priority_level;
        qos.pre_emption_capability=sess->policy_n7 ? smf_policy_arp_to_eps(view->qos.arp.pre_emption_capability) : view->qos.arp.pre_emption_capability;
        qos.pre_emption_vulnerability=sess->policy_n7 ? smf_policy_arp_to_eps(view->qos.arp.pre_emption_vulnerability) : view->qos.arp.pre_emption_vulnerability;
        qos.ul_mbr=view->qos.mbr.uplink;qos.dl_mbr=view->qos.mbr.downlink;
        qos.ul_gbr=view->qos.gbr.uplink;qos.dl_gbr=view->qos.gbr.downlink;
        ogs_gtp2_build_bearer_qos(&encoded,&qos,qosbuf,sizeof(qosbuf));
        OpenAPI_list_add(data->eps_bearer_info,OpenAPI_eps_bearer_info_create(view->ebi,
            plane_ie(87,&up,9),plane_ie(80,qosbuf,encoded.len)));
        ogs_free(rules.buffer);ogs_free(descriptions.buffer);ogs_free(rule);ogs_free(view);continue;
member_fail:
        ogs_free(rules.buffer);ogs_free(descriptions.buffer);ogs_free(rule);ogs_free(view);
        OpenAPI_pdu_session_created_data_free(data);return NULL;
    }
    return data;
}
