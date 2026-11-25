/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Included by n26-native.c. TS 29.502 5.2.2.7.3/8.2.14/8.2.17:
 * standard N16 Create (hoPreparationIndication=true), then cancellation at
 * the returned operation-specific pduSessionRef. Never switch the source DL
 * during preparation or let an old reference cancel a later generation. */
smf_sess_t *smf_n26_native_find_home_ref(const char *reference)
{
    unsigned long id;char *end;smf_sess_t *sess;struct smf_n26_native_s *s;
    if(!reference || strncmp(reference,"ho-",3) || reference[3]<'0' || reference[3]>'9')return NULL;
    id=strtoul(reference+3,&end,10);
    if(!id || id>OGS_MAX_POOL_ID || *end!='-')return NULL;
    sess=smf_sess_find_by_id(id);s=native_stage(sess);
    if(s && s->home && s->reference && !strcmp(s->reference,reference))return sess;
    return sess && !sess->epc && sess->pdu_session_ref && !strcmp(sess->pdu_session_ref,reference) ? sess : NULL;
}
static void native_home_created(smf_sess_t *sess,ogs_sbi_stream_t *stream)
{
    struct smf_n26_native_s *s=native_stage(sess);ogs_sbi_message_t m={0};ogs_sbi_header_t h={0};
    OpenAPI_pdu_session_created_data_t *data;
    s->stream_id=ogs_sbi_id_from_stream(stream);
    data=s->idle_created ? s->idle_created : smf_n26_plane_home_created(sess,s->plane,NF_INSTANCE_ID(ogs_sbi_self()->nf_instance));
    if(!data){native_unknown(sess,"Prepared home N16 members unavailable; cleanup owner retained");return;}
    h.service.name=OpenAPI_service_name_ToString(OpenAPI_service_name_nsmf_pdusession);
    h.api.version=(char *)OGS_SBI_API_V1;h.resource.component[0]=(char *)OGS_SBI_RESOURCE_NAME_PDU_SESSIONS;
    h.resource.component[1]=s->reference;
    m.http.location=ogs_sbi_server_uri(ogs_sbi_server_from_stream(stream),&h);m.PduSessionCreatedData=data;
    ogs_sbi_server_send_response(stream,ogs_sbi_build_response(&m,201));
    ogs_free(m.http.location);OpenAPI_pdu_session_created_data_free(data);s->idle_created=NULL;s->stream_id=OGS_INVALID_POOL_ID;
}
static bool native_home_ebis(smf_sess_t *sess,OpenAPI_list_t *list)
{
    unsigned seen=0;OpenAPI_lnode_t *node;smf_bearer_t *b;
    if(!list || list->count!=ogs_list_count(&sess->bearer_list))return false;
    OpenAPI_list_for_each(list,node) {
        double value=node->data ? *(double *)node->data : 0;unsigned ebi;
        if(!(value>=5 && value<=15))return false;
        ebi=(unsigned)value;if(!(value>=ebi && value<=ebi) || (seen&(1u<<ebi)))return false;
        seen|=1u<<ebi;
    }
    ogs_list_for_each(&sess->bearer_list,b)if(b->ebi<5 || b->ebi>15 || !(seen&(1u<<b->ebi)))return false;
    return true;
}
static bool native_home_sbi(ogs_sbi_stream_t *stream,ogs_sbi_message_t *m)
{
    OpenAPI_pdu_session_create_data_t *r=m->PduSessionCreateData;
    OpenAPI_hsmf_update_data_t *u=m->HsmfUpdateData;
    struct smf_n26_native_s *s;smf_sess_t *sess=NULL;
    if(r && r->pgw_s8c_fteid && (!r->is_ho_preparation_indication || r->ho_preparation_indication)) {
        ogs_gtp2_f_teid_t cp={0};uint8_t bytes[14],digest[32];int size;uint32_t ip;uint64_t teid;char *end;
        cJSON *json=NULL;char *text=NULL;OpenAPI_tunnel_info_t *t=r->vcn_tunnel_info;
        if(!m->h.resource.component[0] || strcmp(m->h.resource.component[0],OGS_SBI_RESOURCE_NAME_PDU_SESSIONS) ||
            !m->h.method || strcmp(m->h.method,OGS_SBI_HTTP_METHOD_POST) || m->h.resource.component[1] ||
            strlen(r->pgw_s8c_fteid)!=20 || !r->supi || !r->dnn || !r->s_nssai ||
            !r->vsmf_id || !*r->vsmf_id || !r->vsmf_pdu_session_uri || !*r->vsmf_pdu_session_uri ||
            !t || !t->ipv4_addr || t->ipv6_addr || !t->gtp_teid || strlen(t->gtp_teid)>8 ||
            ogs_ipv4_from_string(&ip,t->ipv4_addr)!=OGS_OK || !ip)goto rejected;
        size=ogs_base64_decode_to_buffer(bytes,sizeof(bytes),r->pgw_s8c_fteid);
        if(size!=13 || bytes[0]!=87 || bytes[1] || bytes[2]!=9 || bytes[3])goto rejected;
        memcpy(&cp,bytes+4,9);
        if(!cp.ipv4 || cp.ipv6 || cp.interface_type!=OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C ||
            !cp.teid || !ogs_gtp_self()->gtpc_addr || ogs_gtp_self()->gtpc_addr6 ||
            cp.addr!=ogs_gtp_self()->gtpc_addr->sin.sin_addr.s_addr)goto rejected;
        teid=strtoull(t->gtp_teid,&end,16);if(!*t->gtp_teid || *end || !teid || teid>UINT32_MAX)goto rejected;
        sess=smf_sess_find_by_teid(be32toh(cp.teid));
        if(!sess || !smf_self()->n26 || !sess->epc || !sess->n26 || !sess->policy_n7 || !sess->psi ||
            sess->policy_psi_internal || HOME_ROUTED_ROAMING_IN_VSMF(sess) ||
            (r->is_pdu_session_id && r->pdu_session_id!=sess->psi) ||
            sess->session.session_type!=OGS_PDU_SESSION_TYPE_IPV4 ||
            (sess->session.ssc_mode && sess->session.ssc_mode!=OGS_SSC_MODE_1) ||
            r->an_type!=OpenAPI_access_type_3GPP_ACCESS || r->rat_type!=OpenAPI_rat_type_NR ||
            (r->eps_interworking_ind && r->eps_interworking_ind!=OpenAPI_eps_interworking_indication_WITH_N26) ||
            strcmp(smf_ue_find_by_id(sess->smf_ue_id)->supi,r->supi) ||
            (strcmp(sess->session.name,r->dnn) && !smf_n26_home_dnn_matches(sess,r->dnn)) ||
            r->s_nssai->sst!=sess->s_nssai.sst || ogs_s_nssai_sd_from_string(r->s_nssai->sd).v!=sess->s_nssai.sd.v ||
            !native_home_ebis(sess,r->eps_bearer_id))goto rejected;
        json=OpenAPI_pdu_session_create_data_convertToJSON(r);text=json ? cJSON_PrintUnformatted(json) : NULL;
        if(!text){cJSON_Delete(json);goto rejected;}
        native_digest(text,strlen(text),digest);cJSON_free(text);cJSON_Delete(json);s=native_stage(sess);
        if(s && s->home && s->phase==NATIVE_PREPARED &&
            sess->n26_operation->phase==SMF_N26_OP_N4_PENDING && !memcmp(s->request_digest,digest,32)) {
            native_home_created(sess,stream);return true;
        }
        if(smf_n26_operation_busy(sess) || sess->n26_switching || !smf_n26_operation_begin(sess,false))goto rejected;
        s=ogs_calloc(1,sizeof(*s));sess->n26_operation->native=s;s->home=true;s->idle_home=!r->is_ho_preparation_indication;
        memcpy(s->request_digest,digest,32);s->prepared_qos=sess->session.qos;s->prepared_ambr=sess->session.ambr;
        s->home_callback=ogs_strdup(r->vsmf_pdu_session_uri);s->visited_id=ogs_strdup(r->vsmf_id);
        s->stream_id=ogs_sbi_id_from_stream(stream);s->downlink_ip.ipv4=1;s->downlink_ip.len=4;
        s->downlink_ip.addr=ip;s->downlink_teid=teid;
        s->reference=ogs_msprintf("ho-%u-%llu-%s",sess->id,(unsigned long long)sess->n26_operation->generation,
            NF_INSTANCE_ID(ogs_sbi_self()->nf_instance));
        s->plane=smf_n26_plane_new(sess,OGS_PFCP_3GPP_INTERFACE_TYPE_N9_FOR_ROAMING);
        if(!s->plane) {
            native_error(sess,409,"Home preparation unavailable before N4 dispatch");
            sess->n26_operation->phase=SMF_N26_OP_COMMITTED;sess->n26_switching=false;smf_n26_operation_free(sess);return true;
        }
        if(!native_packet(sess,NATIVE_WAIT_PREPARE))native_unknown(sess,"Home N9 preparation dispatch unconfirmed");
        return true;
    }
    if(!m->h.resource.component[0] || strcmp(m->h.resource.component[0],OGS_SBI_RESOURCE_NAME_PDU_SESSIONS) ||
        !m->h.resource.component[1] || strncmp(m->h.resource.component[1],"ho-",3))return false;
    sess=smf_n26_native_find_home_ref(m->h.resource.component[1]);s=native_stage(sess);
    if(sess && (!s || (s->home && s->phase==NATIVE_COMMITTED)) &&
        (!u || !u->is_ho_preparation_indication))return false; /* ordinary N16 lifecycle */
    if(!s || !s->home) {ogs_sbi_server_send_error(stream,404,m,"Home preparation reference unavailable",NULL,NULL);return true;}
    if(!m->h.method || strcmp(m->h.method,OGS_SBI_HTTP_METHOD_POST) || !m->h.resource.component[2] ||
        strcmp(m->h.resource.component[2],OGS_SBI_RESOURCE_NAME_MODIFY) || !u ||
        u->request_indication!=OpenAPI_request_indication_PDU_SES_MOB || !u->is_ho_preparation_indication ||
        u->ho_preparation_indication || u->n1_sm_info_from_ue ||
        u->qos_flows_rel_notify_list || u->revoke_ebi_list)goto rejected;
    if(!u->cause) {
        if(!native_home_ebis(sess,u->eps_bearer_id) || u->rat_type!=OpenAPI_rat_type_NR ||
            u->an_type!=OpenAPI_access_type_3GPP_ACCESS || !u->ue_location || !u->ue_location->nr_location ||
            (u->vsmf_id && strcmp(u->vsmf_id,s->visited_id)) || u->vcn_tunnel_info)goto rejected;
        if(s->phase==NATIVE_COMMITTED){ogs_sbi_send_http_status_no_content(stream);return true;}
        if(s->phase!=NATIVE_PREPARED || sess->n26_operation->phase!=SMF_N26_OP_N4_PENDING ||
            !ogs_sbi_parse_nr_location(&sess->nr_tai,&sess->nr_cgi,u->ue_location->nr_location))goto rejected;
        s->stream_id=ogs_sbi_id_from_stream(stream);s->phase=NATIVE_POLICY_COMMIT;s->policy_started=true;
        if(!smf_policy_start_access_update(sess,false))native_unknown(sess,"Home Notify access policy dispatch unconfirmed");
        return true;
    }
    if((u->cause!=OpenAPI_cause_HO_CANCEL && u->cause!=OpenAPI_cause_HO_FAILURE) ||
        !u->eps_bearer_id || u->eps_bearer_id->count || u->vcn_tunnel_info || s->policy_started)goto rejected;
    if(s->phase==NATIVE_ABORTED){ogs_sbi_send_http_status_no_content(stream);return true;}
    if(s->phase!=NATIVE_PREPARED && s->phase!=NATIVE_UNKNOWN)goto rejected;
    s->stream_id=ogs_sbi_id_from_stream(stream);s->phase=NATIVE_ABORTING;
    if(!native_packet(sess,NATIVE_WAIT_ABORT))native_unknown(sess,"Home prepared N9 cleanup dispatch unconfirmed");
    return true;
rejected:
    ogs_sbi_server_send_error(stream,409,m,"Home handover preparation ownership/preconditions unavailable",NULL,NULL);return true;
}
