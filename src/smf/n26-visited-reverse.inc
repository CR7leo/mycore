/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Included in n26.c after the normal V-SMF coordinator. Freeze the complete
 * standard N16 cache; cancellation has no speculative remote/N4 changes. */
static bool visited_reverse_owner(smf_sess_t *sess)
{
    struct smf_n26_visited_s *v=sess->n26_visited;ogs_pkbuf_t *now,*resources;bool same;
    if(!v || !v->reverse || v->sess_id!=sess->id || !sess->n26_operation ||
        sess->n26_operation->owner_sess_id!=sess->id || sess->n26_operation->source_epc ||
        sess->n26_operation->generation!=v->generation ||
        sess->n26_operation->phase==SMF_N26_OP_UNKNOWN || sess->n26_operation->phase==SMF_N26_OP_MANUAL_BLOCKED ||
        sess->smf_n4_seid!=sess->n26_operation->cp_seid || sess->upf_n4_seid!=sess->n26_operation->up_seid ||
        sess->pfcp_node->remote_recovery!=v->recovery || ogs_get_monotonic_time()>v->deadline)return false;
    now=smf_n26_s8_visited_context(sess);resources=source_plane(sess);
    same=now && resources && now->len==v->reverse_context->len && !memcmp(now->data,v->reverse_context->data,now->len) &&
        resources->len==sess->n26_operation->source_pfcp->len &&
        !memcmp(resources->data,sess->n26_operation->source_pfcp->data,resources->len);
    if(now)ogs_pkbuf_free(now);
    if(resources)ogs_pkbuf_free(resources);
    return same;
}
static void visited_reverse_retrieved(smf_sess_t *sess,ogs_sbi_stream_t *stream)
{
    struct smf_n26_visited_s *v=sess->n26_visited;ogs_sbi_message_t m={0};ogs_sbi_header_t h={0};
    OpenAPI_sm_context_retrieved_data_t data={0};char *text=encode(v->reverse_context);
    h.service.name=OpenAPI_service_name_ToString(OpenAPI_service_name_nsmf_pdusession);h.api.version=(char *)OGS_SBI_API_V1;
    h.resource.component[0]=(char *)OGS_SBI_RESOURCE_NAME_SM_CONTEXTS;h.resource.component[1]=v->reverse_reference;
    m.http.location=ogs_sbi_server_uri(ogs_sbi_server_from_stream(stream),&h);
    data.ue_eps_pdn_connection=text;m.SmContextRetrievedData=&data;
    ogs_sbi_server_send_response(stream,ogs_sbi_build_response(&m,200));ogs_free(text);ogs_free(m.http.location);
}
static bool visited_reverse_sbi(ogs_sbi_stream_t *stream,ogs_sbi_message_t *m)
{
    smf_sess_t *sess;struct smf_n26_visited_s *v;OpenAPI_sm_context_update_data_t *u=m->SmContextUpdateData;
    if(m->SmContextRetrieveData && m->SmContextRetrieveData->target_mme_cap &&
        m->SmContextRetrieveData->sm_context_type==OpenAPI_sm_context_type_EPS_PDN_CONNECTION && m->h.resource.component[1]) {
        ogs_pkbuf_t *context;cJSON *json;char *text;uint8_t digest[32];
        sess=smf_sess_find_by_sm_context_ref(m->h.resource.component[1]);
        if(!sess || !HOME_ROUTED_ROAMING_IN_VSMF(sess))return false;
        json=OpenAPI_sm_context_retrieve_data_convertToJSON(m->SmContextRetrieveData);text=json ? cJSON_PrintUnformatted(json) : NULL;
        if(!text){cJSON_Delete(json);goto rejected;}
        visited_digest(text,strlen(text),digest);cJSON_free(text);cJSON_Delete(json);v=sess->n26_visited;
        if(v && v->reverse && v->phase==V_REVERSE_PREPARED && !memcmp(v->digest,digest,32) && visited_reverse_owner(sess)) {
            visited_reverse_retrieved(sess,stream);return true;
        }
        if(!smf_self()->n26 || sess->n26_switching || sess->n26_importing || smf_n26_operation_busy(sess) ||
            !(context=smf_n26_s8_visited_context(sess)))goto rejected;
        if(!smf_n26_operation_begin(sess,true)){ogs_pkbuf_free(context);goto rejected;}
        smf_n26_visited_free(sess);v=ogs_calloc(1,sizeof(*v));sess->n26_visited=v;
        v->reverse=true;v->phase=V_REVERSE_PREPARED;v->generation=sess->n26_operation->generation;
        v->sess_id=sess->id;v->recovery=sess->pfcp_node->remote_recovery;v->reverse_context=context;
        v->deadline=sess->n26_operation->started+sess->n26_operation->budget;memcpy(v->digest,digest,32);
        v->reverse_reference=ogs_msprintf("ho-%u-%llu-%s",sess->id,(unsigned long long)v->generation,NF_INSTANCE_ID(ogs_sbi_self()->nf_instance));
        visited_reverse_retrieved(sess,stream);return true;
    }
    if(!m->h.resource.component[0] || strcmp(m->h.resource.component[0],OGS_SBI_RESOURCE_NAME_SM_CONTEXTS) || !m->h.resource.component[1])return false;
    sess=smf_n26_visited_find_ref(m->h.resource.component[1]);
    if(!sess)sess=smf_sess_find_by_sm_context_ref(m->h.resource.component[1]);
    v=sess ? sess->n26_visited : NULL;if(!v || !v->reverse)return false;
    /* A confirmed cancellation retires only this operation URI. Ordinary
     * source NAS/AF/release continues at the original context. A delayed
     * handover-only release still has no permission to delete that source. */
    if(v->phase==V_ABORTED && strcmp(m->h.resource.component[1],v->reverse_reference) &&
        (!m->SmContextReleaseData || !m->SmContextReleaseData->is_vsmf_release_only || !m->SmContextReleaseData->vsmf_release_only))return false;
    if(u && u->ho_state==OpenAPI_ho_state_CANCELLED && !strcmp(m->h.resource.component[1],v->reverse_reference)) {
        if(v->phase==V_ABORTED){ogs_sbi_send_http_status_no_content(stream);return true;}
        if(v->phase!=V_REVERSE_PREPARED || !visited_reverse_owner(sess))goto rejected;
        v->phase=V_ABORTED;sess->n26_operation->phase=SMF_N26_OP_COMMITTED;sess->n26_switching=false;
        ogs_timer_stop(sess->n26_operation->deadline_timer);ogs_sbi_send_http_status_no_content(stream);
        ogs_info("N26 reverse visited complete mapping cancelled; original NR resources unchanged");return true;
    }
    if(m->SmContextReleaseData && m->SmContextReleaseData->is_vsmf_release_only && m->SmContextReleaseData->vsmf_release_only &&
        m->SmContextReleaseData->cause==OpenAPI_cause_PDU_SESSION_HANDED_OVER &&
        !strcmp(m->h.resource.component[1],sess->sm_context_ref)) {
        if(v->phase!=V_REVERSE_PREPARED || !visited_reverse_owner(sess))goto rejected;
        v->stream_id=ogs_sbi_id_from_stream(stream);v->phase=V_REVERSE_DELETING;
        if(smf_5gc_pfcp_send_session_deletion_request(sess,NULL,OGS_PFCP_DELETE_TRIGGER_N26_VSMF_ONLY)!=OGS_OK)
            visited_unknown(sess,"reverse visited-only release dispatch unconfirmed");
        return true;
    }
rejected:
    ogs_sbi_server_send_error(stream,409,m,"Complete reverse visited context/ownership unavailable",NULL,NULL);return true;
}
