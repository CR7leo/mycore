/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "policy.h"
#include "sbi-path.h"
#include "n26.h"

/* Validate into a detached candidate. An HTTP 200 is not a resource result.
 * This first path handles the single default bearer session rule; decisions
 * requiring a PCC/charging/traffic-control executor must not be ignored. */
static bool access_bitrate(const char *text, uint64_t *result)
{
    const char *p = text;
    char *end;
    double value, multiplier;
    if (!p || *p < '0' || *p > '9') return false;
    while (*p >= '0' && *p <= '9') p++;
    if (*p == '.') {
        p++;
        if (*p < '0' || *p > '9') return false;
        while (*p >= '0' && *p <= '9') p++;
    }
    if (*p++ != ' ') return false;
    if (!strcmp(p, "bps")) multiplier = 1;
    else if (!strcmp(p, "Kbps")) multiplier = 1000;
    else if (!strcmp(p, "Mbps")) multiplier = 1000000;
    else if (!strcmp(p, "Gbps")) multiplier = 1000000000;
    else if (!strcmp(p, "Tbps")) multiplier = 1000000000000;
    else return false;
    errno = 0;
    value = strtod(text, &end);
    if (errno || *end != ' ' || value <= 0 ||
            value > OGS_MAX_BITRATE_NGAP / multiplier) return false;
    *result = (uint64_t)(value * multiplier);
    return *result > 0;
}

static bool apply_access_decision(smf_sess_t *sess,
        OpenAPI_sm_policy_decision_t *decision)
{
    ogs_qos_t qos = sess->session.qos;
    ogs_bitrate_t ambr = sess->session.ambr;
    OpenAPI_lnode_t *node;
    cJSON *encoded, *field;
    smf_bearer_t *bearer;
    bool valid = true;
    if (!decision) return false;
    encoded = OpenAPI_sm_policy_decision_convertToJSON(decision);
    if (!encoded) return false;
    cJSON_ArrayForEach(field, encoded) {
        if (strcmp(field->string, "sessRules") &&
            strcmp(field->string, "policyCtrlReqTriggers") &&
            strcmp(field->string, "suppFeat")) valid = false;
    }
    cJSON_Delete(encoded);
    if (!valid || (decision->sess_rules && decision->sess_rules->count > 1))
        return false;
    OpenAPI_list_for_each(decision->sess_rules, node) {
        OpenAPI_map_t *map = node->data;
        OpenAPI_session_rule_t *rule;
        OpenAPI_authorized_default_qos_t *auth;
        if (!map || !map->key || strcmp(map->key, "1") || !map->value)
            return false;
        rule = map->value;
        if (!rule->sess_rule_id || strcmp(rule->sess_rule_id, map->key) ||
            rule->ref_um_data || rule->is_ref_um_data_null ||
            rule->ref_um_n3g_data || rule->is_ref_um_n3g_data_null ||
            rule->ref_cond_data || rule->is_ref_cond_data_null) return false;
        if (rule->auth_sess_ambr &&
            (!access_bitrate(rule->auth_sess_ambr->uplink, &ambr.uplink) ||
             !access_bitrate(rule->auth_sess_ambr->downlink, &ambr.downlink)))
            return false;
        auth = rule->auth_def_qos;
        if (!auth) continue;
        /* GBR/dynamic QoS characteristics need their own resource path. */
        if (auth->maxbr_ul || auth->is_maxbr_ul_null ||
            auth->maxbr_dl || auth->is_maxbr_dl_null ||
            auth->gbr_ul || auth->is_gbr_ul_null ||
            auth->gbr_dl || auth->is_gbr_dl_null ||
            auth->is_aver_window || auth->is_aver_window_null ||
            auth->is_max_data_burst_vol || auth->is_max_data_burst_vol_null ||
            auth->is_ext_max_data_burst_vol || auth->is_ext_max_data_burst_vol_null)
            return false;
        if (auth->is__5qi) {
            if (auth->_5qi != 5 && auth->_5qi != 6 && auth->_5qi != 7 &&
                auth->_5qi != 8 && auth->_5qi != 9) return false;
            qos.index = auth->_5qi;
        }
        if (auth->arp) {
            if (auth->arp->priority_level < 1 || auth->arp->priority_level > 15 ||
                (auth->arp->preempt_cap != OpenAPI_preemption_capability_NOT_PREEMPT &&
                 auth->arp->preempt_cap != OpenAPI_preemption_capability_MAY_PREEMPT) ||
                (auth->arp->preempt_vuln != OpenAPI_preemption_vulnerability_NOT_PREEMPTABLE &&
                 auth->arp->preempt_vuln != OpenAPI_preemption_vulnerability_PREEMPTABLE)) return false;
            qos.arp.priority_level = auth->arp->priority_level;
            qos.arp.pre_emption_capability =
                auth->arp->preempt_cap == OpenAPI_preemption_capability_MAY_PREEMPT ?
                    OGS_5GC_PRE_EMPTION_ENABLED : OGS_5GC_PRE_EMPTION_DISABLED;
            qos.arp.pre_emption_vulnerability =
                auth->arp->preempt_vuln == OpenAPI_preemption_vulnerability_PREEMPTABLE ?
                    OGS_5GC_PRE_EMPTION_ENABLED : OGS_5GC_PRE_EMPTION_DISABLED;
        }
        if (auth->is_priority_level_null || (auth->is_priority_level &&
            auth->priority_level != qos.arp.priority_level)) return false;
    }
    /* Commit the validated local candidate only. N4/N2/GTP completion remains
     * the caller's responsibility and n26_switching stays closed until then. */
    sess->session.qos = qos;
    sess->session.ambr = ambr;
    bearer = smf_default_bearer_in_sess(sess);
    if (bearer) bearer->qos = qos;
    return true;
}

bool smf_policy_start_access_update(smf_sess_t *sess, bool to_eps)
{
    if (!PCF_SM_POLICY_ASSOCIATED(sess) || sess->policy_access_pending)
        return false;
    sess->policy_access_pending = true;
    sess->n26_switching = true;
    if (sess->n26_operation) sess->n26_operation->phase = SMF_N26_OP_N7_PENDING;
    if (smf_sbi_discover_and_send(OpenAPI_service_name_npcf_smpolicycontrol,
                NULL, smf_npcf_smpolicycontrol_build_update, sess, NULL,
                SMF_POLICY_ACCESS_UPDATE, &to_eps) == OGS_OK)
        return true;
    sess->policy_access_pending = false;
    smf_n26_operation_unknown(sess, "N7 dispatch did not produce a reliable completion");
    return false;
}

bool smf_policy_handle_response(smf_sess_t *sess, int state, ogs_sbi_message_t *message)
{
    if (state != SMF_POLICY_ACCESS_UPDATE) return false;
    if (!sess->policy_access_pending) {
        if (smf_n26_operation_busy(sess))
            ogs_warn("N26 operation[%llu] owns late N7 status[%d]; no resource replay",
                (unsigned long long)sess->n26_operation->generation, message->res_status);
        return true;
    }
    sess->policy_access_pending = false;
    if (sess->n26_operation && sess->n26_operation->phase != SMF_N26_OP_N7_PENDING) {
        smf_n26_operation_unknown(sess, "N7 completion arrived after the operation stopped");
        return true;
    }
    /* Keep the operation gate through N4, including a rejected/unusable
     * response. PCF may already have changed; automatic reverse writes are
     * unsafe until the compensation owner proves its resource state. */
    smf_n26_policy_updated(sess, message->res_status == OGS_SBI_HTTP_STATUS_OK &&
            apply_access_decision(sess, message->SmPolicyDecision));
    return true;
}

OpenAPI_eutra_location_t *smf_policy_build_eutra_location(smf_sess_t *sess)
{
    OpenAPI_eutra_location_t *location = ogs_calloc(1, sizeof(*location));
    location->tai = ogs_calloc(1, sizeof(*location->tai));
    location->tai->plmn_id = ogs_sbi_build_plmn_id(&sess->e_tai.plmn_id);
    location->tai->tac = ogs_msprintf("%04x", sess->e_tai.tac);
    location->ecgi = ogs_calloc(1, sizeof(*location->ecgi));
    location->ecgi->plmn_id = ogs_sbi_build_plmn_id(&sess->e_cgi.plmn_id);
    location->ecgi->eutra_cell_id = ogs_msprintf("%07x", sess->e_cgi.cell_id);
    return location;
}

const char *smf_policy_callback_ref(smf_sess_t *sess)
{
    if (!sess->policy_callback_ref)
        sess->policy_callback_ref = ogs_msprintf("p-%u-%08x-%08x",
                sess->id, ogs_random32(), ogs_random32());
    return sess->policy_callback_ref;
}

smf_sess_t *smf_policy_find_by_callback_ref(const char *reference)
{
    unsigned int id;
    smf_sess_t *sess;
    if (!reference || sscanf(reference, "p-%u-", &id) != 1)
        return NULL;
    sess = smf_sess_find_by_id(id);
    return sess && sess->policy_callback_ref &&
        !strcmp(reference, sess->policy_callback_ref) ? sess : NULL;
}

bool smf_policy_prepare_eps(smf_sess_t *sess)
{
    smf_ue_t *ue = smf_ue_find_by_id(sess->smf_ue_id);
    ogs_sbi_nf_info_t *info;
    ogs_s_nssai_t slice;
    ogs_pco_t pco;
    ogs_tlv_octet_t *input;
    int i, j, k, psi = 0;
    bool found = false;

    if (!ue || sess->gtp_rat_type != OGS_GTP2_RAT_TYPE_EUTRAN ||
            sess->session.session_type != OGS_PDU_SESSION_TYPE_IPV4)
        return false;
    if (!smf_self()->policy_home_present) {
        ogs_error("Fused EPS policy requires an explicit home_plmn_id");
        return false;
    }
    char home[OGS_PLMNIDSTRLEN];
    ogs_plmn_id_to_string(&smf_self()->policy_home_plmn,home);
    if (!ue->supi || strncmp(ue->supi,"imsi-",5) ||
        strncmp(ue->supi+5,home,strlen(home))) {
        ogs_error("EPS policy request does not belong to this home anchor");
        return false;
    }
    sess->home_plmn_id = smf_self()->policy_home_plmn;
    memset(&slice, 0, sizeof(slice));
    slice.sd.v = OGS_S_NSSAI_NO_SD_VALUE;
    ogs_list_for_each(&ogs_sbi_self()->nf_instance->nf_info_list, info) {
        for (j = 0; j < info->smf.num_of_slice; j++)
            for (k = 0; k < info->smf.slice[j].num_of_dnn; k++) {
                if (strcmp(info->smf.slice[j].dnn[k], sess->session.name)) continue;
                if (found && (slice.sst != info->smf.slice[j].s_nssai.sst ||
                    slice.sd.v != info->smf.slice[j].s_nssai.sd.v)) return false;
                slice = info->smf.slice[j].s_nssai;
                found = true;
            }
    }
    if (!found || !slice.sst) return false;
    input = sess->gtp.ue_epco.presence ? &sess->gtp.ue_epco : &sess->gtp.ue_pco;
    if (input->presence && ogs_pco_parse(&pco, input->data, input->len) == input->len) {
        for (i = 0; i < pco.num_of_id; i++) {
            if (pco.ids[i].id != 0x001a) continue;
            if (psi || pco.ids[i].len != 1 || !pco.ids[i].data) return false;
            psi = ((uint8_t *)pco.ids[i].data)[0];
            if (psi < 1 || psi > 15) return false;
        }
    }
    if (psi) {
        smf_sess_t *other = smf_sess_find_by_psi(ue, psi);
        if (other && other != sess) return false;
        sess->policy_psi_internal = false;
    } else {
        /* TS 23.502 4.11.0a.5: network-created identities for a non-5GC
         * NAS UE must be outside the UE-created NAS range 1..15. */
        for (psi = 16; psi <= 255 && smf_sess_find_by_psi(ue, psi); psi++);
        if (psi > 255) return false;
        sess->policy_psi_internal = true;
    }
    sess->psi = psi;
    sess->s_nssai = slice;
    OGS_SBI_FEATURES_SET(sess->smpolicycontrol_features,
            OGS_SBI_NPCF_SMPOLICYCONTROL_DN_AUTHORIZATION);
    return smf_policy_callback_ref(sess) != NULL;
}
