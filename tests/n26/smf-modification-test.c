/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "gsm-handler.h"
#include "n26.h"

int main(void)
{
    smf_sess_t sess;
    smf_bearer_t bearer;
    smf_pf_t existing;
    ogs_nas_5gs_pdu_session_modification_request_t request;
    ogs_nas_qos_rule_t rule;
    uint8_t mapped[] = {0x50, 0, 1, 0x80, 0x60, 0, 1, 0x80};
    int i;
    ogs_core_initialize();
    ogs_log_install_domain(&__smf_log_domain, "smf", OGS_LOG_WARN);
    ogs_log_install_domain(&__gsm_log_domain, "gsm", OGS_LOG_WARN);
    ogs_log_install_domain(&__ogs_nas_domain, "nas", OGS_LOG_WARN);
    memset(&sess, 0, sizeof(sess));
    memset(&bearer, 0, sizeof(bearer));
    memset(&existing, 0, sizeof(existing));
    memset(&request, 0, sizeof(request));
    memset(&rule, 0, sizeof(rule));
    ogs_list_init(&sess.bearer_list);
    ogs_list_init(&bearer.pf_list);
    bearer.qfi = 1; bearer.ebi = 5; bearer.qos.index = 9;
    existing.identifier = 3; existing.ipfw_rule.proto = 6;
    ogs_list_add(&sess.bearer_list, &bearer);
    ogs_list_add(&bearer.pf_list, &existing);
    rule.identifier = 1;
    rule.code = OGS_NAS_QOS_CODE_MODIFY_EXISTING_QOS_RULE_AND_REPLACE_ALL_PACKET_FILTERS;
    rule.num_of_packet_filter = 2;
    rule.flow.identifier = 1;
    for (i = 0; i < 2; i++) {
        rule.pf[i].identifier = i + 1;
        rule.pf[i].direction = OGS_NAS_QOS_DIRECTION_BIDIRECTIONAL;
        rule.pf[i].content.num_of_component = 1;
        rule.pf[i].content.length = 1;
        rule.pf[i].content.component[0].type = OGS_PACKET_FILTER_MATCH_ALL;
    }
    /* Invalid second filter: reject before removing the existing filter or
     * converting an out-of-range prefix into a netmask. */
    rule.pf[1].content.length = 18;
    rule.pf[1].content.component[0].type = OGS_PACKET_FILTER_IPV6_REMOTE_ADDRESS_PREFIX_LENGTH_TYPE;
    rule.pf[1].content.component[0].ipv6.prefixlen = 129;
    request.presencemask = OGS_NAS_5GS_PDU_SESSION_MODIFICATION_REQUEST_REQUESTED_QOS_RULES_PRESENT;
    ogs_assert(OGS_OK == ogs_nas_build_qos_rules(&request.requested_qos_rules, &rule, 1));
    ogs_assert(gsm_validate_qos_modification(&sess, &request) == OGS_5GSM_CAUSE_INVALID_MANDATORY_INFORMATION);
    ogs_assert(ogs_list_count(&bearer.pf_list) == 1);
    ogs_assert(ogs_list_first(&bearer.pf_list) == &existing);
    ogs_assert(existing.identifier == 3 && existing.ipfw_rule.proto == 6);
    ogs_assert(bearer.qos.index == 9);
    ogs_free(request.requested_qos_rules.buffer);
    request.mapped_eps_bearer_contexts.buffer = mapped;
    request.mapped_eps_bearer_contexts.length = sizeof(mapped);
    ogs_assert(smf_n26_validate_mapped_delete(&sess, &request.mapped_eps_bearer_contexts) == OGS_5GSM_CAUSE_INVALID_MAPPED_EPS_BEARER_IDENTITY);
    ogs_assert(!sess.n26_mapping_deleted);
    request.mapped_eps_bearer_contexts.length = 4;
    ogs_assert(!smf_n26_validate_mapped_delete(&sess, &request.mapped_eps_bearer_contexts));
    ogs_assert(smf_n26_apply_mapped_command(&sess, &request.mapped_eps_bearer_contexts));
    ogs_assert(sess.n26_mapping_deleted);
    ogs_assert(smf_n26_apply_mapped_command(&sess, &request.mapped_eps_bearer_contexts));
    ogs_assert(bearer.ebi == 5 && bearer.qfi == 1);
    ogs_core_terminate();
    return 0;
}
