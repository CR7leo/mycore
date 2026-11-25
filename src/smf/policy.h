/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SMF_POLICY_H
#define SMF_POLICY_H
#include "context.h"

enum {
    SMF_POLICY_EPS_CREATE = 10001,
    SMF_POLICY_EPS_DELETE,
    SMF_POLICY_ACCESS_UPDATE,
};
static inline uint8_t smf_policy_arp_from_eps(uint8_t value)
{
    return value == OGS_EPC_PRE_EMPTION_ENABLED ?
        OGS_5GC_PRE_EMPTION_ENABLED : OGS_5GC_PRE_EMPTION_DISABLED;
}
static inline uint8_t smf_policy_arp_to_eps(uint8_t value)
{
    return value == OGS_5GC_PRE_EMPTION_ENABLED ?
        OGS_EPC_PRE_EMPTION_ENABLED : OGS_EPC_PRE_EMPTION_DISABLED;
}
bool smf_policy_prepare_eps(smf_sess_t *sess);
const char *smf_policy_callback_ref(smf_sess_t *sess);
smf_sess_t *smf_policy_find_by_callback_ref(const char *reference);
OpenAPI_eutra_location_t *smf_policy_build_eutra_location(smf_sess_t *sess);
bool smf_policy_start_access_update(smf_sess_t *sess, bool to_eps);
bool smf_policy_handle_response(smf_sess_t *sess, int state, ogs_sbi_message_t *message);
#endif
