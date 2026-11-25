/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef MME_N26_H
#define MME_N26_H
#include "mme-context.h"
int mme_n26_open(void);
bool mme_n26_tau(mme_ue_t *ue, ogs_nas_eps_tracking_area_update_request_t *req,
        ogs_pkbuf_t *nas, uint8_t security_type);
uint8_t mme_n26_ula(mme_ue_t *ue);
int mme_n26_complete(mme_ue_t *ue);
int mme_n26_handover_required(enb_ue_t *source,
        const S1AP_TargetID_t *target, const S1AP_Cause_t *cause,
        const S1AP_Source_ToTarget_TransparentContainer_t *container);
int mme_n26_source_complete(mme_ue_t *ue, ogs_gtp_xact_t *xact);
void mme_n26_source_delete_response(mme_ue_t *ue, mme_sess_t *sess,
        ogs_pool_id_t xact_id, bool accepted);
void mme_n26_source_delete_timeout(mme_sess_t *sess, ogs_pool_id_t xact_id);
void mme_n26_source_s1_timeout(enb_ue_t *radio);
bool mme_n26_source_s1_complete(mme_ue_t *ue, enb_ue_t *radio);
ogs_pkbuf_t *mme_n26_build_forward_relocation_request(mme_ue_t *ue,
        const ogs_gtp2_f_teid_t *sender, const ogs_gtp2_f_teid_t *sgw,
        const S1AP_TargetID_t *target_id, const S1AP_Cause_t *cause,
        const S1AP_Source_ToTarget_TransparentContainer_t *container);
#endif
