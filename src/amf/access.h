/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef AMF_ACCESS_H
#define AMF_ACCESS_H
#include "context.h"
void amf_access_own(ran_ue_t *ran_ue, amf_sess_t *sess);
void amf_access_prepare(ran_ue_t *ran_ue, amf_sess_t *sess);
void amf_access_release(ran_ue_t *ran_ue);
int amf_access_order(amf_sess_t *sess, ogs_sbi_xact_t *xact);
void amf_access_transaction_removed(ogs_pool_id_t sess_id, ogs_pool_id_t xact_id);
#endif
