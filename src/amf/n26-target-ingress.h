/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef AMF_N26_TARGET_INGRESS_H
#define AMF_N26_TARGET_INGRESS_H
#include "n26-target.h"
#define AMF_N26_TARGET_SDM_STATE 66
typedef struct amf_n26_target_ingress_s amf_n26_target_ingress_t;
typedef enum {AMF_N26_INGRESS_AM_DATA,AMF_N26_INGRESS_SMF_SELECT,
    AMF_N26_INGRESS_SUBSCRIBED} amf_n26_target_ingress_phase_t;
/* Consumes input only on true. This first live leg performs read-only SDM
 * admission. Until mapped NAS/SMF/RAN coordination exists, it still finishes
 * with explicit Cause68 and removes local quarantine contexts, never Cause16. */
bool amf_n26_target_ingress_start(ogs_gtp_xact_t *xact,amf_n26_handover_request_t *input);
void amf_n26_target_ingress_free(amf_n26_target_ingress_t *ingress);
/* Owns/removes the SBI transaction after snapshotting its generation token.
 * NULL message is the real client wait/discovery failure path. */
void amf_n26_target_ingress_sbi_result(ogs_sbi_xact_t *xact,ogs_sbi_message_t *message);
amf_n26_target_ingress_phase_t amf_n26_target_ingress_phase(const amf_n26_target_ingress_t *ingress);
#endif
