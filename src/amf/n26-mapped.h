/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef AMF_N26_MAPPED_H
#define AMF_N26_MAPPED_H
#include "n26.h"
/* Normal EPS-to-5GS connected mobility, TS33.501 8.4.2/8.6.2, TS24.501
 * 9.11.2.9. The NASC is the 8-octet VALUE, without NAS IEI/length. */
typedef struct amf_n26_mapped_s {
    uint8_t kamf[32],knas_int[16],knas_enc[16],temporary_kgnb[32],next_nh[32];
    uint8_t nasc[8];
    uint8_t nia,nea,ksi,eps_ncc,eps_int,eps_enc;
    uint8_t nr_ea,nr_ia,eutra_ea,eutra_ia;
} amf_n26_mapped_t;
amf_n26_mapped_t *amf_n26_mapped_new(const ogs_gtp2_n26_mm_context_t *eps,
        const amf_context_t *policy);
void amf_n26_mapped_free(amf_n26_mapped_t *mapped);
/* Consumes mapped only on true. No NAS/RAN message or session operation is
 * sent. Existing security contexts must not be overwritten by this import. */
bool amf_n26_mapped_install(amf_ue_t *ue,amf_n26_mapped_t *mapped);
#endif
