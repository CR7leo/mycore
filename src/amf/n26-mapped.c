/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "n26-mapped.h"

static bool select_algorithm(const uint8_t *order,int count,uint8_t mask,bool integrity,uint8_t *selected)
{
    int i;
    if(count<1 || count>OGS_MAX_NUM_OF_ALGORITHM)return false;
    for(i=0;i<count;i++) {
        uint8_t a=order[i];
        if(a>3 || (integrity && !a))continue;
        if(mask&(0x80u>>a)){*selected=a;return true;}
    }
    return false;
}

void amf_n26_mapped_free(amf_n26_mapped_t *mapped)
{
    volatile uint8_t *p=(volatile uint8_t *)mapped;size_t i;
    if(!mapped)return;
    for(i=0;i<sizeof(*mapped);i++)p[i]=0;
    ogs_free(mapped);
}

amf_n26_mapped_t *amf_n26_mapped_new(const ogs_gtp2_n26_mm_context_t *eps,const amf_context_t *policy)
{
    amf_n26_mapped_t *m;ogs_pkbuf_t *body;
    if(!eps || !policy || !eps->nh_present || eps->ncc>7 || eps->ksi>6 ||
        eps->ue_capability_len<2 || (eps->nr_capability_len && eps->nr_capability_len!=2) ||
        !eps->integrity_algorithm || eps->integrity_algorithm>3 || eps->cipher_algorithm>3 ||
        (eps->eps_context_type!=1 && eps->eps_context_type!=2))return NULL;
    m=ogs_calloc(1,sizeof(*m));if(!m)return NULL;
    m->eutra_ea=eps->ue_capability[0];m->eutra_ia=eps->ue_capability[1];
    /* The specified normal default when source EPS has no NR capability IE. */
    m->nr_ea=eps->nr_capability_len ? eps->nr_capability[0] : 0xe0;
    m->nr_ia=eps->nr_capability_len ? eps->nr_capability[1] : 0x60;
    if(!select_algorithm(policy->integrity_order,policy->num_of_integrity_order,m->nr_ia,true,&m->nia) ||
        !select_algorithm(policy->ciphering_order,policy->num_of_ciphering_order,m->nr_ea,false,&m->nea))goto fail;
    m->ksi=eps->ksi;m->eps_ncc=eps->ncc;m->eps_int=eps->integrity_algorithm;m->eps_enc=eps->cipher_algorithm;
    ogs_kdf_kamf_from_kasme_handover(eps->kasme,eps->nh,m->kamf);
    ogs_kdf_nas_5gs(OGS_KDF_NAS_INT_ALG,m->nia,m->kamf,m->knas_int);
    ogs_kdf_nas_5gs(OGS_KDF_NAS_ENC_ALG,m->nea,m->kamf,m->knas_enc);
    ogs_kdf_kgnb_and_kn3iwf(m->kamf,UINT32_MAX,OGS_ACCESS_TYPE_3GPP,m->temporary_kgnb);
    ogs_kdf_nh_gnb(m->kamf,m->temporary_kgnb,m->next_nh);
    m->nasc[4]=(m->nea<<4)|m->nia;
    m->nasc[5]=(m->eps_ncc<<4)|0x08|m->ksi;
    /* Integrity covers the four value octets AFTER the MAC. This special
     * COUNT is a calculation input, never the stored normal NAS counter. */
    body=ogs_pkbuf_alloc(NULL,16);if(!body)goto fail;
    ogs_pkbuf_reserve(body,8);ogs_pkbuf_put_data(body,m->nasc+4,4);
    ogs_nas_mac_calculate(m->nia,m->knas_int,UINT32_MAX,OGS_ACCESS_TYPE_3GPP,
        OGS_NAS_SECURITY_DOWNLINK_DIRECTION,body,m->nasc);
    ogs_pkbuf_free(body);return m;
fail:
    amf_n26_mapped_free(m);return NULL;
}

bool amf_n26_mapped_install(amf_ue_t *ue,amf_n26_mapped_t *m)
{
    if(!ue || !m || ue->n26_mapped || ue->security_context_available || ue->n26_target)return false;
    memcpy(ue->kamf,m->kamf,sizeof(ue->kamf));memcpy(ue->knas_int,m->knas_int,sizeof(ue->knas_int));
    memcpy(ue->knas_enc,m->knas_enc,sizeof(ue->knas_enc));memcpy(ue->kgnb,m->temporary_kgnb,sizeof(ue->kgnb));
    /* Stored NH/NCC is the NEXT pair. NGAP sends the separate temporary key
     * with NCC=0, not this pair and not the NH received from source EPS. */
    memcpy(ue->nh,m->next_nh,sizeof(ue->nh));ue->nhcc=1;
    ue->nas.amf.tsc=ue->nas.ue.tsc=1;ue->nas.amf.ksi=ue->nas.ue.ksi=m->ksi;
    ue->selected_int_algorithm=m->nia;ue->selected_enc_algorithm=m->nea;
    ue->n26_eps_int=m->eps_int;ue->n26_eps_enc=m->eps_enc;
    ue->ue_security_capability.nr_ea=m->nr_ea;ue->ue_security_capability.nr_ia=m->nr_ia;
    ue->ue_security_capability.eutra_ea=m->eutra_ea;ue->ue_security_capability.eutra_ia=m->eutra_ia;
    ue->ue_security_capability.length=4;
    ue->ul_count.i32=0;ue->dl_count=1;ue->mac_failed=0;
    ue->security_context_available=1;ue->n26_mapped=m;return true;
}
