/* SPDX-License-Identifier: AGPL-3.0-or-later */
#if !defined(OGS_GTP_INSIDE) && !defined(OGS_GTP_COMPILATION)
#error "This header cannot be included directly."
#endif
#ifndef OGS_GTP2_N26_H
#define OGS_GTP2_N26_H
#ifdef __cplusplus
extern "C" {
#endif

/* TS 29.274 8.38, type 107. Authentication vectors are never exported. */
#define OGS_GTP2_N26_MM_CONTEXT_MAX_LEN 256
#define OGS_GTP2_N26_CAPABILITY_MAX_LEN 16
typedef struct ogs_gtp2_n26_mm_context_s {
    uint8_t ksi, integrity_algorithm, cipher_algorithm;
    uint32_t ul_count, dl_count; /* last verified UL, next DL; host order */
    uint8_t kasme[OGS_SHA256_DIGEST_SIZE];
    bool nh_present;
    uint8_t nh[OGS_SHA256_DIGEST_SIZE], ncc;
    bool subscribed_ambr_present;
    uint32_t subscribed_ambr_ul, subscribed_ambr_dl; /* kbit/s */
    uint8_t ue_capability_len;
    uint8_t ue_capability[OGS_GTP2_N26_CAPABILITY_MAX_LEN];
    uint8_t nr_capability_len;
    uint8_t nr_capability[OGS_GTP2_N26_CAPABILITY_MAX_LEN];
    uint8_t access_restriction, eps_context_type; /* ENSCT: 1 native, 2 mapped */
} ogs_gtp2_n26_mm_context_t;

int ogs_gtp2_build_n26_mm_context(ogs_tlv_octet_t *tlv,
        const ogs_gtp2_n26_mm_context_t *context, void *buffer, size_t capacity);
int ogs_gtp2_parse_n26_mm_context(ogs_gtp2_n26_mm_context_t *context,
        const ogs_tlv_octet_t *tlv);
/* Complete type-109 IE, including its TLV header, for ueEpsPdnConnection. */
ogs_pkbuf_t *ogs_gtp2_n26_pack_pdn(const ogs_gtp2_tlv_pdn_connection_t *pdn);
int ogs_gtp2_n26_unpack_pdn(ogs_gtp2_tlv_pdn_connection_t *pdn,
        ogs_pkbuf_t *packet);
#ifdef __cplusplus
}
#endif
#endif
