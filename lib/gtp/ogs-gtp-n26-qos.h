/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef OGS_GTP_N26_QOS_H
#define OGS_GTP_N26_QOS_H

/* Compare the source's representable GTP QoS without changing the
 * bps-precision policy/QER values held by their original owners. */
static inline bool ogs_gtp2_n26_qos_same_wire(
        const ogs_gtp2_bearer_qos_t *authoritative,
        const ogs_gtp2_bearer_qos_t *received)
{
    uint8_t bytes[GTP2_BEARER_QOS_LEN];ogs_tlv_octet_t wire={0};
    ogs_gtp2_bearer_qos_t source=*authoritative,encoded;
    if(ogs_gtp2_build_bearer_qos(&wire,&source,bytes,sizeof(bytes))!=GTP2_BEARER_QOS_LEN ||
        ogs_gtp2_parse_bearer_qos(&encoded,&wire)!=GTP2_BEARER_QOS_LEN)return false;
    return received->qci==encoded.qci && received->priority_level==encoded.priority_level &&
        received->pre_emption_capability==encoded.pre_emption_capability &&
        received->pre_emption_vulnerability==encoded.pre_emption_vulnerability &&
        received->ul_gbr==encoded.ul_gbr && received->dl_gbr==encoded.dl_gbr &&
        received->ul_mbr==encoded.ul_mbr && received->dl_mbr==encoded.dl_mbr;
}
#endif
