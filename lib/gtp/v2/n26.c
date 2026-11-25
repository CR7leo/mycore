/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "ogs-gtp.h"

ogs_pkbuf_t *ogs_gtp2_n26_pack_pdn(const ogs_gtp2_tlv_pdn_connection_t *pdn)
{
    ogs_gtp2_context_response_t *wrapper;
    ogs_pkbuf_t *packet;
    if (!pdn || !pdn->presence) return NULL;
    wrapper = ogs_calloc(1, sizeof(*wrapper));
    if (!wrapper) return NULL;
    wrapper->mme_sgsn_amf_ue_eps_pdn_connections[0] = *pdn;
    packet = ogs_tlv_build_msg(&ogs_gtp2_tlv_desc_context_response,
            wrapper, OGS_TLV_MODE_T1_L2_I1);
    ogs_free(wrapper);
    return packet;
}

int ogs_gtp2_n26_unpack_pdn(ogs_gtp2_tlv_pdn_connection_t *pdn,
        ogs_pkbuf_t *packet)
{
    ogs_gtp2_context_response_t *wrapper;
    uint16_t length;
    int r;
    if (!pdn || !packet || packet->len < 4 ||
        packet->data[0] != OGS_GTP2_PDN_CONNECTION_TYPE ||
        (packet->data[3] & 15)) return OGS_ERROR;
    memcpy(&length, packet->data + 1, 2);
    if (be16toh(length) + 4 != packet->len) return OGS_ERROR;
    wrapper = ogs_calloc(1, sizeof(*wrapper));
    if (!wrapper) return OGS_ERROR;
    r = ogs_tlv_parse_msg(wrapper, &ogs_gtp2_tlv_desc_context_response,
            packet, OGS_TLV_MODE_T1_L2_I1);
    if (r == OGS_OK) *pdn = wrapper->mme_sgsn_amf_ue_eps_pdn_connections[0];
    ogs_free(wrapper);
    return r;
}

static void put24(uint8_t *p, uint32_t v)
{
    p[0] = v >> 16; p[1] = v >> 8; p[2] = v;
}
static uint32_t get24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}
static void put32(uint8_t *p, uint32_t v)
{
    v = htobe32(v); memcpy(p, &v, sizeof(v));
}
static uint32_t get32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v)); return be32toh(v);
}

int ogs_gtp2_build_n26_mm_context(ogs_tlv_octet_t *tlv,
        const ogs_gtp2_n26_mm_context_t *c, void *buffer, size_t capacity)
{
    uint8_t *p = buffer;
    size_t n = 41, required;
    if (!tlv || !c || !buffer || c->ksi > 6 ||
        c->integrity_algorithm > 7 || c->cipher_algorithm > 7 ||
        c->ul_count > 0xffffff || c->dl_count > 0xffffff || c->ncc > 7 ||
        c->eps_context_type > 2 ||
        c->ue_capability_len > OGS_GTP2_N26_CAPABILITY_MAX_LEN ||
        c->nr_capability_len > OGS_GTP2_N26_CAPABILITY_MAX_LEN)
        return OGS_ERROR;
    required = 41 + 15 + c->ue_capability_len + c->nr_capability_len +
        (c->nh_present ? 33 : 0) + (c->subscribed_ambr_present ? 8 : 0);
    if (capacity < required) return OGS_ERROR;
    memset(buffer, 0, required);
    p[0] = (4 << 5) | (c->nh_present ? 0x10 : 0) | c->ksi;
    p[2] = (c->subscribed_ambr_present ? 0x80 : 0) |
        (c->integrity_algorithm << 4) | c->cipher_algorithm;
    put24(p + 3, c->dl_count); put24(p + 6, c->ul_count);
    memcpy(p + 9, c->kasme, sizeof(c->kasme));
    if (c->nh_present) {
        memcpy(p + n, c->nh, sizeof(c->nh)); n += sizeof(c->nh);
        p[n++] = c->ncc;
    }
    if (c->subscribed_ambr_present) {
        put32(p + n, c->subscribed_ambr_ul); n += 4;
        put32(p + n, c->subscribed_ambr_dl); n += 4;
    }
    p[n++] = c->ue_capability_len;
    memcpy(p + n, c->ue_capability, c->ue_capability_len);
    n += c->ue_capability_len;
    p[n++] = 0; /* MS capability */
    p[n++] = 0; /* MEI */
    p[n++] = c->access_restriction;
    p[n++] = 0; /* voice preference */
    p[n++] = 0; p[n++] = 0; /* paging capability */
    p[n++] = 0; /* extended restrictions */
    p[n++] = 0; /* additional security capability */
    p[n++] = c->nr_capability_len;
    memcpy(p + n, c->nr_capability, c->nr_capability_len);
    n += c->nr_capability_len;
    p[n++] = 0; p[n++] = 0; /* APN rate control statuses */
    p[n++] = 0; /* core restrictions */
    p[n++] = 0; /* radio capability ID */
    p[n++] = c->eps_context_type;
    ogs_assert(n == required);
    tlv->data = buffer; tlv->len = n; tlv->presence = 1;
    return n;
}

static int skip_field(size_t len, size_t *n, size_t size)
{
    if (*n > len || size > len - *n) return OGS_ERROR;
    *n += size;
    return OGS_OK;
}
static int skip_lv(const uint8_t *p, size_t len, size_t *n, int width)
{
    size_t size;
    if (*n > len || len - *n < width) return OGS_ERROR;
    size = p[(*n)++];
    if (width == 2) size = (size << 8) | p[(*n)++];
    return skip_field(len, n, size);
}

int ogs_gtp2_parse_n26_mm_context(ogs_gtp2_n26_mm_context_t *context,
        const ogs_tlv_octet_t *tlv)
{
    ogs_gtp2_n26_mm_context_t c;
    const uint8_t *p;
    size_t n = 41, len;
    int i, vectors;
    if (!context || !tlv || !tlv->presence || !tlv->data || tlv->len < 41)
        return OGS_ERROR;
    p = tlv->data; len = tlv->len;
    memset(&c, 0, sizeof(c));
    if ((p[0] >> 5) != 4 || (p[0] & 7) == 7 || (p[2] & 15) > 7)
        return OGS_ERROR;
    c.ksi = p[0] & 7; c.integrity_algorithm = (p[2] >> 4) & 7;
    c.cipher_algorithm = p[2] & 15;
    c.dl_count = get24(p + 3); c.ul_count = get24(p + 6);
    memcpy(c.kasme, p + 9, sizeof(c.kasme));
    /* Validate/discard unused quadruplets. Quintuplets and old EPS
     * contexts are not valid in an N26 context sent to an AMF. */
    vectors = (p[1] >> 2) & 7;
    if ((p[1] >> 5) || vectors > 5 || (p[1] & 1)) return OGS_ERROR;
    for (i = 0; i < vectors; i++) {
        if (skip_field(len, &n, 16) != OGS_OK ||
            skip_lv(p, len, &n, 1) != OGS_OK ||
            skip_lv(p, len, &n, 1) != OGS_OK ||
            skip_field(len, &n, 32) != OGS_OK) return OGS_ERROR;
    }
    if ((p[0] & 8) && skip_field(len, &n, 2) != OGS_OK) return OGS_ERROR;
    if (p[0] & 0x10) {
        if (len - n < 33) return OGS_ERROR;
        memcpy(c.nh, p + n, sizeof(c.nh)); n += sizeof(c.nh);
        c.ncc = p[n++] & 7; c.nh_present = true;
    }
    if (p[2] & 0x80) {
        if (len - n < 8) return OGS_ERROR;
        c.subscribed_ambr_ul = get32(p + n); n += 4;
        c.subscribed_ambr_dl = get32(p + n); n += 4;
        c.subscribed_ambr_present = true;
    }
    if ((p[1] & 2) && skip_field(len, &n, 8) != OGS_OK) return OGS_ERROR;
    if (n >= len || p[n] > sizeof(c.ue_capability)) return OGS_ERROR;
    c.ue_capability_len = p[n++];
    if (len - n < c.ue_capability_len) return OGS_ERROR;
    memcpy(c.ue_capability, p + n, c.ue_capability_len);
    n += c.ue_capability_len;
    if (skip_lv(p, len, &n, 1) != OGS_OK ||
        skip_lv(p, len, &n, 1) != OGS_OK || n >= len) return OGS_ERROR;
    c.access_restriction = p[n++];
    if (n == len) goto done; /* Older releases end here. */
    if (skip_lv(p, len, &n, 1) != OGS_OK ||
        skip_lv(p, len, &n, 2) != OGS_OK ||
        skip_lv(p, len, &n, 1) != OGS_OK ||
        skip_lv(p, len, &n, 1) != OGS_OK) return OGS_ERROR;
    if (n >= len || p[n] > sizeof(c.nr_capability)) return OGS_ERROR;
    c.nr_capability_len = p[n++];
    if (len - n < c.nr_capability_len) return OGS_ERROR;
    memcpy(c.nr_capability, p + n, c.nr_capability_len);
    n += c.nr_capability_len;
    if (n == len) goto done;
    if (skip_lv(p, len, &n, 2) != OGS_OK) return OGS_ERROR;
    if (n == len) goto done;
    if (skip_lv(p, len, &n, 1) != OGS_OK) return OGS_ERROR;
    if (n == len) goto done;
    if (skip_lv(p, len, &n, 1) != OGS_OK) return OGS_ERROR;
    if (n < len) {
        c.eps_context_type = p[n] & 3;
        if (c.eps_context_type == 3) return OGS_ERROR;
    }
done:
    *context = c; /* Publish only a fully validated result. */
    return OGS_OK;
}
