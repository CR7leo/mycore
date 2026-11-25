/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "ogs-gtp.h"
#include "ogs-nas-eps.h"
#include "core/abts.h"

abts_suite *test_n26(abts_suite *suite);

static ogs_pkbuf_t *tau_proof(bool fivegs, bool ciphered,
        uint32_t count, uint8_t *int_key, uint8_t *enc_key)
{
    const uint8_t tau[] = {7, 0x48, 0x10, 11, 0xf6,
        0x64, 0xf0, 0x88, 0, 2, 88, 0x12, 0x34, 0x56, 0x78};
    uint8_t mac[4];
    ogs_pkbuf_t *p = ogs_pkbuf_alloc(NULL, 128);
    ogs_assert(p);
    ogs_pkbuf_reserve(p, 32);
    ogs_pkbuf_put_data(p, tau, sizeof(tau));
    if (ciphered)
        ogs_nas_encrypt(2, enc_key, count, fivegs ? 1 : 0, 0, p);
    *(uint8_t *)ogs_pkbuf_push(p, 1) = count & 255;
    ogs_nas_mac_calculate(2, int_key, count, fivegs ? 1 : 0, 0, p, mac);
    ogs_pkbuf_push(p, 5);
    p->data[0] = ciphered ? 0x27 : 0x17;
    memcpy(p->data + 1, mac, sizeof(mac));
    return p;
}

static void verify_tau(abts_case *tc, void *data)
{
    uint8_t int_key[16] = {1}, enc_key[16] = {2}, before[64];
    ogs_pkbuf_t *proof, *plain;
    uint32_t count;
    int fivegs, ciphered;
    for (fivegs = 0; fivegs < 2; fivegs++) {
        for (ciphered = 0; ciphered < 2; ciphered++) {
            proof = tau_proof(fivegs, ciphered, 0x124000, int_key, enc_key);
            memcpy(before, proof->data, proof->len);
            count = 0;
            plain = ogs_nas_n26_decode_tau(fivegs, 2, 2, int_key, enc_key,
                    0x123fff, proof, &count);
            ABTS_PTR_NOTNULL(tc, plain);
            ABTS_INT_EQUAL(tc, 0x124000, count);
            if (plain) {
                ABTS_INT_EQUAL(tc, 7, plain->data[0]);
                ABTS_INT_EQUAL(tc, 0x48, plain->data[1]);
                ogs_pkbuf_free(plain);
            }
            ABTS_TRUE(tc, memcmp(before, proof->data, proof->len) == 0);
            count = 0xdeadbeef;
            plain = ogs_nas_n26_decode_tau(fivegs, 2, 2, int_key, enc_key,
                    0x124000, proof, &count); /* Replay */
            ABTS_TRUE(tc, plain == NULL);
            ABTS_INT_EQUAL(tc, 0xdeadbeef, count);
            plain = ogs_nas_n26_decode_tau(!fivegs, 2, 2, int_key, enc_key,
                    0x123fff, proof, &count); /* Wrong EPS/5GS security bearer */
            ABTS_TRUE(tc, plain == NULL);
            proof->data[1] ^= 1;
            plain = ogs_nas_n26_decode_tau(fivegs, 2, 2, int_key, enc_key,
                    0x123fff, proof, &count); /* Forged MAC */
            ABTS_TRUE(tc, plain == NULL);
            ABTS_INT_EQUAL(tc, 0xdeadbeef, count);
            proof->data[1] ^= 1;
            proof->data[0] = 7; /* Unprotected TAU cannot authorize export. */
            ABTS_TRUE(tc, ogs_nas_n26_decode_tau(fivegs, 2, 2,
                        int_key, enc_key, 0x123fff, proof, &count) == NULL);
            ogs_pkbuf_free(proof);
        }
    }
    /* A gap larger than 128 is not itself a replay; the MAC establishes
     * the full COUNT. Avoid an arbitrary half-window restriction. */
    proof = tau_proof(false, false, 0x1234e0, int_key, enc_key);
    plain = ogs_nas_n26_decode_tau(false, 2, 2, int_key, enc_key,
            0x123401, proof, &count);
    ABTS_PTR_NOTNULL(tc, plain);
    ABTS_INT_EQUAL(tc, 0x1234e0, count);
    if (plain) ogs_pkbuf_free(plain);
    ogs_pkbuf_free(proof);
    proof = tau_proof(false, false, 0, int_key, enc_key);
    count = 0xdeadbeef;
    ABTS_TRUE(tc, ogs_nas_n26_decode_tau(false, 2, 2,
                int_key, enc_key, 0xffffff, proof, &count) == NULL);
    ABTS_INT_EQUAL(tc, 0xdeadbeef, count);
    ogs_pkbuf_free(proof);
}

static void mapped_keys(abts_case *tc, void *data)
{
    uint8_t key[32], nh[32], out[32], expected[32];
    int i;
    /* Independent HMAC-SHA256 vectors: KEY=00..1f, COUNT=00123456,
     * S=FC || COUNT || 0004, or FC || NH(20..3f) || 0020. */
    const char *vectors[] = {
        "e72331cceed3329aefe6d0148472d17d51968ca45e0a0a570bb9e889fe2ee69e",
        "6f4cb30cdb2d7dcc45fc9f2bcf5a10fcb90c2c4cba1ef3deb22917eadafbf832",
        "eb553a2dc491745c18c4d717b577e068485326c458a726838abe755f38666beb",
        "38d4b0135f82c7b44cf54c76232badc8ac02744ef43225ade981dcde7ca9ba8f"
    };
    for (i = 0; i < 32; i++) { key[i] = i; nh[i] = i + 32; }
    ogs_kdf_kasme_from_kamf_idle(key, 0x123456, out);
    ogs_hex_from_string(vectors[0], expected, sizeof(expected));
    ABTS_TRUE(tc, memcmp(out, expected, sizeof(out)) == 0);
    ogs_kdf_kasme_from_kamf_handover(key, 0x123456, out);
    ogs_hex_from_string(vectors[1], expected, sizeof(expected));
    ABTS_TRUE(tc, memcmp(out, expected, sizeof(out)) == 0);
    ogs_kdf_kamf_from_kasme_idle(key, 0x123456, out);
    ogs_hex_from_string(vectors[2], expected, sizeof(expected));
    ABTS_TRUE(tc, memcmp(out, expected, sizeof(out)) == 0);
    ogs_kdf_kamf_from_kasme_handover(key, nh, out);
    ogs_hex_from_string(vectors[3], expected, sizeof(expected));
    ABTS_TRUE(tc, memcmp(out, expected, sizeof(out)) == 0);
}

static void mm_context(abts_case *tc, void *data)
{
    ogs_gtp2_n26_mm_context_t c, decoded, sentinel;
    ogs_tlv_octet_t tlv;
    uint8_t buffer[OGS_GTP2_N26_MM_CONTEXT_MAX_LEN];
    int i, size;
    memset(&c, 0, sizeof(c)); memset(&tlv, 0, sizeof(tlv));
    c.ksi = 3; c.integrity_algorithm = 2; c.cipher_algorithm = 1;
    c.dl_count = 0x123456; c.ul_count = 0xabcdef;
    c.ue_capability_len = 2;
    c.ue_capability[0] = 0xe0; c.ue_capability[1] = 0xe0;
    c.nr_capability_len = 2;
    c.nr_capability[0] = 0x60; c.nr_capability[1] = 0x60;
    c.eps_context_type = 2;
    for (i = 0; i < 32; i++) c.kasme[i] = i;
    size = ogs_gtp2_build_n26_mm_context(&tlv, &c, buffer, sizeof(buffer));
    ABTS_INT_EQUAL(tc, 60, size);
    /* Verify the wire layout, not only a paired encoder/decoder roundtrip. */
    ABTS_INT_EQUAL(tc, 0x83, buffer[0]);
    ABTS_INT_EQUAL(tc, 0, buffer[1]);
    ABTS_INT_EQUAL(tc, 0x21, buffer[2]);
    ABTS_TRUE(tc, memcmp(buffer + 3, "\x12\x34\x56\xab\xcd\xef", 6) == 0);
    ABTS_TRUE(tc, memcmp(buffer + 9, c.kasme, 32) == 0);
    ABTS_INT_EQUAL(tc, OGS_OK, ogs_gtp2_parse_n26_mm_context(&decoded, &tlv));
    ABTS_TRUE(tc, memcmp(&c, &decoded, sizeof(c)) == 0);
    /* Every truncation in the required fixed part must leave output intact. */
    memset(&sentinel, 0x5a, sizeof(sentinel));
    for (i = 0; i < 45; i++) {
        decoded = sentinel; tlv.len = i;
        ABTS_INT_EQUAL(tc, OGS_ERROR,
                ogs_gtp2_parse_n26_mm_context(&decoded, &tlv));
        ABTS_TRUE(tc, memcmp(&decoded, &sentinel, sizeof(decoded)) == 0);
    }
    tlv.len = size; buffer[41] = 0xff;
    ABTS_INT_EQUAL(tc, OGS_ERROR, ogs_gtp2_parse_n26_mm_context(&decoded, &tlv));
    c.ue_capability_len = sizeof(c.ue_capability) + 1;
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            ogs_gtp2_build_n26_mm_context(&tlv, &c, buffer, sizeof(buffer)));
    c.ue_capability_len = 2; c.nh_present = true; c.ncc = 7;
    c.subscribed_ambr_present = true;
    c.subscribed_ambr_ul = 1234; c.subscribed_ambr_dl = 5678;
    size = ogs_gtp2_build_n26_mm_context(&tlv, &c, buffer, sizeof(buffer));
    ABTS_INT_EQUAL(tc, 101, size);
    ABTS_INT_EQUAL(tc, OGS_OK, ogs_gtp2_parse_n26_mm_context(&decoded, &tlv));
    ABTS_TRUE(tc, memcmp(&c, &decoded, sizeof(c)) == 0);
    ABTS_INT_EQUAL(tc, OGS_ERROR,
            ogs_gtp2_build_n26_mm_context(&tlv, &c, buffer, size - 1));
}

static void multiple_pdn_contexts(abts_case *tc, void *data)
{
    ogs_gtp2_context_response_t rsp, decoded;
    ogs_gtp2_tlv_pdn_connection_t *pdn;
    ogs_gtp2_cause_t cause;
    ogs_pkbuf_t *pkbuf;
    int i, j;
    memset(&rsp, 0, sizeof(rsp)); memset(&cause, 0, sizeof(cause));
    cause.value = OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    rsp.cause.presence = 1; rsp.cause.data = &cause;
    rsp.cause.len = sizeof(cause);
    for (i = 0; i < OGS_MAX_NUM_OF_SESS; i++) {
        pdn = &rsp.mme_sgsn_amf_ue_eps_pdn_connections[i];
        pdn->presence = 1;
        pdn->linked_eps_bearer_id.presence = 1;
        pdn->linked_eps_bearer_id.u8 = 5 + i;
        for (j = 0; j < OGS_BEARER_PER_UE; j++) {
            pdn->bearer_contexts[j].presence = 1;
            pdn->bearer_contexts[j].eps_bearer_id.presence = 1;
            pdn->bearer_contexts[j].eps_bearer_id.u8 = 5 + j;
        }
    }
    pkbuf = ogs_tlv_build_msg(&ogs_gtp2_tlv_desc_context_response,
            &rsp, OGS_TLV_MODE_T1_L2_I1);
    ABTS_PTR_NOTNULL(tc, pkbuf);
    if (!pkbuf) return;
    memset(&decoded, 0, sizeof(decoded));
    ABTS_INT_EQUAL(tc, OGS_OK, ogs_tlv_parse_msg(&decoded,
                &ogs_gtp2_tlv_desc_context_response, pkbuf, OGS_TLV_MODE_T1_L2_I1));
    for (i = 0; i < OGS_MAX_NUM_OF_SESS; i++) {
        pdn = &decoded.mme_sgsn_amf_ue_eps_pdn_connections[i];
        ABTS_INT_EQUAL(tc, 1, pdn->presence);
        ABTS_INT_EQUAL(tc, 5 + i, pdn->linked_eps_bearer_id.u8);
        for (j = 0; j < OGS_BEARER_PER_UE; j++) {
            ABTS_INT_EQUAL(tc, 1, pdn->bearer_contexts[j].presence);
            ABTS_INT_EQUAL(tc, 5 + j, pdn->bearer_contexts[j].eps_bearer_id.u8);
        }
    }
    ogs_pkbuf_free(pkbuf);
}

static void context_request_wire(abts_case *tc, void *data)
{
    /* TS 29.274: GUTI(117), Complete Request Message(116), F-TEID(87),
     * RAT(82), Serving Network(83). The TAU MAC bytes are a codec fixture,
     * not a valid security proof. */
    const char *wire =
        "75000a0064f08800025812345678"
        "740016000017deadbeef010748100bf664f08800025812345678"
        "57000900a8112233447f000005"
        "520001000a5300030064f088";
    uint8_t bytes[128];
    size_t len = strlen(wire) / 2;
    ogs_gtp2_context_request_t req;
    ogs_gtp2_f_teid_t fteid;
    ogs_pkbuf_t *pkbuf, *encoded;
    ogs_hex_from_string(wire, bytes, sizeof(bytes));
    pkbuf = ogs_pkbuf_alloc(NULL, sizeof(bytes));
    ABTS_PTR_NOTNULL(tc, pkbuf);
    if (!pkbuf) return;
    ogs_pkbuf_put_data(pkbuf, bytes, len);
    memset(&req, 0, sizeof(req));
    ABTS_INT_EQUAL(tc, OGS_OK, ogs_tlv_parse_msg(&req,
                &ogs_gtp2_tlv_desc_context_request, pkbuf, OGS_TLV_MODE_T1_L2_I1));
    ABTS_INT_EQUAL(tc, 10, req.guti.len);
    ABTS_INT_EQUAL(tc, 22, req.complete_tau_request_message.len);
    ABTS_INT_EQUAL(tc, 10, req.rat_type.u8);
    ABTS_INT_EQUAL(tc, OGS_GTP2_F_TEID_IPV4_LEN,
            req.s3_s16_s10_n26_address_and_teid_for_control_plane.len);
    memset(&fteid, 0, sizeof(fteid));
    memcpy(&fteid, req.s3_s16_s10_n26_address_and_teid_for_control_plane.data,
            OGS_GTP2_F_TEID_IPV4_LEN);
    ABTS_INT_EQUAL(tc, OGS_GTP2_F_TEID_N26_AMF_GTP_C, fteid.interface_type);
    ABTS_INT_EQUAL(tc, 0x11223344, be32toh(fteid.teid));
    encoded = ogs_tlv_build_msg(&ogs_gtp2_tlv_desc_context_request,
            &req, OGS_TLV_MODE_T1_L2_I1);
    ABTS_PTR_NOTNULL(tc, encoded);
    if (encoded) {
        ABTS_INT_EQUAL(tc, len, encoded->len);
        ABTS_TRUE(tc, memcmp(encoded->data, bytes, len) == 0);
        ogs_pkbuf_free(encoded);
    }
    ogs_pkbuf_free(pkbuf);
}

static void truncated_header(abts_case *tc, void *data)
{
    ogs_gtp2_message_t decoded;
    ogs_pkbuf_t *p;
    int n;
    for (n = 0; n < OGS_GTPV2C_HEADER_LEN; n++) {
        p = ogs_pkbuf_alloc(NULL, 32);
        ogs_assert(p);
        ogs_pkbuf_put(p, n);
        if (n) memset(p->data, 0, n);
        if (n) p->data[0] = 0x48; /* version 2, TEID present */
        ABTS_INT_EQUAL(tc, OGS_ERROR, ogs_gtp2_parse_msg(&decoded, p));
        ABTS_INT_EQUAL(tc, n, p->len);
        ogs_pkbuf_free(p);
    }
}

abts_suite *test_n26(abts_suite *suite)
{
    suite = ADD_SUITE(suite)
    abts_run_test(suite, verify_tau, NULL);
    abts_run_test(suite, mapped_keys, NULL);
    abts_run_test(suite, mm_context, NULL);
    abts_run_test(suite, multiple_pdn_contexts, NULL);
    abts_run_test(suite, context_request_wire, NULL);
    abts_run_test(suite, truncated_header, NULL);
    return suite;
}
