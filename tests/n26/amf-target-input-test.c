/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Positive offline replay of a real MME request; no target UE is allocated. */
#include "n26.h"
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)
static void unused_dispatch(ogs_gtp_node_t *peer, ogs_gtp_xact_t *xact, ogs_gtp2_message_t *message) { }
int main(int argc, char **argv)
{
    const char *args[] = {"amf-target-input",NULL};
    FILE *file; long size;
    ogs_pkbuf_t *packet;
    ogs_gtp2_message_t *message;
    amf_n26_handover_request_t *owned;
    ogs_gtp2_tlv_pdn_connection_t pdn;
    ogs_gtp2_bearer_qos_t qos;
    uint8_t cause;
    CHECK(argc==3);
    CHECK(ogs_app_initialize(NULL,argv[1],args)==OGS_OK);
    CHECK(ogs_app_parse_local_conf("amf")==OGS_OK);
    ogs_gtp_context_init(1); CHECK(ogs_gtp_xact_init()==OGS_OK);
    CHECK(ogs_n26_open("amf",unused_dispatch)==OGS_OK);
    file=fopen(argv[2],"rb"); CHECK(file);
    CHECK(fseek(file,0,SEEK_END)==0); size=ftell(file);
    CHECK(size>=12 && size<=OGS_MAX_SDU_LEN && fseek(file,0,SEEK_SET)==0);
    packet=ogs_pkbuf_alloc(NULL,size); CHECK(packet);
    CHECK(fread(ogs_pkbuf_put(packet,size),1,size,file)==size); fclose(file);
    message=ogs_calloc(1,sizeof(*message)); CHECK(message);
    CHECK(ogs_gtp2_parse_msg(message,packet)==OGS_OK && message->h.type==OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE);
    owned=amf_n26_parse_forward_relocation_request(&message->forward_relocation_request,&cause);
    CHECK(owned && cause==OGS_GTP2_CAUSE_REQUEST_ACCEPTED);
    CHECK(owned->pdn_count==1 && owned->bearer_count==2 && owned->target_gnb_id==0x4000 && owned->target_gnb_bits==22);
    CHECK(owned->security.nh_present && owned->transparent && owned->transparent->len);
    /* Every deferred-use PDN and transparent container must outlive the wire. */
    ogs_free(message); ogs_pkbuf_free(packet);
    CHECK(ogs_gtp2_n26_unpack_pdn(&pdn,owned->pdn[0])==OGS_OK);
    CHECK(pdn.bearer_contexts[0].eps_bearer_id.u8==pdn.linked_eps_bearer_id.u8);
    CHECK(pdn.bearer_contexts[1].tft.presence && pdn.bearer_contexts[1].tft.len);
    CHECK(ogs_gtp2_parse_bearer_qos(&qos,&pdn.bearer_contexts[1].bearer_level_qos)==GTP2_BEARER_QOS_LEN);
    CHECK(qos.qci==1 && qos.ul_gbr==64000 && qos.dl_gbr==64000);
    printf("PASS target input only: PDNs[%u] bearers[%u] HPLMN[%03u/%0*u] GBR[%llu]; no live target allocation or handover acceptance\n",
        owned->pdn_count,owned->bearer_count,ogs_plmn_id_mcc(&owned->home_plmn),
        ogs_plmn_id_mnc_len(&owned->home_plmn),ogs_plmn_id_mnc(&owned->home_plmn),(unsigned long long)qos.ul_gbr);
    amf_n26_handover_request_free(owned);
    ogs_n26_close(); ogs_gtp_xact_final(); ogs_gtp_context_final(); ogs_app_terminate();return 0;
}
