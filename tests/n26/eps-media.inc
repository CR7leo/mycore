/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <netinet/udp.h>
/* The production UPF decoder extracts UL QFI only. This simulated gNB
 * receives DL PDU Session Information and must inspect its own DL header. */
static uint8_t media_downlink_qfi(const ogs_pkbuf_t *packet)
{
    unsigned int offset = 12;
    uint8_t type;
    if (packet->len < 12 || !(packet->data[0] & OGS_GTPU_FLAGS_E)) return 255;
    type = packet->data[11];
    while (type && offset + 4 <= packet->len) {
        unsigned int size = packet->data[offset] * 4;
        if (size < 4 || offset + size > packet->len) return 255;
        if (type == OGS_GTP2_EXTENSION_HEADER_TYPE_PDU_SESSION_CONTAINER) {
            if ((packet->data[offset+1] >> 4) !=
                    OGS_GTP2_EXTENSION_HEADER_PDU_TYPE_DL_PDU_SESSION_INFORMATION)
                return 255;
            return packet->data[offset+2] & 0x3f;
        }
        type = packet->data[offset+size-1];
        offset += size;
    }
    return 255;
}
static void eps_media_probe(abts_case *tc, ogs_socknode_t *gtpu,
        test_bearer_t *bearer, unsigned int ue_port)
{
    if(test_original_sip)return; /* Actual external SIP/RTP replaces diagnostic injected RTP in this mode only. */
    int fd=socket(AF_INET,SOCK_DGRAM,0), sequence;
    struct sockaddr_in server={0}, destination={0};
    struct timeval timeout={2,0};
    struct pollfd radio={gtpu->sock->fd,POLLIN,0};
    uint8_t rtp[172], received[256];
    ogs_assert(fd >= 0);
    server.sin_family=AF_INET; server.sin_port=htobe16(5000);
    inet_pton(AF_INET,"10.45.0.1",&server.sin_addr);
    ogs_assert(bind(fd,(struct sockaddr *)&server,sizeof(server)) == 0);
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    destination.sin_family=AF_INET; destination.sin_port=htobe16(ue_port);
    destination.sin_addr.s_addr=bearer->sess->ue_ip.addr;
    for (sequence=0; sequence<150; sequence++) {
        struct ip *ip;
        struct udphdr *udp;
        ogs_gtp2_header_desc_t header;
        ogs_pkbuf_t *packet=ogs_pkbuf_alloc(NULL,512);
        memset(rtp,0x55,sizeof(rtp)); rtp[0]=0x80; rtp[1]=8;
        rtp[2]=sequence>>8; rtp[3]=sequence;
        put_tcp32(rtp+4,sequence*160); put_tcp32(rtp+8,0x10203040);
        ogs_pkbuf_reserve(packet,OGS_GTPV1U_5GC_HEADER_LEN);
        ip=(struct ip *)ogs_pkbuf_put(packet,20+8+sizeof(rtp));
        memset(ip,0,20+8+sizeof(rtp));
        ip->ip_v=4; ip->ip_hl=5; ip->ip_ttl=64; ip->ip_p=IPPROTO_UDP;
        ip->ip_len=htobe16(20+8+sizeof(rtp));
        ip->ip_src.s_addr=bearer->sess->ue_ip.addr; ip->ip_dst=server.sin_addr;
        ip->ip_sum=ogs_in_cksum((uint16_t *)ip,20);
        udp=(struct udphdr *)((uint8_t *)ip+20);
        udp->source=htobe16(ue_port); udp->dest=htobe16(5000); udp->len=htobe16(8+sizeof(rtp));
        memcpy((uint8_t *)udp+8,rtp,sizeof(rtp));
        memset(&header,0,sizeof(header));
        header.type=OGS_GTPU_MSGTYPE_GPDU;
        header.teid=bearer->qfi ? bearer->sess->upf_n3_teid : bearer->sgw_s1u_teid;
        if (bearer->qfi) {
            header.pdu_type=OGS_GTP2_EXTENSION_HEADER_PDU_TYPE_UL_PDU_SESSION_INFORMATION;
            header.qos_flow_identifier=bearer->qfi;
        }
        ogs_assert(test_gtpu_send(gtpu,bearer,&header,packet) == OGS_OK);
        ogs_assert(recv(fd,received,sizeof(received),0) == sizeof(rtp));
        ABTS_TRUE(tc,!memcmp(received,rtp,sizeof(rtp)));
        ogs_assert(sendto(fd,rtp,sizeof(rtp),0,(struct sockaddr *)&destination,sizeof(destination)) == sizeof(rtp));
        ogs_assert(poll(&radio,1,3000) == 1);
        packet=test_gtpu_read(gtpu); ogs_assert(packet);
        memset(&header,0,sizeof(header));
        int offset=ogs_gtpu_parse_header(&header,packet);
        ABTS_INT_EQUAL(tc,bearer->qfi ? bearer->sess->gnb_n3_teid : bearer->enb_s1u_teid,header.teid);
        if (bearer->qfi) ABTS_INT_EQUAL(tc,bearer->qfi,media_downlink_qfi(packet));
        ABTS_TRUE(tc,offset>0 && packet->len >= (unsigned int)offset+28+sizeof(rtp) &&
                !memcmp(packet->data+offset+28,rtp,sizeof(rtp)));
        ogs_pkbuf_free(packet);
        ogs_msleep(20);
    }
    close(fd);
    fprintf(stderr,"FUSION %s media: voice resource %u port%u, 150/150 unique RTP packets over dedicated GTP-U\n",
            bearer->qfi ? "NR" : "EPS",bearer->qfi ? bearer->qfi : bearer->ebi,ue_port);
}
static void eps_old_port_probe(abts_case *tc, ogs_socknode_t *gtpu, test_bearer_t *voice)
{
    struct sockaddr_in source={0}, destination={0};
    test_bearer_t *default_bearer=ogs_list_first(&voice->sess->bearer_list);
    struct pollfd radio={gtpu->sock->fd,POLLIN,0};
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    ogs_gtp2_header_desc_t header;
    ogs_pkbuf_t *packet;
    source.sin_family=AF_INET; source.sin_port=htobe16(5000);
    inet_pton(AF_INET,"10.45.0.1",&source.sin_addr);
    ogs_assert(fd >= 0 && bind(fd,(struct sockaddr *)&source,sizeof(source)) == 0);
    destination.sin_family=AF_INET; destination.sin_port=htobe16(40000);
    destination.sin_addr.s_addr=voice->sess->ue_ip.addr;
    ogs_assert(sendto(fd,"old-port",8,0,(struct sockaddr *)&destination,sizeof(destination)) == 8);
    ogs_assert(poll(&radio,1,3000) == 1);
    packet=test_gtpu_read(gtpu); ogs_assert(packet);
    memset(&header,0,sizeof(header)); ogs_gtpu_parse_header(&header,packet);
    if (voice->qfi) {
        ABTS_INT_EQUAL(tc,default_bearer->qfi,media_downlink_qfi(packet));
        ABTS_TRUE(tc,media_downlink_qfi(packet) != voice->qfi);
    } else {
        ABTS_INT_EQUAL(tc,default_bearer->enb_s1u_teid,header.teid);
        ABTS_TRUE(tc,header.teid != voice->enb_s1u_teid);
    }
    ogs_pkbuf_free(packet); close(fd);
    fprintf(stderr,"FUSION EPS TFT: old SDP port no longer classified into the voice bearer\n");
}
