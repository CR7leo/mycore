/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Explicit target N26 protocol peer for the source-cleanup subcase. Real
 * MME/S11/SGW/SMF/UPF execute; no real target AMF or RRC/SIP HO is claimed. */
static void native_smf_prepare_cancel_probe(abts_case *,test_ue_t *,ogs_socknode_t *,test_bearer_t *);
static struct {
    ogs_sock_t *socket;ogs_sockaddr_t mme;
    ogs_socknode_t *s1;test_ue_t *ue;
    uint8_t request_header[12];uint32_t source_teid;
    bool command,completed;
} source_wire;
static void source_wire_send(ogs_gtp2_message_t *message,bool notification)
{
    ogs_pkbuf_t *payload=ogs_gtp2_build_msg(message),*wire;uint16_t length;
    ogs_assert(payload);wire=ogs_pkbuf_alloc(NULL,12+payload->len);ogs_assert(wire);
    memcpy(ogs_pkbuf_put(wire,12),source_wire.request_header,12);
    wire->data[1]=message->h.type;memcpy(wire->data+4,&source_wire.source_teid,4);
    length=htobe16(payload->len+8);memcpy(wire->data+2,&length,2);
    if(notification) {wire->data[8]=0x55;wire->data[9]=0;wire->data[10]=1;wire->data[11]=0;}
    memcpy(ogs_pkbuf_put(wire,payload->len),payload->data,payload->len);
    ogs_assert(ogs_sendto(source_wire.socket->fd,wire->data,wire->len,0,&source_wire.mme)==wire->len);
    ogs_pkbuf_free(wire);ogs_pkbuf_free(payload);
}
static void source_wire_prepared(void)
{
    ogs_gtp2_message_t *m=ogs_calloc(1,sizeof(*m));ogs_gtp2_cause_t cause={0};ogs_gtp2_f_teid_t remote={0};
    uint8_t opaque[]={3,0x42,0x43};ogs_pkbuf_t *packet;ogs_s1ap_message_t s1={0};
    struct pollfd fd={source_wire.s1->sock->fd,POLLIN,0};
    ogs_assert(source_wire.socket && !source_wire.command);cause.value=OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    m->h.type=OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE;
    m->forward_relocation_response.cause.presence=1;m->forward_relocation_response.cause.data=&cause;
    m->forward_relocation_response.cause.len=sizeof(cause);
    remote.ipv4=1;remote.addr=htobe32(0x7f00007a);remote.teid=htobe32(0x445566);
    remote.interface_type=OGS_GTP2_F_TEID_N26_AMF_GTP_C;
    m->forward_relocation_response.sender_s_f_teid_for_control_plane.presence=1;
    m->forward_relocation_response.sender_s_f_teid_for_control_plane.data=&remote;
    m->forward_relocation_response.sender_s_f_teid_for_control_plane.len=9;
    /* Opaque test RRC bytes: only the source CN outer transport is tested. */
    m->forward_relocation_response.e_utran_transparent_container.presence=1;
    m->forward_relocation_response.e_utran_transparent_container.data=opaque;
    m->forward_relocation_response.e_utran_transparent_container.len=sizeof(opaque);
    source_wire_send(m,false);ogs_free(m);
    ogs_assert(poll(&fd,1,5000)==1);packet=testenb_s1ap_read(source_wire.s1);ogs_assert(packet);
    ogs_assert(ogs_s1ap_decode(&s1,packet)==OGS_OK && s1.present==S1AP_S1AP_PDU_PR_successfulOutcome &&
        s1.choice.successfulOutcome->procedureCode==S1AP_ProcedureCode_id_HandoverPreparation);
    ogs_s1ap_free(&s1);ogs_pkbuf_free(packet);source_wire.command=true;
    fprintf(stderr,"N26_SOURCE_WIRE: real MME handover command received after actual target N4/N2 preparation\n");
}
static void source_wire_finish(void)
{
    ogs_gtp2_message_t *m=ogs_calloc(1,sizeof(*m)),*reply=ogs_calloc(1,sizeof(*reply));
    ogs_gtp2_indication_t indication={0};ogs_pkbuf_t *packet;ogs_sockaddr_t from;
    struct pollfd fd={source_wire.socket->fd,POLLIN,0};ogs_gtp2_cause_t cause={0};ssize_t size;
    ogs_s1ap_message_t s1={0};
    ogs_assert(source_wire.command && !source_wire.completed);
    m->h.type=OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE;
    m->forward_relocation_complete_notification.indication_flags.presence=1;
    m->forward_relocation_complete_notification.indication_flags.data=&indication;
    m->forward_relocation_complete_notification.indication_flags.len=sizeof(indication);
    source_wire_send(m,true);ogs_free(m);
    ogs_assert(poll(&fd,1,5000)==1);packet=ogs_pkbuf_alloc(NULL,OGS_MAX_SDU_LEN);ogs_assert(packet);
    size=ogs_recvfrom(source_wire.socket->fd,ogs_pkbuf_put(packet,OGS_MAX_SDU_LEN),OGS_MAX_SDU_LEN,0,&from);
    ogs_assert(size>=12);ogs_pkbuf_trim(packet,size);
    ogs_assert(ogs_gtp2_parse_msg(reply,packet)==OGS_OK && reply->h.type==OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE && reply->h.teid==0x445566);
    ogs_assert(reply->forward_relocation_complete_acknowledge.cause.presence && reply->forward_relocation_complete_acknowledge.cause.len>=sizeof(cause));
    memcpy(&cause,reply->forward_relocation_complete_acknowledge.cause.data,sizeof(cause));
    ogs_assert(cause.value==OGS_GTP2_CAUSE_REQUEST_ACCEPTED);ogs_free(reply);ogs_pkbuf_free(packet);
    fprintf(stderr,"N26_SOURCE_WIRE: completion ACK received; SGW/S1 completion still required\n");
    fd.fd=source_wire.s1->sock->fd;fd.revents=0;
    ogs_assert(poll(&fd,1,10000)==1);packet=testenb_s1ap_read(source_wire.s1);ogs_assert(packet);
    ogs_assert(ogs_s1ap_decode(&s1,packet)==OGS_OK && s1.present==S1AP_S1AP_PDU_PR_initiatingMessage &&
        s1.choice.initiatingMessage->procedureCode==S1AP_ProcedureCode_id_UEContextRelease);
    ogs_s1ap_free(&s1);ogs_pkbuf_free(packet);
    packet=test_s1ap_build_ue_context_release_complete(source_wire.ue);ogs_assert(packet);
    ogs_assert(testenb_s1ap_send(source_wire.s1,packet)==OGS_OK);source_wire.completed=true;
    fprintf(stderr,"N26_SOURCE_WIRE: real source S1 release command and release complete exchanged\n");
}
static void native_source_wire_probe(abts_case *tc,test_ue_t *ue,ogs_socknode_t *s1,
        ogs_socknode_t *gtpu,test_bearer_t *voice)
{
    ogs_sockaddr_t *address=NULL;ogs_pkbuf_t *packet;ogs_gtp2_message_t *m;ogs_gtp2_f_teid_t sender={0};
    ogs_socknode_t *target;struct pollfd fd;ssize_t size;
    ogs_assert(!test_hr && !source_wire.socket && !native_preparation_pdn);
    memset(&source_wire,0,sizeof(source_wire));source_wire.s1=s1;source_wire.ue=ue;
    ogs_assert(ogs_getaddrinfo(&address,AF_INET,"127.0.0.122",2123,0)==OGS_OK);
    source_wire.socket=ogs_udp_server(address,NULL);ogs_freeaddrinfo(address);ogs_assert(source_wire.socket);
    target=testngap_client(1,AF_INET);ogs_assert(target);
    packet=testngap_build_ng_setup_request(0x4000,22);ogs_assert(testgnb_ngap_send(target,packet)==OGS_OK);
    packet=testgnb_ngap_read(target);ogs_assert(packet);
    {
        ogs_ngap_message_t setup={0};
        ogs_assert(ogs_ngap_decode(&setup,packet)==OGS_OK && setup.present==NGAP_NGAP_PDU_PR_successfulOutcome &&
            setup.choice.successfulOutcome->procedureCode==NGAP_ProcedureCode_id_NGSetup);
        ogs_ngap_free(&setup);ogs_pkbuf_free(packet);
    }
    packet=connected_required(ue,false);ogs_assert(testenb_s1ap_send(s1,packet)==OGS_OK);
    fd.fd=source_wire.socket->fd;fd.events=POLLIN;fd.revents=0;ogs_assert(poll(&fd,1,5000)==1);
    packet=ogs_pkbuf_alloc(NULL,OGS_MAX_SDU_LEN);ogs_assert(packet);
    size=ogs_recvfrom(source_wire.socket->fd,ogs_pkbuf_put(packet,OGS_MAX_SDU_LEN),OGS_MAX_SDU_LEN,0,&source_wire.mme);
    ogs_assert(size>=12);ogs_pkbuf_trim(packet,size);memcpy(source_wire.request_header,packet->data,12);
    m=ogs_calloc(1,sizeof(*m));ogs_assert(ogs_gtp2_parse_msg(m,packet)==OGS_OK && m->h.type==OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE);
    ogs_assert(m->forward_relocation_request.sender_s_f_teid_for_control_plane.presence && m->forward_relocation_request.sender_s_f_teid_for_control_plane.len==9);
    memcpy(&sender,m->forward_relocation_request.sender_s_f_teid_for_control_plane.data,9);
    source_wire.source_teid=sender.teid;
    native_preparation_pdn=ogs_gtp2_n26_pack_pdn(&m->forward_relocation_request.mme_sgsn_amf_ue_eps_pdn_connections[0]);
    ogs_assert(native_preparation_pdn);ogs_free(m);ogs_pkbuf_free(packet);
    native_smf_prepare_cancel_probe(tc,ue,gtpu,voice);
    ogs_assert(source_wire.completed);testgnb_ngap_close(target);ogs_sock_destroy(source_wire.socket);
    source_wire.socket=NULL;
}
