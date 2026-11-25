/* One kernel TCP connection, one four-tuple, across every N26 transition. */
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <poll.h>

static int echo_listener = -1;
typedef struct {
    bool active;
    uint32_t ue_ip, server_ip, seq, ack;
    uint16_t port;
    int accepts;
    ogs_thread_t *thread;
} n26_tcp_proof_t;
static n26_tcp_proof_t tcp_proofs[4], *tcp_current;

static n26_tcp_proof_t *tcp_for(test_bearer_t *b)
{
    unsigned int i;
    for (i = 0; i < OGS_ARRAY_SIZE(tcp_proofs); i++)
        if (tcp_proofs[i].active && tcp_proofs[i].ue_ip == b->sess->ue_ip.addr)
            return &tcp_proofs[i];
    ogs_assert_if_reached();
}

static void echo_main(void *arg)
{
    n26_tcp_proof_t *context = arg;
    char data[256];
    int fd = accept(echo_listener, NULL, NULL), n;
    ogs_assert(fd >= 0);
    context->accepts++;
    while ((n = recv(fd, data, sizeof(data), 0)) > 0)
        ogs_assert(send(fd, data, n, MSG_NOSIGNAL) == n);
    close(fd);
}

static void put_tcp32(uint8_t *p, uint32_t value)
{
    value = htobe32(value); memcpy(p, &value, 4);
}
static uint32_t get_tcp32(const uint8_t *p)
{
    uint32_t v; memcpy(&v, p, 4); return be32toh(v);
}

static void tcp_send(ogs_socknode_t *gtpu, test_bearer_t *b,
        uint8_t flags, const char *data)
{
    int n = data ? strlen(data) : 0, len = 20 + n;
    uint8_t pseudo[12 + 20 + 256], *t;
    uint16_t sum;
    struct ip *ip;
    ogs_gtp2_header_desc_t h;
    tcp_current = tcp_for(b);
    ogs_pkbuf_t *p = ogs_pkbuf_alloc(NULL, 512);
    ogs_pkbuf_reserve(p, OGS_GTPV1U_5GC_HEADER_LEN);
    ip = (struct ip *)ogs_pkbuf_put(p, 20 + len);
    memset(ip, 0, 20 + len);
    ip->ip_v = 4; ip->ip_hl = 5; ip->ip_ttl = 64; ip->ip_p = IPPROTO_TCP;
    ip->ip_len = htobe16(20 + len);
    ip->ip_src.s_addr = b->sess->ue_ip.addr;
    ip->ip_dst.s_addr = tcp_current->server_ip;
    ip->ip_sum = ogs_in_cksum((uint16_t *)ip, 20);
    t = (uint8_t *)ip + 20;
    t[0] = tcp_current->port >> 8; t[1] = tcp_current->port;
    t[2] = 0x46; t[3] = 0xa0; /* N6 echo port 18080 */
    put_tcp32(t + 4, tcp_current->seq); put_tcp32(t + 8, tcp_current->ack);
    t[12] = 0x50; t[13] = flags; t[14] = 0x80;
    if (n) memcpy(t + 20, data, n);
    memcpy(pseudo, &ip->ip_src, 8); pseudo[8] = 0; pseudo[9] = IPPROTO_TCP;
    pseudo[10] = len >> 8; pseudo[11] = len;
    memcpy(pseudo + 12, t, len);
    sum = ogs_in_cksum((uint16_t *)pseudo, 12 + len); memcpy(t + 16, &sum, 2);
    memset(&h, 0, sizeof(h)); h.type = OGS_GTPU_MSGTYPE_GPDU;
    h.teid = b->qfi ? b->sess->upf_n3_teid : b->sgw_s1u_teid;
    h.pdu_type = OGS_GTP2_EXTENSION_HEADER_PDU_TYPE_UL_PDU_SESSION_INFORMATION;
    h.qos_flow_identifier = b->qfi;
    ogs_assert(test_gtpu_send(gtpu, b, &h, p) == OGS_OK);
}

static void tcp_receive(abts_case *tc, ogs_socknode_t *gtpu, bool syn,
        const char *expected)
{
    int i;
    for (i = 0; i < 20; i++) {
        struct pollfd fd = {gtpu->sock->fd, POLLIN, 0};
        ogs_pkbuf_t *p;
        struct ip *ip;
        uint8_t *t;
        int hlen, n;
        ogs_assert(poll(&fd, 1, 5000) == 1);
        p = test_gtpu_read(gtpu); ogs_assert(p);
        hlen = ogs_gtpu_parse_header(NULL, p);
        if (hlen < 0 || p->len < hlen + 40) { ogs_pkbuf_free(p); continue; }
        ip = (struct ip *)(p->data + hlen);
        if (ip->ip_v != 4 || ip->ip_p != IPPROTO_TCP) { ogs_pkbuf_free(p); continue; }
        t = (uint8_t *)ip + ip->ip_hl * 4;
        if (ip->ip_dst.s_addr != tcp_current->ue_ip ||
            t[0] != 0x46 || t[1] != 0xa0 ||
            t[2] != tcp_current->port >> 8 || t[3] != (tcp_current->port & 255)) {
            ogs_pkbuf_free(p); continue;
        }
        n = be16toh(ip->ip_len) - ip->ip_hl * 4 - (t[12] >> 4) * 4;
        ogs_assert(!(t[13] & TH_RST));
        if ((syn && (t[13] & (TH_SYN|TH_ACK)) == (TH_SYN|TH_ACK)) ||
            (!syn && n > 0)) {
            if (!syn) {
                ABTS_INT_EQUAL(tc, strlen(expected), n);
                ABTS_TRUE(tc, n == strlen(expected) && !memcmp(t + (t[12] >> 4) * 4, expected, n));
                ABTS_INT_EQUAL(tc, tcp_current->ack, get_tcp32(t + 4));
            }
            tcp_current->ack = get_tcp32(t + 4) + n + (syn ? 1 : 0);
            ogs_pkbuf_free(p); return;
        }
        ogs_pkbuf_free(p);
    }
    ogs_assert_if_reached();
}

static void tcp_exchange(abts_case *tc, ogs_socknode_t *gtpu,
        test_bearer_t *b, const char *tag)
{
    tcp_send(gtpu, b, TH_PUSH|TH_ACK, tag);
    tcp_current->seq += strlen(tag);
    tcp_receive(tc, gtpu, false, tag);
    tcp_send(gtpu, b, TH_ACK, NULL);
    ABTS_INT_EQUAL(tc, 1, tcp_current->accepts);
    fprintf(stderr, "N26 TCP: same connection verified at %s DNN[%s]\n", tag, b->sess->dnn);
}

static void tcp_begin(abts_case *tc, ogs_socknode_t *gtpu, test_bearer_t *b)
{
    struct sockaddr_in a;
    int one = 1;
    unsigned int i;
    for (i = 0; i < OGS_ARRAY_SIZE(tcp_proofs) && tcp_proofs[i].active; i++);
    ogs_assert(i < OGS_ARRAY_SIZE(tcp_proofs));
    tcp_current = &tcp_proofs[i]; memset(tcp_current, 0, sizeof(*tcp_current));
    tcp_current->active = true; tcp_current->ue_ip = b->sess->ue_ip.addr;
    tcp_current->server_ip = htobe32((be32toh(tcp_current->ue_ip) & 0xffff0000) | 1);
    tcp_current->seq = 100000; tcp_current->port = 40000 + (getpid() + i) % 20000;
    if (echo_listener < 0) {
        memset(&a, 0, sizeof(a)); a.sin_family = AF_INET;
        a.sin_addr.s_addr = INADDR_ANY; a.sin_port = htobe16(18080);
        echo_listener = socket(AF_INET, SOCK_STREAM, 0); ogs_assert(echo_listener >= 0);
        setsockopt(echo_listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        ogs_assert(bind(echo_listener, (struct sockaddr *)&a, sizeof(a)) == 0);
        ogs_assert(listen(echo_listener, 4) == 0);
    }
    tcp_current->thread = ogs_thread_create(echo_main, tcp_current);
    tcp_send(gtpu, b, TH_SYN, NULL);
    tcp_receive(tc, gtpu, true, NULL); tcp_current->seq++;
    tcp_send(gtpu, b, TH_ACK, NULL);
    tcp_exchange(tc, gtpu, b, "initial-NR");
}

static void tcp_end(ogs_socknode_t *gtpu, test_bearer_t *b)
{
    unsigned int i;
    tcp_send(gtpu, b, TH_RST|TH_ACK, NULL);
    ogs_thread_destroy(tcp_current->thread); tcp_current->active = false;
    for (i = 0; i < OGS_ARRAY_SIZE(tcp_proofs); i++) if (tcp_proofs[i].active) return;
    close(echo_listener); echo_listener = -1;
}
