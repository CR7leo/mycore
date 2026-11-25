/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "ogs-gtp.h"

static ogs_pkbuf_t *body(void)
{
    ogs_pkbuf_t *p = ogs_pkbuf_alloc(NULL, 64);
    ogs_assert(p);
    ogs_pkbuf_reserve(p, OGS_GTPV2C_HEADER_LEN);
    ogs_pkbuf_put_u8(p, 0);
    return p;
}

/* Exercise both origins through the real transaction engine, without sockets.
 * The ACK must find the existing responder transaction, not create a new one. */
static void context_exchange(ogs_gtp_node_t *a, ogs_gtp_node_t *b)
{
    ogs_gtp_xact_t *local, *remote, *received;
    ogs_gtp2_header_t h;
    ogs_pool_id_t remote_id;
    memset(&h, 0, sizeof(h));
    h.type = OGS_GTP2_CONTEXT_REQUEST_TYPE;
    local = ogs_gtp_xact_local_create(a, &h, body(), NULL, NULL);
    ogs_assert(local);
    h.teid_presence = 1;
    h.sqn = OGS_GTP2_XID_TO_SQN(local->xid);
    ogs_assert(ogs_gtp_xact_receive(b, &h, &remote) == OGS_OK);
    remote_id = remote->id;
    h.type = OGS_GTP2_CONTEXT_RESPONSE_TYPE;
    ogs_assert(ogs_gtp_xact_update_tx(remote, &h, body()) == OGS_OK);
    ogs_assert(ogs_gtp_xact_receive(a, &h, &received) == OGS_OK);
    ogs_assert(received == local && local->step == 2);
    h.type = OGS_GTP2_CONTEXT_ACKNOWLEDGE_TYPE;
    ogs_assert(ogs_gtp_xact_update_tx(local, &h, body()) == OGS_OK);
    ogs_assert(local->step == 3);
    ogs_assert(ogs_gtp_xact_receive(b, &h, &received) == OGS_OK);
    ogs_assert(received == remote && remote->step == 3);
    ogs_assert(ogs_gtp_xact_commit(remote) == OGS_OK);
    ogs_assert(!ogs_gtp_xact_find_by_id(remote_id));
    ogs_gtp_xact_delete_all(a);
}

static void relocation_exchange(ogs_gtp_node_t *a, ogs_gtp_node_t *b,
        uint8_t request_type, uint8_t response_type)
{
    ogs_gtp_xact_t *local, *remote, *received;
    ogs_gtp2_header_t h;
    memset(&h, 0, sizeof(h)); h.type = request_type;
    local = ogs_gtp_xact_local_create(a, &h, body(), NULL, NULL);
    ogs_assert(local);
    h.teid_presence = 1; h.sqn = OGS_GTP2_XID_TO_SQN(local->xid);
    ogs_assert(ogs_gtp_xact_receive(b, &h, &remote) == OGS_OK);
    h.type = response_type;
    ogs_assert(ogs_gtp_xact_update_tx(remote, &h, body()) == OGS_OK);
    ogs_assert(ogs_gtp_xact_receive(a, &h, &received) == OGS_OK);
    ogs_assert(received == local);
    ogs_assert(ogs_gtp_xact_commit(local) == OGS_OK);
    ogs_gtp_xact_delete_all(b);
}

int main(int argc, char **argv)
{
    ogs_gtp_node_t *a, *b;
    ogs_sockaddr_t *sa;
    const char *args[] = {"n26-xact", NULL};
    ogs_assert(argc == 2);
    ogs_assert(ogs_app_initialize(NULL, argv[1], args) == OGS_OK);
    ogs_assert(ogs_app_parse_local_conf("mme") == OGS_OK);
    ogs_gtp_context_init(1);
    ogs_assert(ogs_gtp_xact_init() == OGS_OK);
    ogs_assert(ogs_getaddrinfo(&sa, AF_INET, "127.0.0.1", 2123, 0) == OGS_OK);
    a = ogs_gtp_node_new(sa); ogs_assert(a);
    memcpy(&a->addr, sa, sizeof(a->addr));
    ogs_assert(ogs_getaddrinfo(&sa, AF_INET, "127.0.0.2", 2123, 0) == OGS_OK);
    b = ogs_gtp_node_new(sa); ogs_assert(b);
    memcpy(&b->addr, sa, sizeof(b->addr));
    context_exchange(a, b); context_exchange(b, a);
    relocation_exchange(a, b, OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE,
            OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE);
    relocation_exchange(b, a, OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE,
            OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE);
    relocation_exchange(a, b, OGS_GTP2_RELOCATION_CANCEL_REQUEST_TYPE,
            OGS_GTP2_RELOCATION_CANCEL_RESPONSE_TYPE);
    ogs_gtp_node_free(a); ogs_gtp_node_free(b);
    ogs_gtp_xact_final(); ogs_gtp_context_final(); ogs_app_terminate();
    return 0;
}
