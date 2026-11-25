/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "ogs-gtp.h"

static ogs_sock_t *server;
static ogs_poll_t *poll;
static ogs_gtp_node_t *peer;
static ogs_n26_handler_t dispatch;
static ogs_plmn_id_t home_plmn[OGS_MAX_NUM_OF_PLMN];
static unsigned int num_home_plmn;

static bool decimal_digits(const char *text, size_t minimum, size_t maximum)
{
    size_t n, length;
    if (!text) return false;
    length = strlen(text);
    if (length < minimum || length > maximum) return false;
    for (n = 0; n < length; n++)
        if (text[n] < '0' || text[n] > '9') return false;
    return true;
}

static int parse_home_plmn(ogs_yaml_iter_t *parent)
{
    ogs_yaml_iter_t list, item;
    ogs_yaml_iter_recurse(parent, &list);
    if (ogs_yaml_iter_type(&list) != YAML_SEQUENCE_NODE) return OGS_ERROR;
    while (ogs_yaml_iter_next(&list)) {
        const char *mcc = NULL, *mnc = NULL;
        ogs_plmn_id_t value;
        unsigned int i;
        if (num_home_plmn == OGS_MAX_NUM_OF_PLMN) return OGS_ERROR;
        ogs_yaml_iter_recurse(&list, &item);
        if (ogs_yaml_iter_type(&item) != YAML_MAPPING_NODE) return OGS_ERROR;
        while (ogs_yaml_iter_next(&item)) {
            const char *key = ogs_yaml_iter_key(&item);
            if (!strcmp(key, "mcc")) mcc = ogs_yaml_iter_value(&item);
            else if (!strcmp(key, "mnc")) mnc = ogs_yaml_iter_value(&item);
            else return OGS_ERROR;
        }
        if (!decimal_digits(mcc,3,3) || !decimal_digits(mnc,2,3)) return OGS_ERROR;
        ogs_plmn_id_build(&value, strtoul(mcc,NULL,10), strtoul(mnc,NULL,10), strlen(mnc));
        for (i = 0; i < num_home_plmn; i++)
            if (!memcmp(&home_plmn[i], &value, sizeof(value))) return OGS_ERROR;
        home_plmn[num_home_plmn++] = value;
    }
    return num_home_plmn ? OGS_OK : OGS_ERROR;
}

int ogs_n26_home_plmn(const char *imsi, ogs_plmn_id_t *result)
{
    unsigned int i, matched = 0;
    ogs_plmn_id_t candidate;
    if (!result || !decimal_digits(imsi,5,OGS_MAX_IMSI_BCD_LEN)) return OGS_ERROR;
    for (i = 0; i < num_home_plmn; i++) {
        char prefix[7];
        int length = ogs_snprintf(prefix,sizeof(prefix),"%03u%0*u",
            ogs_plmn_id_mcc(&home_plmn[i]), ogs_plmn_id_mnc_len(&home_plmn[i]),
            ogs_plmn_id_mnc(&home_plmn[i]));
        if (!strncmp(imsi,prefix,length)) { candidate = home_plmn[i]; matched++; }
    }
    /* Overlapping configured 2/3-digit MNCs require explicit IMSI routing;
     * selecting the longer prefix would silently assign a different HPLMN. */
    if (matched != 1) return OGS_ERROR;
    *result = candidate;
    return OGS_OK;
}

static void receive(short when, ogs_socket_t fd, void *data)
{
    ogs_sockaddr_t from;
    ogs_pkbuf_t *packet;
    ogs_gtp2_message_t *message;
    ogs_gtp_xact_t *xact = NULL;
    ssize_t size;
    uint16_t length;

    packet = ogs_pkbuf_alloc(NULL, OGS_MAX_SDU_LEN);
    if (!packet) return;
    size = ogs_recvfrom(fd, ogs_pkbuf_put(packet, OGS_MAX_SDU_LEN),
            OGS_MAX_SDU_LEN, 0, &from);
    if (size < 8 || !ogs_sockaddr_is_equal(&peer->addr, &from) ||
        OGS_PORT(&peer->addr) != OGS_PORT(&from)) goto done;
    ogs_pkbuf_trim(packet, size);
    memcpy(&length, packet->data + 2, 2);
    if (be16toh(length) + 4 != size || (packet->data[0] >> 5) != 2 ||
        (packet->data[0] & 0x10) ||
        (packet->data[1] > 3 && !(packet->data[0] & 8))) goto done;
    message = ogs_calloc(1, sizeof(*message));
    if (!message) goto done;
    if (ogs_gtp2_parse_msg(message, packet) == OGS_OK &&
        ogs_gtp_xact_receive(peer, &message->h, &xact) == OGS_OK) {
        if (message->h.type == OGS_GTP2_ECHO_REQUEST_TYPE)
            ogs_gtp2_send_echo_response(xact, 0, 0);
        else
            dispatch(peer, xact, message);
    }
    ogs_free(message);
done:
    ogs_pkbuf_free(packet);
}

static int endpoint(ogs_yaml_iter_t *parent, const char **address, uint16_t *port)
{
    ogs_yaml_iter_t i;
    ogs_yaml_iter_recurse(parent, &i);
    while (ogs_yaml_iter_next(&i)) {
        const char *key = ogs_yaml_iter_key(&i), *v = ogs_yaml_iter_value(&i);
        if (!key || !v) return OGS_ERROR;
        if (!strcmp(key, "address")) *address = v;
        else if (!strcmp(key, "port")) {
            char *end;
            unsigned long n = strtoul(v, &end, 10);
            if (!*v || *end || !n || n > 65535) return OGS_ERROR;
            *port = n;
        } else return OGS_ERROR;
    }
    return *address ? OGS_OK : OGS_ERROR;
}

int ogs_n26_open(const char *local, ogs_n26_handler_t handler)
{
    ogs_yaml_iter_t root, nf, n26;
    const char *bind_address = NULL, *peer_address = NULL;
    uint16_t bind_port = 2123, peer_port = 2123;
    ogs_sockaddr_t *sa = NULL, *remote = NULL;
    int section = 0;
    bool enabled = false;
    ogs_assert(!server && handler);
    num_home_plmn = 0;
    ogs_yaml_iter_init(&root, ogs_app()->document);
    while (ogs_yaml_iter_next(&root)) {
        if (strcmp(ogs_yaml_iter_key(&root), local) ||
            section++ != ogs_app()->config_section_id) continue;
        ogs_yaml_iter_recurse(&root, &nf);
        while (ogs_yaml_iter_next(&nf)) {
            if (strcmp(ogs_yaml_iter_key(&nf), "n26")) continue;
            enabled = true;
            ogs_yaml_iter_recurse(&nf, &n26);
            while (ogs_yaml_iter_next(&n26)) {
                const char *key = ogs_yaml_iter_key(&n26);
                if (!strcmp(key, "server")) {
                    if (endpoint(&n26, &bind_address, &bind_port) != OGS_OK)
                        return OGS_ERROR;
                } else if (!strcmp(key, "peer")) {
                    if (endpoint(&n26, &peer_address, &peer_port) != OGS_OK)
                        return OGS_ERROR;
                } else if (!strcmp(key, "home_plmn")) {
                    if (parse_home_plmn(&n26) != OGS_OK) return OGS_ERROR;
                } else return OGS_ERROR;
            }
        }
    }
    if (!enabled) return OGS_OK;
    if (!bind_address || !peer_address) return OGS_ERROR;
    if (ogs_getaddrinfo(&sa, AF_UNSPEC, bind_address, bind_port, 0) != OGS_OK)
        return OGS_ERROR;
    if (ogs_getaddrinfo(&remote, sa->ogs_sa_family,
                peer_address, peer_port, 0) != OGS_OK) {
        ogs_freeaddrinfo(sa); return OGS_ERROR;
    }
    server = ogs_udp_server(sa, NULL);
    ogs_freeaddrinfo(sa);
    if (!server) { ogs_freeaddrinfo(remote); return OGS_ERROR; }
    peer = ogs_gtp_node_new(remote);
    if (!peer) {
        ogs_freeaddrinfo(remote); ogs_sock_destroy(server);
        server = NULL; return OGS_ERROR;
    }
    if (ogs_gtp_connect(server->family == AF_INET ? server : NULL,
                server->family == AF_INET6 ? server : NULL, peer) != OGS_OK)
        goto fail;
    dispatch = handler;
    poll = ogs_pollset_add(ogs_app()->pollset, OGS_POLLIN, server->fd, receive, NULL);
    if (!poll) goto fail;
    ogs_info("[%s] N26 enabled with a configured trusted peer", local);
    return OGS_OK;
fail:
    ogs_n26_close();
    return OGS_ERROR;
}

void ogs_n26_close(void)
{
    if (poll) ogs_pollset_remove(poll);
    poll = NULL;
    if (peer) ogs_gtp_node_free(peer);
    peer = NULL;
    if (server) ogs_sock_destroy(server);
    server = NULL; dispatch = NULL;
    num_home_plmn = 0;
}
ogs_gtp_node_t *ogs_n26_peer(void) { return peer; }
ogs_sockaddr_t *ogs_n26_address(void) { return server ? &server->local_addr : NULL; }
