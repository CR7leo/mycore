#include "peer.h"
#include <arpa/inet.h>

/* Cache connections, not serving-location decisions: every MT uses the NRF
 * response for the AMF ID read from the subscriber registration. */
static ogs_sbi_client_t *connection(smsf_peers_t *peers, const char *uri)
{
    unsigned i, slot = OGS_ARRAY_SIZE(peers->routes);
    for (i = 0; i < OGS_ARRAY_SIZE(peers->routes); i++) {
        if (peers->routes[i].client && !strcmp(peers->routes[i].uri, uri))
            return peers->routes[i].client;
        if (!peers->routes[i].client || (slot == OGS_ARRAY_SIZE(peers->routes) &&
                                         ogs_list_empty(&peers->routes[i].client->connection_list)))
            slot = i;
    }
    if (slot == OGS_ARRAY_SIZE(peers->routes))
        return NULL;
    ogs_sbi_client_t *client = smsf_client_for_uri(uri);
    if (!client)
        return NULL;
    if (peers->routes[slot].client)
        ogs_sbi_client_remove(peers->routes[slot].client);
    ogs_cpystrn(peers->routes[slot].uri, uri, sizeof(peers->routes[slot].uri));
    peers->routes[slot].client = client;
    return client;
}
static ogs_sbi_client_t *from_service(smsf_peers_t *peers, OpenAPI_nf_service_t *svc)
{
    if (!svc || svc->service_name != OpenAPI_service_name_namf_comm ||
        svc->nf_service_status != OpenAPI_nf_service_status_REGISTERED ||
        (svc->scheme != OpenAPI_uri_scheme_http && svc->scheme != OpenAPI_uri_scheme_https))
        return NULL;
    OpenAPI_lnode_t *node;
    bool v1 = false;
    OpenAPI_list_for_each (svc->versions, node) {
        OpenAPI_nf_service_version_t *v = node->data;
        if (v && v->api_version_in_uri && !strcmp(v->api_version_in_uri, "v1"))
            v1 = true;
    }
    if (!v1)
        return NULL;
    const char *scheme = OpenAPI_uri_scheme_ToString(svc->scheme);
    int default_port = svc->scheme == OpenAPI_uri_scheme_https ? 443 : 80;
    char uri[320];
    OpenAPI_list_for_each (svc->ip_end_points, node) {
        OpenAPI_ip_end_point_t *ep = node->data;
        if (!ep)
            continue;
        int port = ep->is_port ? ep->port : default_port;
        if (port <= 0 || port > 65535)
            continue;
        struct in_addr ip4;
        struct in6_addr ip6;
        if (ep->ipv4_address && inet_pton(AF_INET, ep->ipv4_address, &ip4) == 1)
            ogs_snprintf(uri, sizeof(uri), "%s://%s:%d", scheme, ep->ipv4_address, port);
        else if (ep->ipv6_address && inet_pton(AF_INET6, ep->ipv6_address, &ip6) == 1)
            ogs_snprintf(uri, sizeof(uri), "%s://[%s]:%d", scheme, ep->ipv6_address, port);
        else
            continue;
        return connection(peers, uri);
    }
    if (svc->fqdn && *svc->fqdn && strlen(svc->fqdn) <= 253 &&
        strspn(svc->fqdn, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") ==
            strlen(svc->fqdn)) {
        ogs_snprintf(uri, sizeof(uri), "%s://%s:%d", scheme, svc->fqdn, default_port);
        return connection(peers, uri);
    }
    return NULL;
}
ogs_sbi_client_t *smsf_serving_amf(smsf_peers_t *peers, const char *id,
                                   OpenAPI_search_result_t *result)
{
    if (!result)
        return NULL;
    OpenAPI_lnode_t *node, *n;
    OpenAPI_list_for_each (result->nf_instances, node) {
        OpenAPI_nf_profile_t *p = node->data;
        if (!p || !p->nf_instance_id || strcmp(id, p->nf_instance_id) ||
            p->nf_type != OpenAPI_nf_type_AMF || p->nf_status != OpenAPI_nf_status_REGISTERED)
            continue;
        OpenAPI_list_for_each (p->nf_services, n) {
            ogs_sbi_client_t *c = from_service(peers, n->data);
            if (c)
                return c;
        }
        OpenAPI_list_for_each (p->nf_service_list, n) {
            OpenAPI_map_t *pair = n->data;
            ogs_sbi_client_t *c = pair ? from_service(peers, pair->value) : NULL;
            if (c)
                return c;
        }
    }
    return NULL;
}
