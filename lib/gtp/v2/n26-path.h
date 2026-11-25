/* SPDX-License-Identifier: AGPL-3.0-or-later */
#if !defined(OGS_GTP_INSIDE) && !defined(OGS_GTP_COMPILATION)
#error "This header cannot be included directly."
#endif
#ifndef OGS_N26_PATH_H
#define OGS_N26_PATH_H
typedef void (*ogs_n26_handler_t)(ogs_gtp_node_t *peer,
        ogs_gtp_xact_t *xact, ogs_gtp2_message_t *message);
int ogs_n26_open(const char *local, ogs_n26_handler_t handler);
void ogs_n26_close(void);
ogs_gtp_node_t *ogs_n26_peer(void);
ogs_sockaddr_t *ogs_n26_address(void);
/* Resolve only explicitly configured HPLMNs, never guess the IMSI MNC length. */
int ogs_n26_home_plmn(const char *imsi, ogs_plmn_id_t *result);
#endif
