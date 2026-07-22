#ifndef PCRF_S9_H
#define PCRF_S9_H

#include "pcrf-s9-session.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PCRF_S9_MAX_HOME_ROUTES 32

typedef struct pcrf_s9_home_route_s {
    char imsi_prefix[16];
    const char *host;
    const char *realm;
} pcrf_s9_home_route_t;

typedef struct pcrf_s9_config_s {
    char local_imsi_prefix[16];
    unsigned int request_timeout;
    unsigned int max_sessions;
    pcrf_s9_home_route_t home_routes[PCRF_S9_MAX_HOME_ROUTES];
    unsigned int num_home_routes;
    pcrf_s9_ledger_t ledger;
} pcrf_s9_config_t;

bool pcrf_s9_enabled(const pcrf_s9_config_t *config);
bool pcrf_s9_is_local_imsi(const pcrf_s9_config_t *config,
        const char *imsi);
const pcrf_s9_home_route_t *pcrf_s9_home_route_find(
        const pcrf_s9_config_t *config, const char *imsi);
int pcrf_s9_init(pcrf_s9_config_t *config);
void pcrf_s9_final(pcrf_s9_config_t *config);

#ifdef __cplusplus
}
#endif

#endif /* PCRF_S9_H */
