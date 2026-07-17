#include "pcrf-s9.h"

bool pcrf_s9_enabled(const pcrf_s9_config_t *config)
{
    return config && config->local_imsi_prefix[0];
}

bool pcrf_s9_is_local_imsi(const pcrf_s9_config_t *config,
        const char *imsi)
{
    size_t length;
    if (!config || !imsi || !config->local_imsi_prefix[0]) return false;
    length = strlen(config->local_imsi_prefix);
    return !strncmp(config->local_imsi_prefix, imsi, length);
}

const pcrf_s9_home_route_t *pcrf_s9_home_route_find(
        const pcrf_s9_config_t *config, const char *imsi)
{
    const pcrf_s9_home_route_t *best = NULL;
    unsigned int i;
    if (!config || !imsi) return NULL;
    for (i = 0; i < config->num_home_routes; i++) {
        const pcrf_s9_home_route_t *candidate = &config->home_routes[i];
        size_t length = strlen(candidate->imsi_prefix);
        if (length && !strncmp(candidate->imsi_prefix, imsi, length) &&
                (!best || length > strlen(best->imsi_prefix)))
            best = candidate;
    }
    return best;
}

int pcrf_s9_init(pcrf_s9_config_t *config)
{
    if (!pcrf_s9_enabled(config)) return OGS_OK;
    if (!config->local_imsi_prefix[0] || !config->request_timeout ||
            !config->max_sessions)
        return OGS_ERROR;
    return pcrf_s9_ledger_init(&config->ledger, config->max_sessions,
            ogs_time_from_sec(config->request_timeout));
}

void pcrf_s9_final(pcrf_s9_config_t *config)
{
    if (pcrf_s9_enabled(config)) pcrf_s9_ledger_final(&config->ledger);
}
