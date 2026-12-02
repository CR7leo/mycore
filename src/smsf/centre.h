#ifndef SMSF_CENTRE_H
#define SMSF_CENTRE_H
#include <stdbool.h>

typedef struct {
    const char *origin, *ca, *cert, *key, *home, *gateway, *sc, *instance, *db_uri;
    unsigned mo_workers, claim_workers, result_workers;
} smsf_centre_config_t;
typedef struct smsf_centre_s smsf_centre_t;
smsf_centre_t *smsf_centre_start(const smsf_centre_config_t *config);
void smsf_centre_stop(smsf_centre_t *centre);
#endif
