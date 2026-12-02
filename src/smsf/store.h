#ifndef SMSF_STORE_H
#define SMSF_STORE_H
#include <stdbool.h>
#include "transfer.h"

typedef struct smsf_store_s smsf_store_t;
typedef enum {
    SMSF_STORE_OK,
    SMSF_STORE_CREATED,
    SMSF_STORE_UPDATED,
    SMSF_STORE_REMOVED,
    SMSF_STORE_STALE,
    SMSF_STORE_PRECONDITION,
    SMSF_STORE_EMPTY,
    SMSF_STORE_INVALID,
    SMSF_STORE_NOT_FOUND,
    SMSF_STORE_UNAVAILABLE
} smsf_store_result_t;

/* The owner closes the handle after all outstanding operations complete. */
smsf_store_t *smsf_store_open(const char *db_uri);
void smsf_store_refresh_interval(smsf_store_t *, unsigned seconds);
void smsf_store_enable_centre(smsf_store_t *store, bool enabled);
void smsf_store_close(smsf_store_t *store);
smsf_store_result_t smsf_store_register(smsf_store_t *store, const char *supi, const char *number,
                        const char *amf, bool mo, bool mt);
smsf_store_result_t smsf_store_unregister_owner(smsf_store_t *store, const char *supi,
                                                const char *amf);
smsf_store_result_t smsf_store_unregister(smsf_store_t *store, const char *supi);
smsf_store_result_t smsf_store_receive(smsf_store_t *store, const char *supi, const char *record,
                       const uint8_t *cp, int len, smsf_transfer_t *out);
smsf_store_result_t smsf_store_next(smsf_store_t *store, smsf_transfer_t *out);
/* Centre-facing storage operations. A token belongs to one protocol attempt. */
smsf_store_result_t smsf_store_complete_mo(smsf_store_t *store, const char *supi, int tid,
        const char *token, const uint8_t *rp, int len);
smsf_store_result_t smsf_store_stage_mt(smsf_store_t *store, const char *supi, int tid,
        const char *token, const uint8_t *rp, int len, int64_t expires_ms);
smsf_store_result_t smsf_store_stage_leased_mt(smsf_store_t *s, const char *supi, int tid,
                                               const char *token, const uint8_t *rp, int len,
                                               int64_t expires_ms, int64_t lease_ms,
                                               const char *number);
smsf_store_result_t smsf_store_finish_mt(smsf_store_t *store, const char *supi, int tid,
        const char *token, int ref, int result);
smsf_store_result_t smsf_store_intent(smsf_store_t *, const char *supi, const char *amf,
                                      const char *nf, bool activating, const char *expected_owner,
                                      int64_t match, int64_t previous, int64_t *generation);
smsf_store_result_t smsf_store_recover_intent(smsf_store_t *, const char *nf, char supi[32],
                                              char amf[37], bool *activate, int64_t *generation);
smsf_store_result_t smsf_store_commit_intent(smsf_store_t *, const char *supi, const char *number,
                                             const char *amf, bool mo, bool mt, int64_t generation);
smsf_store_result_t smsf_store_n1_evidence(smsf_store_t *, const smsf_transfer_t *, bool accepted);
#endif
