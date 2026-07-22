/*
 * EPC S9-LBO session ledger.
 *
 * This module deliberately contains no Diameter code.  It owns the bounded,
 * thread-safe state machine shared by the V-PCRF Gx adapter and the S9
 * adapter.  Keeping protocol encoding out of the ledger also leaves a clean
 * seam for future S8, Rx and online-charging adapters.
 */
#ifndef PCRF_S9_SESSION_H
#define PCRF_S9_SESSION_H

#include "ogs-core.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PCRF_S9_MAX_SESSIONS 4096

typedef enum pcrf_s9_operation_e {
    PCRF_S9_OP_ESTABLISH = 1,
    PCRF_S9_OP_MODIFY,
    PCRF_S9_OP_RELEASE,
} pcrf_s9_operation_t;

typedef enum pcrf_s9_ledger_result_e {
    PCRF_S9_LEDGER_OK = 0,
    PCRF_S9_LEDGER_DUPLICATE,
    PCRF_S9_LEDGER_OUT_OF_ORDER,
    PCRF_S9_LEDGER_OVERLAP,
    PCRF_S9_LEDGER_NOT_FOUND,
    PCRF_S9_LEDGER_NO_CAPACITY,
    PCRF_S9_LEDGER_INVALID,
} pcrf_s9_ledger_result_t;

typedef struct pcrf_s9_transaction_s {
    char *imsi;
    char *apn;
    char *gx_session_id;
    char *s9_session_id;
    char *gx_peer_host;
    char *home_host;
    char *home_realm;
    uint32_t s9_subsession_id;
    uint32_t gx_request_number;
    uint32_t s9_request_number;
    pcrf_s9_operation_t operation;
    ogs_time_t deadline;
} pcrf_s9_transaction_t;

typedef struct pcrf_s9_ledger_entry_s {
    ogs_lnode_t node;
    char *imsi;
    char *apn;
    char *gx_session_id;
    char *s9_session_id;
    char *gx_peer_host;
    char *home_host;
    char *home_realm;
    uint32_t s9_subsession_id;
    uint32_t last_gx_request_number;
    uint32_t next_s9_request_number;
    bool established;
    bool pending;
    pcrf_s9_operation_t pending_operation;
    ogs_time_t deadline;
} pcrf_s9_ledger_entry_t;

typedef struct pcrf_s9_ledger_s {
    ogs_thread_mutex_t lock;
    ogs_list_t entries;
    unsigned int size;
    unsigned int limit;
    ogs_time_t timeout;
    uint32_t next_subsession_id;
} pcrf_s9_ledger_t;

int pcrf_s9_ledger_init(pcrf_s9_ledger_t *ledger,
        unsigned int limit, ogs_time_t timeout);
void pcrf_s9_ledger_final(pcrf_s9_ledger_t *ledger);

pcrf_s9_ledger_result_t pcrf_s9_ledger_begin(pcrf_s9_ledger_t *ledger,
        const char *imsi, const char *apn, const char *gx_session_id,
        uint32_t gx_request_number, pcrf_s9_operation_t operation,
        ogs_time_t now, pcrf_s9_transaction_t *transaction);
pcrf_s9_ledger_result_t pcrf_s9_ledger_bind_route(pcrf_s9_ledger_t *ledger,
        const pcrf_s9_transaction_t *transaction, const char *gx_peer_host,
        const char *home_host, const char *home_realm);
pcrf_s9_ledger_result_t pcrf_s9_ledger_complete(pcrf_s9_ledger_t *ledger,
        const pcrf_s9_transaction_t *transaction, bool accepted);
pcrf_s9_ledger_result_t pcrf_s9_ledger_lookup_s9(pcrf_s9_ledger_t *ledger,
        const char *s9_session_id, uint32_t subsession_id,
        pcrf_s9_transaction_t *transaction);
unsigned int pcrf_s9_ledger_expire(pcrf_s9_ledger_t *ledger,
        ogs_time_t now);
void pcrf_s9_transaction_clear(pcrf_s9_transaction_t *transaction);

#ifdef __cplusplus
}
#endif

#endif /* PCRF_S9_SESSION_H */
