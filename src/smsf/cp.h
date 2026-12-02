#ifndef SMSF_CP_H
#define SMSF_CP_H
#include <stdbool.h>
#include "transfer.h"

typedef enum {
    SMSF_CP_NO_ACTION,
    SMSF_CP_RELEASE_INGRESS,
    SMSF_CP_MT_ACK,
    SMSF_CP_SUBMISSION,
    SMSF_CP_DELIVERY_REPORT
} smsf_cp_action_t;

typedef struct {
    smsf_cp_action_t action;
    int tid, cause;
    const uint8_t *rp;
    int rp_len;
} smsf_cp_message_t;

/* The RP view borrows the input. Reply octets are owned by the caller. */
bool smsf_cp_decode(const uint8_t *cp, int len, smsf_cp_message_t *msg,
                    smsf_transfer_t *reply);
void smsf_cp_error(smsf_transfer_t *out, uint8_t cause);
#endif
