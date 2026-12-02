#ifndef SMSF_MT_RECORD_H
#define SMSF_MT_RECORD_H
#include "store.h"
typedef struct {
    char supi[32], token[80];
    int tid, size, report_size, cause;
    bool cp_envelope;
    int64_t deadline;
    uint8_t rp[255], report[258];
} smsf_forward_record_t;

smsf_store_result_t smsf_forward_step(smsf_store_t *, smsf_forward_record_t *);
#endif
