#ifndef SMSF_TRANSFER_H
#define SMSF_TRANSFER_H
#include <stdint.h>

typedef struct {
    char supi[32], amf[37];
    uint8_t cp[258];
    int len;
    int64_t deadline_ms;
    char attempt[129];
} smsf_transfer_t;
#endif
