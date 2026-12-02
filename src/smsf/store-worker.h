#ifndef SMSF_STORE_WORKER_H
#define SMSF_STORE_WORKER_H
#include "store.h"

typedef struct smsf_store_worker_s smsf_store_worker_t;
typedef smsf_store_result_t (*smsf_store_work_f)(smsf_store_t *, void *);
typedef void (*smsf_store_done_f)(void *, smsf_store_result_t);

/* Requests remain owned by the event loop until done(). Only work() runs on
 * the database thread. Capacity counts queued, executing and undrained jobs. */
smsf_store_worker_t *smsf_store_worker_open(smsf_store_t *store, unsigned capacity,
                                            void (*notify)(void));
bool smsf_store_submit(smsf_store_worker_t *, smsf_store_work_f, smsf_store_done_f, void *);
void smsf_store_drain(smsf_store_worker_t *);
/* Finish the running operation, cancel unstarted jobs, and deliver every callback. */
void smsf_store_worker_close(smsf_store_worker_t *);
#endif
