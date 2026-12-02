#include "store-worker.h"
#include <pthread.h>
#include <stdlib.h>

typedef struct {
    smsf_store_work_f work;
    smsf_store_done_f done;
    void *data;
    smsf_store_result_t status;
} store_job_t;

struct smsf_store_worker_s {
    pthread_mutex_t lock;
    pthread_cond_t available;
    pthread_t thread;
    smsf_store_t *store;
    void (*notify)(void);
    unsigned capacity, head, outstanding, completed;
    bool closing;
    store_job_t jobs[];
};

static void *run_jobs(void *data)
{
    smsf_store_worker_t *w = data;
    pthread_mutex_lock(&w->lock);
    for (;;) {
        while (!w->closing && w->outstanding == w->completed)
            pthread_cond_wait(&w->available, &w->lock);
        if (w->closing) {
            /* Do not incur a busy timeout for each queued write during shutdown. */
            while (w->completed < w->outstanding) {
                unsigned tail = (w->head + w->completed) % w->capacity;
                w->jobs[tail].status = SMSF_STORE_UNAVAILABLE;
                w->completed++;
            }
            break;
        }
        unsigned index = (w->head + w->completed) % w->capacity;
        store_job_t *job = &w->jobs[index];
        pthread_mutex_unlock(&w->lock);
        smsf_store_result_t status = job->work(w->store, job->data);
        pthread_mutex_lock(&w->lock);
        job->status = status;
        w->completed++;
        pthread_mutex_unlock(&w->lock);
        w->notify();
        pthread_mutex_lock(&w->lock);
    }
    pthread_mutex_unlock(&w->lock);
    return NULL;
}

smsf_store_worker_t *smsf_store_worker_open(smsf_store_t *store, unsigned capacity,
                                            void (*notify)(void))
{
    if (!store || !notify || !capacity || capacity > 65535)
        return NULL;
    smsf_store_worker_t *w = calloc(1, sizeof(*w) + capacity * sizeof(store_job_t));
    if (!w)
        return NULL;
    w->store = store;
    w->capacity = capacity;
    w->notify = notify;
    if (pthread_mutex_init(&w->lock, NULL))
        goto failed;
    if (pthread_cond_init(&w->available, NULL))
        goto destroy_lock;
    if (!pthread_create(&w->thread, NULL, run_jobs, w))
        return w;
    pthread_cond_destroy(&w->available);
destroy_lock:
    pthread_mutex_destroy(&w->lock);
failed:
    free(w);
    return NULL;
}

bool smsf_store_submit(smsf_store_worker_t *w, smsf_store_work_f work,
                       smsf_store_done_f done, void *data)
{
    pthread_mutex_lock(&w->lock);
    if (w->closing || w->outstanding == w->capacity) {
        pthread_mutex_unlock(&w->lock);
        return false;
    }
    unsigned tail = (w->head + w->outstanding) % w->capacity;
    w->jobs[tail] = (store_job_t){.work = work, .done = done, .data = data};
    w->outstanding++;
    pthread_cond_signal(&w->available);
    pthread_mutex_unlock(&w->lock);
    return true;
}

void smsf_store_drain(smsf_store_worker_t *w)
{
    for (;;) {
        pthread_mutex_lock(&w->lock);
        if (!w->completed) {
            pthread_mutex_unlock(&w->lock);
            return;
        }
        store_job_t job = w->jobs[w->head];
        w->head = (w->head + 1) % w->capacity;
        w->completed--;
        w->outstanding--;
        pthread_mutex_unlock(&w->lock);
        job.done(job.data, job.status);
    }
}

void smsf_store_worker_close(smsf_store_worker_t *w)
{
    pthread_mutex_lock(&w->lock);
    w->closing = true;
    pthread_cond_signal(&w->available);
    pthread_mutex_unlock(&w->lock);
    pthread_join(w->thread, NULL);
    smsf_store_drain(w);
    pthread_cond_destroy(&w->available);
    pthread_mutex_destroy(&w->lock);
    free(w);
}
