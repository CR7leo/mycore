#include "pcrf-s9-session.h"

static void entry_free(pcrf_s9_ledger_entry_t *entry)
{
    if (!entry) return;
    ogs_free(entry->imsi);
    ogs_free(entry->apn);
    ogs_free(entry->gx_session_id);
    ogs_free(entry->s9_session_id);
    ogs_free(entry->gx_peer_host);
    ogs_free(entry->home_host);
    ogs_free(entry->home_realm);
    ogs_free(entry);
}

void pcrf_s9_transaction_clear(pcrf_s9_transaction_t *transaction)
{
    if (!transaction) return;
    ogs_free(transaction->imsi);
    ogs_free(transaction->apn);
    ogs_free(transaction->gx_session_id);
    ogs_free(transaction->s9_session_id);
    ogs_free(transaction->gx_peer_host);
    ogs_free(transaction->home_host);
    ogs_free(transaction->home_realm);
    memset(transaction, 0, sizeof(*transaction));
}

static pcrf_s9_ledger_entry_t *find_gx(pcrf_s9_ledger_t *ledger,
        const char *imsi, const char *gx_session_id)
{
    pcrf_s9_ledger_entry_t *entry = NULL;
    ogs_list_for_each(&ledger->entries, entry) {
        if (!strcmp(entry->imsi, imsi) &&
                !strcmp(entry->gx_session_id, gx_session_id))
            return entry;
    }
    return NULL;
}

static pcrf_s9_ledger_entry_t *find_s9(pcrf_s9_ledger_t *ledger,
        const char *s9_session_id, uint32_t subsession_id)
{
    pcrf_s9_ledger_entry_t *entry = NULL;
    ogs_list_for_each(&ledger->entries, entry) {
        if (entry->s9_subsession_id == subsession_id &&
                !strcmp(entry->s9_session_id, s9_session_id))
            return entry;
    }
    return NULL;
}

static bool copy_string(char **destination, const char *source)
{
    char *copy = source ? ogs_strdup(source) : NULL;
    if (source && !copy) return false;
    ogs_free(*destination);
    *destination = copy;
    return true;
}

static bool snapshot(const pcrf_s9_ledger_entry_t *entry,
        pcrf_s9_transaction_t *transaction)
{
    memset(transaction, 0, sizeof(*transaction));
    transaction->imsi = ogs_strdup(entry->imsi);
    transaction->apn = ogs_strdup(entry->apn);
    transaction->gx_session_id = ogs_strdup(entry->gx_session_id);
    transaction->s9_session_id = ogs_strdup(entry->s9_session_id);
    transaction->gx_peer_host = entry->gx_peer_host ?
        ogs_strdup(entry->gx_peer_host) : NULL;
    transaction->home_host = entry->home_host ? ogs_strdup(entry->home_host) : NULL;
    transaction->home_realm = entry->home_realm ?
        ogs_strdup(entry->home_realm) : NULL;
    transaction->s9_subsession_id = entry->s9_subsession_id;
    transaction->s9_request_number = entry->next_s9_request_number - 1;
    transaction->deadline = entry->deadline;
    transaction->operation = entry->pending_operation;
    if (!transaction->imsi || !transaction->apn || !transaction->gx_session_id ||
            !transaction->s9_session_id) {
        pcrf_s9_transaction_clear(transaction);
        return false;
    }
    return true;
}

int pcrf_s9_ledger_init(pcrf_s9_ledger_t *ledger,
        unsigned int limit, ogs_time_t timeout)
{
    if (!ledger) return OGS_ERROR;
    memset(ledger, 0, sizeof(*ledger));
    ogs_thread_mutex_init(&ledger->lock);
    ogs_list_init(&ledger->entries);
    ledger->limit = limit ? limit : PCRF_S9_MAX_SESSIONS;
    ledger->timeout = timeout > 0 ? timeout : ogs_time_from_sec(5);
    ledger->next_subsession_id = 1;
    return OGS_OK;
}

void pcrf_s9_ledger_final(pcrf_s9_ledger_t *ledger)
{
    pcrf_s9_ledger_entry_t *entry = NULL, *next = NULL;
    if (!ledger) return;
    ogs_thread_mutex_lock(&ledger->lock);
    ogs_list_for_each_safe(&ledger->entries, next, entry) {
        ogs_list_remove(&ledger->entries, entry);
        entry_free(entry);
    }
    ledger->size = 0;
    ogs_thread_mutex_unlock(&ledger->lock);
    ogs_thread_mutex_destroy(&ledger->lock);
}

pcrf_s9_ledger_result_t pcrf_s9_ledger_begin(pcrf_s9_ledger_t *ledger,
        const char *imsi, const char *apn, const char *gx_session_id,
        uint32_t gx_request_number, pcrf_s9_operation_t operation,
        ogs_time_t now, pcrf_s9_transaction_t *transaction)
{
    pcrf_s9_ledger_entry_t *entry = NULL;

    if (!ledger || !imsi || !apn || !gx_session_id || !transaction ||
            operation < PCRF_S9_OP_ESTABLISH || operation > PCRF_S9_OP_RELEASE)
        return PCRF_S9_LEDGER_INVALID;
    ogs_thread_mutex_lock(&ledger->lock);
    entry = find_gx(ledger, imsi, gx_session_id);
    if (operation == PCRF_S9_OP_ESTABLISH) {
        if (entry) {
            ogs_thread_mutex_unlock(&ledger->lock);
            return entry->pending ? PCRF_S9_LEDGER_OVERLAP :
                PCRF_S9_LEDGER_DUPLICATE;
        }
        if (ledger->size >= ledger->limit) {
            ogs_thread_mutex_unlock(&ledger->lock);
            return PCRF_S9_LEDGER_NO_CAPACITY;
        }
        entry = ogs_calloc(1, sizeof(*entry));
        if (!entry) {
            ogs_thread_mutex_unlock(&ledger->lock);
            return PCRF_S9_LEDGER_NO_CAPACITY;
        }
        entry->imsi = ogs_strdup(imsi);
        entry->apn = ogs_strdup(apn);
        entry->gx_session_id = ogs_strdup(gx_session_id);
        entry->s9_session_id = ogs_msprintf("s9;%s", imsi);
        if (!entry->imsi || !entry->apn || !entry->gx_session_id ||
                !entry->s9_session_id) {
            entry_free(entry);
            ogs_thread_mutex_unlock(&ledger->lock);
            return PCRF_S9_LEDGER_NO_CAPACITY;
        }
        entry->s9_subsession_id = ledger->next_subsession_id++;
        ogs_list_add(&ledger->entries, entry);
        ledger->size++;
    } else {
        if (!entry) {
            ogs_thread_mutex_unlock(&ledger->lock);
            return PCRF_S9_LEDGER_NOT_FOUND;
        }
        if (entry->pending) {
            ogs_thread_mutex_unlock(&ledger->lock);
            return PCRF_S9_LEDGER_OVERLAP;
        }
        if (!entry->established || gx_request_number !=
                entry->last_gx_request_number + 1) {
            ogs_thread_mutex_unlock(&ledger->lock);
            return PCRF_S9_LEDGER_OUT_OF_ORDER;
        }
    }
    entry->pending = true;
    entry->pending_operation = operation;
    entry->deadline = now + ledger->timeout;
    entry->next_s9_request_number++;
    if (!snapshot(entry, transaction)) {
        entry->pending = false;
        ogs_thread_mutex_unlock(&ledger->lock);
        return PCRF_S9_LEDGER_NO_CAPACITY;
    }
    transaction->gx_request_number = gx_request_number;
    ogs_thread_mutex_unlock(&ledger->lock);
    return PCRF_S9_LEDGER_OK;
}

pcrf_s9_ledger_result_t pcrf_s9_ledger_bind_route(pcrf_s9_ledger_t *ledger,
        const pcrf_s9_transaction_t *transaction, const char *gx_peer_host,
        const char *home_host, const char *home_realm)
{
    pcrf_s9_ledger_entry_t *entry = NULL;
    if (!ledger || !transaction || !gx_peer_host || !home_host || !home_realm)
        return PCRF_S9_LEDGER_INVALID;
    ogs_thread_mutex_lock(&ledger->lock);
    entry = find_gx(ledger, transaction->imsi, transaction->gx_session_id);
    if (!entry || !entry->pending || entry->s9_subsession_id !=
            transaction->s9_subsession_id) {
        ogs_thread_mutex_unlock(&ledger->lock);
        return PCRF_S9_LEDGER_NOT_FOUND;
    }
    if (!copy_string(&entry->gx_peer_host, gx_peer_host) ||
            !copy_string(&entry->home_host, home_host) ||
            !copy_string(&entry->home_realm, home_realm)) {
        ogs_thread_mutex_unlock(&ledger->lock);
        return PCRF_S9_LEDGER_NO_CAPACITY;
    }
    ogs_thread_mutex_unlock(&ledger->lock);
    return PCRF_S9_LEDGER_OK;
}

pcrf_s9_ledger_result_t pcrf_s9_ledger_complete(pcrf_s9_ledger_t *ledger,
        const pcrf_s9_transaction_t *transaction, bool accepted)
{
    pcrf_s9_ledger_entry_t *entry = NULL;
    if (!ledger || !transaction) return PCRF_S9_LEDGER_INVALID;
    ogs_thread_mutex_lock(&ledger->lock);
    entry = find_gx(ledger, transaction->imsi, transaction->gx_session_id);
    if (!entry || !entry->pending || entry->s9_subsession_id !=
            transaction->s9_subsession_id) {
        ogs_thread_mutex_unlock(&ledger->lock);
        return PCRF_S9_LEDGER_NOT_FOUND;
    }
    entry->pending = false;
    entry->last_gx_request_number = transaction->gx_request_number;
    entry->deadline = 0;
    if (transaction->operation == PCRF_S9_OP_RELEASE || !accepted) {
        ogs_list_remove(&ledger->entries, entry);
        ledger->size--;
        entry_free(entry);
    } else {
        entry->established = true;
    }
    ogs_thread_mutex_unlock(&ledger->lock);
    return PCRF_S9_LEDGER_OK;
}

pcrf_s9_ledger_result_t pcrf_s9_ledger_lookup_s9(pcrf_s9_ledger_t *ledger,
        const char *s9_session_id, uint32_t subsession_id,
        pcrf_s9_transaction_t *transaction)
{
    pcrf_s9_ledger_entry_t *entry = NULL;
    if (!ledger || !s9_session_id || !transaction) return PCRF_S9_LEDGER_INVALID;
    ogs_thread_mutex_lock(&ledger->lock);
    entry = find_s9(ledger, s9_session_id, subsession_id);
    if (!entry || !entry->established || entry->pending || !snapshot(entry, transaction)) {
        ogs_thread_mutex_unlock(&ledger->lock);
        return PCRF_S9_LEDGER_NOT_FOUND;
    }
    ogs_thread_mutex_unlock(&ledger->lock);
    return PCRF_S9_LEDGER_OK;
}

unsigned int pcrf_s9_ledger_expire(pcrf_s9_ledger_t *ledger, ogs_time_t now)
{
    pcrf_s9_ledger_entry_t *entry = NULL, *next = NULL;
    unsigned int expired = 0;
    if (!ledger) return 0;
    ogs_thread_mutex_lock(&ledger->lock);
    ogs_list_for_each_safe(&ledger->entries, next, entry) {
        if (!entry->pending || entry->deadline > now) continue;
        ogs_list_remove(&ledger->entries, entry);
        ledger->size--;
        entry_free(entry);
        expired++;
    }
    ogs_thread_mutex_unlock(&ledger->lock);
    return expired;
}
