#include "ogs-core.h"
#include "core/abts.h"
#include "pcrf-s9-session.h"

abts_suite *test_pcrf_s9_ledger(abts_suite *suite);

static void ledger_serializes_and_expires(abts_case *tc, void *data)
{
    pcrf_s9_ledger_t ledger;
    pcrf_s9_transaction_t transaction;
    ogs_time_t now = ogs_time_from_sec(100);

    ABTS_INT_EQUAL(tc, OGS_OK, pcrf_s9_ledger_init(&ledger, 2,
            ogs_time_from_sec(5)));
    ABTS_INT_EQUAL(tc, PCRF_S9_LEDGER_OK, pcrf_s9_ledger_begin(&ledger,
            "460011234567890", "ctnet", "gx;1", 0,
            PCRF_S9_OP_ESTABLISH, now, &transaction));
    ABTS_INT_EQUAL(tc, 1, transaction.s9_subsession_id);
    ABTS_INT_EQUAL(tc, PCRF_S9_LEDGER_OVERLAP, pcrf_s9_ledger_begin(&ledger,
            "460011234567890", "ctnet", "gx;1", 1,
            PCRF_S9_OP_MODIFY, now, &transaction));
    ABTS_INT_EQUAL(tc, PCRF_S9_LEDGER_OK, pcrf_s9_ledger_bind_route(&ledger,
            &transaction, "smf.visited", "pcrf.home", "home.realm"));
    ABTS_INT_EQUAL(tc, PCRF_S9_LEDGER_OK, pcrf_s9_ledger_complete(&ledger,
            &transaction, true));
    pcrf_s9_transaction_clear(&transaction);

    ABTS_INT_EQUAL(tc, PCRF_S9_LEDGER_OUT_OF_ORDER,
            pcrf_s9_ledger_begin(&ledger, "460011234567890", "ctnet",
                "gx;1", 2, PCRF_S9_OP_MODIFY, now, &transaction));
    ABTS_INT_EQUAL(tc, PCRF_S9_LEDGER_OK, pcrf_s9_ledger_begin(&ledger,
            "460011234567890", "ctnet", "gx;1", 1,
            PCRF_S9_OP_MODIFY, now, &transaction));
    ABTS_INT_EQUAL(tc, PCRF_S9_LEDGER_OK, pcrf_s9_ledger_complete(&ledger,
            &transaction, true));
    pcrf_s9_transaction_clear(&transaction);

    ABTS_INT_EQUAL(tc, PCRF_S9_LEDGER_OK, pcrf_s9_ledger_begin(&ledger,
            "460011234567890", "ims", "gx;2", 0,
            PCRF_S9_OP_ESTABLISH, now, &transaction));
    pcrf_s9_transaction_clear(&transaction);
    ABTS_INT_EQUAL(tc, 1, pcrf_s9_ledger_expire(&ledger,
            now + ogs_time_from_sec(6)));
    pcrf_s9_ledger_final(&ledger);
}

abts_suite *test_pcrf_s9_ledger(abts_suite *suite)
{
    suite = ADD_SUITE(suite);
    abts_run_test(suite, ledger_serializes_and_expires, NULL);
    return suite;
}
