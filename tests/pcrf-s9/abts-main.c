#include "ogs-core.h"
#include "core/abts.h"

abts_suite *test_pcrf_s9_ledger(abts_suite *suite);

const struct testlist {
    abts_suite *(*func)(abts_suite *suite);
} alltests[] = {
    {test_pcrf_s9_ledger},
    {NULL},
};

int main(int argc, const char *const argv[])
{
    int i, rv;
    const char *argv_out[argc+3];
    abts_suite *suite = NULL;

    rv = abts_main(argc, argv, argv_out);
    if (rv != OGS_OK) return rv;
    ogs_core_initialize();
    for (i = 0; alltests[i].func; i++)
        suite = alltests[i].func(suite);
    rv = abts_report(suite);
    ogs_core_terminate();
    return rv;
}
