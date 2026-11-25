/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "nsmf-handler.c"
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)
int main(void)
{
    smf_ue_t ue={0};
    char *request_gpsi;
    ogs_core_initialize();
    request_gpsi=ogs_strdup("msisdn-19300000201");
    parse_home_gpsi(&ue,request_gpsi);
    CHECK(!strcmp(ue.msisdn_bcd,"19300000201") && ue.msisdn_len>0);
    CHECK(ue.gpsi && !strcmp(ue.gpsi,request_gpsi));
    CHECK(ue.gpsi!=request_gpsi);
    ogs_free(request_gpsi);
    CHECK(!strcmp(ue.gpsi,"msisdn-19300000201"));
    parse_home_gpsi(&ue,"msisdn-19300000202");
    CHECK(!strcmp(ue.gpsi,"msisdn-19300000202") && !strcmp(ue.msisdn_bcd,"19300000202"));
    parse_home_gpsi(&ue,ue.gpsi);
    CHECK(!strcmp(ue.gpsi,"msisdn-19300000202"));
    parse_home_gpsi(&ue,NULL);
    CHECK(!strcmp(ue.gpsi,"msisdn-19300000202"));
    ogs_free(ue.gpsi);ogs_core_terminate();
    puts("PASS: trusted N16 GPSI remains owned by H-SMF for N7/AF subscriber binding");
    return 0;
}
