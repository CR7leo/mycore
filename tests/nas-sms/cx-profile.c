/* Emit Cx User-Data for a voice subscriber with SMS service enabled. */
#include "hss/hss-context.h"

int main(int argc, const char *const argv[])
{
    ogs_ims_data_t data = {0};
    char realm[] = "ims.mnc088.mcc460.3gppnetwork.org";
    char identity[] = "460880000000001@ims.mnc088.mcc460.3gppnetwork.org";
    char *xml;

    ogs_assert(ogs_app_initialize(NULL, NULL, argv) == OGS_OK);
    ogs_assert(ogs_app_parse_local_conf("hss") == OGS_OK);
    hss_metrics_init();
    hss_context_init();
    hss_self()->sms_over_ims = "sip:smsc.example";
    data.num_of_msisdn = 1;
    ogs_cpystrn(data.msisdn[0].bcd, "19200000001", sizeof(data.msisdn[0].bcd));
    data.num_of_ifc = 1;
    data.ifc[0].trigger_point.num_of_spt = 1;
    data.ifc[0].trigger_point.spt[0].type = OGS_SPT_HAS_METHOD;
    data.ifc[0].trigger_point.spt[0].method = (char *)"INVITE";
    data.ifc[0].application_server.server_name = (char *)"sip:voice.example";
    xml = hss_cx_download_user_data(identity, realm, &data);
    ogs_assert(xml);
    puts(xml);
    ogs_free(xml);
    hss_context_final();
    hss_metrics_final();
    ogs_app_terminate();
    return 0;
}
