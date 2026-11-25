/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Cache-creation routing predicate only; actual UDM/UDR registration is a
 * separate live protocol gate, and body validation stays in the handler. */
#include "smf-registration.h"
#define CHECK(c) do {if(!(c)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c);return 1;}}while(0)
int main(void)
{
    ogs_sbi_message_t m={0};OpenAPI_smf_registration_t registration={0};
    OpenAPI_snssai_t slice={0};OpenAPI_plmn_id_t plmn={0};
    registration.smf_instance_id=(char *)"00000000-0000-4000-8000-000000000001";
    registration.pdu_session_id=5;registration.dnn=(char *)"ims";slice.sst=1;
    plmn.mcc=(char *)"460";plmn.mnc=(char *)"88";registration.plmn_id=&plmn;registration.single_nssai=&slice;
    m.SmfRegistration=&registration;m.h.method=(char *)OGS_SBI_HTTP_METHOD_PUT;
    m.h.service.name=OpenAPI_service_name_ToString(OpenAPI_service_name_nudm_uecm);
    m.h.resource.component[0]=(char *)"imsi-460880000021319";
    m.h.resource.component[1]=(char *)OGS_SBI_RESOURCE_NAME_REGISTRATIONS;
    m.h.resource.component[2]=(char *)OGS_SBI_RESOURCE_NAME_SMF_REGISTRATIONS;m.h.resource.component[3]=(char *)"5";
    CHECK(udm_is_smf_registration_put(&m));
    m.h.resource.component[2]=(char *)"amf-3gpp-access";CHECK(!udm_is_smf_registration_put(&m));
    m.h.resource.component[2]=(char *)OGS_SBI_RESOURCE_NAME_SMF_REGISTRATIONS;
    m.h.service.name=OpenAPI_service_name_ToString(OpenAPI_service_name_nudm_sdm);CHECK(!udm_is_smf_registration_put(&m));
    m.h.service.name=OpenAPI_service_name_ToString(OpenAPI_service_name_nudm_uecm);
    m.SmfRegistration=NULL;CHECK(!udm_is_smf_registration_put(&m));
    puts("PASS UDM SMF registration PUT cache route: first SMF registration admitted; unrelated routes/body validation remain separate");return 0;
}
