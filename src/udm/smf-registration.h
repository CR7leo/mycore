/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef UDM_SMF_REGISTRATION_H
#define UDM_SMF_REGISTRATION_H
#include "ogs-sbi.h"
/* The first normal SMF registration need not follow an AMF registration in
 * this process's cache (e.g. an EPC-origin interworking session). Existing
 * SMF registration body validation and UDR handling remain authoritative. */
static inline bool udm_is_smf_registration_put(const ogs_sbi_message_t *message)
{
    return message && message->SmfRegistration && message->h.method &&
        !strcmp(message->h.method,OGS_SBI_HTTP_METHOD_PUT) && message->h.service.name &&
        !strcmp(message->h.service.name,OpenAPI_service_name_ToString(OpenAPI_service_name_nudm_uecm)) &&
        message->h.resource.component[1] && !strcmp(message->h.resource.component[1],OGS_SBI_RESOURCE_NAME_REGISTRATIONS) &&
        message->h.resource.component[2] && !strcmp(message->h.resource.component[2],OGS_SBI_RESOURCE_NAME_SMF_REGISTRATIONS) &&
        message->h.resource.component[3] && *message->h.resource.component[3];
}
#endif
