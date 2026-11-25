/*
 * Copyright (C) 2019,2020 by Sukchan Lee <acetcom@gmail.com>
 *
 * This file is part of Open5GS.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "test-common.h"

void testgsm_handle_pdu_session_establishment_accept(test_sess_t *sess,
        ogs_nas_5gs_pdu_session_establishment_accept_t
            *pdu_session_establishment_accept)
{
    ogs_nas_pdu_address_t *pdu_address = NULL;

    ogs_assert(sess);
    ogs_assert(pdu_session_establishment_accept);

    pdu_address = &pdu_session_establishment_accept->pdu_address;

    if (pdu_session_establishment_accept->presencemask &
            OGS_NAS_5GS_PDU_SESSION_ESTABLISHMENT_ACCEPT_PDU_ADDRESS_PRESENT) {
        switch (pdu_address->pdn_type) {
        case OGS_PDU_SESSION_TYPE_IPV4:
            sess->ue_ip.ipv4 = 1;
            sess->ue_ip.addr = pdu_address->addr;
            break;
        case OGS_PDU_SESSION_TYPE_IPV6:
            sess->ue_ip.ipv6 = 1;
            memset(sess->ue_ip.addr6, 0, 8);
            memcpy(sess->ue_ip.addr6+8, pdu_address->addr6, 8);
            break;
        case OGS_PDU_SESSION_TYPE_IPV4V6:
            sess->ue_ip.ipv4 = 1;
            sess->ue_ip.addr = pdu_address->both.addr;
            sess->ue_ip.ipv6 = 1;
            memset(sess->ue_ip.addr6, 0, 8);
            memcpy(sess->ue_ip.addr6+8, pdu_address->both.addr6, 8);
            break;
        default:
            ogs_fatal("Invalid PDU Address Type [%d]", pdu_address->pdn_type);
            ogs_assert_if_reached();
        }

    }
}

void testgsm_handle_pdu_session_modification_command(test_sess_t *sess,
        ogs_nas_5gs_pdu_session_modification_command_t
            *pdu_session_modification_command)
{
    ogs_assert(sess);
    ogs_assert(pdu_session_modification_command);
    {
        test_ue_t *ue = sess->test_ue;
        ue->gsm_mod_presence = pdu_session_modification_command->presencemask;
        ue->gsm_mod_mapped_len = ue->gsm_mod_qfd_len = 0;
        if (ue->gsm_mod_presence & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_MAPPED_EPS_BEARER_CONTEXTS_PRESENT) {
            ogs_nas_mapped_eps_bearer_contexts_t *mapped = &pdu_session_modification_command->mapped_eps_bearer_contexts;
            ogs_assert(mapped->length <= sizeof(ue->gsm_mod_mapped));
            ue->gsm_mod_mapped_len = mapped->length;
            memcpy(ue->gsm_mod_mapped, mapped->buffer, mapped->length);
        }
        if (ue->gsm_mod_presence & OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_AUTHORIZED_QOS_FLOW_DESCRIPTIONS_PRESENT) {
            ogs_nas_qos_flow_descriptions_t *flows = &pdu_session_modification_command->authorized_qos_flow_descriptions;
            ogs_assert(flows->length <= sizeof(ue->gsm_mod_qfd));
            ue->gsm_mod_qfd_len = flows->length;
            memcpy(ue->gsm_mod_qfd, flows->buffer, flows->length);
        }
        ue->gsm_mod_epco_len = 0;
        ue->gsm_mod_always_on = pdu_session_modification_command->
            always_on_pdu_session_indication.always_on_pdu_session_indication;
        if (ue->gsm_mod_presence &
                OGS_NAS_5GS_PDU_SESSION_MODIFICATION_COMMAND_EXTENDED_PROTOCOL_CONFIGURATION_OPTIONS_PRESENT) {
            ogs_nas_extended_protocol_configuration_options_t *epco =
                &pdu_session_modification_command->extended_protocol_configuration_options;
            ogs_assert(epco->length <= sizeof(ue->gsm_mod_epco));
            ue->gsm_mod_epco_len = epco->length;
            memcpy(ue->gsm_mod_epco, epco->buffer, epco->length);
        }
    }
}
