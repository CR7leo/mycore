/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Test-only shim: real PCF/HTTP2 operation executes before the response seen
 * by the selected SMF is replaced/lost. No production fault switches. */
#define _GNU_SOURCE
#include "ogs-sbi.h"
#include <dlfcn.h>
#include <unistd.h>
static bool fired;

int ogs_sbi_parse_response(ogs_sbi_message_t *message, ogs_sbi_response_t *response)
{
    static int (*parse)(ogs_sbi_message_t *, ogs_sbi_response_t *);
    const char *mode = getenv("N7_FAULT_MODE");
    const char *target = getenv("N7_FAULT_URI_PREFIX");
    const char *operation = getenv("N7_FAULT_OPERATION");
    const char *service = getenv("CORE_FAULT_SERVICE");
    char executable[512];
    ssize_t n;
    int rv;
    if (!parse) *(void **)(&parse) = dlsym(RTLD_NEXT, "ogs_sbi_parse_response");
    ogs_assert(parse);
    rv = parse(message, response);
    if (rv == OGS_OK && (message->res_status < 200 || message->res_status >= 300)) return rv;
    if (rv != OGS_OK || fired || !mode || !target || !operation ||
            !response->h.uri || strncmp(response->h.uri, target, strlen(target))) return rv;
    n = readlink("/proc/self/exe", executable, sizeof(executable)-1);
    if (n <= 0) return rv;
    executable[n] = 0;
    if (!service) service = "npcf-smpolicycontrol";
    if (!strstr(executable, "/src/smf/open5gs-smfd") ||
            !message->h.service.name || strcmp(message->h.service.name, service)) return rv;
    if (!strcmp(operation,"create")) {
        if (!message->h.resource.component[0] ||
                strcmp(message->h.resource.component[0],"pdu-sessions") ||
                message->h.resource.component[1]) return rv;
    } else if (!message->h.resource.component[2] ||
            strcmp(message->h.resource.component[2], operation)) return rv;
    fired = true;
    {
        const char *marker = getenv("N7_FAULT_SEEN_FILE");
        if (marker) {
            FILE *file = fopen(marker,"wx");
            ogs_assert(file);
            fprintf(file,"HTTP %d %s\n",message->res_status,response->h.uri);
            fclose(file);
        }
    }
    fprintf(stderr,"N7_FAULT actual HTTP[%d] URI[%s] delivered mode[%s]\n",
            message->res_status, response->h.uri, mode);
    if (!strcmp(mode,"drop")) return OGS_ERROR;
    if (!strcmp(mode,"reject")) message->res_status = 503;
    return rv;
}
