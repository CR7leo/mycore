/* SPDX-License-Identifier: AGPL-3.0-or-later */
#define _GNU_SOURCE
#include "ogs-sbi.h"
#include <dlfcn.h>
#include <unistd.h>
static bool fired;
int ogs_sbi_parse_response(ogs_sbi_message_t *m,ogs_sbi_response_t *response)
{
    static int (*original)(ogs_sbi_message_t *,ogs_sbi_response_t *);
    const char *mode=getenv("N26_VSMF_RELEASE_FAULT");char executable[512];ssize_t size;int rv;
    if(!original) *(void **)(&original)=dlsym(RTLD_NEXT,"ogs_sbi_parse_response");
    ogs_assert(original);rv=original(m,response);
    if(rv!=OGS_OK || fired || !mode || m->res_status!=204) return rv;
    size=readlink("/proc/self/exe",executable,sizeof(executable)-1);if(size<=0) return rv;executable[size]=0;
    if(!strstr(executable,"/open5gs-amfd") || !m->h.service.name ||
       strcmp(m->h.service.name,"nsmf-pdusession") || !m->h.resource.component[2] ||
       strcmp(m->h.resource.component[2],"release")) return rv;
    fired=true;
    fprintf(stderr,"VSMF_RELEASE_FAULT actual HTTP204 URI[%s] mode[%s]\n",response->h.uri?response->h.uri:"unknown",mode);
    if(!strcmp(mode,"reject")) m->res_status=503;
    else if(!strcmp(mode,"missing")) m->res_status=404;
    else if(!strcmp(mode,"drop")) return OGS_ERROR;
    else ogs_assert_if_reached();
    return rv;
}
