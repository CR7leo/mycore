/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Test-only: reproduce one accepted SCTP association's status disappearing. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/sctp.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
int getsockopt(int fd,int level,int option,void *value,socklen_t *length)
{
    static int (*real_getsockopt)(int,int,int,void *,socklen_t *);
    static int injected;
    struct sockaddr_storage local;
    socklen_t size=sizeof(local);
    unsigned int port=0;
    if (!real_getsockopt) *(void **)(&real_getsockopt)=dlsym(RTLD_NEXT,"getsockopt");
    if (getenv("DRA_INJECT_ACCEPT_STATUS") && level==IPPROTO_SCTP && option==SCTP_STATUS &&
        getsockname(fd,(struct sockaddr *)&local,&size)==0) {
        if (local.ss_family==AF_INET) port=ntohs(((struct sockaddr_in *)&local)->sin_port);
        if (local.ss_family==AF_INET6) port=ntohs(((struct sockaddr_in6 *)&local)->sin6_port);
        if (port==3868 && __sync_bool_compare_and_swap(&injected,0,1)) {
            const char *override=getenv("DRA_ACCEPT_ERRNO");
            int failure=override ? atoi(override) : EINVAL;
            fprintf(stderr,"DRA_ACCEPT_FAULT: one accepted association SCTP_STATUS -> errno[%d]\n",failure);
            errno=failure; return -1;
        }
    }
    return real_getsockopt(fd,level,option,value,length);
}
