/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Test-only LD_PRELOAD fault at a real SMF socket. The UPF still executes
 * the request; a rejected/lost response must never imply source rollback.
 * Build with cc -shared -fPIC -Wall -Wextra -Werror ... -ldl. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static bool armed;
static uint32_t sequence;
static unsigned int seen;

static uint16_t u16(const uint8_t *p) { return ((uint16_t)p[0]<<8)|p[1]; }
static uint32_t seq(const uint8_t *p) { return ((uint32_t)p[12]<<16)|((uint32_t)p[13]<<8)|p[14]; }

static bool selected(int fd)
{
    struct sockaddr_in local = {0};
    socklen_t size = sizeof(local);
    char exe[512], address[INET_ADDRSTRLEN];
    const char *target = getenv("N26_FAULT_CP_IP");
    ssize_t length;
    if (!target || !getenv("N26_FAULT_MODE")) return false;
    length=readlink("/proc/self/exe",exe,sizeof(exe)-1);
    if (length<=0) return false;
    exe[length]=0;
    if (!strstr(exe,"/src/smf/open5gs-smfd")) return false;
    if (getsockname(fd,(struct sockaddr *)&local,&size) || local.sin_family!=AF_INET ||
        ntohs(local.sin_port)!=8805) return false;
    inet_ntop(AF_INET,&local.sin_addr,address,sizeof(address));
    return !strcmp(address,target);
}

ssize_t sendto(int fd, const void *buffer, size_t length, int flags,
        const struct sockaddr *address, socklen_t address_length)
{
    static ssize_t (*real_sendto)(int,const void *,size_t,int,const struct sockaddr *,socklen_t);
    const uint8_t *p=buffer;
    if (!real_sendto) *(void **)(&real_sendto)=dlsym(RTLD_NEXT,"sendto");
    if (!armed && length>=16 && p[1]==52 && (p[0]&1) && selected(fd)) {
        size_t offset=16;
        unsigned int pdr=0, far=0;
        while (offset+4<=length) {
            uint16_t kind=u16(p+offset), size=u16(p+offset+2);
            if (offset+4+size>length) break;
            if (kind==9) pdr++;
            if (kind==10) far++;
            offset+=4+size;
        }
        /* The default N26 access switch carries two Update PDR + FAR.
         * Ordinary N3 activation is a FAR update and is left intact. */
        if (offset==length && pdr==2 && far==2) {
            const char *ordinal=getenv("N26_FAULT_OPERATION");
            seen++;
            if (seen==(ordinal ? strtoul(ordinal,NULL,10) : 1)) {
                sequence=seq(p); armed=true;
                fprintf(stderr,"N26_FAULT armed operation[%u] seq[%u] mode[%s]\n",
                        seen,sequence,getenv("N26_FAULT_MODE"));
            }
        }
    }
    return real_sendto(fd,buffer,length,flags,address,address_length);
}

ssize_t recvfrom(int fd, void *buffer, size_t length, int flags,
        struct sockaddr *address, socklen_t *address_length)
{
    static ssize_t (*real_recvfrom)(int,void *,size_t,int,struct sockaddr *,socklen_t *);
    uint8_t *p=buffer;
    ssize_t size;
    if (!real_recvfrom) *(void **)(&real_recvfrom)=dlsym(RTLD_NEXT,"recvfrom");
    size=real_recvfrom(fd,buffer,length,flags,address,address_length);
    if (armed && size>=16 && p[1]==53 && (p[0]&1) && seq(p)==sequence && selected(fd)) {
        const char *mode=getenv("N26_FAULT_MODE");
        if (!strcmp(mode,"drop")) {
            fprintf(stderr,"N26_FAULT dropped real response seq[%u]\n",sequence);
            errno=EAGAIN;
            return -1;
        }
        if (!strcmp(mode,"reject")) {
            size_t offset=16;
            while (offset+4<=(size_t)size) {
                uint16_t kind=u16(p+offset), n=u16(p+offset+2);
                if (offset+4+n>(size_t)size) break;
                if (kind==19 && n==1) {
                    p[offset+4]=64;
                    fprintf(stderr,"N26_FAULT substituted rejection seq[%u]\n",sequence);
                    break;
                }
                offset+=4+n;
            }
        }
    }
    return size;
}
