#include "uuid.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>

#include "random/random.h"
#include "mbedtls/md5.h"
#include "mbedtls/sha1.h"

static void show_uuid(const uint8_t uuid[16])
{
    for (unsigned i = 0; i < 16; ++i) {
        printf("%02x", uuid[i]);
        if (i == 3 || i == 5 || i == 7 || i == 9) putchar('-');
    }
    putchar('\n');
}

static int parse_namespace(const char *name, uint8_t ns[16])
{
    static const uint8_t dns[16]={0x6b,0xa7,0xb8,0x10,0x9d,0xad,0x11,0xd1,0x80,0xb4,0x00,0xc0,0x4f,0xd4,0x30,0xc8};
    static const uint8_t url[16]={0x6b,0xa7,0xb8,0x11,0x9d,0xad,0x11,0xd1,0x80,0xb4,0x00,0xc0,0x4f,0xd4,0x30,0xc8};
    static const uint8_t oid[16]={0x6b,0xa7,0xb8,0x12,0x9d,0xad,0x11,0xd1,0x80,0xb4,0x00,0xc0,0x4f,0xd4,0x30,0xc8};
    static const uint8_t x500[16]={0x6b,0xa7,0xb8,0x14,0x9d,0xad,0x11,0xd1,0x80,0xb4,0x00,0xc0,0x4f,0xd4,0x30,0xc8};
    const uint8_t *src=!strcmp(name,"dns")?dns:!strcmp(name,"url")?url:!strcmp(name,"oid")?oid:!strcmp(name,"x500")?x500:NULL;
    if(!src)return -1;
    memcpy(ns,src,16);
    return 0;
}

static int uuid_time(unsigned version, const char *value)
{
    if(!value)return -1;
    errno=0; char *end; unsigned long long ms=strtoull(value,&end,10);
    const uint64_t epoch_ms = UINT64_C(12219292800000);
    const uint64_t max_timestamp = (UINT64_C(1) << 60) - 1;
    const uint64_t max_unix_ms = max_timestamp / 10000 - epoch_ms;
    if(errno||end==value||*end||ms>max_unix_ms)return -1;
    uint64_t ts=(ms+UINT64_C(12219292800000))*10000ULL;
    uint8_t uuid[16], random[8];
    if(random_bytes(sizeof(random),random,sizeof(random)))return -1;
    if(version==1){
        uint32_t low=(uint32_t)ts; uint16_t mid=(uint16_t)(ts>>32); uint16_t high=(uint16_t)(ts>>48);
        uuid[0]=low>>24;uuid[1]=low>>16;uuid[2]=low>>8;uuid[3]=low;
        uuid[4]=mid>>8;uuid[5]=mid;uuid[6]=((high>>8)&0x0f)|0x10;uuid[7]=high;
    } else {
        uuid[0]=(uint8_t)(ts>>52); uuid[1]=(uint8_t)(ts>>44);
        uuid[2]=(uint8_t)(ts>>36); uuid[3]=(uint8_t)(ts>>28);
        uuid[4]=(uint8_t)(ts>>20); uuid[5]=(uint8_t)(ts>>12);
        uuid[6]=(uint8_t)(((ts>>8)&0x0f)|0x60); uuid[7]=(uint8_t)ts;
    }
    uuid[8]=(uint8_t)(0x80|(random[0]&0x3f)); uuid[9]=random[1];
    memcpy(uuid+10,random+2,6); uuid[10]|=0x01;
    show_uuid(uuid); return 0;
}

static int uuid_named(unsigned version,const char *nsname,const char *name)
{
    uint8_t ns[16], digest[20], uuid[16];
    if(!name||parse_namespace(nsname,ns))return -1;
    uint8_t input[16+240]; size_t len=strlen(name);
    if(len>240)return -1;
    memcpy(input,ns,16);memcpy(input+16,name,len);
    if(version==3){if(mbedtls_md5(input,16+len,digest))return -1;}
    else if(mbedtls_sha1(input,16+len,digest))return -1;
    memcpy(uuid,digest,16);uuid[6]=(uuid[6]&0x0f)|(version<<4);uuid[8]=(uuid[8]&0x3f)|0x80;
    show_uuid(uuid);return 0;
}

int extra_uuid(char *args)
{
    if (!args) return -1;

    char *space = strchr(args, ' ');
    char *value = NULL;

    if (space) {
        *space++ = '\0';
        while (*space == ' ') ++space;
        value = space;
    }

    uint8_t uuid[16];

    if (!strcmp(args, "uuid4")) {
        if (value) return -1;

        if (random_bytes((int)sizeof(uuid), uuid, sizeof(uuid))) return -1;
        uuid[6] = (uuid[6] & 0x0F) | 0x40;
        uuid[8] = (uuid[8] & 0x3F) | 0x80;
        show_uuid(uuid);
        return 0;
    }

    if (!strcmp(args,"uuid1") || !strcmp(args,"uuid6"))
        return uuid_time(args[4]=='1'?1:6,value);
    if (!strcmp(args,"uuid3") || !strcmp(args,"uuid5")) {
        if(!value)return -1;
        char *sep=strchr(value,' '); if(!sep)return -1; *sep++=' '; while(*sep==' ')sep++;
        *strchr(value,' ')=0;
        return uuid_named(args[4]=='3'?3:5,value,sep);
    }

    if (!strcmp(args, "uuid7")) {
        if (!value || !*value) return -1;

        errno = 0;
        char *end;
        unsigned long long ms = strtoull(value, &end, 10);

        if (errno || end == value || *end ||
            ms > UINT64_C(0xFFFFFFFFFFFF)) return -1;

        for (int i = 5; i >= 0; --i) {
            uuid[i] = (uint8_t)ms;
            ms >>= 8;
        }

        if (random_bytes(10, uuid + 6, sizeof(uuid) - 6)) return -1;
        uuid[6] = (uuid[6] & 0x0F) | 0x70;
        uuid[8] = (uuid[8] & 0x3F) | 0x80;
        show_uuid(uuid);
        return 0;
    }

    return -1;
}
