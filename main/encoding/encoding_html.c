#include "encoding_html.h"

#include <string.h>

int html_encode(const uint8_t *in, size_t len, char *out, size_t cap)
{
    if ((!in && len) || !out || !cap) return -1;
    size_t pos = 0;
    for (size_t i = 0; i < len; ++i) {
        const char *rep = NULL;
        switch (in[i]) { case '&': rep="&amp;"; break; case '<': rep="&lt;"; break;
            case '>': rep="&gt;"; break; case '"': rep="&quot;"; break; case '\'': rep="&#39;"; break; }
        size_t n = rep ? strlen(rep) : 1;
        if (n >= cap - pos) return -1;
        if (rep) { memcpy(out + pos, rep, n); pos += n; } else out[pos++] = (char)in[i];
    }
    out[pos] = '\0'; return 0;
}

int html_decode(const char *in, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    if (!in || !out || !out_len) return -1;
    size_t pos = 0;
    for (size_t i = 0; i < len;) {
        unsigned char c = (unsigned char)in[i++];
        if (c == '&') {
            struct { const char *name; uint8_t value; } entities[] = {
                {"amp;",'&'},{"lt;",'<'},{"gt;",'>'},{"quot;",'"'},{"apos;",'\''},{"#39;",'\''}
            };
            int found = 0;
            for (size_t e = 0; e < sizeof(entities)/sizeof(entities[0]); ++e) {
                size_t n = strlen(entities[e].name);
                if (i + n <= len && !memcmp(in+i, entities[e].name, n)) { c=entities[e].value; i+=n; found=1; break; }
            }
            if (!found && i < len && in[i] == '#') {
                size_t j = i + 1; unsigned base = 10; if (j < len && (in[j]=='x'||in[j]=='X')) { base=16; ++j; }
                uint32_t cp=0; size_t first=j;
                while (j<len && in[j]!=';') { unsigned char d=in[j++]; unsigned v;
                    if (d>='0'&&d<='9') v=d-'0'; else if(base==16&&d>='a'&&d<='f')v=d-'a'+10; else if(base==16&&d>='A'&&d<='F')v=d-'A'+10; else break;
                    if (v>=base || cp>(0x10ffff-v)/base) return -1;
                    cp=cp*base+v;
                }
                if (j>first && j<len && in[j]==';' && cp && cp<=0x10ffff && !(cp>=0xd800&&cp<=0xdfff)) {
                    i=j+1; uint8_t u[4]; size_t un;
                    if(cp<0x80){u[0]=cp;un=1;} else if(cp<0x800){u[0]=0xc0|(cp>>6);u[1]=0x80|(cp&63);un=2;}
                    else if(cp<0x10000){u[0]=0xe0|(cp>>12);u[1]=0x80|((cp>>6)&63);u[2]=0x80|(cp&63);un=3;}
                    else {u[0]=0xf0|(cp>>18);u[1]=0x80|((cp>>12)&63);u[2]=0x80|((cp>>6)&63);u[3]=0x80|(cp&63);un=4;}
                    if(un>cap-pos)return -1;
                    memcpy(out+pos,u,un);pos+=un;continue;
                }
            }
            if (!found) { if(pos>=cap)return -1;out[pos++]='&';continue; }
        }
        if (pos >= cap) return -1;
        out[pos++] = c;
    }
    *out_len=pos;return 0;
}
