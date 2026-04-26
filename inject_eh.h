#ifndef TC_IP6_EH_H
#define TC_IP6_EH_H

#define MAP_NAME eh_map

struct eh_t
{
    char ip6nxt;               // IPv6 "Next Header"
    unsigned int off_last_nxt; // offset of the last "Next Header" in EH chain
    unsigned int len;          // length of EH chain
#define MAX_BYTES 2048         // max length of EH chain
    char bytes[MAX_BYTES];     // bytes of EH chain
};

#endif