#ifndef DATA_LINK_LAYER_H
#define DATA_LINK_LAYER_H

#include "cshark.h"

const char *get_ethertype_name(uint16_t ethertype);
void format_mac_address(const u_char *mac, char *out);

#endif
