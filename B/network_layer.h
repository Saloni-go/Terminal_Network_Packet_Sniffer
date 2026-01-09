#ifndef NETWORK_LAYER_H
#define NETWORK_LAYER_H

#include "cshark.h"

// ========== NETWORK LAYER (Layer 3) ==========
const char* get_protocol_name(uint8_t protocol);
void format_ipv6_address(const struct in6_addr *addr, char* buffer);
void decode_ipv4_flags(uint8_t flags, char* flags_str);
void process_ipv4(const u_char *packet, uint32_t length);
void process_ipv6(const u_char *packet, uint32_t length);
void process_arp(const u_char *packet, uint32_t length);

#endif