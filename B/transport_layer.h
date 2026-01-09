#ifndef TRANSPORT_LAYER_H
#define TRANSPORT_LAYER_H

#include "cshark.h"

// ========== TRANSPORT LAYER (Layer 4) ==========
const char* get_service_name(uint16_t port, uint8_t protocol);
void decode_tcp_flags(uint8_t flags, char *flags_str);
void process_tcp(const u_char *packet, uint32_t length, uint16_t src_port, uint16_t dst_port);
void process_udp(const u_char *packet, uint32_t length, uint16_t src_port, uint16_t dst_port);

#endif