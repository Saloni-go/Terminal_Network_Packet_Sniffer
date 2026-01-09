#ifndef APPLICATION_LAYER_H
#define APPLICATION_LAYER_H

#include "cshark.h"

// ========== APPLICATION LAYER (Layer 7) ==========
const char* identify_application_protocol(uint16_t port, uint8_t protocol);
void display_hex_dump(const u_char *payload, uint32_t payload_length);
void process_payload(const u_char *payload, uint32_t payload_length, uint16_t port, uint8_t protocol);

#endif