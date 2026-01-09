#include "application_layer.h"



// ========== ADD THESE NEW LAYER 7 FUNCTIONS HERE ==========

// Function to identify application protocol based on port
const char* identify_application_protocol(uint16_t port, uint8_t protocol) {
    switch(port) {
        case 20: case 21: return "FTP";
        case 22: return "SSH";
        case 23: return "TELNET";
        case 25: return "SMTP";
        case 53: return "DNS";
        case 67: case 68: return "DHCP";
        case 80: return "HTTP";
        case 110: return "POP3";
        case 123: return "NTP";
        case 143: return "IMAP";
        case 443: return "HTTPS/TLS";
        case 993: return "IMAPS";
        case 995: return "POP3S";
        case 3306: return "MySQL";
        case 3389: return "RDP";
        default:
            if (protocol == IPPROTO_TCP) return "TCP";
            if (protocol == IPPROTO_UDP) return "UDP";
            return "Unknown";
    }
}

// Function to display hex dump of payload
void display_hex_dump(const u_char *payload, uint32_t payload_length) {
    printf("Data (first %d bytes):\n", (payload_length < 64) ? payload_length : 64);
    
    int bytes_to_show = (payload_length < 64) ? payload_length : 64;
    
    for (int i = 0; i < bytes_to_show; i += 16) {
        // Print hex values
        printf("  ");
        for (int j = 0; j < 16; j++) {
            if (i + j < bytes_to_show) {
                printf("%02X ", payload[i + j]);
            } else {
                printf("   ");
            }
        }
        
        // Print ASCII values
        printf(" ");
        for (int j = 0; j < 16; j++) {
            if (i + j < bytes_to_show) {
                unsigned char c = payload[i + j];
                if (c >= 32 && c <= 126) {
                    printf("%c", c);
                } else {
                    printf(".");
                }
            } else {
                printf(" ");
            }
        }
        printf("\n");
    }
}

// Function to process payload (Layer 7)
void process_payload(const u_char *payload, uint32_t payload_length, uint16_t port, uint8_t protocol) {
    if (payload_length == 0) {
        printf("L7 (Payload): No payload data\n");
        return;
    }
    
    const char *app_protocol = identify_application_protocol(port, protocol);
    
    printf("L7 (Payload): Identified as %s on port %d - %d bytes\n", 
           app_protocol, port, payload_length);
    
    display_hex_dump(payload, payload_length);
}

// ====================XXX============================================
