#include "transport_layer.h"


//-----------------TRANSPORT LAYER-------------------------------------------------------

// Function to get service name for common ports
const char* get_service_name(uint16_t port, uint8_t protocol) {
    switch(port) {
        case 20: return "FTP-DATA";
        case 21: return "FTP";
        case 22: return "SSH";
        case 23: return "TELNET";
        case 25: return "SMTP";
        case 53: return "DNS";
        case 67: return "DHCP-Server";
        case 68: return "DHCP-Client";
        case 80: return "HTTP";
        case 110: return "POP3";
        case 123: return "NTP";
        case 143: return "IMAP";
        case 443: return "HTTPS";
        case 993: return "IMAPS";
        case 995: return "POP3S";
        case 3306: return "MySQL";
        case 3389: return "RDP";
        default:
            if (protocol == IPPROTO_TCP) return "TCP";
            if (protocol == IPPROTO_UDP) return "UDP";
            return "";
    }
}


// Function to decode TCP flags
// Function to decode TCP flags (using only standard flags)
void decode_tcp_flags(uint8_t flags, char *flags_str) {
    strcpy(flags_str, "[");
    if (flags & TH_FIN) strcat(flags_str, "FIN ");
    if (flags & TH_SYN) strcat(flags_str, "SYN ");
    if (flags & TH_RST) strcat(flags_str, "RST ");
    if (flags & TH_PUSH) strcat(flags_str, "PSH ");
    if (flags & TH_ACK) strcat(flags_str, "ACK ");
    if (flags & TH_URG) strcat(flags_str, "URG ");
    // Remove ECE and CWR flags since they're not available in your system
    
    // Remove trailing space and close bracket
    int len = strlen(flags_str);
    if (len > 1) {
        flags_str[len-1] = ']';
    } else {
        strcpy(flags_str, "[None]");
    }
}



// Function to process TCP segment
void process_tcp(const u_char *packet, uint32_t length, uint16_t src_port, uint16_t dst_port) {
    struct tcphdr *tcp_header = (struct tcphdr *)packet;
    
    char flags_str[64];
    decode_tcp_flags(tcp_header->th_flags, flags_str);
    
    const char *src_service = get_service_name(src_port, IPPROTO_TCP);
    const char *dst_service = get_service_name(dst_port, IPPROTO_TCP);
    
    printf("L4 (TCP): Src Port: %d (%s) | Dst Port: %d (%s) | ", 
           src_port, src_service, dst_port, dst_service);
    printf("Seq: %u | Ack: %u |\n", 
           ntohl(tcp_header->th_seq), ntohl(tcp_header->th_ack));
    printf("Flags: %s | ", flags_str);
    printf("Window: %d | Checksum: 0x%04X | ", 
           ntohs(tcp_header->th_win), ntohs(tcp_header->th_sum));
    printf("Header Length: %d bytes\n", tcp_header->th_off * 4);

       
    // ========== ADD PAYLOAD PROCESSING ==========
    // Calculate payload position and length
    uint32_t tcp_header_len = tcp_header->th_off * 4;
    const u_char *payload = packet + tcp_header_len;
    uint32_t payload_length = length - tcp_header_len;
    
    // Process payload if there is any
    if (payload_length > 0) {
        process_payload(payload, payload_length, dst_port, IPPROTO_TCP);
    }
}


// Function to process UDP segment
void process_udp(const u_char *packet, uint32_t length, uint16_t src_port, uint16_t dst_port) {
    struct udphdr *udp_header = (struct udphdr *)packet;
    
    const char *src_service = get_service_name(src_port, IPPROTO_UDP);
    const char *dst_service = get_service_name(dst_port, IPPROTO_UDP);
    
    printf("L4 (UDP): Src Port: %d (%s) | Dst Port: %d (%s) | ", 
           src_port, src_service, dst_port, dst_service);
    printf("Length: %d | Checksum: 0x%04X\n", 
           ntohs(udp_header->uh_ulen), ntohs(udp_header->uh_sum));

     // ========== ADD PAYLOAD PROCESSING ==========
    // Calculate payload position and length
    const u_char *payload = packet + sizeof(struct udphdr);
    uint32_t payload_length = length - sizeof(struct udphdr);
    
    // Process payload if there is any
    if (payload_length > 0) {
        process_payload(payload, payload_length, dst_port, IPPROTO_UDP);
    }
}

//-------------------XXX----------------------------------------------------------------------
