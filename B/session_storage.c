#include "session_storage.h"
#include <stdlib.h>
#include <string.h>
#include "cshark.h"

session_storage_t current_session;

void init_session_storage() {
    current_session.packet_count = 0;
    for (int i = 0; i < MAX_PACKETS; i++) {
        current_session.packets[i] = NULL;
    }
}

void clear_session_storage() {
    for (int i = 0; i < current_session.packet_count; i++) {
        if (current_session.packets[i] != NULL) {
            free(current_session.packets[i]->packet_data);
            free(current_session.packets[i]);
            current_session.packets[i] = NULL;
        }
    }
    current_session.packet_count = 0;
    // Removed session_active = 0;
}

void display_complete_hex_dump(const u_char *data, uint32_t length) {
    for (uint32_t i = 0; i < length; i += 16) {
        // Print offset
        printf("%08lx  ", (unsigned long)i);
        
        // Print hex values
        for (int j = 0; j < 16; j++) {
            if (i + j < length) {
                printf("%02x ", data[i + j]);
            } else {
                printf("   ");
            }
            
            if (j == 7) printf(" ");  // Extra space in the middle
        }
        
        printf(" ");
        
        // Print ASCII values
        for (int j = 0; j < 16; j++) {
            if (i + j < length) {
                unsigned char c = data[i + j];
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

void analyze_packet_layers(const u_char *packet, uint32_t length, uint16_t ethertype) {
    const u_char *current_ptr = packet;
    uint32_t remaining = length;
    
    // Layer 2: Data Link Layer
    printf("LAYER 2 - DATA LINK LAYER:\n");
    if (remaining >= 14) {  // Minimum Ethernet header size
        struct ether_header *eth = (struct ether_header *)current_ptr;
        char src_mac[18], dst_mac[18];
        format_mac_address(eth->ether_shost, src_mac);
        format_mac_address(eth->ether_dhost, dst_mac);
        
        printf("  Raw: ");
        for (int i = 0; i < 14 && i < remaining; i++) {
            printf("%02x ", current_ptr[i]);
        }
        printf("\n");
        
        printf("  Destination MAC: %s\n", dst_mac);
        printf("  Source MAC: %s\n", src_mac);
        printf("  EtherType: 0x%04x (%s)\n", ntohs(eth->ether_type), get_ethertype_name(ntohs(eth->ether_type)));
        
        current_ptr += 14;
        remaining -= 14;
    } else {
        printf("  [Incomplete Ethernet header]\n");
        return;
    }
    
    printf("\n");
    
    // Layer 3: Network Layer
    printf("LAYER 3 - NETWORK LAYER:\n");
    if (ethertype == ETHERTYPE_IP && remaining >= 20) {
        struct ip *ip_header = (struct ip *)current_ptr;
        
        printf("  Raw (first 20 bytes): ");
        for (int i = 0; i < 20 && i < remaining; i++) {
            printf("%02x ", current_ptr[i]);
        }
        printf("\n");
        
        char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(ip_header->ip_src), src_ip, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &(ip_header->ip_dst), dst_ip, INET_ADDRSTRLEN);
        
        printf("  Version: %d\n", ip_header->ip_v);
        printf("  Header Length: %d bytes\n", ip_header->ip_hl * 4);
        printf("  Type of Service: 0x%02x\n", ip_header->ip_tos);
        printf("  Total Length: %d\n", ntohs(ip_header->ip_len));
        printf("  Identification: 0x%04x\n", ntohs(ip_header->ip_id));
        printf("  Flags: 0x%04x\n", ntohs(ip_header->ip_off));
        printf("  Time to Live: %d\n", ip_header->ip_ttl);
        printf("  Protocol: %d (%s)\n", ip_header->ip_p, get_protocol_name(ip_header->ip_p));
        printf("  Header Checksum: 0x%04x\n", ntohs(ip_header->ip_sum));
        printf("  Source IP: %s\n", src_ip);
        printf("  Destination IP: %s\n", dst_ip);
        
        uint32_t ip_header_len = ip_header->ip_hl * 4;
        current_ptr += ip_header_len;
        remaining -= ip_header_len;
        
    } else if (ethertype == ETHERTYPE_IPV6 && remaining >= 40) {
        struct ip6_hdr *ip6_header = (struct ip6_hdr *)current_ptr;
        
        printf("  Raw (first 40 bytes): ");
        for (int i = 0; i < 40 && i < remaining; i++) {
            printf("%02x ", current_ptr[i]);
        }
        printf("\n");
        
        char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];
        format_ipv6_address(&ip6_header->ip6_src, src_ip);
        format_ipv6_address(&ip6_header->ip6_dst, dst_ip);
        
        printf("  Version: 6\n");
        printf("  Traffic Class: 0x%02x\n", (ntohl(ip6_header->ip6_flow) >> 20) & 0xFF);
        printf("  Flow Label: 0x%05x\n", ntohl(ip6_header->ip6_flow) & 0xFFFFF);
        printf("  Payload Length: %d\n", ntohs(ip6_header->ip6_plen));
        printf("  Next Header: %d (%s)\n", ip6_header->ip6_nxt, get_protocol_name(ip6_header->ip6_nxt));
        printf("  Hop Limit: %d\n", ip6_header->ip6_hlim);
        printf("  Source IP: %s\n", src_ip);
        printf("  Destination IP: %s\n", dst_ip);
        
        current_ptr += 40;
        remaining -= 40;
        
    } else if (ethertype == ETHERTYPE_ARP && remaining >= 28) {
        struct arphdr *arp_header = (struct arphdr *)current_ptr;
        u_char *arp_data = (u_char *)(current_ptr + 8);
        
        printf("  Raw (first 28 bytes): ");
        for (int i = 0; i < 28 && i < remaining; i++) {
            printf("%02x ", current_ptr[i]);
        }
        printf("\n");
        
        char sender_mac[18], target_mac[18];
        format_mac_address(arp_data, sender_mac);
        format_mac_address(arp_data + 6, target_mac);
        
        printf("  Hardware Type: %d\n", ntohs(arp_header->ar_hrd));
        printf("  Protocol Type: 0x%04x\n", ntohs(arp_header->ar_pro));
        printf("  Hardware Length: %d\n", arp_header->ar_hln);
        printf("  Protocol Length: %d\n", arp_header->ar_pln);
        printf("  Operation: %d (%s)\n", ntohs(arp_header->ar_op), 
               (ntohs(arp_header->ar_op) == ARPOP_REQUEST) ? "Request" : "Reply");
        printf("  Sender MAC: %s\n", sender_mac);
        printf("  Sender IP: %d.%d.%d.%d\n", arp_data[12], arp_data[13], arp_data[14], arp_data[15]);
        printf("  Target MAC: %s\n", target_mac);
        printf("  Target IP: %d.%d.%d.%d\n", arp_data[16], arp_data[17], arp_data[18], arp_data[19]);
        
        return; // ARP doesn't have Layer 4
    } else {
        printf("  [Unsupported or incomplete network layer]\n");
        return;
    }
    
    printf("\n");
    
    // Layer 4: Transport Layer
    printf("LAYER 4 - TRANSPORT LAYER:\n");
    if (remaining > 0) {
        uint8_t protocol = 0;
        if (ethertype == ETHERTYPE_IP) {
            struct ip *ip_header = (struct ip *)(packet + 14);
            protocol = ip_header->ip_p;
        } else if (ethertype == ETHERTYPE_IPV6) {
            struct ip6_hdr *ip6_header = (struct ip6_hdr *)(packet + 14);
            protocol = ip6_header->ip6_nxt;
        }
        
        if (protocol == IPPROTO_TCP && remaining >= 20) {
            struct tcphdr *tcp_header = (struct tcphdr *)current_ptr;
            
            printf("  Raw (first 20 bytes): ");
            for (int i = 0; i < 20 && i < remaining; i++) {
                printf("%02x ", current_ptr[i]);
            }
            printf("\n");
            
            char flags_str[64];
            decode_tcp_flags(tcp_header->th_flags, flags_str);
            
            printf("  Source Port: %d\n", ntohs(tcp_header->th_sport));
            printf("  Destination Port: %d\n", ntohs(tcp_header->th_dport));
            printf("  Sequence Number: %u\n", ntohl(tcp_header->th_seq));
            printf("  Acknowledgment Number: %u\n", ntohl(tcp_header->th_ack));
            printf("  Data Offset: %d bytes\n", tcp_header->th_off * 4);
            printf("  Flags: %s\n", flags_str);
            printf("  Window Size: %d\n", ntohs(tcp_header->th_win));
            printf("  Checksum: 0x%04x\n", ntohs(tcp_header->th_sum));
            printf("  Urgent Pointer: %d\n", ntohs(tcp_header->th_urp));
            
            uint32_t tcp_header_len = tcp_header->th_off * 4;
            current_ptr += tcp_header_len;
            remaining -= tcp_header_len;
            
        } else if (protocol == IPPROTO_UDP && remaining >= 8) {
            struct udphdr *udp_header = (struct udphdr *)current_ptr;
            
            printf("  Raw (8 bytes): ");
            for (int i = 0; i < 8 && i < remaining; i++) {
                printf("%02x ", current_ptr[i]);
            }
            printf("\n");
            
            printf("  Source Port: %d\n", ntohs(udp_header->uh_sport));
            printf("  Destination Port: %d\n", ntohs(udp_header->uh_dport));
            printf("  Length: %d\n", ntohs(udp_header->uh_ulen));
            printf("  Checksum: 0x%04x\n", ntohs(udp_header->uh_sum));
            
            current_ptr += 8;
            remaining -= 8;
        } else {
            printf("  [Unsupported or incomplete transport layer]\n");
        }
    }
    
    printf("\n");
    
    // Layer 7: Application Layer/Payload
    printf("LAYER 7 - PAYLOAD:\n");
    if (remaining > 0) {
        printf("  Payload Size: %d bytes\n", remaining);
        printf("  Raw Payload (first 64 bytes):\n");
        display_hex_dump(current_ptr, remaining);
    } else {
        printf("  [No payload data]\n");
    }
}

void store_packet(const struct pcap_pkthdr *header, const u_char *packet, 
                  uint16_t ethertype, uint8_t ip_protocol, 
                  uint16_t src_port, uint16_t dst_port) {
    
    // Check if we've reached maximum capacity
    if (current_session.packet_count >= MAX_PACKETS) {
        printf("[C-Shark] Warning: Session storage full (%d packets)\n", MAX_PACKETS);
        return;
    }
    
    // Allocate memory for new stored packet
    stored_packet_t *stored_pkt = malloc(sizeof(stored_packet_t));
    if (stored_pkt == NULL) {
        printf("[C-Shark] Error: Failed to allocate memory for packet storage\n");
        return;
    }
    
    // Copy packet header
    memcpy(&stored_pkt->header, header, sizeof(struct pcap_pkthdr));
    
    // Allocate and copy packet data
    stored_pkt->packet_data = malloc(header->len);
    if (stored_pkt->packet_data == NULL) {
        printf("[C-Shark] Error: Failed to allocate memory for packet data\n");
        free(stored_pkt);
        return;
    }
    memcpy(stored_pkt->packet_data, packet, header->len);
    
    // Store protocol information
    stored_pkt->packet_id = current_session.packet_count + 1;
    stored_pkt->ethertype = ethertype;
    stored_pkt->ip_protocol = ip_protocol;
    stored_pkt->src_port = src_port;
    stored_pkt->dst_port = dst_port;
    
    // Create summary string
    const char *proto_name = "Unknown";
    if (ethertype == ETHERTYPE_IP || ethertype == ETHERTYPE_IPV6) {
        proto_name = get_protocol_name(ip_protocol);
    } else if (ethertype == ETHERTYPE_ARP) {
        proto_name = "ARP";
    }
    
    snprintf(stored_pkt->summary, sizeof(stored_pkt->summary),
             "Packet #%d | %ld.%06ld | %d bytes | %s",
             stored_pkt->packet_id, header->ts.tv_sec, header->ts.tv_usec,
             header->len, proto_name);
    
    // Add to session storage
    current_session.packets[current_session.packet_count] = stored_pkt;
    current_session.packet_count++;
    // Removed session_active = 1;
}

void display_session_summary() {
    if (current_session.packet_count == 0) {
        printf("\n[C-Shark] No packets in current session.\n");
        return;
    }
    
    printf("\n[C-Shark] Session Summary - %d packets stored\n", current_session.packet_count);
    printf("==============================================\n");
    
    for (int i = 0; i < current_session.packet_count; i++) {
        if (current_session.packets[i] != NULL) {
            printf("%d. %s\n", i + 1, current_session.packets[i]->summary);
        }
    }
}

void inspect_packet_detail(int packet_id) {
    if (packet_id < 1 || packet_id > current_session.packet_count) {
        printf("[C-Shark] Error: Invalid packet ID %d\n", packet_id);
        return;
    }
    
    stored_packet_t *packet = current_session.packets[packet_id - 1];
    if (packet == NULL) {
        printf("[C-Shark] Error: Packet %d not found\n", packet_id);
        return;
    }
    
    printf("\n[C-Shark] Digital Forensics Lab - Packet #%d\n", packet_id);
    printf("==============================================\n");
    
    // Basic packet information
    printf("BASIC INFORMATION:\n");
    printf("  Packet ID: %d\n", packet->packet_id);
    printf("  Timestamp: %ld.%06ld\n", packet->header.ts.tv_sec, packet->header.ts.tv_usec);
    printf("  Captured Length: %d bytes\n", packet->header.caplen);
    printf("  Original Length: %d bytes\n", packet->header.len);
    printf("  EtherType: 0x%04x (%s)\n", packet->ethertype, get_ethertype_name(packet->ethertype));
    
    if (packet->ethertype == ETHERTYPE_IP || packet->ethertype == ETHERTYPE_IPV6) {
        printf("  IP Protocol: %d (%s)\n", packet->ip_protocol, get_protocol_name(packet->ip_protocol));
        printf("  Source Port: %d, Destination Port: %d\n", packet->src_port, packet->dst_port);
    }
    
    printf("\n");
    
    // Full hex dump of entire packet
    printf("FULL HEX DUMP (%d bytes):\n", packet->header.caplen);
    printf("--------------------------------------------------\n");
    display_complete_hex_dump(packet->packet_data, packet->header.caplen);
    printf("\n");
    
    // Layer-by-layer analysis
    printf("LAYER-BY-LAYER ANALYSIS:\n");
    printf("--------------------------------------------------\n");
    
    // Re-process the packet to show detailed layer information
    analyze_packet_layers(packet->packet_data, packet->header.caplen, packet->ethertype);
}