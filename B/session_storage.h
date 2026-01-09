#ifndef SESSION_STORAGE_H
#define SESSION_STORAGE_H

#include "cshark.h"

#define MAX_PACKETS 1000

//structure to store packet information
typedef struct{
    int packet_id;
    struct pcap_pkthdr header; //pcap_pkthdr is defined in pcap.h, it contains metadata about the packet like timestamp, length, etc.
    u_char *packet_data;
    uint16_t ethertype; //to store layer 2 ethertype (IPv4, IPv6, ARP, etc)
    uint8_t ip_protocol; //to store layer 3 protocol (TCP, UDP, ICMP, etc)
    uint16_t src_port; //source port for TCP/UDP
    uint16_t dst_port; //destination port for TCP/UDP
    char summary[256]; //brief summary for menu display
}stored_packet_t;

//session storage structure
typedef struct{
    stored_packet_t *packets[MAX_PACKETS];
    int packet_count;
    // int session_count;
}session_storage_t;

//Global session storage variable
extern session_storage_t current_session;

//Function declarations
void init_session_storage();
void clear_session_storage();
void store_packet(const struct pcap_pkthdr *header, const u_char* packet, uint16_t ethertype, uint8_t ip_protocol, uint16_t src_port, uint16_t dst_port);
void display_session_summary();
void inspect_packet_detail(int packet_id);

// Add these to session_storage.h
void display_complete_hex_dump(const u_char *data, uint32_t length);
void analyze_packet_layers(const u_char *packet, uint32_t length, uint16_t ethertype);
#endif