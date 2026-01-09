#ifndef CSHARK_H
#define CSHARK_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h> //for close()
#include <signal.h>
#include <pcap.h> //libpcap header (types like pcap_if_t, functions like pcap_findalldevs, pcap_freealldevs, PCAP_ERRBUF_SIZE,etc)
#include <string.h>

#include <net/ethernet.h>  //gives the struct ether_header definition and ethertype constants like ETHERTYPE_IP (IPV4), ETHERTYPE_IPV6(IPV6), ETHERTYPE_ARP(ARP), etc.
#include <arpa/inet.h> //ntohs()->network to host short to convert ethertype from network byte order to host byte order (as values from network are in big endian)

//following libraries help parse the layers 3 and 4 of the network packet
#include <netinet/ip.h>  //ipv4 header structure (lets us parse fields like source ip, destination IP, header length, TTL ,protocol, etc)
#include <netinet/ip6.h> //ipv6 header structure
#include <netinet/tcp.h> //tcp header structure (macros for passing TCP flags SYN, ACK, FIN, etc)
#include <netinet/udp.h> //udp header structure (fields like source port, destination port, length, checksum, etc.)
#include <netinet/ip_icmp.h> //icmp: internet control message protocol. icmp header structure (constants for icmp types like icmp_echo, icmp_echoreply, etc)
#include <net/if_arp.h> //arp (address resolution protocol). constants and protocols related to arp (eg. APPHRD_ETHER for ethernet, SRPOP_REQUEST, ARPOP_REPLY are a few arp opcodes as well in this)

#include "session_storage.h"
//--------------------------------------

//eth0, enps3, ens33 (Ethernet)
//wlan0, wlp2s0 (Wifi)

//any (cooked capture - no destination MAC)
//lo (loopback - no MAC address)
//docker0, veth* (virtual interfaces)

//------------------------------------------

typedef unsigned char u_char; //u_char is not defined in some systems, so we define it here

//Global varaibles
extern pcap_t* handle;//handle is a pointer to the pcap session (used in pcap_loop, pcap_close, etc). This is how you interact with the capture session.
extern int should_stop; //ctrl+c->stop

//Filter variables
extern int filter_http;
extern int filter_https;
extern int filter_dns;
extern int filter_arp;
extern int filter_tcp;
extern int filter_udp;
extern int filter_all;  // Show all protocols

//TCP flags:
#ifndef TH_ECE
#define TH_ECE 0x40
#endif 
#ifndef TH_CWR
#define TH_CWR 0x80
#endif 

//Linux cooked capture v1 header structure
struct sll_header{
    uint16_t packet_type; //ToUs, Broadcast, Multicast, ToOtherHost, FromUs
    uint16_t arphrd_type; //link layer address type (e.g., ARPHRD_ETHER for Ethernet, ARPHRD_LOOPBACK for loopback, and ARPHRD_IEEE80211 for wifi)
    uint16_t address_length; //number of bytes in link layer address, ususally 6
    u_char address[8]; //link layer address (MAC address for Ethernet)
    uint16_t protocol_type; //EtherType (e.g., ETHERTYPE_IP for IPv4, ETHERTYPE_IPV6 for IPv6, ETHERTYPE_ARP for ARP)
};

// ========== FUNCTION DECLARATIONS ==========
// DATA LINK LAYER
const char* get_ethertype_name(uint16_t ethertype);
void format_mac_address(const u_char* mac, char* buffer);

// TRANSPORT LAYER  
const char* get_service_name(uint16_t port, uint8_t protocol);
void decode_tcp_flags(uint8_t flags, char *flags_str);
void process_tcp(const u_char *packet, uint32_t length, uint16_t src_port, uint16_t dst_port);
void process_udp(const u_char *packet, uint32_t length, uint16_t src_port, uint16_t dst_port);
//(LAYER7)
const char* identify_application_protocol(uint16_t port, uint8_t protocol);
void display_hex_dump(const u_char *payload, uint32_t payload_length);
void process_payload(const u_char *payload, uint32_t payload_length, uint16_t port, uint8_t protocol);

// NETWORK LAYER
const char* get_protocol_name(uint8_t protocol);
void format_ipv6_address(const struct in6_addr *addr, char* buffer);
void decode_ipv4_flags(uint8_t flags, char* flags_str);
void process_ipv4(const u_char *packet, uint32_t length);
void process_ipv6(const u_char *packet, uint32_t length);
void process_arp(const u_char *packet, uint32_t length);

// ========== FILTER FUNCTIONS ==========
void configure_filters();
void apply_filters_menu();
int should_display_packet(uint16_t ethertype, uint8_t ip_protocol, uint16_t src_port, uint16_t dst_port);
void reset_filters_to_all();

// BASIC FUNCTIONALITIES
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char* packet);
void start_capture(const char* interface_name);
void show_main_menu(const char* interface_name);

//Session storage
// Session storage functions
void handle_inspect_session();


#endif