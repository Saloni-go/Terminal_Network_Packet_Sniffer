#include "network_layer.h"

//---------------------NETWORK LAYER----------------------------------------------------------

//Function to get IP protocol name
const char* get_protocol_name(uint8_t protocol){
    switch(protocol){
        case IPPROTO_TCP: 
            return "TCP";
        case IPPROTO_UDP: 
            return "UDP";
        case IPPROTO_ICMP: 
            return "ICMP";
        case IPPROTO_ICMPV6: 
            return "ICMPv6";
        default:    
            return "unknown";    
    }
}

//Function to format IPv6 address
void format_ipv6_address(const struct in6_addr *addr, char* buffer){ //converts raw (binary) IPv6 address into a human readable text format
    inet_ntop(AF_INET6, addr, buffer, INET6_ADDRSTRLEN); //inet_ntop: internet network address to presentation
    //we are doing this just for ipv6 and not ipv4 or apr because ipv4 address are 4 bytes, converting them to text can be done by simpler functions. Ipv6 is 16 bytes, and hence inet_ntop used
}

//Function to decode IPv4 flags
void decode_ipv4_flags(uint8_t flags, char* flags_str){
    strcpy(flags_str,""); //clears buffer
    if (flags & IP_RF) strcat(flags_str, "Reserved "); //IP_RF->reserved bit
    if (flags & IP_DF) strcat(flags_str, "Don't-Fragment "); //IP_DF-> dont fragment flag (bit=1 means routers are not allowed to fragment this packet)
    if (flags & IP_MF) strcat(flags_str, "More-Fragments "); //IP->MF-> More fragments (if this bit is set means the packet is a part of larger fragmented datagram)
    if (strlen(flags_str) == 0) strcpy(flags_str, "None"); //no flags set
}

//Function to process IPv4 packet
void process_ipv4(const u_char *packet, uint32_t length){ //pointer to start of the ipv4 packet, length of the packet in bytes
    if (length < sizeof(struct ip)) {
        printf("L3 (IPv4): ERROR - Packet too small (%d < %lu)\n", length, sizeof(struct ip));
        return;
    }

    struct ip *ip_header = (struct ip*)(packet);

    // Debug: Print the size to verify struct ip is recognized
    printf("DEBUG: struct ip size = %lu bytes\n", sizeof(struct ip));

    // Verify IP version
    if (ip_header->ip_v != 4) {
        printf("L3 (IPv4): ERROR - Not IPv4 (version %d)\n", ip_header->ip_v);
        return;
    }

    char src_ip[INET_ADDRSTRLEN]; //source ip as string
    char dst_ip[INET_ADDRSTRLEN]; //destination ip as string
    //inet addrsstrlen ensures enough space for IPv4 addresses in dot-decomal notation like 192.168.0.1
    char flags_str[64]; //to store decoded flags in human readable form

    //inet_ntop converts binary IP addresses to a text string
    //ex: 0xC0A8001->192.168.0.1
    inet_ntop(AF_INET, &(ip_header->ip_src), src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip_header->ip_dst), dst_ip, INET_ADDRSTRLEN);
    decode_ipv4_flags(ip_header->ip_off >> 13, flags_str); //flags are the top 3 bits, so we can right shift by 13

    printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %s (%d) |\n", src_ip, dst_ip, get_protocol_name(ip_header->ip_p), ip_header->ip_p);
    printf("TTL: %d\n", ip_header->ip_ttl);
    printf("ID: 0x%04X | Total Length: %d | Header Length: %d bytes\n", 
           ntohs(ip_header->ip_id), ntohs(ip_header->ip_len), ip_header->ip_hl * 4);
    printf("Flags: %s\n", flags_str);

    // Calculate transport layer position and length
    uint32_t ip_header_len = ip_header->ip_hl * 4;
    const u_char *transport_packet = packet + ip_header_len;
    uint32_t transport_length = length - ip_header_len;
    
    // Process Layer 4 based on IP protocol
    switch(ip_header->ip_p) {
        case IPPROTO_TCP:
            if (transport_length >= sizeof(struct tcphdr)) {
                struct tcphdr *tcp_header = (struct tcphdr *)transport_packet;
                process_tcp(transport_packet, transport_length, 
                            ntohs(tcp_header->th_sport), ntohs(tcp_header->th_dport));
            }
            break;
        case IPPROTO_UDP:
            if (transport_length >= sizeof(struct udphdr)) {
                struct udphdr *udp_header = (struct udphdr *)transport_packet;
                process_udp(transport_packet, transport_length,
                           ntohs(udp_header->uh_sport), ntohs(udp_header->uh_dport));
            }
            break;
    

        case IPPROTO_ICMP:
            printf("L4 (ICMP): Internet Control Message Protocol\n");
            break;
            
        default:
            printf("L4: Transport protocol %d not implemented\n", ip_header->ip_p);
            break;
    }
}

//Function to process IPv6 packet
void process_ipv6(const u_char *packet, uint32_t length){

    if (length < sizeof(struct ip6_hdr)) {
        printf("L3 (IPv6): ERROR - Packet too small (%d < %lu)\n", length, sizeof(struct ip6_hdr));
        return;
    }

    struct ip6_hdr *ip6_header = (struct ip6_hdr *)(packet);
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];

    format_ipv6_address(&ip6_header->ip6_src, src_ip);
    format_ipv6_address(&ip6_header->ip6_dst, dst_ip);

    uint32_t flowinfo = ntohl(ip6_header->ip6_flow);  //ip6_flow is a 32-bit field containing: version (4bits), traffic class (8 bits), ad flow label (20 bits)
    uint8_t traffic_class = (flowinfo >> 20) & 0xFF;
    uint32_t flow_label = flowinfo & 0xFFFFF;

    printf("L3 (IPv6): Src IP: %s | Dst IP: %s\n", src_ip, dst_ip);
    printf("Next Header: %s (%d) | Hop Limit: %d | ", 
           get_protocol_name(ip6_header->ip6_nxt), ip6_header->ip6_nxt,
           ip6_header->ip6_hlim);
    printf("Traffic Class: %d | Flow Label: 0x%05X\n", traffic_class, flow_label);
    printf("Payload Length: %d\n", ntohs(ip6_header->ip6_plen));

     // ADD THESE LINES: Calculate transport layer position and length for IPv6
     const u_char *transport_packet = packet + sizeof(struct ip6_hdr);
     uint32_t transport_length = length - sizeof(struct ip6_hdr);

     // Process Layer 4 based on IPv6 next header
     switch(ip6_header->ip6_nxt) {
        case IPPROTO_TCP:
            if (transport_length >= sizeof(struct tcphdr)) {
                struct tcphdr *tcp_header = (struct tcphdr *)transport_packet;
                process_tcp(transport_packet, transport_length, 
                           ntohs(tcp_header->th_sport), ntohs(tcp_header->th_dport));
            }
            break;
            
        case IPPROTO_UDP:
            if (transport_length >= sizeof(struct udphdr)) {
                struct udphdr *udp_header = (struct udphdr *)transport_packet;
                process_udp(transport_packet, transport_length,
                           ntohs(udp_header->uh_sport), ntohs(udp_header->uh_dport));
            }
            break;
            
        case IPPROTO_ICMPV6:
            printf("L4 (ICMPv6): Internet Control Message Protocol v6\n");
            break;
                
        default:
            printf("L4: Transport protocol %d not implemented\n", ip6_header->ip6_nxt);
            break;
    }
}

//Function to process ARP packet
void process_arp(const u_char *packet, uint32_t length) {
    struct arphdr *arp_header = (struct arphdr *)(packet);
    
    // ARP header is fixed 8 bytes, then addresses follow
    u_char *arp_data = (u_char *)(packet + 8);
    
    char sender_mac[18], target_mac[18];
    char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
    
    // Extract MAC addresses
    format_mac_address(arp_data, sender_mac);
    format_mac_address(arp_data + 6, target_mac);
    
    // Extract IP addresses (assuming IPv4)
    struct in_addr sender_ip_addr, target_ip_addr;
    memcpy(&sender_ip_addr, arp_data + 12, 4);
    memcpy(&target_ip_addr, arp_data + 16, 4);
    inet_ntop(AF_INET, &sender_ip_addr, sender_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &target_ip_addr, target_ip, INET_ADDRSTRLEN);
    
    const char *operation_str = (ntohs(arp_header->ar_op) == ARPOP_REQUEST) ? 
                               "Request" : "Reply";
    
    printf("L3 (ARP): Operation: %s (%d) | Sender IP: %s | Target IP: %s\n",
           operation_str, ntohs(arp_header->ar_op), sender_ip, target_ip);
    printf("Sender MAC: %s | Target MAC: %s\n", sender_mac, target_mac);
    printf("HW Type: %d | Proto Type: 0x%04X | HW Len: %d | Proto Len: %d\n",
           ntohs(arp_header->ar_hrd), ntohs(arp_header->ar_pro),
           arp_header->ar_hln, arp_header->ar_pln); //ar_hrd->hardware_type, ar_pro-> protocol type, ar_hln-> hardware address length, ar_pln-> protocol addres length
}

//----------------------XXX-----------------------------------------------------------
