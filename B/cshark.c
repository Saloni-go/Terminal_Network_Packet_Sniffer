#include "cshark.h"

//Global variables
pcap_t* handle = NULL;
int should_stop = 0;

// ========== FILTER VARIABLES (DEFINITIONS) ==========
int filter_http = 0;
int filter_https = 0;
int filter_dns = 0;
int filter_arp = 0;
int filter_tcp = 0;
int filter_udp = 0;
int filter_all = 1;  // Default: show all protocols

void signal_handler(int sig){
    if(sig==SIGINT){  //CTRL+C
        printf("\n[C-Shark] Capture interrupted by user.\n");
        should_stop=1;
        if(handle!=NULL){
            pcap_breakloop(handle); //break the pcap_loop, so that the program can exit the sniffinf loop cleanly.
        }
    }
}

// ========== FILTER FUNCTIONS ==========

// Reset all filters to show everything
void reset_filters_to_all() {
    filter_http = 0;
    filter_https = 0;
    filter_dns = 0;
    filter_arp = 0;
    filter_tcp = 0;
    filter_udp = 0;
    filter_all = 1;
}

// Forward declarations for session storage functions
void init_session_storage();
void clear_session_storage();
void store_packet(const struct pcap_pkthdr *header, const u_char *packet, 
                  uint16_t ethertype, uint8_t ip_protocol, 
                  uint16_t src_port, uint16_t dst_port);
void display_session_summary();
void inspect_packet_detail(int packet_id);

// Check if a packet should be displayed based on current filters
// Optional: Add this enhanced version for clarity
int should_display_packet(uint16_t ethertype, uint8_t ip_protocol, uint16_t src_port, uint16_t dst_port) {
    // If "show all" is enabled, display everything
    if (filter_all) {
        return 1;
    }
    
    // Check ARP packets
    if (filter_arp && ethertype == ETHERTYPE_ARP) {
        return 1;
    }
    
    // Check IP-based protocols
    if (ethertype == ETHERTYPE_IP || ethertype == ETHERTYPE_IPV6) {
        // Check TCP-based protocols
        if (ip_protocol == IPPROTO_TCP) {
            if (filter_http && (src_port == 80 || dst_port == 80)) return 1;
            if (filter_https && (src_port == 443 || dst_port == 443)) return 1;
            if (filter_tcp) return 1; // General TCP filter
        }
        
        // Check UDP-based protocols  
        if (ip_protocol == IPPROTO_UDP) {
            if (filter_dns && (src_port == 53 || dst_port == 53)) return 1;
            if (filter_udp) return 1; // General UDP filter
        }
    }
    
    return 0;
}

// Menu for configuring filters
void configure_filters() {
    int choice;
    
    printf("\n[C-Shark] Protocol Filter Configuration\n");
    printf("=========================================\n");
    printf("Select filtering mode:\n\n");
    printf("1. Show All Protocols (default)\n");
    printf("2. HTTP only (port 80)\n");
    printf("3. HTTPS only (port 443)\n");
    printf("4. DNS only (port 53)\n");
    printf("5. ARP only\n");
    printf("6. TCP only (all TCP traffic)\n");
    printf("7. UDP only (all UDP traffic)\n");
    printf("8. Custom selection (choose multiple)\n");
    printf("\nSelect option (1-8): ");
    
    if (scanf("%d", &choice) != 1) {
        printf("Invalid input. Using default (show all).\n");
        reset_filters_to_all();
        return;
    }
    
    // Reset all filters first
    reset_filters_to_all();
    
    switch(choice) {
        case 1: // Show All
            filter_all = 1;
            printf("Filter: Showing ALL protocols\n");
            break;
            
        case 2: // HTTP only
            filter_all = 0;
            filter_http = 1;
            printf("Filter: Showing HTTP (port 80) only\n");
            break;
            
        case 3: // HTTPS only
            filter_all = 0;
            filter_https = 1;
            printf("Filter: Showing HTTPS (port 443) only\n");
            break;
            
        case 4: // DNS only
            filter_all = 0;
            filter_dns = 1;
            printf("Filter: Showing DNS (port 53) only\n");
            break;
            
        case 5: // ARP only
            filter_all = 0;
            filter_arp = 1;
            printf("Filter: Showing ARP only\n");
            break;
            
        case 6: // TCP only
            filter_all = 0;
            filter_tcp = 1;
            printf("Filter: Showing all TCP traffic\n");
            break;
            
        case 7: // UDP only
            filter_all = 0;
            filter_udp = 1;
            printf("Filter: Showing all UDP traffic\n");
            break;
            
        case 8: // Custom selection
            filter_all = 0;
            printf("\nCustom Filter Selection (1=enable, 0=disable):\n");
            printf("Show HTTP (port 80)?: ");
            scanf("%d", &filter_http);
            printf("Show HTTPS (port 443)?: ");
            scanf("%d", &filter_https);
            printf("Show DNS (port 53)?: ");
            scanf("%d", &filter_dns);
            printf("Show ARP?: ");
            scanf("%d", &filter_arp);
            printf("Show TCP (other than HTTP/HTTPS)?: ");
            scanf("%d", &filter_tcp);
            printf("Show UDP (other than DNS)?: ");
            scanf("%d", &filter_udp);
            printf("Custom filter applied.\n");
            break;
            
        default:
            printf("Invalid choice. Using default (show all).\n");
            reset_filters_to_all();
            break;
    }
}

// Menu for starting capture with filters
void apply_filters_menu() {
    printf("\n[C-Shark] Filtered Capture Setup\n");
    printf("==================================\n");
    
    configure_filters();
    
    printf("\nStarting filtered capture...\n");
    printf("Note: Only packets matching your filters will be displayed.\n");
}

//---------------------------XXX--------------------------------------------------

//----------------------FILTER-----------------------------------------------------
void handle_inspect_session() {
    if (current_session.packet_count == 0) {
        printf("\n[C-Shark] Error: No session data available.\n");
        printf("Please run a capture session first.\n");
        return;
    }
    
    display_session_summary();
    
    int choice;
    printf("\nEnter packet ID to inspect (0 to return): ");
    if (scanf("%d", &choice) != 1) {
        printf("Invalid input.\n");
        return;
    }
    
    if (choice == 0) {
        return;
    }
    
    inspect_packet_detail(choice);
}
//-----------------------XXX--------------------------------------------------------

//-------------------BASIC FUNCTIONALITIES---------------------------------------------
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char* packet){
    //a callback function that is called by pcap_loop() for every captured packet.
    static int packet_count=0;
    if(should_stop) return; 

    (void)args; //mark args as unused to avoid compiler warnings

    packet_count++;
    uint32_t network_packet_length=header->len;

    printf("-----------------------------------------\n");

    printf("Packet #%d | Timestamp: %ld.%06ld | Length: %d bytes\n", 
        packet_count, header->ts.tv_sec, header->ts.tv_usec, header->len);

    int link_type=pcap_datalink(handle); //get the link layer type of the capture session (e.g., DLT_EN10MB for Ethernet, DLT_LINUX_SLL for Linux cooked capture, etc.)

    const u_char *network_packet=packet;

    //initialize protocol variables for filtering
    uint16_t ethertype=0;
    uint8_t ip_protocol=0;
    uint16_t src_port=0, dst_port=0;

    switch(link_type){
        case DLT_EN10MB: //standard ethernet
            if(header->len < sizeof(struct ether_header)){
                printf("Packet too small for Ethernet header\n");
                return;
            }
            struct ether_header *eth_header = (struct ether_header *)packet;
            ethertype = ntohs(eth_header->ether_type);
            network_packet = packet + sizeof(struct ether_header);
            network_packet_length = header->len - sizeof(struct ether_header);
            break;

        case DLT_LINUX_SLL: //linux cooked capture
            if(header->len < 16){ //SLL header is 16 bytes
                printf("Packet too small for SLL header\n");
                return;
            }
            struct sll_header *sll = (struct sll_header *)packet;
            ethertype = ntohs(sll->protocol_type);
            network_packet = packet + 16; //SLL header is 16 bytes
            network_packet_length = header->len - 16;
            break;
        
        default:
            //unsupported link type
            break;
    }

    //extract layer 3 protocol informatoin for filtering
    if(ethertype == ETHERTYPE_IP && network_packet_length >= sizeof(struct ip)){
        struct ip *ip_header = (struct ip *)network_packet;
        ip_protocol = ip_header->ip_p;

        //Pre-extract ports for TCP/UDP for filtering
        if(network_packet_length>=sizeof(struct ip)){
            uint32_t ip_header_len = ip_header->ip_hl * 4;
            const u_char *transport_packet = network_packet + ip_header_len;
            uint32_t transport_length = network_packet_length - ip_header_len;
            if (ip_protocol == IPPROTO_TCP && transport_length >= sizeof(struct tcphdr)) {
                struct tcphdr *tcp_header = (struct tcphdr *)transport_packet;
                src_port = ntohs(tcp_header->th_sport);
                dst_port = ntohs(tcp_header->th_dport);
            }
            else if (ip_protocol == IPPROTO_UDP && transport_length >= sizeof(struct udphdr)) {
                struct udphdr *udp_header = (struct udphdr *)transport_packet;
                src_port = ntohs(udp_header->uh_sport);
                dst_port = ntohs(udp_header->uh_dport);
            }
        }
    }

    else if (ethertype == ETHERTYPE_IPV6 && network_packet_length >= sizeof(struct ip6_hdr)) {
        struct ip6_hdr *ip6_header = (struct ip6_hdr *)network_packet;
        ip_protocol = ip6_header->ip6_nxt;
        
        // Pre-extract ports for TCP/UDP for filtering
        if (network_packet_length >= sizeof(struct ip6_hdr)) {
            const u_char *transport_packet = network_packet + sizeof(struct ip6_hdr);
            uint32_t transport_length = network_packet_length - sizeof(struct ip6_hdr);
            
            if (ip_protocol == IPPROTO_TCP && transport_length >= sizeof(struct tcphdr)) {
                struct tcphdr *tcp_header = (struct tcphdr *)transport_packet;
                src_port = ntohs(tcp_header->th_sport);
                dst_port = ntohs(tcp_header->th_dport);
            }
            else if (ip_protocol == IPPROTO_UDP && transport_length >= sizeof(struct udphdr)) {
                struct udphdr *udp_header = (struct udphdr *)transport_packet;
                src_port = ntohs(udp_header->uh_sport);
                dst_port = ntohs(udp_header->uh_dport);
            }
        }
    }

    // Apply filters - skip packet if it doesn't match current filters
    if (!should_display_packet(ethertype, ip_protocol, src_port, dst_port)) {
        return;
    }

    // Store the packet (regardless of display)
    store_packet(header, packet, ethertype, ip_protocol, src_port, dst_port);


    // If we get here, packet matches filters - process and display it
    // packet_count++;

    printf("-----------------------------------------\n");
    printf("Packet #%d | Timestamp: %ld.%06ld | Length: %d bytes\n", 
        packet_count, header->ts.tv_sec, header->ts.tv_usec, header->len);

    // Rest of your existing display code for Layer 2, 3, 4, 7...
    // [Your existing code for displaying packet details goes here]
    
    // Display Layer 2 information
    switch(link_type){
        case DLT_EN10MB: {
            struct ether_header *eth_header = (struct ether_header *)packet;
            char src_mac[18], dst_mac[18];
            format_mac_address(eth_header->ether_shost, src_mac);
            format_mac_address(eth_header->ether_dhost, dst_mac);
            const char* ethertype_name = get_ethertype_name(ethertype);
            printf("L2 (Ethernet): Dst MAC: %s | Src MAC: %s |\n", dst_mac, src_mac);
            printf("EtherType: %s (0x%04x)\n", ethertype_name, ethertype);
            break;
        }
        case DLT_LINUX_SLL: {
            if(header->len >= 16){
                struct sll_header *sll = (struct sll_header *)packet;
                char src_mac[18] = "00:00:00:00:00:00";
                if(sll->address_length == 6){
                    format_mac_address(sll->address, src_mac);
                }
                const char* packet_type_str = "Unknown";
                switch(ntohs(sll->packet_type)){
                    case 0: packet_type_str = "ToUs"; break;
                    case 1: packet_type_str = "Broadcast"; break;
                    case 2: packet_type_str = "Multicast"; break;
                    case 3: packet_type_str = "ToOtherHost"; break;
                    case 4: packet_type_str = "FromUs"; break;
                }
                printf("L2 (Linux Cooked): Src MAC: %s |\n", src_mac);
                printf("Packet Type: %s | ", packet_type_str);
                printf("EtherType: %s (0x%04x)\n", get_ethertype_name(ethertype), ethertype);
            }
            break;
        }

    }

     // Continue with Layer 3, 4, 7 processing as before...
     switch(ethertype){
        case ETHERTYPE_IP:
            if (network_packet_length >= sizeof(struct ip)){
                process_ipv4(network_packet, network_packet_length);
            }
            break;
        case ETHERTYPE_IPV6:
            if (network_packet_length >= sizeof(struct ip6_hdr)) {
                process_ipv6(network_packet, network_packet_length);
            }
            break;
        case ETHERTYPE_ARP:
            if (network_packet_length >= 28) {
                process_arp(network_packet, network_packet_length);
            }
            break;
    }
}


//start packet capture
void start_capture(const char* interface_name){

    //clear previous sessin
    clear_session_storage();

    //interface name is just the network interface that the user choosed to sniff on
    char errbuf[PCAP_ERRBUF_SIZE];
    printf("\n[C-Shark] Starting capture on interface: %s\n", interface_name);
    printf("Press Ctrl+C to stop capture and return to menu.\n");
    printf("-----------------------------------------\n");

    handle= pcap_open_live(interface_name, BUFSIZ, 1, 1000, errbuf); //pcap_open_live opens the selected interface for packet capture, bufsiz-> max number of bytes to capture per packet,1->promiscuous mode i.e. capture all the traffic, not just that addressed to your host., 1000-> timeout in milliseconds
    if(handle==NULL){
        printf("[C-Shark] Could not open device %s: %s\n", interface_name, errbuf);
        return;
    }

    //print the link type for debuggging
    int link_type=pcap_datalink(handle);
    printf("[C-Shark] Link Layer Type: %d\n", link_type);
    switch(link_type){
        case DLT_EN10MB:
            printf("[C-Shark] Link Layer: Ethernet\n");
            break;
        case DLT_LINUX_SLL:
            printf("[C-Shark] Link Layer: Linux Cooked Capture\n");
            break;
        case DLT_NULL:
            printf("[C-Shark] Link Layer: NULL/Loopback\n");
            break;
        default:
            printf("[C-Shark] Link Layer: Unsupported (%d)\n", link_type);
    }

    printf(")\n-----------------------------------------\n");

    should_stop=0;
    pcap_loop(handle, 0, packet_handler, NULL); //0->capture indefinitely until interrupted
    pcap_close(handle);
    handle=NULL;
}

void show_main_menu(const char* interface_name){
    int choice;
    while (1) {
        printf("\n[C-Shark] Interface '%s' selected. What's next?\n\n", interface_name);
        printf("1. Start Sniffing (All Packets)\n");
        printf("2. Start Sniffing (With Filters)\n");
        printf("3. Inspect Last Session\n");
        printf("4. Exit C-Shark\n");
        printf("\nSelect an option (1-4): ");

        //Handle CTRL+D (eof)
        if (scanf("%d", &choice) != 1) {
            printf("\n[C-Shark] Exiting... Goodbye!\n");
            exit(0);
        }

        switch(choice){
            case 1:
                start_capture(interface_name);
                break;
            case 2:
                apply_filters_menu();
                start_capture(interface_name);
                break;
            case 3:
                handle_inspect_session();
                break;
            case 4:
                printf("[C-Shark] Exiting... Goodbye!\n");
                clear_session_storage();
                exit(0);
            default:
                printf("Invalid choice!\n");
        }
        
    }
}

int main() { 

    //initialize sesssion storage
    init_session_storage();

    //pcap_if_t is a struct defined in pcap.h that represents a network device
    pcap_if_t *alldevs; //'all devices' pointer to the head of the linked list of network capture devices available on the host
    pcap_if_t *device; //iterator pointer to traverse the linked list of all devices (holds the user selected devie)
    char errbuf[PCAP_ERRBUF_SIZE]; //errbuf is to store human-readable error messages. PCAP_EFFBUF_SIZE is defined by libcap only
    int count = 0;
    int interface_choice=0;

    //setup signal handler 
    signal(SIGINT, signal_handler); //register the signal handler for SIGINT (Ctrl+C)


    printf("[C-Shark] The Command-Line Packet Predator\n");
    printf("==============================================\n");
    
    // Find all available devices
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        //failure
        printf("[C-Shark] Error: %s\n", errbuf);
        printf("[C-Shark] Try: sudo apt install libpcap-dev\n");
        return 1;
    }

    //success
    // Check if we found any devices
    if (alldevs == NULL) {
        // printf("1\n");
        printf("[C-Shark] No interfaces found by pcap!\n");
        // printf("[C-Shark] But your system has these interfaces:\n");
        // printf("1. lo (loopback)\n");
        // printf("2. enp0s31f6 (Ethernet)\n"); 
        // printf("3. wlp0s20f3 (WiFi)\n");
        // printf("4. docker0 (Docker)\n");
        // printf("\nSelect an interface to sniff (1-4): ");
        
        // int choice;
        // scanf("%d", &choice);
        
        // const char* interfaces[] = {"lo", "enp0s31f6", "wlp0s20f3", "docker0"};
        // if (choice >= 1 && choice <= 4) {
        //     printf("[C-Shark] Selected: %s\n", interfaces[choice-1]);
        // }
        return 0;
    }

    printf("[C-Shark] Searching for available interfaces... Found!\n\n");

    // Display each interface with numbering
    for (device = alldevs, count = 1; device != NULL; device = device->next, count++) {
        printf("%d. %s", count, device->name);
        if (device->description) {
            printf(" (%s)", device->description);
        }
        printf("\n");
    }

    printf("\nSelect an interface to sniff (1-%d): ", count-1);
    if (scanf("%d", &interface_choice) != 1) {
        printf("\n[C-Shark] Exiting... Goodbye!\n");
        exit(0);
    }

    //Find selected interface
    device = alldevs;
    for (int i = 1; i < interface_choice && device != NULL; i++) {
        device = device->next;
    }

    if(device==NULL){
        printf("Invalid selection!\n");
        pcap_freealldevs(alldevs);
        return 1;
    }
    
    //show main menu
    show_main_menu(device->name);
    pcap_freealldevs(alldevs); //free the device list

    return 0;
}