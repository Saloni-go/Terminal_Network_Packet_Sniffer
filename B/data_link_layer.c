#include "data_link_layer.h"


//----------------------DATA LINK LAYER-(Layer2)-------------------------------------------------------

//function to get EtherType name
const char* get_ethertype_name(uint16_t ethertype){
    switch(ethertype){
        case ETHERTYPE_IP:
            return "IPv4";
        case ETHERTYPE_IPV6:
            return "IPv6";
        case ETHERTYPE_ARP:
            return "ARP";
        case 0x0000: 
            return "NULL/Loopback";
        default:
            return "Unknown";
    }
}


//function to format MAC address
void format_mac_address(const u_char* mac, char* buffer){ //mac addtess are in binary (6 bytes), this formats them into the standard human-readable format
    sprintf(buffer, "%02X:%02X:%02X:%02X:%02X:%02X", 
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);    
}

//-----------------------XXX-------------------------------------------------------------
