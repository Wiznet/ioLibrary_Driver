//*****************************************************************************
//
//! \file dhcpv6.c
//! \brief DHCPv6 APIs implement file.
//! \details Processig DHCPv6 protocol as SOLICIT, ADVERTISE.
//! \version 0.0.1
//! \date 2016/06/08
//! \par  Revision history
//!       <2016/07/18> 1st Release
//! \author JustinKim
//! \copyright
//!
//! Copyright (c)  2016, WIZnet Co., LTD.
//! All rights reserved.
//!
//! Redistribution and use in source and binary forms, with or without
//! modification, are permitted provided that the following conditions
//! are met:
//!
//!     * Redistributions of source code must retain the above copyright
//! notice, this list of conditions and the following disclaimer.
//!     * Redistributions in binary form must reproduce the above copyright
//! notice, this list of conditions and the following disclaimer in the
//! documentation and/or other materials provided with the distribution.
//!     * Neither the name of the <ORGANIZATION> nor the names of its
//! contributors may be used to endorse or promote products derived
//! from this software without specific prior written permission.
//!
//! THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
//! AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
//! IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
//! ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
//! LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
//! CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
//! SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
//! INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
//! CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
//! ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
//! THE POSSIBILITY OF SUCH DAMAGE.
//
//*****************************************************************************

#include "dhcpv6.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#if (_WIZCHIP_ == W6100) || (_WIZCHIP_ == W6300)

/* If you want to display debug & procssing message, Define _DHCP6_DEBUG_ in dhcpv6.h
   (it used to be defined here, so the output was always on) */
#ifdef _DHCP6_DEBUG_
#include <stdio.h>
#endif

/* DHCP6 state machine. */
#define STATE_DHCP6_INIT 0      ///< Initialize
#define STATE_DHCP6_SOLICIT 1   ///< send DISCOVER and wait OFFER
#define STATE_DHCP6_REQUEST 2   ///< send REQEUST and wait ACK or NACK
#define STATE_DHCP6_LEASED 3    ///< ReceiveD ACK and IP leased
#define STATE_DHCP6_REREQUEST 4 ///< send REQUEST for maintaining leased IP
#define STATE_DHCP6_RELEASE 5   ///< No use
#define STATE_DHCP6_STOP 6      ///< Stop procssing DHCPv6
#define STATE_DHCP6_INFOREQ 7   ///< send INFORMATION-REQUEST and wait REPLY

/* DHCP6 message type */
#define DHCP6_SOLICIT 1       ///< DISCOVER message in OPT of @ref RIP_MSG
#define DHCP6_ADVERTISE 2     ///< OFFER message in OPT of @ref RIP_MSG
#define DHCP6_REQUEST 3       ///< REQUEST message in OPT of @ref RIP_MSG
#define DHCP6_CONFIRM 4       ///< DECLINE message in OPT of @ref RIP_MSG
#define DHCP6_RENEW 5         ///< ACK message in OPT of @ref RIP_MSG
#define DHCP6_REBIND 6        ///< NACK message in OPT of @ref RIP_MSG
#define DHCP6_REPLY 7         ///< RELEASE message in OPT of @ref RIP_MSG. No use
#define DHCP6_RELEASE 8       ///< INFORM message in OPT of @ref RIP_MSG. No use
#define DHCP6_DECLINE 9       ///< INFORM message in OPT of @ref RIP_MSG. No use
#define DHCP6_RECONFIGURE 10  ///< INFORM message in OPT of @ref RIP_MSG. No use
#define DHCP6_INFO_REQUEST 11 ///< INFORM message in OPT of @ref RIP_MSG. No use

uint8_t DNS6_Address[16] = {
    0,
};
//todo

/*
    @brief DHCPv6 option (cf. RFC3315)
*/
enum {
    OPT_CLIENTID = 1,
    OPT_SERVERID = 2,
    OPT_IANA = 3,
    OPT_IATA = 4,
    OPT_IAADDR = 5,
    OPT_REQUEST = 6,
    OPT_PREFERENCE = 7,
    OPT_ELAPSED_TIME = 8,
    OPT_RELAY_MSG = 9,
    OPT_AUTH = 11,
    OPT_UNICAST = 12,
    OPT_STATUS_CODE = 13,
    OPT_RAPID_COMMIT = 14,
    OPT_USER_CLASS = 15,
    OPT_VENDOR_CLASS = 16,
    OPT_VENDOR_OPTS = 17,
    OPT_INTERFACE_ID = 18,
    OPT_RECONF_MSG = 19,
    OPT_RECONF_ACCEPT = 20,
    SIP_Server_DNL = 21,
    SIP_Server_V6ADDR = 22,
    DNS_RecursiveNameServer = 23,
    Domain_Search_List = 24,
    OPT_IAPD = 25,
    OPT_IAPREFIX = 26,
    OPT_NIS_SERVERS = 27,
    OPT_NISP_SERVERS = 28,
    OPT_NIS_DOMAIN_NAME = 29,
    OPT_NISP_DOMAIN_NAME = 30,
    OPT_LIFETIME = 32,
    FQ_DOMAIN_NAME = 39
};

/*
    @brief DHCPv6 message format
*/
typedef struct {
    uint8_t *OPT; ///< Option
} __attribute__((packed)) RIP_MSG;

uint8_t DHCP6_SOCKET; // Socket number for DHCPv6

// Network information from DHCPv6 Server
uint8_t DHCP6_allocated_ip[16] = {
    0,
};                                    // IP address from DHCPv6
int8_t dhcp6_state = STATE_DHCP6_INIT; // DHCPv6 state
int8_t dhcp6_retry_count = 0;

volatile uint32_t dhcp6_tick_1s = 0; // unit 1 second
uint32_t dhcp6_tick_next = DHCP6_WAIT_TIME;

uint32_t DHCP6_XID; // Any number

static RIP_MSG pDHCP6MSG; // Buffer pointer for DHCPv6 processing

uint8_t HOST_NAME6[] = DCHP6_HOST_NAME;

uint8_t DHCP6_CHADDR[6]; // DHCPv6 Client MAC address.


uint16_t DUID_type_s;
uint16_t Hardware_type_s;
uint8_t Time_s[4];
uint32_t Enterprise_num_s;
uint8_t Server_MAC[6];
static uint8_t recv_IP[16];
static uint32_t PreLifeTime;
static uint32_t ValidLifeTime;
static uint16_t code;
static uint8_t IAID[4];
static uint8_t T1[4];
static uint8_t T2[4];
static uint16_t iana_len;
static uint16_t iaaddr_len;
static uint16_t statuscode_len;
static uint16_t Lstatuscode_len;
static uint16_t serverid_len;
static uint16_t clientid_len;
uint8_t status_msg[] = "";

static unsigned size;
static unsigned num;
static unsigned num2 = 0;
static unsigned growby;

/* RFC 8415 section 11.1: a DUID is 2 bytes of type and at most 128 more. */
#define DHCP6_DUID_MAX 130
static uint8_t  dhcp6_rx_sid[DHCP6_DUID_MAX];  // Server ID of the message just parsed
static uint16_t dhcp6_rx_sid_len;
static uint8_t  dhcp6_sid[DHCP6_DUID_MAX];     // Server ID of the server chosen from its ADVERTISE
static uint16_t dhcp6_sid_len;
static uint16_t dhcp6_rx_status;               // Status Code of the message, 0 (Success) if absent
static uint16_t dhcp6_ia_status;               // Status Code in its IA_NA, 0 if absent
static uint8_t  dhcp6_rx_addr;                 // 1 if its IA_NA holds an IA Address
static uint8_t  dhcp6_rx_dns[16];              // its DNS Recursive Name Server, if dhcp6_rx_has_dns
static uint8_t  dhcp6_rx_has_dns;

/*
    DNS6_Address takes the DNS server of a message only once the client accepts
    that message: the REPLY that assigns the address (stateful) or the REPLY to
    the INFORMATION-REQUEST (stateless). An ADVERTISE, or a REPLY of a server
    that was not chosen, used to set it too.
*/
static void dhcp6_take_dns(void) {
    if (dhcp6_rx_has_dns) {
        memcpy(DNS6_Address, dhcp6_rx_dns, 16);
    }
}

/*
    A new transaction ID (RFC 8415 section 16.1: random) from the library's
    random source (reg_wizchip_rand_cbfunc(), or rand()), with the MAC mixed
    in so that devices differ when that source is rand() with its fixed seed.
*/
static void dhcp6_new_xid(void) {
    DHCP6_XID = (wizchip_rand32() ^ (((uint32_t)DHCP6_CHADDR[3] << 16) |
                                     ((uint32_t)DHCP6_CHADDR[4] << 8) | DHCP6_CHADDR[5])) & 0x00FFFFFFUL;
}

/**
    @brief

    @param asize
    @param agrowby
*/
void InitDhcp6Option(unsigned asize, unsigned agrowby) {
    size = asize;
    growby = agrowby;
    num = 0;
}

/**
    @brief

    @param value
*/
void AppendDhcp6Option(uint8_t value) {
    uint32_t need;

    if (num >= DHCP6_MAX_MSG_SIZE) {
        return;     // never write past the buffer given to DHCP6_init()
    }
    need = num + 1;
    if (need > size) {
        size++;
    }
    pDHCP6MSG.OPT[num] = value;
    num++;
}

/**
    @brief

    @param sMark
*/
void DumpDhcp6Option(char *sMark) {
#ifdef _DHCP6_DEBUG_
    unsigned i;
    printf("%20s => size=%02d,num=%02d : ", sMark, size, num);
    for (i = num2; i < num; i++) {
        printf("%.2x ", pDHCP6MSG.OPT[i]);
    }
    printf("\r\n");
#else
    (void)sMark;
#endif
    num2 = num;
}

/**
    @brief

    @param option
*/
void DHCP6_Option_Select(uint8_t option) {
    switch (option)
    case OPT_CLIENTID:
case OPT_SERVERID:
case OPT_IANA:
case OPT_IATA:
case OPT_IAADDR:
case OPT_REQUEST:
case OPT_PREFERENCE:
case OPT_ELAPSED_TIME:
case OPT_RELAY_MSG:
case OPT_AUTH:
case OPT_UNICAST:
case OPT_STATUS_CODE:
case OPT_RAPID_COMMIT:
case OPT_USER_CLASS:
case OPT_VENDOR_CLASS:
case OPT_VENDOR_OPTS:
case OPT_INTERFACE_ID:
case OPT_RECONF_MSG:
case OPT_RECONF_ACCEPT:
case SIP_Server_DNL:
case SIP_Server_V6ADDR:
case DNS_RecursiveNameServer:
case Domain_Search_List:
case OPT_IAPD:
case OPT_IAPREFIX:
case OPT_NIS_SERVERS:
case OPT_NISP_SERVERS:
case OPT_NIS_DOMAIN_NAME:
case OPT_NISP_DOMAIN_NAME:
case FQ_DOMAIN_NAME:
    break;
}

/**
    @brief

*/
void send_DHCP6_SOLICIT(void) {
    uint16_t j;
    uint8_t ip[16];
    uint8_t rip_msg_size;

    size = 0;
    num = 0;
    growby = 0;

    InitDhcp6Option(34, 1);
    DumpDhcp6Option("option init");

    AppendDhcp6Option(DHCP6_SOLICIT);
    AppendDhcp6Option((uint8_t)((DHCP6_XID & 0x00FF0000) >> 16));
    AppendDhcp6Option((uint8_t)((DHCP6_XID & 0x0000FF00) >> 8));
    AppendDhcp6Option((uint8_t)((DHCP6_XID & 0x000000FF) >> 0));
    DumpDhcp6Option("Type&XID");

    // Elapsed time
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(OPT_ELAPSED_TIME);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x02);
    //    AppendDhcp6Option(0x0c);AppendDhcp6Option(0x1c);DumpDhcp6Option("Option Elapsed Time");

    // Client Identifier
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(OPT_CLIENTID);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x0a); //length
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x03); //DUID_Type
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x01); //Hard_Type

    AppendDhcp6Option(DHCP6_CHADDR[0]);
    AppendDhcp6Option(DHCP6_CHADDR[1]); // MAC Addr
    AppendDhcp6Option(DHCP6_CHADDR[2]);
    AppendDhcp6Option(DHCP6_CHADDR[3]);
    AppendDhcp6Option(DHCP6_CHADDR[4]);
    AppendDhcp6Option(DHCP6_CHADDR[5]);
    DumpDhcp6Option("Option Client ID");

    // Identity Association for Non-temporary Address
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(OPT_IANA);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x0c); // length
    AppendDhcp6Option(0x03);
    AppendDhcp6Option(0x00); // IAID
    AppendDhcp6Option(0x08);
    AppendDhcp6Option(0xdc);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x00); // T1
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x00); // T2
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x00);
    DumpDhcp6Option("Option IANA");

    // Fully Qualified Domain Name
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(39);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x06); // length
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x04);
    //    AppendDhcp6Option(0x44);AppendDhcp6Option(0x45);
    //    AppendDhcp6Option(0x44);AppendDhcp6Option(0x59);DumpDhcp6Option("Option FQ Domain Name");

    // Vendor Class
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(16);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x0e); // length
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x00);
    //    AppendDhcp6Option(0x01);AppendDhcp6Option(0x37);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x08);
    //    AppendDhcp6Option(0x4d);AppendDhcp6Option(0x53);
    //    AppendDhcp6Option(0x46);AppendDhcp6Option(0x54);
    //    AppendDhcp6Option(0x20);AppendDhcp6Option(0x35);
    //    AppendDhcp6Option(0x2e);AppendDhcp6Option(0x30);DumpDhcp6Option("Option Vendor Class");

    // Option Request
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(OPT_REQUEST);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x08); // length
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(OPT_VENDOR_OPTS);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(DNS_RecursiveNameServer);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(Domain_Search_List);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(FQ_DOMAIN_NAME);DumpDhcp6Option("Option Request");

    // send broadcasting packet
    ip[0] = 0xff;
    ip[1] = 0x02;

    for (j = 2; j < 13; j++) {
        ip[j] = 0x00;
    }

    ip[13] = 0x01;
    ip[14] = 0x00;
    ip[15] = 0x02;

    rip_msg_size = size;

#ifdef _DHCP_DEBUG_
    printf("> Send DHCP_DISCOVER\r\n");
#endif

    sendto(DHCP6_SOCKET, (uint8_t *)pDHCP6MSG.OPT, rip_msg_size, ip, DHCP6_SERVER_PORT, 16);

#ifdef _DHCP_DEBUG_
    printf("> %d\r\n", rip_msg_size);
#endif

    //return ret
}

/**
    @brief

    @return uint8_t
*/
uint8_t send_DHCP6_REQUEST(void) {
    //uint16_t i;
    uint16_t j;
    uint8_t ip[16];
    uint8_t rip_msg_size;
    uint8_t ret = 1;

    size = 0;
    num = 0;
    growby = 0;

    // the IA_NA below (12 bytes and one IA Address of 4 + 24), the Client ID
    // (4 + 10) and the Server ID must fit in the buffer
    if ((iana_len == 0) || (dhcp6_sid_len == 0) ||
            (4 + (4 + 40) + (4 + 10) + (4 + (uint32_t)dhcp6_sid_len) > DHCP6_MAX_MSG_SIZE)) {
        return 9;
    }
#ifdef _DHCP6_DEBUG_
    printf("req : %x%x:%x%x:%x%x:%x%x:%x%x:%x%x:%x%x:%x%x \r\n", recv_IP[0], recv_IP[1], recv_IP[2], recv_IP[3], recv_IP[4], recv_IP[5], recv_IP[6], recv_IP[7], recv_IP[8], recv_IP[9], recv_IP[10], recv_IP[11], recv_IP[12], recv_IP[13], recv_IP[14], recv_IP[15]);
#endif

    InitDhcp6Option(60, 1);
    DumpDhcp6Option("option init");

    AppendDhcp6Option(DHCP6_REQUEST);
    AppendDhcp6Option((uint8_t)((DHCP6_XID & 0x00FF0000) >> 16));
    AppendDhcp6Option((uint8_t)((DHCP6_XID & 0x0000FF00) >> 8));
    AppendDhcp6Option((uint8_t)((DHCP6_XID & 0x000000FF) >> 0));
    DumpDhcp6Option("Type&XID");

    // Elapsed time
    //AppendDhcp6Option(0x00);AppendDhcp6Option(OPT_ELAPSED_TIME);
    //AppendDhcp6Option(0x00);AppendDhcp6Option(0x02);
    //AppendDhcp6Option(0x0c);AppendDhcp6Option(0x1c);DumpDhcp6Option("Option Elapsed Time");

    // Identity Association for Non-temporary Address: 12 bytes and the IA
    // Address below. The length used to be the one of the ADVERTISE, which
    // may hold more.
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(OPT_IANA);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(40); // length
    AppendDhcp6Option(IAID[0]);
    AppendDhcp6Option(IAID[1]); // IAID
    AppendDhcp6Option(IAID[2]);
    AppendDhcp6Option(IAID[3]);
    AppendDhcp6Option(T1[0]);
    AppendDhcp6Option(T1[1]); // T1
    AppendDhcp6Option(T1[2]);
    AppendDhcp6Option(T1[3]);
    AppendDhcp6Option(T2[0]);
    AppendDhcp6Option(T2[1]); // T2
    AppendDhcp6Option(T2[2]);
    AppendDhcp6Option(T2[3]);
    DumpDhcp6Option("Option IANA");

    // IA Address
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(OPT_IAADDR);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(24); // length: address and lifetimes, no options
    AppendDhcp6Option(recv_IP[0]);
    AppendDhcp6Option(recv_IP[1]); // IP
    AppendDhcp6Option(recv_IP[2]);
    AppendDhcp6Option(recv_IP[3]);
    AppendDhcp6Option(recv_IP[4]);
    AppendDhcp6Option(recv_IP[5]);
    AppendDhcp6Option(recv_IP[6]);
    AppendDhcp6Option(recv_IP[7]);
    AppendDhcp6Option(recv_IP[8]);
    AppendDhcp6Option(recv_IP[9]);
    AppendDhcp6Option(recv_IP[10]);
    AppendDhcp6Option(recv_IP[11]);
    AppendDhcp6Option(recv_IP[12]);
    AppendDhcp6Option(recv_IP[13]);
    AppendDhcp6Option(recv_IP[14]);
    AppendDhcp6Option(recv_IP[15]);
    AppendDhcp6Option((uint8_t)(PreLifeTime >> 24));
    AppendDhcp6Option((uint8_t)(PreLifeTime >> 16));
    AppendDhcp6Option((uint8_t)(PreLifeTime >> 8));
    AppendDhcp6Option((uint8_t)PreLifeTime);
    AppendDhcp6Option((uint8_t)(ValidLifeTime >> 24));
    AppendDhcp6Option((uint8_t)(ValidLifeTime >> 16));
    AppendDhcp6Option((uint8_t)(ValidLifeTime >> 8));
    AppendDhcp6Option((uint8_t)ValidLifeTime);
    DumpDhcp6Option("Option IA_addr");

    // Status code
#if 0
    // 20190318
    AppendDhcp6Option(0x00); AppendDhcp6Option(OPT_STATUS_CODE); DumpDhcp6Option("Option status_code type");
    AppendDhcp6Option((uint8_t)(Lstatuscode_len >> 8)); AppendDhcp6Option((uint8_t)Lstatuscode_len); DumpDhcp6Option("Option status_code length"); // length
    AppendDhcp6Option((uint8_t)(code >> 8)); AppendDhcp6Option((uint8_t)code); DumpDhcp6Option("Option status_code code"); // code
#endif
    //    for(i=0; i<(statuscode_len-2); i++)
    //        AppendDhcp6Option(status_msg[i]);
    //    DumpDhcp6Option("Option status_code msg");

#if 0
    // 20190318
    AppendDhcp6Option(0x41); AppendDhcp6Option(0x73);
    AppendDhcp6Option(0x73); AppendDhcp6Option(0x69);
    AppendDhcp6Option(0x67); AppendDhcp6Option(0x6e);
    AppendDhcp6Option(0x65); AppendDhcp6Option(0x64);
    AppendDhcp6Option(0x20); AppendDhcp6Option(0x61);
    AppendDhcp6Option(0x6e); AppendDhcp6Option(0x20);
    AppendDhcp6Option(0x61); AppendDhcp6Option(0x64);
    AppendDhcp6Option(0x64); AppendDhcp6Option(0x72);
    AppendDhcp6Option(0x65); AppendDhcp6Option(0x73);
    AppendDhcp6Option(0x73); AppendDhcp6Option(0x2e);
#endif

    // Client Identifier
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(OPT_CLIENTID);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x0a); //length
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x03); //DUID_Type
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x01); //Hard_Type

    AppendDhcp6Option(DHCP6_CHADDR[0]);
    AppendDhcp6Option(DHCP6_CHADDR[1]); // MAC Addr
    AppendDhcp6Option(DHCP6_CHADDR[2]);
    AppendDhcp6Option(DHCP6_CHADDR[3]);
    AppendDhcp6Option(DHCP6_CHADDR[4]);
    AppendDhcp6Option(DHCP6_CHADDR[5]);
    DumpDhcp6Option("Option Client ID");
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(OPT_CLIENTID);
    //    AppendDhcp6Option((uint8_t)(clientid_len>>8));AppendDhcp6Option((uint8_t)clientid_len); //length
    //    AppendDhcp6Option((uint8_t)(DUID_type>>8));AppendDhcp6Option((uint8_t)DUID_type); //DUID_Type
    //    AppendDhcp6Option((uint8_t)(Hardware_type>>8));AppendDhcp6Option((uint8_t)Hardware_type); //Hard_Type
    //    AppendDhcp6Option(DHCP_CHADDR[0]);AppendDhcp6Option(DHCP_CHADDR[1]); // MAC Addr
    //    AppendDhcp6Option(DHCP_CHADDR[2]);AppendDhcp6Option(DHCP_CHADDR[3]);
    //    AppendDhcp6Option(DHCP_CHADDR[4]);AppendDhcp6Option(DHCP_CHADDR[5]);DumpDhcp6Option("Option Client ID");

    //Server Identifier: the DUID of the chosen server, byte for byte as it
    //sent it (RFC 8415 section 18.2.2). It used to be rebuilt as a DUID-LL,
    //which is wrong for every other DUID type.
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(OPT_SERVERID);
    AppendDhcp6Option((uint8_t)(dhcp6_sid_len >> 8));
    AppendDhcp6Option((uint8_t)dhcp6_sid_len); //length
#if 0
    // 20190318
    AppendDhcp6Option(Time_s[0]); AppendDhcp6Option(Time_s[1]); // Time
    AppendDhcp6Option(Time_s[2]); AppendDhcp6Option(Time_s[3]);
#endif
    for (j = 0; j < dhcp6_sid_len; j++) {
        AppendDhcp6Option(dhcp6_sid[j]);
    }
    DumpDhcp6Option("Option Server ID");

    // Fully Qualified Domain Name
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(39);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x06); // length
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x04);
    //    AppendDhcp6Option(0x44);AppendDhcp6Option(0x45);
    //    AppendDhcp6Option(0x44);AppendDhcp6Option(0x59);DumpDhcp6Option("Option FQ Domain Name");

    // Vendor Class
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(16);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x0e); // length
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x00);
    //    AppendDhcp6Option(0x01);AppendDhcp6Option(0x37);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x08);
    //    AppendDhcp6Option(0x4d);AppendDhcp6Option(0x53);
    //    AppendDhcp6Option(0x46);AppendDhcp6Option(0x54);
    //    AppendDhcp6Option(0x20);AppendDhcp6Option(0x35);
    //    AppendDhcp6Option(0x2e);AppendDhcp6Option(0x30);DumpDhcp6Option("Option Vendor Class");

    // Option Request
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(OPT_REQUEST);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x08); // length
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(OPT_VENDOR_OPTS);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(DNS_RecursiveNameServer);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(Domain_Search_List);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(FQ_DOMAIN_NAME);DumpDhcp6Option("Option Request");

    // send broadcasting packet
    ip[0] = 0xff;
    ip[1] = 0x02;

    for (j = 2; j < 13; j++) {
        ip[j] = 0x00;
    }

    ip[13] = 0x01;
    ip[14] = 0x00;
    ip[15] = 0x02;

    rip_msg_size = num;     // the bytes written

#ifdef _DHCP_DEBUG_
    printf("> Send DHCP_REQUEST\r\n");
#endif

    sendto(DHCP6_SOCKET, (uint8_t *)pDHCP6MSG.OPT, rip_msg_size, ip, DHCP6_SERVER_PORT, 16);
#ifdef _DHCP_DEBUG_
    printf("> %d, %d\r\n", ret, rip_msg_size);
#endif

    return ret;
}

/**
    @brief

    @return uint8_t
*/
uint8_t send_DHCP_INFOREQ(void) {
    //uint16_t i;
    uint16_t j;
    uint8_t ip[16];
    uint8_t rip_msg_size;
    uint8_t ret = 0;

    size = 0;
    num = 0;
    growby = 0;

    //printf("req : %x%x:%x%x:%x%x:%x%x:%x%x:%x%x:%x%x:%x%x \r\n",recv_IP[0],recv_IP[1],recv_IP[2],recv_IP[3],recv_IP[4],recv_IP[5],recv_IP[6],recv_IP[7],recv_IP[8],recv_IP[9],recv_IP[10],recv_IP[11],recv_IP[12],recv_IP[13],recv_IP[14],recv_IP[15]);
    InitDhcp6Option(30, 1);
    DumpDhcp6Option("option init");

    AppendDhcp6Option(DHCP6_INFO_REQUEST);
    AppendDhcp6Option((uint8_t)((DHCP6_XID & 0x00FF0000) >> 16));
    AppendDhcp6Option((uint8_t)((DHCP6_XID & 0x0000FF00) >> 8));
    AppendDhcp6Option((uint8_t)((DHCP6_XID & 0x000000FF) >> 0));
    DumpDhcp6Option("Type&XID");

    //    // Elapsed time
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(OPT_ELAPSED_TIME);
    //    AppendDhcp6Option(0x00);AppendDhcp6Option(0x02);
    //    AppendDhcp6Option(0x0c);AppendDhcp6Option(0x1c);DumpDhcp6Option("Option Elapsed Time");

    // Client Identifier
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(OPT_CLIENTID);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x0a); //length
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x03); //DUID_Type
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x01); //Hard_Type

    AppendDhcp6Option(DHCP6_CHADDR[0]);
    AppendDhcp6Option(DHCP6_CHADDR[1]); // MAC Addr
    AppendDhcp6Option(DHCP6_CHADDR[2]);
    AppendDhcp6Option(DHCP6_CHADDR[3]);
    AppendDhcp6Option(DHCP6_CHADDR[4]);
    AppendDhcp6Option(DHCP6_CHADDR[5]);
    DumpDhcp6Option("Option Client ID");

    // Option Request
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(OPT_REQUEST);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(0x06); // length
    //AppendDhcp6Option(0x00);AppendDhcp6Option(OPT_VENDOR_OPTS);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(DNS_RecursiveNameServer);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(Domain_Search_List);
    AppendDhcp6Option(0x00);
    AppendDhcp6Option(OPT_LIFETIME);
    DumpDhcp6Option("Option Request");

    // send broadcasting packet
    ip[0] = 0xff;
    ip[1] = 0x02;

    for (j = 2; j < 13; j++) {
        ip[j] = 0x00;
    }

    ip[13] = 0x01;
    ip[14] = 0x00;
    ip[15] = 0x02;

    rip_msg_size = num;     // the bytes written (size starts at 30, two more than that)

#ifdef _DHCP_DEBUG_
    printf("> Send DHCP_REQUEST\r\n");
#endif

    sendto(DHCP6_SOCKET, (uint8_t *)pDHCP6MSG.OPT, rip_msg_size, ip, DHCP6_SERVER_PORT, 16);

#ifdef _DHCP_DEBUG_
    printf("> %d, %d\r\n", ret, rip_msg_size);
#endif

    return ret;
}

/* 16 and 32 bits in network order */
static uint16_t dhcp6_rd16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t dhcp6_rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}


/*
    Checks the options in [p, e): each one must fit in the message, and each
    one that parseDHCP6MSG() reads must hold the fields it reads. Returns 1 if
    they do.
*/
static uint8_t dhcp6_options_ok(const uint8_t *p, const uint8_t *e) {
    const uint8_t *q, *qe;
    uint16_t opt, olen;

    while (p < e) {
        if (e - p < 4) {
            return 0;
        }
        opt = dhcp6_rd16(p);
        olen = dhcp6_rd16(p + 2);
        p += 4;
        if (olen > e - p) {
            return 0;
        }
        switch (opt) {
        case OPT_IANA:
            if (olen < 12) {
                return 0;
            }
            for (q = p + 12, qe = p + olen ; q < qe ; q += 4 + dhcp6_rd16(q + 2)) {
                if ((qe - q < 4) || (dhcp6_rd16(q + 2) > qe - q - 4)) {
                    return 0;
                }
                if (((dhcp6_rd16(q) == OPT_IAADDR) && (dhcp6_rd16(q + 2) < 24)) ||
                        ((dhcp6_rd16(q) == OPT_STATUS_CODE) && (dhcp6_rd16(q + 2) < 2))) {
                    return 0;
                }
            }
            break;
        case OPT_SERVERID:
        case OPT_CLIENTID:
            if ((olen < 2) || (olen > DHCP6_DUID_MAX)) {
                return 0;
            }
            break;
        case OPT_STATUS_CODE:
            if (olen < 2) {
                return 0;
            }
            break;
        case DNS_RecursiveNameServer:
            if (olen < 16) {
                return 0;
            }
            break;
        default:
            break;
        }
        p += olen;
    }
    return 1;
}

/*
    Returns 1 if the options in [p, e) (already checked by dhcp6_options_ok())
    hold a Server ID and this client's Client ID, as every ADVERTISE and REPLY
    to this client must (RFC 8415 sections 16.3 and 16.10).
*/
static uint8_t dhcp6_ids_ok(const uint8_t *p, const uint8_t *e) {
    uint8_t sid = 0, cid = 0;
    const uint8_t duid[4] = {0x00, 0x03, 0x00, 0x01};  // DUID-LL, Ethernet: the one this client sends

    while (p < e) {
        uint16_t opt = dhcp6_rd16(p);
        uint16_t olen = dhcp6_rd16(p + 2);
        if (opt == OPT_SERVERID) {
            sid = 1;
        } else if (opt == OPT_CLIENTID) {
            cid = (uint8_t)((olen == 10) && (memcmp(p + 4, duid, 4) == 0) && (memcmp(p + 8, DHCP6_CHADDR, 6) == 0));
        }
        p += 4 + olen;
    }
    return (uint8_t)(sid && cid);
}

/**
    @brief

    @return int8_t
*/
int8_t parseDHCP6MSG(void) {
    uint8_t svr_addr[16];
    uint16_t svr_port;
    uint8_t addlen;
    uint16_t len;
    uint8_t *p;
    uint8_t *e;
    uint8_t type;
    uint16_t opt_len;

    int32_t n;
    uint16_t rest = 0;

    if (getSn_RX_RSR(DHCP6_SOCKET) > 0) {
        // Read at most DHCP6_MAX_MSG_SIZE bytes, the size the buffer given to
        // DHCP6_init() must have. A longer message is read to its end and
        // dropped, and so is a failed read.
        n = recvfrom(DHCP6_SOCKET, (uint8_t *)pDHCP6MSG.OPT, DHCP6_MAX_MSG_SIZE, svr_addr, (uint16_t *)&svr_port, &addlen);
        if (n <= 0) {
            return 0;
        }
        getsockopt(DHCP6_SOCKET, SO_REMAINSIZE, &rest);
        if (rest != 0) {
            while (rest != 0) {
                if (recvfrom(DHCP6_SOCKET, (uint8_t *)pDHCP6MSG.OPT,
                             (rest < DHCP6_MAX_MSG_SIZE) ? rest : DHCP6_MAX_MSG_SIZE,
                             svr_addr, (uint16_t *)&svr_port, &addlen) <= 0) {
                    break;
                }
                getsockopt(DHCP6_SOCKET, SO_REMAINSIZE, &rest);
            }
            return 0;
        }
        len = (uint16_t)n;
#ifdef _DHCP6_DEBUG_
        printf("DHCP message : %.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x(%d) %d received. \r\n", svr_addr[0], svr_addr[1], svr_addr[2], svr_addr[3], svr_addr[4], svr_addr[5], svr_addr[6], svr_addr[7], svr_addr[8], svr_addr[9], svr_addr[10], svr_addr[11], svr_addr[12], svr_addr[13], svr_addr[14], svr_addr[15], svr_port, len);
#endif
    } else {
        return 0;
    }

    type = 0;
    p = (uint8_t *)(pDHCP6MSG.OPT);
    e = p + len;
#ifdef _DHCP6_DEBUG_
    printf("in server port %x\r\n", *p);
#endif

    // An ADVERTISE or REPLY of this transaction, from the server port, whose
    // options all fit, with a Server ID and this client's Client ID. Nothing
    // is taken from any other message.
    if ((svr_port != DHCP6_SERVER_PORT) || (len < 4) ||
            ((p[0] != DHCP6_ADVERTISE) && (p[0] != DHCP6_REPLY)) ||
            (p[1] != (uint8_t)(DHCP6_XID >> 16)) || (p[2] != (uint8_t)(DHCP6_XID >> 8)) ||
            (p[3] != (uint8_t)DHCP6_XID) || !dhcp6_options_ok(p + 4, e) || !dhcp6_ids_ok(p + 4, e)) {
        return 0;
    }
    dhcp6_rx_sid_len = 0;
    dhcp6_rx_status = 0;
    dhcp6_ia_status = 0;
    dhcp6_rx_addr = 0;
    dhcp6_rx_has_dns = 0;
#ifdef _DHCP6_DEBUG_
    printf("in ADVER or REPLY(7) type : %x \r\n", *p);
#endif
    type = *p;
    p += 4;         // type and xid
    while (p < e) {
        uint16_t opt = dhcp6_rd16(p);
        uint8_t *v = p + 4;     // option data

        opt_len = dhcp6_rd16(p + 2);
        p = v + opt_len;        // next option
        switch (opt) {
        case OPT_CLIENTID:
            clientid_len = opt_len;
#ifdef _DHCP6_DEBUG_
            printf("in clientid \r\n");
            printf("opt_len : %.4x\r\n", clientid_len);
#endif
            break;

        case OPT_IANA: {
            uint8_t *q;
#ifdef _DHCP6_DEBUG_
            printf("in iana \r\n");
#endif
            iana_len = opt_len;
            memcpy(IAID, v, 4);
            memcpy(T1, v + 4, 4);
            memcpy(T2, v + 8, 4);
            //IA_NA-options
            for (q = v + 12 ; q < p ; q += 4 + dhcp6_rd16(q + 2)) {
                switch (dhcp6_rd16(q)) {
                case OPT_IAADDR:
#ifdef _DHCP6_DEBUG_
                    printf("in IA addr \r\n");
#endif
                    iaaddr_len = dhcp6_rd16(q + 2);
                    memcpy(recv_IP, q + 4, 16);
                    PreLifeTime = dhcp6_rd32(q + 20);
                    ValidLifeTime = dhcp6_rd32(q + 24);
                    dhcp6_rx_addr = 1;
#ifdef _DHCP6_DEBUG_
                    printf("IANA : %.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x \r\n", recv_IP[0], recv_IP[1], recv_IP[2], recv_IP[3], recv_IP[4], recv_IP[5], recv_IP[6], recv_IP[7], recv_IP[8], recv_IP[9], recv_IP[10], recv_IP[11], recv_IP[12], recv_IP[13], recv_IP[14], recv_IP[15]);
#endif
                    break;

                case OPT_STATUS_CODE:
                    statuscode_len = dhcp6_rd16(q + 2);
                    Lstatuscode_len = statuscode_len;
#ifdef _DHCP6_DEBUG_
                    printf("in status code \r\n");
                    printf("status_len : %x\r\n", statuscode_len);
                    printf("Lstatus_len : %x\r\n", Lstatuscode_len);
#endif
                    code = dhcp6_rd16(q + 4);
                    dhcp6_ia_status = code;
                    break;

                default:
#ifdef _DHCP6_DEBUG_
                    printf("in default \r\n");
#endif
                    break;
                }
            }
            break;
        }

        case OPT_IATA:
#ifdef _DHCP6_DEBUG_
            printf("in iata \r\n");
#endif
            break;

        case OPT_SERVERID: {
#ifdef _DHCP6_DEBUG_
            printf("in serverid \r\n");
#endif
            serverid_len = opt_len;
            memcpy(dhcp6_rx_sid, v, opt_len);   // at most DHCP6_DUID_MAX, see dhcp6_options_ok()
            dhcp6_rx_sid_len = opt_len;
#ifdef _DHCP6_DEBUG_
            printf("opt_len : %.4x\r\n", serverid_len);
#endif
            break;
        }

        case DNS_RecursiveNameServer:
#ifdef _DHCP6_DEBUG_
            printf("in DNS Recursive Name Server \r\n");
#endif
            memcpy(dhcp6_rx_dns, v, 16);    // DNS6_Address only if accepted, dhcp6_take_dns()
            dhcp6_rx_has_dns = 1;
            break;

        case OPT_STATUS_CODE:
            dhcp6_rx_status = dhcp6_rd16(v);
            break;

        case Domain_Search_List:
#ifdef _DHCP6_DEBUG_
            printf("in Domain Search List \r\n");
#endif
            break;

        default:
#ifdef _DHCP6_DEBUG_
            printf("in default \r\n");
#endif
            break;
        }
    }
    return type;
}

/* Opens the socket when it is not open; returns 0 if it cannot be opened. */
static uint8_t dhcp6_socket_ready(void) {
    if (getSn_SR(DHCP6_SOCKET) != SOCK_UDP) {
        // Check DHCPv6 SOCKET == UDP
        WIZCHIP_WRITE(_Sn_TTLR_(DHCP6_SOCKET), 0x01); // hop limit 1
        socket(DHCP6_SOCKET, (Sn_MR_UDP6), DHCP6_CLIENT_PORT, 0x00);
    }
    return (uint8_t)(getSn_SR(DHCP6_SOCKET) == SOCK_UDP);
}

/* 1 if the last parsed message offers or assigns a usable address. */
static uint8_t dhcp6_address_ok(void) {
    return (uint8_t)((dhcp6_rx_status == 0) && (dhcp6_ia_status == 0) && dhcp6_rx_addr &&
                     (ValidLifeTime != 0) && (PreLifeTime <= ValidLifeTime));
}

/**
    @brief Stateless DHCPv6: INFORMATION-REQUEST, then wait for the REPLY (DNS server).

    @return DHCP6_RUNNING while waiting, DHCP6_IP_LEASED once a REPLY came,
            DHCP6_FAILED after the retransmissions (see check_DHCP6_timeout())
*/
uint8_t DHCP6_run2(void) {
    uint8_t type;
    uint8_t ret;

    if (dhcp6_state == STATE_DHCP6_STOP) {
        return DHCP6_STOPPED; // Check DHCPv6 STOP State
    }
    if (DHCP6_SOCKET >= _WIZCHIP_SOCK_NUM_) {
        return DHCP6_FAILED;
    }
    if (!dhcp6_socket_ready()) {
        return DHCP6_RUNNING;
    }
    ret = DHCP6_RUNNING;
    type = parseDHCP6MSG();
    switch (dhcp6_state) {
    case STATE_DHCP6_INIT:
        dhcp6_new_xid();
        send_DHCP_INFOREQ();
        reset_DHCP6_timeout();
        dhcp6_state = STATE_DHCP6_INFOREQ;
        break;
    case STATE_DHCP6_INFOREQ:
        // Before, the next call returned DHCP6_IP_LEASED without any REPLY.
        if ((type == DHCP6_REPLY) && (dhcp6_rx_status == 0)) {
            dhcp6_take_dns();
            dhcp6_state = STATE_DHCP6_LEASED;
            return DHCP6_IP_LEASED;
        }
        ret = check_DHCP6_timeout();
        break;
    case STATE_DHCP6_LEASED:
        return DHCP6_IP_LEASED;
    default:
        break;
    }

    return ret;
}

/**
    @brief Stateful DHCPv6: SOLICIT, ADVERTISE, REQUEST, then wait for the REPLY.

    @param netinfo its gua gets the assigned address
    @return DHCP6_RUNNING while waiting, DHCP6_IP_LEASED once the REPLY assigned an
            address, DHCP6_FAILED after the retransmissions (see check_DHCP6_timeout())
            or when the server did not assign the address
*/
uint8_t DHCP6_run(wiz_NetInfo *netinfo) {
    uint8_t type;
    uint8_t ret;

    if (dhcp6_state == STATE_DHCP6_STOP) {
        return DHCP6_STOPPED;    // Check DHCPv6 STOP State
    }
    if (DHCP6_SOCKET >= _WIZCHIP_SOCK_NUM_) {
        return DHCP6_FAILED;
    }
    if (!dhcp6_socket_ready()) {
        return DHCP6_RUNNING;
    }

    ret = DHCP6_RUNNING;
    type = parseDHCP6MSG();
#ifdef _DHCP6_DEBUG_
    printf("type:%d, dhcp_state :%d\r\n", type, dhcp6_state);
#endif
    switch (dhcp6_state) {
    case STATE_DHCP6_INIT:
        memset(DHCP6_allocated_ip, 0, 16);
        dhcp6_new_xid();
        send_DHCP6_SOLICIT();
        reset_DHCP6_timeout();
        dhcp6_state = STATE_DHCP6_SOLICIT;
        break;
    case STATE_DHCP6_SOLICIT:
        // An ADVERTISE with an address (RFC 8415 section 18.2.9: one with
        // NoAddrsAvail is ignored): the REQUEST goes to that server, in a new
        // transaction.
        if ((type == DHCP6_ADVERTISE) && dhcp6_address_ok()) {
#ifdef _DHCP6_DEBUG_
            printf("> Receive DHCP_ADVERTISE\r\n");
#endif
            memcpy(dhcp6_sid, dhcp6_rx_sid, dhcp6_rx_sid_len);
            dhcp6_sid_len = dhcp6_rx_sid_len;
            dhcp6_new_xid();
            if (send_DHCP6_REQUEST() == 9) {
                dhcp6_state = STATE_DHCP6_INIT;
                return DHCP6_FAILED;
            }
            reset_DHCP6_timeout();
            dhcp6_state = STATE_DHCP6_REQUEST;
        } else {
            ret = check_DHCP6_timeout();
        }
        break;
    case STATE_DHCP6_REQUEST:
        // Wait for the REPLY of the chosen server. Before, the next call took
        // the address of the ADVERTISE without any REPLY.
        if ((type == DHCP6_REPLY) && (dhcp6_rx_sid_len == dhcp6_sid_len) &&
                (memcmp(dhcp6_rx_sid, dhcp6_sid, dhcp6_sid_len) == 0)) {
            if (!dhcp6_address_ok()) {
                dhcp6_state = STATE_DHCP6_INIT;     // not assigned: start again
                return DHCP6_FAILED;
            }
            memcpy(DHCP6_allocated_ip, recv_IP, 16);
            dhcp6_take_dns();
            // 20190318
            //NETUNLOCK();

            memcpy(netinfo->gua, recv_IP, 16);

            //NETLOCK();
            dhcp6_state = STATE_DHCP6_LEASED;
            return DHCP6_IP_LEASED;
        }
        ret = check_DHCP6_timeout();
        break;
    case STATE_DHCP6_LEASED:
        return DHCP6_IP_LEASED;
    default:
        break;
    }
    return ret;
}

/**
    @brief

*/
void DHCP6_stop(void) {
    close(DHCP6_SOCKET);
    dhcp6_state = STATE_DHCP6_STOP;
}

/**
    @brief Retransmits the message of the current state every DHCP6_WAIT_TIME
           seconds, MAX_DHCP6_RETRY times, and gives up DHCP6_WAIT_TIME seconds
           after the last one. Needs DHCP6_time_handler() every second.

    @return DHCP6_RUNNING, or DHCP6_FAILED when it gave up (the state is then INIT)
*/
uint8_t check_DHCP6_timeout(void) {
    uint8_t ret = DHCP6_RUNNING;

    if (dhcp6_tick_next >= dhcp6_tick_1s) {
        return ret;
    }
    if (dhcp6_retry_count < MAX_DHCP6_RETRY) {
        switch (dhcp6_state) {
        case STATE_DHCP6_SOLICIT:
#ifdef _DHCP6_DEBUG_
            printf("<<timeout>> state : STATE_DHCP_DISCOVER\r\n");
#endif
            send_DHCP6_SOLICIT();
            break;
        case STATE_DHCP6_REQUEST:
            send_DHCP6_REQUEST();
            break;
        case STATE_DHCP6_INFOREQ:
            send_DHCP_INFOREQ();
            break;
        default:
            break;
        }

        dhcp6_tick_1s = 0;
        dhcp6_tick_next = dhcp6_tick_1s + DHCP6_WAIT_TIME;
        dhcp6_retry_count++;
    } else {
        // no answer DHCP6_WAIT_TIME seconds after the last retransmission
        switch (dhcp6_state) {
        case STATE_DHCP6_SOLICIT:
        case STATE_DHCP6_REQUEST:
        case STATE_DHCP6_INFOREQ:
            dhcp6_state = STATE_DHCP6_INIT;
            ret = DHCP6_FAILED;
            break;
        default:
            break;
        }
        reset_DHCP6_timeout();
    }
    return ret;
}

/**
    @brief

    @param s
    @param buf
*/
void DHCP6_init(uint8_t s, uint8_t *buf) {
    uint8_t zeroip[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    getSHAR(DHCP6_CHADDR);
    if ((DHCP6_CHADDR[0] | DHCP6_CHADDR[1] | DHCP6_CHADDR[2] | DHCP6_CHADDR[3] | DHCP6_CHADDR[4] | DHCP6_CHADDR[5]) == 0x00) {
#ifdef _DHCP6_DEBUG_
        printf("DHCP_init-set MAC\r\n");
#endif
        // assing temporary mac address, you should be set SHAR before call this function.
        DHCP6_CHADDR[0] = 0x00;
        DHCP6_CHADDR[1] = 0x08;
        DHCP6_CHADDR[2] = 0xdc;
        DHCP6_CHADDR[3] = 0x00;
        DHCP6_CHADDR[4] = 0x00;
        DHCP6_CHADDR[5] = 0x00;
        setSHAR(DHCP6_CHADDR);
    }

    DHCP6_SOCKET = s; // SOCK_DHCP

    memset(buf, 0, DHCP6_MAX_MSG_SIZE);
    pDHCP6MSG.OPT = buf;
    dhcp6_new_xid();        // was the fixed value 0x515789; each transaction takes a new one
    dhcp6_sid_len = 0;

    reset_DHCP6_timeout();
    dhcp6_state = STATE_DHCP6_INIT;
}

/**
    @brief

*/
void reset_DHCP6_timeout(void) {
    dhcp6_tick_1s = 0;
    dhcp6_tick_next = DHCP6_WAIT_TIME;
    dhcp6_retry_count = 0;
}

/**
    @brief

*/
void DHCP6_time_handler(void) {
    dhcp6_tick_1s++;
}

#endif
