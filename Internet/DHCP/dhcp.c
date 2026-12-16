//*****************************************************************************
//
//! \file dhcp.c
//! \brief DHCP APIs implement file.
//! \details Processing DHCP protocol as DISCOVER, OFFER, REQUEST, ACK, NACK and DECLINE.
//! \version 1.1.1
//! \date 2019/10/08
//! \par  Revision history
//!       <2019/10/08> compare DHCP server ip address
//!       <2013/11/18> 1st Release
//!       <2012/12/20> V1.1.0
//!         1. Optimize code
//!         2. Add reg_dhcp_cbfunc()
//!         3. Add DHCP_stop()
//!         4. Integrate check_DHCP_state() & DHCP_run() to DHCP_run()
//!         5. Don't care system endian
//!         6. Add comments
//!       <2012/12/26> V1.1.1
//!         1. Modify variable declaration: dhcp_tick_1s is declared volatile for code optimization
//! \author Eric Jung & MidnightCow
//! \copyright
//!
//! Copyright (c)  2013, WIZnet Co., LTD.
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

#include <string.h>

#include "socket.h"
#include "dhcp.h"

/* If you want to display debug & processing message, Define _DHCP_DEBUG_ in dhcp.h */

#ifdef _DHCP_DEBUG_
#include <stdio.h>
#endif

/* DHCP state machine. */
#define STATE_DHCP_INIT          0        ///< Initialize
#define STATE_DHCP_DISCOVER      1        ///< send DISCOVER and wait OFFER
#define STATE_DHCP_REQUEST       2        ///< send REQEUST and wait ACK or NACK
#define STATE_DHCP_LEASED        3        ///< ReceiveD ACK and IP leased
#define STATE_DHCP_REREQUEST     4        ///< send REQUEST for maintaining leased IP
#define STATE_DHCP_RELEASE       5        ///< No use
#define STATE_DHCP_STOP          6        ///< Stop processing DHCP
#define STATE_DHCP_DECLINED      7        ///< DHCPDECLINE sent; wait before a new DISCOVER

#define DHCP_DECLINE_WAIT        10       ///< Seconds to wait after a DHCPDECLINE (RFC 2131 3.1)

#define DHCP_FLAGSBROADCAST      0x8000   ///< The broadcast value of flags in @ref RIP_MSG 
#define DHCP_FLAGSUNICAST        0x0000   ///< The unicast   value of flags in @ref RIP_MSG

/* DHCP message OP code */
#define DHCP_BOOTREQUEST         1        ///< Request Message used in op of @ref RIP_MSG
#define DHCP_BOOTREPLY           2        ///< Reply Message used i op of @ref RIP_MSG

/* DHCP message type */
#define DHCP_DISCOVER            1        ///< DISCOVER message in OPT of @ref RIP_MSG
#define DHCP_OFFER               2        ///< OFFER message in OPT of @ref RIP_MSG
#define DHCP_REQUEST             3        ///< REQUEST message in OPT of @ref RIP_MSG
#define DHCP_DECLINE             4        ///< DECLINE message in OPT of @ref RIP_MSG
#define DHCP_ACK                 5        ///< ACK message in OPT of @ref RIP_MSG
#define DHCP_NAK                 6        ///< NACK message in OPT of @ref RIP_MSG
#define DHCP_RELEASE             7        ///< RELEASE message in OPT of @ref RIP_MSG. No use
#define DHCP_INFORM              8        ///< INFORM message in OPT of @ref RIP_MSG. No use

#define DHCP_HTYPE10MB           1        ///< Used in type of @ref RIP_MSG
#define DHCP_HTYPE100MB          2        ///< Used in type of @ref RIP_MSG

#define DHCP_HLENETHERNET        6        ///< Used in hlen of @ref RIP_MSG
#define DHCP_HOPS                0        ///< Used in hops of @ref RIP_MSG
#define DHCP_SECS                0        ///< Used in secs of @ref RIP_MSG

#define INFINITE_LEASETIME       0xffffffff	///< Infinite lease time

#define OPT_SIZE                 312               /// Max OPT size of @ref RIP_MSG
#define RIP_MSG_SIZE             (236+OPT_SIZE)    /// Max size of @ref RIP_MSG
#define DHCP_FIXED_LEN           240               /// Fixed part of @ref RIP_MSG (236) and the magic cookie (4)

/*
    @brief DHCP option and value (cf. RFC1533)
*/
enum {
    padOption               = 0,
    subnetMask              = 1,
    timerOffset             = 2,
    routersOnSubnet         = 3,
    timeServer              = 4,
    nameServer              = 5,
    dns                     = 6,
    logServer               = 7,
    cookieServer            = 8,
    lprServer               = 9,
    impressServer           = 10,
    resourceLocationServer	= 11,
    hostName                = 12,
    bootFileSize            = 13,
    meritDumpFile           = 14,
    domainName              = 15,
    swapServer              = 16,
    rootPath                = 17,
    extentionsPath          = 18,
    IPforwarding            = 19,
    nonLocalSourceRouting   = 20,
    policyFilter            = 21,
    maxDgramReasmSize       = 22,
    defaultIPTTL            = 23,
    pathMTUagingTimeout     = 24,
    pathMTUplateauTable     = 25,
    ifMTU                   = 26,
    allSubnetsLocal         = 27,
    broadcastAddr           = 28,
    performMaskDiscovery    = 29,
    maskSupplier            = 30,
    performRouterDiscovery  = 31,
    routerSolicitationAddr  = 32,
    staticRoute             = 33,
    trailerEncapsulation    = 34,
    arpCacheTimeout         = 35,
    ethernetEncapsulation   = 36,
    tcpDefaultTTL           = 37,
    tcpKeepaliveInterval    = 38,
    tcpKeepaliveGarbage     = 39,
    nisDomainName           = 40,
    nisServers              = 41,
    ntpServers              = 42,
    vendorSpecificInfo      = 43,
    netBIOSnameServer       = 44,
    netBIOSdgramDistServer	= 45,
    netBIOSnodeType         = 46,
    netBIOSscope            = 47,
    xFontServer             = 48,
    xDisplayManager         = 49,
    dhcpRequestedIPaddr     = 50,
    dhcpIPaddrLeaseTime     = 51,
    dhcpOptionOverload      = 52,
    dhcpMessageType         = 53,
    dhcpServerIdentifier    = 54,
    dhcpParamRequest        = 55,
    dhcpMsg                 = 56,
    dhcpMaxMsgSize          = 57,
    dhcpT1value             = 58,
    dhcpT2value             = 59,
    dhcpClassIdentifier     = 60,
    dhcpClientIdentifier    = 61,
    endOption               = 255
};

/*
    @brief DHCP message format
*/
typedef struct {
    uint8_t  op;            ///< @ref DHCP_BOOTREQUEST or @ref DHCP_BOOTREPLY
    uint8_t  htype;         ///< @ref DHCP_HTYPE10MB or @ref DHCP_HTYPE100MB
    uint8_t  hlen;          ///< @ref DHCP_HLENETHERNET
    uint8_t  hops;          ///< @ref DHCP_HOPS
    uint32_t xid;           ///< @ref DHCP_XID  This increase one every DHCP transaction.
    uint16_t secs;          ///< @ref DHCP_SECS
    uint16_t flags;         ///< @ref DHCP_FLAGSBROADCAST or @ref DHCP_FLAGSUNICAST
    uint8_t  ciaddr[4];     ///< @ref Request IP to DHCP sever
    uint8_t  yiaddr[4];     ///< @ref Offered IP from DHCP server
    uint8_t  siaddr[4];     ///< No use
    uint8_t  giaddr[4];     ///< No use
    uint8_t  chaddr[16];    ///< DHCP client 6bytes MAC address. Others is filled to zero
    uint8_t  sname[64];     ///< No use
    uint8_t  file[128];     ///< No use
    uint8_t  OPT[OPT_SIZE]; ///< Option
} RIP_MSG;



uint8_t DHCP_SOCKET;                      // Socket number for DHCP

uint8_t DHCP_SIP[4];                      // DHCP Server IP address
uint8_t DHCP_REAL_SIP[4];                 // For extract my DHCP server in a few DHCP server

// Network information from DHCP Server
uint8_t OLD_allocated_ip[4]   = {0, };    // Previous IP address
uint8_t DHCP_allocated_ip[4]  = {0, };    // IP address from DHCP
uint8_t DHCP_allocated_gw[4]  = {0, };    // Gateway address from DHCP
uint8_t DHCP_allocated_sn[4]  = {0, };    // Subnet mask from DHCP
uint8_t DHCP_allocated_dns[4] = {0, };    // DNS address from DHCP


int8_t   dhcp_state        = STATE_DHCP_INIT;   // DHCP state
int8_t   dhcp_retry_count  = 0;

uint32_t dhcp_lease_time   			= INFINITE_LEASETIME;
volatile uint32_t dhcp_tick_1s      = 0;                 // unit 1 second
uint32_t dhcp_tick_next    			= DHCP_WAIT_TIME ;

/* The lease whose address is in the chip. dhcp_lease_tick counts seconds since
   its ACK; it is separate from dhcp_tick_1s, which retransmissions reset. */
static uint8_t           dhcp_has_lease  = 0;    // 1 while a leased address is in the chip
static uint32_t          dhcp_lease_len  = 0;    // its lease time, unit 1 second
static volatile uint32_t dhcp_lease_tick = 0;    // unit 1 second

uint32_t DHCP_XID;      // Any number

RIP_MSG* pDHCPMSG;      // Buffer pointer for DHCP processing

uint8_t HOST_NAME[] = DCHP_HOST_NAME;

uint8_t DHCP_CHADDR[6]; // DHCP Client MAC address.

/* Options of the last reply parsed by parseDHCPMSG(). DHCP_run() applies them
   only for a reply that the current state accepts. */
typedef struct {
    uint8_t  sn[4];
    uint8_t  gw[4];
    uint8_t  dns[4];
    uint8_t  sip[4];
    uint8_t  real_sip[4];
    uint32_t lease;
    uint8_t  has_sn;
    uint8_t  has_gw;
    uint8_t  has_dns;
    uint8_t  has_sip;
    uint8_t  has_lease;
} dhcp_rx_t;

static dhcp_rx_t dhcp_rx;

/* The default callback function */
void default_ip_assign(void);
void default_ip_update(void);
void default_ip_conflict(void);

/* Callback handler */
void (*dhcp_ip_assign)(void)   = default_ip_assign;     /* handler to be called when the IP address from DHCP server is first assigned */
void (*dhcp_ip_update)(void)   = default_ip_update;     /* handler to be called when the IP address from DHCP server is updated */
void (*dhcp_ip_conflict)(void) = default_ip_conflict;   /* handler to be called when the IP address from DHCP server is conflict */

void reg_dhcp_cbfunc(void(*ip_assign)(void), void(*ip_update)(void), void(*ip_conflict)(void));

char NibbleToHex(uint8_t nibble);

/* send DISCOVER message to DHCP server */
void     send_DHCP_DISCOVER(void);

/* send REQEUST message to DHCP server */
void     send_DHCP_REQUEST(void);

/* send DECLINE message to DHCP server */
void     send_DHCP_DECLINE(void);

/* IP conflict check by sending ARP-request to leased IP and wait ARP-response. */
int8_t   check_DHCP_leasedIP(void);

/* check the timeout in DHCP process */
uint8_t  check_DHCP_timeout(void);

/* Initialize to timeout process.  */
void     reset_DHCP_timeout(void);

/* Parse message as OFFER and ACK and NACK from DHCP server.*/
int8_t   parseDHCPMSG(void);

#if _WIZCHIP_ == W5100S
/* 1 when the registers hold the given values; NULL leaves a register out. */
static uint8_t dhcp_netregs_are(uint8_t *mac, uint8_t *ip, uint8_t *sn, uint8_t *gw) {
    uint8_t now[6];
    if (mac) {
        getSHAR(now);
        if (memcmp(now, mac, 6) != 0) {
            return 0;
        }
    }
    if (ip) {
        getSIPR(now);
        if (memcmp(now, ip, 4) != 0) {
            return 0;
        }
    }
    if (sn) {
        getSUBR(now);
        if (memcmp(now, sn, 4) != 0) {
            return 0;
        }
    }
    if (gw) {
        getGAR(now);
        if (memcmp(now, gw, 4) != 0) {
            return 0;
        }
    }
    return 1;
}

/* Called after the writes. NETLCKR of the W5100S is write-only and no register
   reports the network lock; a lock shows as writes to SHAR, SIPR, SUBR and GAR
   that did not take (measured on W5100S silicon). The lock is then opened, the
   values are written again and, when that made them take, the lock is set again. */
static void dhcp_w5100s_netlock_retry(uint8_t *mac, uint8_t *ip, uint8_t *sn, uint8_t *gw) {
    if (dhcp_netregs_are(mac, ip, sn, gw)) {
        return;
    }
    NETUNLOCK();
    if (mac) {
        setSHAR(mac);
    }
    if (ip) {
        setSIPR(ip);
    }
    if (sn) {
        setSUBR(sn);
    }
    if (gw) {
        setGAR(gw);
    }
    if (dhcp_netregs_are(mac, ip, sn, gw)) {
        NETLOCK();
    }
}
#endif

/* Writes the leased address, subnet mask and gateway to the chip.
   The W6100, W6300 and W5100S ignore writes to these registers while the
   network lock is set, so the lock is opened for the writes and then restored
   as it was. */
static void dhcp_write_netinfo(void) {
#if (_WIZCHIP_ == W6100) || (_WIZCHIP_ == W6300)
    uint8_t netlocked = (uint8_t)(getSYSR() & SYSR_NETL);
    if (netlocked) {
        NETUNLOCK();
    }
#endif
    setSIPR(DHCP_allocated_ip);
    setSUBR(DHCP_allocated_sn);
    setGAR (DHCP_allocated_gw);
#if (_WIZCHIP_ == W6100) || (_WIZCHIP_ == W6300)
    if (netlocked) {
        NETLOCK();
    }
#elif _WIZCHIP_ == W5100S
    dhcp_w5100s_netlock_retry(NULL, DHCP_allocated_ip, DHCP_allocated_sn, DHCP_allocated_gw);
#endif
}

/* The default handler of ip assign first */
void default_ip_assign(void) {
    dhcp_write_netinfo();
}

/* The default handler of ip changed.
   Only the address registers are rewritten. The chip is not reset, so other
   sockets, socket buffer sizes, timeouts, interrupt masks and IPv6 addresses
   are kept. Connections made with the old address no longer work; the
   application has to open them again. */
void default_ip_update(void) {
    dhcp_write_netinfo();
}

/* The default handler of ip conflict.
   The declined address was never written to the chip, and DHCP_run() has
   already removed any address still in use, so the address registers hold no
   address. The chip is not reset: other sockets and chip settings are kept. */
void default_ip_conflict(void) {
}

/* register the call back func. */
void reg_dhcp_cbfunc(void(*ip_assign)(void), void(*ip_update)(void), void(*ip_conflict)(void)) {
    dhcp_ip_assign   = default_ip_assign;
    dhcp_ip_update   = default_ip_update;
    dhcp_ip_conflict = default_ip_conflict;
    if (ip_assign) {
        dhcp_ip_assign = ip_assign;
    }
    if (ip_update) {
        dhcp_ip_update = ip_update;
    }
    if (ip_conflict) {
        dhcp_ip_conflict = ip_conflict;
    }
}

/* make the common DHCP message */
void makeDHCPMSG(void) {
    uint8_t  bk_mac[6];
    uint8_t* ptmp;
    uint8_t  i;
    getSHAR(bk_mac);
    pDHCPMSG->op      = DHCP_BOOTREQUEST;
    pDHCPMSG->htype   = DHCP_HTYPE10MB;
    pDHCPMSG->hlen    = DHCP_HLENETHERNET;
    pDHCPMSG->hops    = DHCP_HOPS;
    ptmp              = (uint8_t*)(&pDHCPMSG->xid);
    *(ptmp + 0)         = (uint8_t)((DHCP_XID & 0xFF000000) >> 24);
    *(ptmp + 1)         = (uint8_t)((DHCP_XID & 0x00FF0000) >> 16);
    *(ptmp + 2)         = (uint8_t)((DHCP_XID & 0x0000FF00) >>  8);
    *(ptmp + 3)         = (uint8_t)((DHCP_XID & 0x000000FF) >>  0);
    pDHCPMSG->secs    = DHCP_SECS;
    ptmp              = (uint8_t*)(&pDHCPMSG->flags);
    *(ptmp + 0)         = (uint8_t)((DHCP_FLAGSBROADCAST & 0xFF00) >> 8);
    *(ptmp + 1)         = (uint8_t)((DHCP_FLAGSBROADCAST & 0x00FF) >> 0);

    pDHCPMSG->ciaddr[0] = 0;
    pDHCPMSG->ciaddr[1] = 0;
    pDHCPMSG->ciaddr[2] = 0;
    pDHCPMSG->ciaddr[3] = 0;

    pDHCPMSG->yiaddr[0] = 0;
    pDHCPMSG->yiaddr[1] = 0;
    pDHCPMSG->yiaddr[2] = 0;
    pDHCPMSG->yiaddr[3] = 0;

    pDHCPMSG->siaddr[0] = 0;
    pDHCPMSG->siaddr[1] = 0;
    pDHCPMSG->siaddr[2] = 0;
    pDHCPMSG->siaddr[3] = 0;

    pDHCPMSG->giaddr[0] = 0;
    pDHCPMSG->giaddr[1] = 0;
    pDHCPMSG->giaddr[2] = 0;
    pDHCPMSG->giaddr[3] = 0;

    pDHCPMSG->chaddr[0] = DHCP_CHADDR[0];
    pDHCPMSG->chaddr[1] = DHCP_CHADDR[1];
    pDHCPMSG->chaddr[2] = DHCP_CHADDR[2];
    pDHCPMSG->chaddr[3] = DHCP_CHADDR[3];
    pDHCPMSG->chaddr[4] = DHCP_CHADDR[4];
    pDHCPMSG->chaddr[5] = DHCP_CHADDR[5];

    for (i = 6; i < 16; i++) {
        pDHCPMSG->chaddr[i] = 0;
    }
    for (i = 0; i < 64; i++) {
        pDHCPMSG->sname[i]  = 0;
    }
    for (i = 0; i < 128; i++) {
        pDHCPMSG->file[i]   = 0;
    }

    // MAGIC_COOKIE
    pDHCPMSG->OPT[0] = (uint8_t)((MAGIC_COOKIE & 0xFF000000) >> 24);
    pDHCPMSG->OPT[1] = (uint8_t)((MAGIC_COOKIE & 0x00FF0000) >> 16);
    pDHCPMSG->OPT[2] = (uint8_t)((MAGIC_COOKIE & 0x0000FF00) >>  8);
    pDHCPMSG->OPT[3] = (uint8_t) (MAGIC_COOKIE & 0x000000FF) >>  0;
}

/* Writes the message type and client identifier options after the magic
   cookie. Returns the index of the next option. */
static uint16_t dhcp_opt_begin(uint8_t msgtype) {
    uint16_t k = 4;     // because MAGIC_COOKIE already made by makeDHCPMSG()
    pDHCPMSG->OPT[k++] = dhcpMessageType;
    pDHCPMSG->OPT[k++] = 0x01;
    pDHCPMSG->OPT[k++] = msgtype;
    pDHCPMSG->OPT[k++] = dhcpClientIdentifier;
    pDHCPMSG->OPT[k++] = 0x07;
    pDHCPMSG->OPT[k++] = 0x01;
    memcpy(&pDHCPMSG->OPT[k], DHCP_CHADDR, 6);
    return (uint16_t)(k + 6);
}

/* Writes a 4-byte address option at index k. Returns the index of the next option. */
static uint16_t dhcp_opt_addr(uint16_t k, uint8_t code, const uint8_t * addr) {
    pDHCPMSG->OPT[k++] = code;
    pDHCPMSG->OPT[k++] = 0x04;
    memcpy(&pDHCPMSG->OPT[k], addr, 4);
    return (uint16_t)(k + 4);
}

/* Writes the host name option at index k. Returns the index of the next option. */
static uint16_t dhcp_opt_hostname(uint16_t k) {
    uint16_t i;
    pDHCPMSG->OPT[k++] = hostName;
    pDHCPMSG->OPT[k++] = 0;          // fill zero length of hostname
    for (i = 0 ; HOST_NAME[i] != 0; i++) {
        pDHCPMSG->OPT[k++] = HOST_NAME[i];
    }
    pDHCPMSG->OPT[k++] = NibbleToHex(DHCP_CHADDR[3] >> 4);
    pDHCPMSG->OPT[k++] = NibbleToHex(DHCP_CHADDR[3]);
    pDHCPMSG->OPT[k++] = NibbleToHex(DHCP_CHADDR[4] >> 4);
    pDHCPMSG->OPT[k++] = NibbleToHex(DHCP_CHADDR[4]);
    pDHCPMSG->OPT[k++] = NibbleToHex(DHCP_CHADDR[5] >> 4);
    pDHCPMSG->OPT[k++] = NibbleToHex(DHCP_CHADDR[5]);
    pDHCPMSG->OPT[k - (i + 6 + 1)] = i + 6; // length of hostname
    return k;
}

/* Writes the end option at index k and zero-fills the rest of the options. */
static void dhcp_opt_end(uint16_t k) {
    pDHCPMSG->OPT[k++] = endOption;
    if (k < OPT_SIZE) {
        memset(&pDHCPMSG->OPT[k], 0, OPT_SIZE - k);
    }
}

/* SEND DHCP DISCOVER */
void send_DHCP_DISCOVER(void) {
    uint8_t ip[4];
    uint16_t k;

    makeDHCPMSG();
    memset(DHCP_SIP, 0, 4);
    memset(DHCP_REAL_SIP, 0, 4);

    k = dhcp_opt_begin(DHCP_DISCOVER);
    k = dhcp_opt_hostname(k);

    pDHCPMSG->OPT[k++] = dhcpParamRequest;
    pDHCPMSG->OPT[k++] = 0x06;	// length of request
    pDHCPMSG->OPT[k++] = subnetMask;
    pDHCPMSG->OPT[k++] = routersOnSubnet;
    pDHCPMSG->OPT[k++] = dns;
    pDHCPMSG->OPT[k++] = domainName;
    pDHCPMSG->OPT[k++] = dhcpT1value;
    pDHCPMSG->OPT[k++] = dhcpT2value;
    dhcp_opt_end(k);

    // send broadcasting packet
    memset(ip, 0xFF, 4);

#ifdef _DHCP_DEBUG_
    printf("> Send DHCP_DISCOVER\r\n");
#endif

#if 1
    // 20231016 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100)|| (_WIZCHIP_ == 6300))
    sendto(DHCP_SOCKET, (uint8_t *)pDHCPMSG, RIP_MSG_SIZE, ip, DHCP_SERVER_PORT, 4);
#else
    sendto(DHCP_SOCKET, (uint8_t *)pDHCPMSG, RIP_MSG_SIZE, ip, DHCP_SERVER_PORT);
#endif
#else
    sendto(DHCP_SOCKET, (uint8_t *)pDHCPMSG, RIP_MSG_SIZE, ip, DHCP_SERVER_PORT);
#endif
}

/* SEND DHCP REQUEST */
void send_DHCP_REQUEST(void) {
    uint8_t ip[4];
    uint16_t k;

    makeDHCPMSG();

    if (dhcp_state == STATE_DHCP_LEASED || dhcp_state == STATE_DHCP_REREQUEST) {
        *((uint8_t*)(&pDHCPMSG->flags))   = ((DHCP_FLAGSUNICAST & 0xFF00) >> 8);
        *((uint8_t*)(&pDHCPMSG->flags) +1) = (DHCP_FLAGSUNICAST & 0x00FF);
        memcpy(pDHCPMSG->ciaddr, DHCP_allocated_ip, 4);
        memcpy(ip, DHCP_SIP, 4);
    } else {
        memset(ip, 0xFF, 4);
    }

    k = dhcp_opt_begin(DHCP_REQUEST);

    if (ip[3] == 255) { // if(dchp_state == STATE_DHCP_LEASED || dchp_state == DHCP_REREQUEST_STATE)
        k = dhcp_opt_addr(k, dhcpRequestedIPaddr, DHCP_allocated_ip);
        k = dhcp_opt_addr(k, dhcpServerIdentifier, DHCP_SIP);
    }

    k = dhcp_opt_hostname(k);

    pDHCPMSG->OPT[k++] = dhcpParamRequest;
    pDHCPMSG->OPT[k++] = 0x08;
    pDHCPMSG->OPT[k++] = subnetMask;
    pDHCPMSG->OPT[k++] = routersOnSubnet;
    pDHCPMSG->OPT[k++] = dns;
    pDHCPMSG->OPT[k++] = domainName;
    pDHCPMSG->OPT[k++] = dhcpT1value;
    pDHCPMSG->OPT[k++] = dhcpT2value;
    pDHCPMSG->OPT[k++] = performRouterDiscovery;
    pDHCPMSG->OPT[k++] = staticRoute;
    dhcp_opt_end(k);

#ifdef _DHCP_DEBUG_
    printf("> Send DHCP_REQUEST\r\n");
#endif

#if 1
    // 20231016 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    sendto(DHCP_SOCKET, (uint8_t *)pDHCPMSG, RIP_MSG_SIZE, ip, DHCP_SERVER_PORT, 4);
#else
    sendto(DHCP_SOCKET, (uint8_t *)pDHCPMSG, RIP_MSG_SIZE, ip, DHCP_SERVER_PORT);
#endif
#else
    sendto(DHCP_SOCKET, (uint8_t *)pDHCPMSG, RIP_MSG_SIZE, ip, DHCP_SERVER_PORT);
#endif

}

/* SEND DHCP DHCPDECLINE */
void send_DHCP_DECLINE(void) {
    uint8_t ip[4];
    uint16_t k;

    makeDHCPMSG();

    *((uint8_t*)(&pDHCPMSG->flags))   = ((DHCP_FLAGSUNICAST & 0xFF00) >> 8);
    *((uint8_t*)(&pDHCPMSG->flags) +1) = (DHCP_FLAGSUNICAST & 0x00FF);

    k = dhcp_opt_begin(DHCP_DECLINE);
    k = dhcp_opt_addr(k, dhcpRequestedIPaddr, DHCP_allocated_ip);
    k = dhcp_opt_addr(k, dhcpServerIdentifier, DHCP_SIP);
    dhcp_opt_end(k);

    //send broadcasting packet
    memset(ip, 0xFF, 4);

#ifdef _DHCP_DEBUG_
    printf("\r\n> Send DHCP_DECLINE\r\n");
#endif

#if 1
    // 20231016 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    sendto(DHCP_SOCKET, (uint8_t *)pDHCPMSG, RIP_MSG_SIZE, ip, DHCP_SERVER_PORT, 4);
#else
    sendto(DHCP_SOCKET, (uint8_t *)pDHCPMSG, RIP_MSG_SIZE, ip, DHCP_SERVER_PORT);
#endif
#else
    sendto(DHCP_SOCKET, (uint8_t *)pDHCPMSG, RIP_MSG_SIZE, ip, DHCP_SERVER_PORT);
#endif
}

/* Drops what is left in the DHCP socket, including the rest of a datagram
   longer than the buffer, by reopening it. Datagrams queued behind it are
   dropped too; the retransmission timer sends the request again. */
static void dhcp_flush_socket(void) {
    close(DHCP_SOCKET);
    socket(DHCP_SOCKET, Sn_MR_UDP, DHCP_CLIENT_PORT, 0x00);
}

/* Reads 4 bytes in network order. */
static uint32_t dhcp_rd32(const uint8_t * p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Returns 1 if ip can be this host's address: not 0.0.0.0/8, loopback, multicast or reserved. */
static uint8_t dhcp_ip_is_usable(const uint8_t * ip) {
    return (uint8_t)(ip[0] != 0 && ip[0] != 127 && ip[0] < 224);
}

/* Applies the options of the last parsed reply. */
static void dhcp_commit_rx(void) {
    if (dhcp_rx.has_sn) {
        memcpy(DHCP_allocated_sn, dhcp_rx.sn, 4);
    }
    if (dhcp_rx.has_gw) {
        memcpy(DHCP_allocated_gw, dhcp_rx.gw, 4);
    }
    if (dhcp_rx.has_dns) {
        memcpy(DHCP_allocated_dns, dhcp_rx.dns, 4);
    }
    if (dhcp_rx.has_lease) {
        dhcp_lease_time = dhcp_rx.lease;
#ifdef _DHCP_DEBUG_
        dhcp_lease_time = 10;
#endif
    }
    if (dhcp_rx.has_sip) {
        memcpy(DHCP_SIP, dhcp_rx.sip, 4);
        memcpy(DHCP_REAL_SIP, dhcp_rx.real_sip, 4);
    }
}

/* Removes the leased address, subnet mask and gateway from the chip, whatever
   callbacks are registered, so that the address stops being used at once.
   Returns DHCP_IP_LOST if an address was removed, DHCP_RUNNING otherwise. */
static uint8_t dhcp_drop_lease(void) {
    if (!dhcp_has_lease) {
        return DHCP_RUNNING;
    }
    dhcp_has_lease = 0;
    memset(DHCP_allocated_ip, 0, 4);
    memset(DHCP_allocated_sn, 0, 4);
    memset(DHCP_allocated_gw, 0, 4);
    dhcp_write_netinfo();
    return DHCP_IP_LOST;
}

/* Starts the configuration over (RFC 2131 3.1, 4.4.5): the address is removed
   and the next DHCP_run() sends a DISCOVER from 0.0.0.0. */
static uint8_t dhcp_restart(void) {
    uint8_t ret = dhcp_drop_lease();
    reset_DHCP_timeout();
    dhcp_state = STATE_DHCP_INIT;
    return ret;
}

/* Marks the ACK just accepted as the start of the current lease. */
static void dhcp_start_lease(void) {
    dhcp_lease_tick = 0;
    dhcp_lease_len = dhcp_lease_time;
}

/* The settings of the lease in the chip: address, mask, gateway, DNS server
   (4 bytes each) and lease time. When a renewal gets no answer, the client
   looks for a server with DISCOVER while it keeps using that lease (until it
   expires); an OFFER then overwrites DHCP_allocated_* before any ACK. This
   copy gives the getters the lease back when that attempt fails. */
static uint8_t  dhcp_kept[16];
static uint32_t dhcp_kept_time;
static uint8_t * const dhcp_lease_vars[4] = {
    DHCP_allocated_ip, DHCP_allocated_sn, DHCP_allocated_gw, DHCP_allocated_dns
};

/* restore 0: copies the lease settings aside; 1: puts them back. */
static void dhcp_kept_lease(uint8_t restore) {
    uint8_t i;
    for (i = 0; i < 4; i++) {
        if (restore) {
            memcpy(dhcp_lease_vars[i], &dhcp_kept[i * 4], 4);
        } else {
            memcpy(&dhcp_kept[i * 4], dhcp_lease_vars[i], 4);
        }
    }
    if (restore) {
        dhcp_lease_time = dhcp_kept_time;
    } else {
        dhcp_kept_time = dhcp_lease_time;
    }
}

/* PARSE REPLY pDHCPMSG */
/* Returns the DHCP message type of a reply for this client, or 0.
   The options are kept in dhcp_rx; DHCP_run() decides whether to apply them. */
int8_t parseDHCPMSG(void) {
    uint8_t svr_addr[16];      // W6100/W6300 report up to 16 address bytes
    uint16_t  svr_port;
    uint16_t len;
    uint16_t rem;
    uint16_t off;
    int32_t rlen;

    const uint8_t * msg = (const uint8_t *)pDHCPMSG;
    const uint8_t * p;
    uint8_t type = 0;
    uint8_t opt_len;
    uint8_t truncated;
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    // 20231019 taylor
    uint8_t addr_len;
#endif

    if ((len = getSn_RX_RSR(DHCP_SOCKET)) > 0) {
        if (len > RIP_MSG_SIZE) {
            len = RIP_MSG_SIZE;    // never write past the RIP_MSG buffer
        }
        svr_port = 0;
#if 1
        // 20231019 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
        addr_len = 0;
        rlen = recvfrom(DHCP_SOCKET, (uint8_t *)pDHCPMSG, len, svr_addr, &svr_port, &addr_len);
#else
        rlen = recvfrom(DHCP_SOCKET, (uint8_t *)pDHCPMSG, len, svr_addr, &svr_port);
#endif
#else
        rlen = recvfrom(DHCP_SOCKET, (uint8_t *)pDHCPMSG, len, svr_addr, &svr_port);
#endif
#ifdef _DHCP_DEBUG_
        printf("DHCP message : %d.%d.%d.%d(%d) %d received. \r\n", svr_addr[0], svr_addr[1], svr_addr[2], svr_addr[3], svr_port, (int)rlen);
#endif
    } else {
        return 0;
    }
    if (rlen <= 0) {
        return 0;              // receive failed or empty datagram
    }
    len = (uint16_t)rlen;
    rem = 0;
    getsockopt(DHCP_SOCKET, SO_REMAINSIZE, &rem);
    truncated = (uint8_t)(rem != 0);
    if (truncated) {
        dhcp_flush_socket();
    }
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    if (addr_len != 4) {
        return 0;
    }
#endif
    if (svr_port == DHCP_SERVER_PORT) {
        // a BOOTREPLY for our transaction, with the magic cookie
        if ((len < DHCP_FIXED_LEN) || (msg[0] != DHCP_BOOTREPLY) ||
                (dhcp_rd32(&msg[4]) != DHCP_XID) || (dhcp_rd32(&msg[236]) != (uint32_t)MAGIC_COOKIE)) {
#ifdef _DHCP_DEBUG_
            printf("Not a DHCP reply for this transaction. This message is ignored.\r\n");
#endif
            return 0;
        }
        // compare mac address
        if (memcmp(pDHCPMSG->chaddr, DHCP_CHADDR, 6) != 0) {
#ifdef _DHCP_DEBUG_
            printf("No My DHCP Message. This message is ignored.\r\n");
#endif
            return 0;
        }
        //compare DHCP server ip address
        if ((DHCP_SIP[0] | DHCP_SIP[1] | DHCP_SIP[2] | DHCP_SIP[3]) != 0) {
            if ((memcmp(svr_addr, DHCP_SIP, 4) != 0) && (memcmp(svr_addr, DHCP_REAL_SIP, 4) != 0)) {
#ifdef _DHCP_DEBUG_
                printf("Another DHCP sever send a response message. This is ignored.\r\n");
#endif
                return 0;
            }
        }

        // Every option must lie inside the received data. An option of an
        // unexpected length is ignored; an option that runs past the end
        // drops the whole message, unless the end is only where the buffer
        // limit cut an oversized datagram.
        memset(&dhcp_rx, 0, sizeof(dhcp_rx));
        off = DHCP_FIXED_LEN;
        while (off < len) {
            if (msg[off] == padOption) {
                off++;
                continue;
            }
            if (msg[off] == endOption) {
                break;
            }
            if ((len - off < 2) || ((uint16_t)(len - off - 2) < msg[off + 1])) {
                if (truncated) {
                    break;
                }
                return 0;
            }
            opt_len = msg[off + 1];
            p = &msg[off + 2];

            switch (msg[off]) {
            case dhcpMessageType :
                if (opt_len == 1) {
                    type = p[0];
                }
                break;
            case subnetMask :
                if (opt_len == 4) {
                    memcpy(dhcp_rx.sn, p, 4);
                    dhcp_rx.has_sn = 1;
                }
                break;
            case routersOnSubnet :
                if (opt_len >= 4 && (opt_len % 4) == 0) {
                    memcpy(dhcp_rx.gw, p, 4);      // first router
                    dhcp_rx.has_gw = 1;
                }
                break;
            case dns :
                if (opt_len >= 4 && (opt_len % 4) == 0) {
                    memcpy(dhcp_rx.dns, p, 4);     // first DNS server
                    dhcp_rx.has_dns = 1;
                }
                break;
            case dhcpIPaddrLeaseTime :
                if (opt_len == 4) {
                    dhcp_rx.lease = dhcp_rd32(p);
                    dhcp_rx.has_lease = 1;
                }
                break;
            case dhcpServerIdentifier :
                if (opt_len == 4) {
                    memcpy(dhcp_rx.sip, p, 4);
                    memcpy(dhcp_rx.real_sip, svr_addr, 4);
                    dhcp_rx.has_sip = 1;
                }
                break;
            default :
                break;
            } // switch
            off = (uint16_t)(off + 2 + opt_len);
        } // while
    } // if
    return	type;
}

/*
    A new transaction ID (RFC 2131: random), from the library's random source
    (reg_wizchip_rand_cbfunc(), or rand()). The MAC is mixed in so that devices
    still differ when that source is rand() with its fixed seed.
*/
static uint32_t dhcp_new_xid(void) {
    return wizchip_rand32() ^ (((uint32_t)DHCP_CHADDR[2] << 24) | ((uint32_t)DHCP_CHADDR[3] << 16) |
                               ((uint32_t)DHCP_CHADDR[4] << 8) | (uint32_t)DHCP_CHADDR[5]);
}

uint8_t DHCP_run(void) {
    uint8_t  type;
    uint8_t  ret;
    uint8_t  netchanged;
    uint8_t  same;

    if (dhcp_state == STATE_DHCP_STOP) {
        return DHCP_STOPPED;
    }

    if (getSn_SR(DHCP_SOCKET) != SOCK_UDP) {
        socket(DHCP_SOCKET, Sn_MR_UDP, DHCP_CLIENT_PORT, 0x00);
    }

    ret = DHCP_RUNNING;
    type = parseDHCPMSG();

    // RFC 2131 4.4.5: an address whose lease has expired is not used any more.
    if (dhcp_has_lease && (dhcp_lease_len != INFINITE_LEASETIME) && (dhcp_lease_tick >= dhcp_lease_len)) {
#ifdef _DHCP_DEBUG_
        printf("> Lease expired\r\n");
#endif
        return dhcp_restart();
    }

    switch (dhcp_state) {
    case STATE_DHCP_INIT     :
        if (dhcp_has_lease) {
            dhcp_kept_lease(1);         // still in use until it expires (see check_DHCP_timeout())
        } else {
            memset(DHCP_allocated_ip, 0, 4);
        }
        // A new DISCOVER starts a new transaction (RFC 2131 4.1), also after a
        // NAK, a DECLINE or a failure: late replies of the old one must not match.
        DHCP_XID = dhcp_new_xid();
        send_DHCP_DISCOVER();
        dhcp_state = STATE_DHCP_DISCOVER;
        break;
    case STATE_DHCP_DISCOVER :
        if ((type == DHCP_OFFER) && dhcp_ip_is_usable(pDHCPMSG->yiaddr)) {
#ifdef _DHCP_DEBUG_
            printf("> Receive DHCP_OFFER\r\n");
#endif
            memcpy(DHCP_allocated_ip, pDHCPMSG->yiaddr, 4);
            dhcp_commit_rx();

            send_DHCP_REQUEST();
            dhcp_state = STATE_DHCP_REQUEST;
        } else {
            ret = check_DHCP_timeout();
        }
        break;

    case STATE_DHCP_REQUEST :
        if ((type == DHCP_ACK) && dhcp_ip_is_usable(pDHCPMSG->yiaddr)) {

#ifdef _DHCP_DEBUG_
            printf("> Receive DHCP_ACK\r\n");
#endif
            // With a lease still in use (the search after an unanswered renewal),
            // the address in use again needs no conflict probe and goes on like
            // a renewal; another address, or a new mask or gateway, is a change.
            same = (uint8_t)(dhcp_has_lease && (memcmp(pDHCPMSG->yiaddr, &dhcp_kept[0], 4) == 0));
            netchanged = (uint8_t)(dhcp_has_lease &&
                                   ((dhcp_rx.has_sn && memcmp(&dhcp_kept[4], dhcp_rx.sn, 4) != 0) ||
                                    (dhcp_rx.has_gw && memcmp(&dhcp_kept[8], dhcp_rx.gw, 4) != 0)));
            memcpy(DHCP_allocated_ip, pDHCPMSG->yiaddr, 4);   // the ACK's address is the one leased
            dhcp_commit_rx();
            dhcp_start_lease();
            if (same || check_DHCP_leasedIP()) {
                if (!dhcp_has_lease) {
                    // Network info assignment from DHCP
                    dhcp_ip_assign();
                    ret = DHCP_IP_ASSIGN;
                } else if (!same || netchanged) {
                    dhcp_ip_update();
                    ret = DHCP_IP_CHANGED;
                } else {
                    ret = DHCP_IP_LEASED;
                }
                dhcp_has_lease = 1;
                dhcp_kept_lease(0);
                reset_DHCP_timeout();

                dhcp_state = STATE_DHCP_LEASED;
            } else {
                // IP address conflict occurred: the DECLINE has been sent
                ret = dhcp_drop_lease();
                dhcp_ip_conflict();
                reset_DHCP_timeout();
                dhcp_state = STATE_DHCP_DECLINED;
            }
        } else if (type == DHCP_NAK) {

#ifdef _DHCP_DEBUG_
            printf("> Receive DHCP_NACK\r\n");
#endif

            ret = dhcp_restart();
        } else {
            ret = check_DHCP_timeout();
        }
        break;

    case STATE_DHCP_LEASED :
        ret = DHCP_IP_LEASED;
        if ((dhcp_lease_time != INFINITE_LEASETIME) && ((dhcp_lease_time / 2) < dhcp_tick_1s)) {

#ifdef _DHCP_DEBUG_
            printf("> Maintains the IP address \r\n");
#endif

            type = 0;
            memcpy(OLD_allocated_ip, DHCP_allocated_ip, 4);

            DHCP_XID = dhcp_new_xid();       // a new transaction

            send_DHCP_REQUEST();

            reset_DHCP_timeout();

            dhcp_state = STATE_DHCP_REREQUEST;
        }
        break;

    case STATE_DHCP_REREQUEST :
        ret = DHCP_IP_LEASED;
        if ((type == DHCP_ACK) && dhcp_ip_is_usable(pDHCPMSG->yiaddr)) {
            // A new subnet mask or gateway is applied the same way as a new address.
            netchanged = (uint8_t)((dhcp_rx.has_sn && memcmp(DHCP_allocated_sn, dhcp_rx.sn, 4) != 0) ||
                                   (dhcp_rx.has_gw && memcmp(DHCP_allocated_gw, dhcp_rx.gw, 4) != 0));
            memcpy(DHCP_allocated_ip, pDHCPMSG->yiaddr, 4);
            dhcp_commit_rx();
            dhcp_start_lease();
            dhcp_kept_lease(0);
            dhcp_retry_count = 0;
            if ((memcmp(OLD_allocated_ip, DHCP_allocated_ip, 4) != 0) || netchanged) {
                ret = DHCP_IP_CHANGED;
                dhcp_ip_update();
#ifdef _DHCP_DEBUG_
                printf(">IP changed.\r\n");
#endif

            }
#ifdef _DHCP_DEBUG_
            else {
                printf(">IP is continued.\r\n");
            }
#endif
            reset_DHCP_timeout();
            dhcp_state = STATE_DHCP_LEASED;
        } else if (type == DHCP_NAK) {

#ifdef _DHCP_DEBUG_
            printf("> Receive DHCP_NACK, Failed to maintain ip\r\n");
#endif

            ret = dhcp_restart();
        } else {
            ret = check_DHCP_timeout();
        }
        break;

    case STATE_DHCP_DECLINED :
        // RFC 2131 3.1: wait at least DHCP_DECLINE_WAIT seconds after a DECLINE.
        if (dhcp_tick_1s > DHCP_DECLINE_WAIT) {
            reset_DHCP_timeout();
            dhcp_state = STATE_DHCP_INIT;
        }
        break;
    default :
        break;
    }

    return ret;
}

void    DHCP_stop(void) {
    close(DHCP_SOCKET);
    dhcp_state = STATE_DHCP_STOP;
}

/* Seconds to wait after the n-th retransmission (0: after the first message),
   doubling from DHCP_WAIT_TIME up to DHCP_MAX_WAIT_TIME (RFC 2131 4.1). */
static uint32_t dhcp_wait_after(int8_t n) {
    uint32_t w = DHCP_WAIT_TIME;
    while ((n-- > 0) && (w < DHCP_MAX_WAIT_TIME)) {
        w <<= 1;
    }
    return (w > DHCP_MAX_WAIT_TIME) ? DHCP_MAX_WAIT_TIME : w;
}

uint8_t check_DHCP_timeout(void) {
    uint8_t ret = DHCP_RUNNING;

    if (dhcp_retry_count < MAX_DHCP_RETRY) {
        if (dhcp_tick_next < dhcp_tick_1s) {

            switch (dhcp_state) {
            case STATE_DHCP_DISCOVER :
                //					printf("<<timeout>> state : STATE_DHCP_DISCOVER\r\n");
                send_DHCP_DISCOVER();
                break;

            case STATE_DHCP_REQUEST :
                //					printf("<<timeout>> state : STATE_DHCP_REQUEST\r\n");

                send_DHCP_REQUEST();
                break;

            case STATE_DHCP_REREQUEST :
                //					printf("<<timeout>> state : STATE_DHCP_REREQUEST\r\n");

                send_DHCP_REQUEST();
                break;

            default :
                break;
            }

            dhcp_tick_1s = 0;
            dhcp_retry_count++;
            dhcp_tick_next = dhcp_wait_after(dhcp_retry_count);
        }
    } else if (dhcp_tick_next < dhcp_tick_1s) { // timeout occurred: the last retransmission got no reply either

        switch (dhcp_state) {
        case STATE_DHCP_DISCOVER:
            dhcp_state = STATE_DHCP_INIT;
            if (dhcp_has_lease) {
                // A renewal got no answer and nobody answered the search either,
                // but the lease is still in the chip and valid until it expires
                // (then DHCP_IP_LOST): not a failure, the search goes on. Before,
                // DHCP_FAILED here made applications set another address while
                // the chip still used the leased one.
                dhcp_kept_lease(1);
            } else {
                ret = DHCP_FAILED;
            }
            break;
        case STATE_DHCP_REQUEST:
        case STATE_DHCP_REREQUEST:
            if (dhcp_has_lease) {
                dhcp_kept_lease(1);         // the REQUEST was for an OFFER, not the lease in use
            }
            DHCP_XID = dhcp_new_xid();      // a new transaction, as in STATE_DHCP_INIT
            send_DHCP_DISCOVER();
            dhcp_state = STATE_DHCP_DISCOVER;
            break;
        default :
            break;
        }
        reset_DHCP_timeout();
    }
    return ret;
}

int8_t check_DHCP_leasedIP(void) {
    uint8_t tmp;
    int32_t ret;

    //WIZchip RCR value changed for ARP Timeout count control
    tmp = getRCR();
    setRCR(0x03);

    // IP conflict detection : ARP request - ARP reply
    // Broadcasting ARP Request for check the IP conflict using UDP sendto() function
#if 1
    // 20231016 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    ret = sendto(DHCP_SOCKET, (uint8_t *)"CHECK_IP_CONFLICT", 17, DHCP_allocated_ip, 5000, 4);
#else
    ret = sendto(DHCP_SOCKET, (uint8_t *)"CHECK_IP_CONFLICT", 17, DHCP_allocated_ip, 5000);
#endif
#else
    ret = sendto(DHCP_SOCKET, (uint8_t *)"CHECK_IP_CONFLICT", 17, DHCP_allocated_ip, 5000);
#endif

    // RCR value restore
    setRCR(tmp);

    if (ret == SOCKERR_TIMEOUT) {
        // UDP send Timeout occurred : allocated IP address is unique, DHCP Success

#ifdef _DHCP_DEBUG_
        printf("\r\n> Check leased IP - OK\r\n");
#endif

        return 1;
    } else {
        // Received ARP reply or etc : IP address conflict occur, DHCP Failed
        send_DHCP_DECLINE();

        ret = dhcp_tick_1s;
        while ((dhcp_tick_1s - ret) < 2) ;  // wait for 1s over; wait to complete to send DECLINE message;

        return 0;
    }
}

void DHCP_init(uint8_t s, uint8_t * buf) {
    uint8_t zeroip[4] = {0, 0, 0, 0};
#if (_WIZCHIP_ == W6100) || (_WIZCHIP_ == W6300)
    // SHAR, SIPR and GAR are written below; a network lock set by the
    // application is opened for them and set again at the end.
    uint8_t netlocked = (uint8_t)(getSYSR() & SYSR_NETL);
    if (netlocked) {
        NETUNLOCK();
    }
#endif
    getSHAR(DHCP_CHADDR);
    if ((DHCP_CHADDR[0] | DHCP_CHADDR[1]  | DHCP_CHADDR[2] | DHCP_CHADDR[3] | DHCP_CHADDR[4] | DHCP_CHADDR[5]) == 0x00) {
        // assigning temporary mac address, you should be set SHAR before call this function.
        DHCP_CHADDR[0] = 0x00;
        DHCP_CHADDR[1] = 0x08;
        DHCP_CHADDR[2] = 0xdc;
        DHCP_CHADDR[3] = 0x00;
        DHCP_CHADDR[4] = 0x00;
        DHCP_CHADDR[5] = 0x00;
        setSHAR(DHCP_CHADDR);
    }

    DHCP_SOCKET = s; // SOCK_DHCP
    pDHCPMSG = (RIP_MSG*)buf;
    DHCP_XID = dhcp_new_xid();
    // WIZchip Netinfo Clear
    setSIPR(zeroip);
    setGAR(zeroip);
#if (_WIZCHIP_ == W6100) || (_WIZCHIP_ == W6300)
    if (netlocked) {
        NETLOCK();
    }
#elif _WIZCHIP_ == W5100S
    // SHAR, SIPR and GAR again with the network lock opened, if it was set
    dhcp_w5100s_netlock_retry(DHCP_CHADDR, zeroip, NULL, zeroip);
#endif
    dhcp_has_lease = 0;

    reset_DHCP_timeout();
    dhcp_state = STATE_DHCP_INIT;
}


/* Reset the DHCP timeout count and retry count. */
void reset_DHCP_timeout(void) {
    dhcp_tick_1s = 0;
    dhcp_tick_next = DHCP_WAIT_TIME;
    dhcp_retry_count = 0;
}

void DHCP_time_handler(void) {
    dhcp_tick_1s++;
    dhcp_lease_tick++;
}

void getIPfromDHCP(uint8_t* ip) {
    memcpy(ip, DHCP_allocated_ip, 4);
}

void getGWfromDHCP(uint8_t* ip) {
    memcpy(ip, DHCP_allocated_gw, 4);
}

void getSNfromDHCP(uint8_t* ip) {
    memcpy(ip, DHCP_allocated_sn, 4);
}

void getDNSfromDHCP(uint8_t* ip) {
    memcpy(ip, DHCP_allocated_dns, 4);
}

uint32_t getDHCPLeasetime(void) {
    return dhcp_lease_time;
}

char NibbleToHex(uint8_t nibble) {
    nibble &= 0x0F;
    if (nibble <= 9) {
        return nibble + '0';
    } else {
        return nibble + ('A' - 0x0A);
    }
}


