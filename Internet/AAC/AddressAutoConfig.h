//* ****************************************************************************
//! \file AddressAutoConfig.h
//! \brief IPv6 AddressAutoConfig Header File.
//! \version 1.0.0
//! \date 2019/01/01
//! \par  Revision history
//!             <2019/01/01> 1st Release
//! \author WIZnet
//! \copyright
//!
//! Copyright (c)  2019, WIZnet Co., LTD.
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy
//! of this software and associated documentation files (the "Software"), to deal
//! in the Software without restriction, including without limitation the rights
//! to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in
//! all copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//! SOFTWARE.
//!
//*****************************************************************************

#ifndef _ADDRESSAUTOCONFIG_H_
#define _ADDRESSAUTOCONFIG_H_

#include "stdio.h"
#include "stdint.h"
#if 1
// 20231020 taylor
#if 0
#endif
#else
#include "w6100.h"
#endif
#include "socket.h"
#if 1
// 20231020 taylor
#include "../DHCP6/dhcpv6.h"
#else
#include "dhcpv6.h"
#endif

#if (_WIZCHIP_ == W6100) || (_WIZCHIP_ == W6300)

/* debug_on prints every step (it did by default before); define it with -D to switch it on. */
#ifndef AutoConfig_debug
#define AutoConfig_debug debug_off
#endif
#define debug_on 1
#define debug_off 0

/* Router Solicitations sent before Address_Auto_Config_RA() gives up (RFC 4861 section 6.3.7: 3). */
#ifndef AAC_RS_MAX
#define AAC_RS_MAX 3
#endif

#define PROTOCOL_NUM_ICMPv6 58

#define ROUTER_ADVERTISEMENT 134

#define SUCCESS 0
#define ERROR_DAD_FAIL -1
#define ERROR_SLCMD    -2
#define ERROR_TIMEOUT  -3

#define SLAAC_RDNSS  0
#define SLAAC_DHCP6  1
#define SFAAC_DHCP6_M 2     ///< M flag only: addresses from DHCPv6 too
#define SFAAC_DHCP6  3

#define RAO_SLLA	 1
#define RAO_TLLA	 2
#define RAO_PI		 3
#define RAO_RH		 4
#define RAO_MTU		 5
#define RAO_RDNS	25

/**
    @brief Prints the network settings. Provided by the application: the
           auto-configuration calls it after each step when AutoConfig_debug
           is debug_on.
*/
void print_network_information(void);

/**
    @brief Lifetimes, in seconds, from the last Router Advertisement taken (0xFFFFFFFF: infinite).
    @details The library keeps no timers: re-run AddressAutoConfig_Init() before the valid
             lifetime of the address runs out (RFC 4862 section 5.5.4), and stop using the
             gateway and the DNS server when their lifetimes run out. router is 0 when the
             router is not a default router (RFC 4861 section 6.3.4); the gateway is then not
             taken. valid and preferred belong to the prefix the address was formed from; they
             stay 0 when no prefix was usable. rdnss is that of the DNS server taken.
*/
typedef struct {
    uint16_t router;
    uint32_t valid;
    uint32_t preferred;
    uint32_t rdnss;
} aac_lifetimes_t;
extern aac_lifetimes_t AAC_lifetimes;

/**
    @brief IPv6 address auto-configuration: DAD of the link-local address, then a Router
           Advertisement, then DHCPv6 if the advertisement asks for it.
    @details Ends with 0 when the link-local address is in use by another node (RFC 4862
             section 5.4.5) and when no Router Advertisement comes after AAC_RS_MAX
             solicitations. The DHCPv6 step needs DHCP6_time_handler() called every second,
             as DHCP does; otherwise it waits for the server without a time limit.
    @param s       socket number
    @param netinfo network settings, completed by the auto-configuration
    @return 1 when done, 0 when not
*/
uint8_t AddressAutoConfig_Init(uint8_t s, wiz_NetInfo* netinfo);

/**
    @brief

    @param mac_addr
    @param Link_Local_Addr
*/
void Generate_EUI64(uint8_t *mac_addr, uint8_t *Link_Local_Addr);

/**
    @brief Duplicate Address Detection of the link-local address made from the MAC (EUI-64).
    @details Sets netinfo->lla when no other node answers. The chip's own timer (SLRTR, SLRCR)
             ends the wait.
    @param netinfo
    @return SUCCESS (0), (uint8_t)ERROR_DAD_FAIL when another node uses the address or the chip
            did not answer, (uint8_t)ERROR_SLCMD when a socket-less command was still running
*/
uint8_t Duplicate_Address_Detection(wiz_NetInfo* netinfo);

/**
    @brief Sends a Router Solicitation and waits for a Router Advertisement.

    @details Takes the first advertisement that passes the checks of RFC 4861
             section 6.1.2: from a link-local address, code 0, at least 16
             bytes, every option with a non-zero length that fits in the
             message, and the whole datagram in icmpbuf. Other datagrams are
             dropped. Up to AAC_RS_MAX solicitations are sent; each one waits
             until the chip's timer (SLRTR) runs out. A Prefix Information
             option forms the address only with 32 bytes, the autonomous flag,
             a prefix that is not link-local, a prefix length of 64 and a valid
             lifetime that is not 0 and not shorter than the preferred one (RFC
             4862 section 5.5.3). The gateway is taken only from a default router
             (router lifetime not 0), a DNS option only with an address and a
             lifetime that is not 0. The lifetimes go to AAC_lifetimes.
    @return The M and O flags (SLAAC_RDNSS, SLAAC_DHCP6, SFAAC_DHCP6_M, SFAAC_DHCP6), or
            (uint8_t)ERROR_TIMEOUT when no advertisement came, (uint8_t)ERROR_SLCMD when a
            socket-less command was still running.

    @param sn
    @param icmpbuf
    @param buf_size
    @param netinfo
    @return uint8_t
*/
uint8_t Address_Auto_Config_RA(uint8_t sn, uint8_t *icmpbuf, uint16_t buf_size, wiz_NetInfo* netinfo);

/**
    @brief Stateless DHCPv6 (Information-request) for the DNS server.
    @details Needs DHCP6_time_handler() every second for its time limit.
    @param sn
    @param test_buf buffer of DHCP6_MAX_MSG_SIZE bytes
    @return 1 when a Reply came, 0 when DHCPv6 failed MY_MAX_DHCP6_RETRY + 1 times
*/
uint8_t Address_Auto_Config_SLDHCP(uint8_t sn, uint8_t* test_buf);

/**
    @brief

    @param sn
    @param test_buf
    @return uint8_t
*/
uint8_t Address_Auto_Config_SFDHCP(uint8_t sn, uint8_t* test_buf, wiz_NetInfo* netinfo);

#endif
#endif // _ADDRESSAUTOCONFIG_H_
