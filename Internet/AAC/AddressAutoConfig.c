//* ****************************************************************************
//! \file AddressAutoConfig.c
//! \brief IPv6 AddressAutoConfig Source File.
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

#include "AddressAutoConfig.h"
#include <string.h>

#if (_WIZCHIP_ == W6100) || (_WIZCHIP_ == W6300)

/* Output only with AutoConfig_debug == debug_on. Without it the arguments are
   still evaluated, so that no variable is left unused. */
#if (AutoConfig_debug == debug_on)
#define AAC_PRINTF(...) printf(__VA_ARGS__)
#define AAC_PRINT_NETINFO() print_network_information()
#else
static void aac_noprint(const char *fmt, ...) {
    (void)fmt;
}
#define AAC_PRINTF(...) aac_noprint(__VA_ARGS__)
#define AAC_PRINT_NETINFO() do { } while (0)
#endif

aac_lifetimes_t AAC_lifetimes;

#define MY_MAX_DHCP6_RETRY 3
uint8_t AAC_SOCKET;                      // Socket number for AddressAutoConfi

/**
    @brief

*/
extern uint8_t DNS6_Address[16];

/**
    @brief

    @param netinfo
    @param test_buf
    @return uint8_t
*/
uint8_t AddressAutoConfig_Init(uint8_t s, wiz_NetInfo *netinfo) {
    uint8_t MO_flag;
    uint8_t result_aac = 0;
    uint8_t data_buf[2048] = {
        0,
    };

    if (s >= _WIZCHIP_SOCK_NUM_) {
        return 0;
    }
    AAC_SOCKET = s; // SOCK_AAC

    // DAD LLA: an address in use by another node is not taken (RFC 4862 section 5.4.5)
    AAC_PRINTF("Duplicate_Address_Detection\r\n");
    if (Duplicate_Address_Detection(netinfo) != SUCCESS) {
        AAC_PRINTF("Duplicate_Address_Detection Failed\r\n");
        return 0;
    }
    ctlnetwork(CN_SET_NETINFO, netinfo);
    AAC_PRINT_NETINFO();

    // RSRA
    AAC_PRINTF("Address_Auto_Configuration Start\r\n");
    MO_flag = Address_Auto_Config_RA(AAC_SOCKET, data_buf, sizeof(data_buf), netinfo);
    ctlnetwork(CN_SET_NETINFO, netinfo);
    AAC_PRINT_NETINFO();

    if (MO_flag == SLAAC_RDNSS) {
        // Completed

        AAC_PRINTF("Address_Auto_Configuration Succeed\r\n");
        result_aac = 1;
    } else if (MO_flag == SLAAC_DHCP6) {
        // Need Stateless DHCP
        // Get Other Information

        AAC_PRINTF("Address_Auto_Configuration Failed\r\n");
        AAC_PRINTF("Stateless DHCP Start\r\n");

        memset(data_buf, 0, sizeof(data_buf));
        result_aac = Address_Auto_Config_SLDHCP(AAC_SOCKET, data_buf);
        if (result_aac == 1) {
            AAC_PRINTF(" Stateless DHCP Succeed\r\n");
        } else {
            AAC_PRINTF(" Stateless DHCP Failed\r\n");
        }
    } else if ((MO_flag == SFAAC_DHCP6) || (MO_flag == SFAAC_DHCP6_M)) {
        // Need Stateful DHCP
        // Get Managed Information

        AAC_PRINTF("Address_Auto_Configuration Failed\r\n");
        AAC_PRINTF("Stateful DHCP Start\r\n");

        memset(data_buf, 0, sizeof(data_buf));
        result_aac = Address_Auto_Config_SFDHCP(AAC_SOCKET, data_buf, netinfo);
        if (result_aac == 1) {
            AAC_PRINTF("Stateful DHCP Succeed\r\n");
        } else {
            AAC_PRINTF("Stateful DHCP Failed\r\n");
        }

        ctlnetwork(CN_SET_NETINFO, netinfo);
        AAC_PRINT_NETINFO();
    } else {
        AAC_PRINTF("Address_Auto_Configuration Failed MO_Flag : 0x%x\r\n", MO_flag);
        result_aac = 0;
    }

    close(AAC_SOCKET);      // a loop until SOCK_OK never ended with a chip that does not answer

    return result_aac;
}

/**
    @brief

    @param sn
    @param test_buf
    @return uint8_t
*/
uint8_t Address_Auto_Config_SLDHCP(uint8_t sn, uint8_t *test_buf) {
    uint8_t result = 0;
    uint8_t tmp[16];
    uint32_t toggle = 1;
    uint32_t my_dhcp_retry = 0;

    DHCP6_init(sn, test_buf);

    while (1) {
        switch (DHCP6_run2()) {
        case DHCP6_IP_ASSIGN:
        case DHCP6_IP_CHANGED:
            /* If this block empty, act with default_ip_assign & default_ip_update  */
            //
            // This example calls the registered 'my_ip_assign' in the two case.
            //
            // Add to ...
            //
            //
            toggle = 1;
            if (toggle) {
                getGAR(tmp);
                AAC_PRINTF("> DHCP GW : %d.%d.%d.%d\r\n", tmp[0], tmp[1], tmp[2], tmp[3]);
                getSUBR(tmp);
                AAC_PRINTF("> DHCP SN : %d.%d.%d.%d\r\n", tmp[0], tmp[1], tmp[2], tmp[3]);
                getSIPR(tmp);
                AAC_PRINTF("> DHCP IP : %d.%d.%d.%d\r\n", tmp[0], tmp[1], tmp[2], tmp[3]);
                toggle = 0;
                close(sn); /*
								If renewal IP address was defferent previous IP address,
								socket becomes to disconnect or close for new connection.
*/
            }
            break;
        case DHCP6_IP_LEASED:
            //
            if (toggle) {
                getSHAR(tmp);
                AAC_PRINTF("Mac address : %.2x:%.2x:%.2x:%.2x:%.2x:%.2x \r\n", tmp[0], tmp[1], tmp[2], tmp[3], tmp[4], tmp[5]);
                getLLAR(tmp);
                AAC_PRINTF("your Link Local IP is %.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x \r\n", tmp[0], tmp[1], tmp[2], tmp[3],
                       tmp[4], tmp[5], tmp[6], tmp[7],
                       tmp[8], tmp[9], tmp[10], tmp[11],
                       tmp[12], tmp[13], tmp[14], tmp[15]);
                getGUAR(tmp);
                AAC_PRINTF("your Global IP is %.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x \r\n", tmp[0], tmp[1], tmp[2], tmp[3],
                       tmp[4], tmp[5], tmp[6], tmp[7],
                       tmp[8], tmp[9], tmp[10], tmp[11],
                       tmp[12], tmp[13], tmp[14], tmp[15]);
                getGA6R(tmp);
                AAC_PRINTF("your Gateway IP is %.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x \r\n", tmp[0], tmp[1], tmp[2], tmp[3],
                       tmp[4], tmp[5], tmp[6], tmp[7],
                       tmp[8], tmp[9], tmp[10], tmp[11],
                       tmp[12], tmp[13], tmp[14], tmp[15]);

                AAC_PRINTF("your DNSv6 is %.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x \r\n", DNS6_Address[0], DNS6_Address[1], DNS6_Address[2], DNS6_Address[3],
                       DNS6_Address[4], DNS6_Address[5], DNS6_Address[6], DNS6_Address[7],
                       DNS6_Address[8], DNS6_Address[9], DNS6_Address[10], DNS6_Address[11],
                       DNS6_Address[12], DNS6_Address[13], DNS6_Address[14], DNS6_Address[15]);
                toggle = 0;
            }
            return 1;

        case DHCP6_FAILED:
            /* ===== Example pseudo code =====  */
            // The below code can be replaced your code or omitted.
            // if omitted, retry to process DHCP
            my_dhcp_retry++;
            if (my_dhcp_retry > MY_MAX_DHCP6_RETRY) {
#if DEBUG_MODE != DEBUG_NO
                AAC_PRINTF(">> DHCP %d Failed\r\n", my_dhcp_retry);
#endif
                my_dhcp_retry = 0;
                DHCP6_stop(); // if restart, recall DHCP6_init()
                return 0;     // a stopped client never answers again
            }
            break;
        case DHCP6_STOPPED:
            return 0;
        default:
            break;
        }
    }

    return result;
}

/**
    @brief

    @param sn
    @param test_buf
    @return uint8_t
*/
uint8_t Address_Auto_Config_SFDHCP(uint8_t sn, uint8_t *test_buf, wiz_NetInfo *netinfo) {
    uint8_t result;
    uint8_t tmp[16];
    uint32_t toggle = 1;
    uint32_t my_dhcp_retry = 0;

    DHCP6_init(sn, test_buf);

    while (1) {
        switch (DHCP6_run(netinfo)) {
        case DHCP6_IP_ASSIGN:
        case DHCP6_IP_CHANGED:
            /* If this block empty, act with default_ip_assign & default_ip_update  */
            //
            // This example calls the registered 'my_ip_assign' in the two case.
            //
            // Add to ...
            //
            //
            toggle = 1;
            if (toggle) {
                //                    getGAR(tmp);  AAC_PRINTF("> DHCP GW : %d.%d.%d.%d\r\n", tmp[0], tmp[1], tmp[2], tmp[3]);
                //                    getSUBR(tmp); AAC_PRINTF("> DHCP SN : %d.%d.%d.%d\r\n", tmp[0], tmp[1], tmp[2], tmp[3]);
                //                    getSIPR(tmp); AAC_PRINTF("> DHCP IP : %d.%d.%d.%d\r\n", tmp[0], tmp[1], tmp[2], tmp[3]);
                toggle = 0;
                close(sn); /*
								If renewal IP address was defferent previous IP address,
								socket becomes to disconnect or close for new connection.
*/
            }
            break;
        case DHCP6_IP_LEASED:
            //
            if (toggle) {
                getSHAR(tmp);
                AAC_PRINTF("Mac address : %.2x:%.2x:%.2x:%.2x:%.2x:%.2x \r\n", tmp[0], tmp[1], tmp[2], tmp[3], tmp[4], tmp[5]);
                getLLAR(tmp);
                AAC_PRINTF("your Link Local IP is %.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x \r\n", tmp[0], tmp[1], tmp[2], tmp[3],
                       tmp[4], tmp[5], tmp[6], tmp[7],
                       tmp[8], tmp[9], tmp[10], tmp[11],
                       tmp[12], tmp[13], tmp[14], tmp[15]);
                getGUAR(tmp);
                AAC_PRINTF("your Global IP is %.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x \r\n", tmp[0], tmp[1], tmp[2], tmp[3],
                       tmp[4], tmp[5], tmp[6], tmp[7],
                       tmp[8], tmp[9], tmp[10], tmp[11],
                       tmp[12], tmp[13], tmp[14], tmp[15]);
                getGA6R(tmp);
                AAC_PRINTF("your Gateway IP is %.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x \r\n", tmp[0], tmp[1], tmp[2], tmp[3],
                       tmp[4], tmp[5], tmp[6], tmp[7],
                       tmp[8], tmp[9], tmp[10], tmp[11],
                       tmp[12], tmp[13], tmp[14], tmp[15]);

                AAC_PRINTF("your DNSv6 is %.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x \r\n", DNS6_Address[0], DNS6_Address[1], DNS6_Address[2], DNS6_Address[3],
                       DNS6_Address[4], DNS6_Address[5], DNS6_Address[6], DNS6_Address[7],
                       DNS6_Address[8], DNS6_Address[9], DNS6_Address[10], DNS6_Address[11],
                       DNS6_Address[12], DNS6_Address[13], DNS6_Address[14], DNS6_Address[15]);
                toggle = 0;
            }
            return 1;

        case DHCP6_FAILED:
            /* ===== Example pseudo code =====  */
            // The below code can be replaced your code or omitted.
            // if omitted, retry to process DHCP
            my_dhcp_retry++;
            if (my_dhcp_retry > MY_MAX_DHCP6_RETRY) {
#if DEBUG_MODE != DEBUG_NO
                AAC_PRINTF(">> DHCP %d Failed\r\n", my_dhcp_retry);
#endif
                my_dhcp_retry = 0;
                DHCP6_stop(); // if restart, recall DHCP6_init()
                return 0;
            }
            break;
        default:
            break;
        }
    }

    return result;
}

/* Reads and drops the rest of a datagram longer than the buffer. Returns 1
   if there was a rest. */
static uint8_t aac_drop_rest(uint8_t sn, uint8_t *buf, uint16_t buf_size) {
    uint16_t rest = 0;
    uint8_t ip[16];
    uint16_t port;
    uint8_t ip_len;
    uint8_t dropped;

    getsockopt(sn, SO_REMAINSIZE, &rest);
    dropped = (uint8_t)(rest != 0);
    while (rest != 0) {
        if (recvfrom(sn, buf, (rest < buf_size) ? rest : buf_size, ip, &port, &ip_len) <= 0) {
            break;
        }
        rest = 0;
        getsockopt(sn, SO_REMAINSIZE, &rest);
    }
    return dropped;
}

/*
    Checks a received ICMPv6 message (RFC 4861 section 6.1.2): a Router
    Advertisement with code 0 and at least 16 bytes, from a link-local
    address, whose options all have a non-zero length and fit in it.
*/
static uint8_t aac_ra_ok(const uint8_t *buf, uint16_t len, const uint8_t *src) {
    const uint8_t *q;
    const uint8_t *e = buf + len;

    if ((len < 16) || (buf[0] != ROUTER_ADVERTISEMENT) || (buf[1] != 0)) {
        return 0;
    }
    if ((src[0] != 0xfe) || ((src[1] & 0xc0) != 0x80)) {
        return 0;
    }
    for (q = buf + 16 ; q < e ; q += q[1] * 8) {
        if ((e - q < 2) || (q[1] == 0) || (q[1] * 8 > e - q)) {
            return 0;
        }
    }
    return 1;
}

/**
    @brief

    @param sn
    @param icmpbuf
    @param buf_size
    @param netinfo
    @return uint8_t
*/
uint8_t Address_Auto_Config_RA(uint8_t sn, uint8_t *icmpbuf, uint16_t buf_size, wiz_NetInfo *netinfo) {
    uint8_t result;

    uint16_t size;
    int32_t n;
    uint8_t destip[16];
    uint16_t destport;
    uint8_t addr_len;
    uint16_t o_len;     // up to 255 * 8
    uint8_t flags;

    uint8_t *p;
    uint8_t *e;
    int i;
    uint8_t o_type, type, code, RA_flag, MO_flag; //, O_flag;
    uint16_t Router_lifetime;
    uint32_t Reachable_time, Retrans_time;
    uint8_t *end_point;
    uint8_t prefix_len, pi_flag;
    uint32_t validtime, prefertime, dnstime;
    uint8_t prefix[16];
    uint8_t old_gw6[16];
    uint8_t rs, tout;
    uint32_t polls;

    if (getSLCR() != 0x00) { //check clear CMD
#if (AutoConfig_debug == debug_on)
        AAC_PRINTF("ERROR : RQCMD is not clear\r\n");
#endif
        result = ERROR_SLCMD;
        return result;
    }

    setICMP6BLKR(ICMP6BLKR_RA);
    AAC_PRINTF("getICMP6BLKR() = 0x%x\r\n", getICMP6BLKR()); // 0X4

    setSn_PNR(sn, PROTOCOL_NUM_ICMPv6);						  //ICMPv6 : 58
    AAC_PRINTF("getSn_PROTOR(%d) = 0x%x\r\n", sn, getSn_PNR(sn)); // 0X3a

    socket(sn, Sn_MR_IPRAW6, 0, 0);

#if 1
    AAC_PRINTF("Sn_SR : %x \r\n", getSn_SR(sn)); // 0X21 33
#else
#if (AutoConfig_debug == debug_on)
    AAC_PRINTF("Sn_SR : %x \r\n", getSn_SR(sn));
#endif
#endif

    setSLRTR(4000);
    AAC_PRINTF("getSLRTR() = 0x%x\r\n", getSLRTR()); // 0xfa0 4000

    setSLRCR(0);
    AAC_PRINTF("getSLRCR() = 0x%x\r\n", getSLRCR()); // 0

    memcpy(old_gw6, netinfo->gw6, 16);

    // Up to AAC_RS_MAX Router Solicitations (RFC 4861 section 6.3.7). After each
    // one the chip waits SLRTR x (SLRCR + 1) and sets SLIR_TOUT; the wait for
    // that ends too after WIZCHIP_SL_WAIT_LIMIT polls (a chip that does not
    // answer). Before, the wait had no end without a router.
    n = 0;
    for (rs = 0; (rs < AAC_RS_MAX) && (n <= 0); rs++) {
    setSLIRCLR(SLIR_TOUT | SLIR_RS);
    setSLCR(SLCR_RS);
    AAC_PRINTF("getSLCR() = 0x%x\r\n", getSLCR()); // 0
    AAC_PRINTF("getSLIR() = 0x%x\r\n", getSLIR()); // 0
#if (AutoConfig_debug == debug_on)
    AAC_PRINTF("Wait SLIR.....\r\n");
#endif
    tout = 0;
    polls = 0;

    // Wait for a Router Advertisement that passes aac_ra_ok(); every other
    // datagram, a failed read and one longer than icmpbuf are dropped.
    do {
        n = 0;
        if (getSn_RX_RSR(sn) > 0) {
            AAC_PRINTF("getSLIR() = 0x%x\r\n", getSLIR()); // 0

            AAC_PRINTF("getSn_RX_RSR(%d) = 0x%x\r\n", sn, getSn_RX_RSR(sn)); // 0x4a 74
            AAC_PRINTF("size : %d \r\n", sizeof(icmpbuf));
            n = recvfrom(sn, icmpbuf, buf_size, destip, &destport, &addr_len);
            if (aac_drop_rest(sn, icmpbuf, buf_size) || ((n > 0) && !aac_ra_ok(icmpbuf, (uint16_t)n, destip))) {
                n = 0;
            }
            AAC_PRINTF("recvfrom IP : %x%x:%x%x:%x%x:%x%x:%x%x:%x%x:%x%x:%x%x \r\n", destip[0], destip[1], destip[2], destip[3], destip[4], destip[5], destip[6], destip[7], destip[8], destip[9], destip[10], destip[11], destip[12], destip[13], destip[14], destip[15]);
            if (n > 0) {
                // =================================================
                // 20190402
                // Taylor
                //
                // Set Gateway from source
                memcpy(netinfo->gw6, destip, 16);

                // =================================================
            }
        }
        if ((n <= 0) && tout) {
            break;                          // looked once more after the chip's timeout
        }
        if (getSLIR() & SLIR_TOUT) {
            tout = 1;
        }
        if ((WIZCHIP_SL_WAIT_LIMIT != 0) && (++polls >= WIZCHIP_SL_WAIT_LIMIT)) {
            break;
        }
    } while (n <= 0);
    }
    // An advertisement can come before the chip's timer ends the solicitation.
    // Wait for that end too: its SLIR_TOUT would otherwise come after this
    // function returned and be taken by the next command as its own result.
    polls = 0;
    while (((getSLIR() & (SLIR_TOUT | SLIR_RS)) == 0) &&
           ((WIZCHIP_SL_WAIT_LIMIT == 0) || (++polls < WIZCHIP_SL_WAIT_LIMIT))) {
    }
    setSLIRCLR(SLIR_TOUT | SLIR_RS);
    if (n <= 0) {
        close(sn);
        AAC_PRINTF("no Router Advertisement@r@n");
        return (uint8_t)ERROR_TIMEOUT;
    }
    size = (uint16_t)n;
    memset(&AAC_lifetimes, 0, sizeof(AAC_lifetimes));
    RA_flag = 0;    // set below: icmpbuf holds a Router Advertisement

    p = icmpbuf;
    e = p + size;
    switch (*p) {
    case ROUTER_ADVERTISEMENT:
        AAC_PRINTF("RA\r\n");
        type = *p++;
        AAC_PRINTF("type : %x \r\n", type);
        code = *p++;
        AAC_PRINTF("code : %x \r\n", code);
        p++;
        p++; //checksum
        p++; //Cur hop limit
        RA_flag = *p++;
        AAC_PRINTF("RA_flag : %x \r\n", RA_flag);
        Router_lifetime = *p++ << 8;
        Router_lifetime = Router_lifetime + (*p++);
        AAC_PRINTF("Router_lifetime : %d s \r\n", Router_lifetime);
        AAC_lifetimes.router = Router_lifetime;
        if (Router_lifetime == 0) {
            memcpy(netinfo->gw6, old_gw6, 16);  // not a default router (RFC 4861 section 6.3.4)
        }
        Reachable_time = (uint32_t)(*p++) << 24;
        Reachable_time = Reachable_time + (*p++ << 16);
        Reachable_time = Reachable_time + (*p++ << 8);
        Reachable_time = Reachable_time + (*p++);
        AAC_PRINTF("Reachable_time : %d ms \r\n", Reachable_time);
        Retrans_time = (uint32_t)(*p++) << 24;
        Retrans_time = Retrans_time + (*p++ << 16);
        Retrans_time = Retrans_time + (*p++ << 8);
        Retrans_time = Retrans_time + (*p++);
        AAC_PRINTF("Retrans_time : %d ms \r\n", Retrans_time);

        while (p < e) {
            switch (*p) {
            case RAO_SLLA:
                o_type = *p++;
                AAC_PRINTF("Option Type : %d (Source LLA) \r\n", o_type);
                o_len = (*p++) * 8;
                AAC_PRINTF("Option length : %d \r\n", o_len);
                p += (o_len - 2);
                break;
            case RAO_TLLA:
                o_type = *p++;
                AAC_PRINTF("Option Type : %d (Target LLA) \r\n", o_type);
                o_len = (*p++) * 8;
                AAC_PRINTF("Option length : %d \r\n", o_len);
                p += (o_len - 2);
                break;
            case RAO_PI:
                o_type = *p++;
                AAC_PRINTF("Option Type : %d (Prefix information) \r\n", o_type);
                o_len = (*p++) * 8;
                AAC_PRINTF("Option length : %d \r\n", o_len);
                end_point = p - 2 + o_len;
                if ((o_len != 32) || (*p > 128)) {
                    p = end_point;      // not a Prefix Information option of RFC 4861: ignored
                    break;
                }
                prefix_len = *p++;
                AAC_PRINTF("Prefix Length : %d \r\n", prefix_len);
                pi_flag = *p++;
                AAC_PRINTF("Prefix Information Flag : %.2x \r\n", pi_flag);
                validtime = ((uint32_t)(*p++) << 24);
                validtime += (*p++ << 16);
                validtime += (*p++ << 8);
                validtime += (*p++);
                AAC_PRINTF("valid lifetime : %d \r\n", validtime);
                prefertime = ((uint32_t)(*p++) << 24);
                prefertime += (*p++ << 16);
                prefertime += (*p++ << 8);
                prefertime += (*p++);
                AAC_PRINTF("preferred lifetime : %d \r\n", prefertime);
                p++;
                p++;
                p++;
                p++; //reserved
                // RFC 4862 section 5.5.3: an address is formed only from an
                // autonomous prefix that is not link-local, with a valid lifetime
                // that is not 0 and not shorter than the preferred one, and of 64
                // bits, the interface identifier being 64 bits.
                if (((pi_flag & 0x40) == 0) || ((p[0] == 0xfe) && ((p[1] & 0xc0) == 0x80)) ||
                        (validtime == 0) || (prefertime > validtime) || (prefix_len != 64)) {
                    p = end_point;
                    break;
                }
                AAC_lifetimes.valid = validtime;
                AAC_lifetimes.preferred = prefertime;
                getLLAR(prefix);
                for (int i = 0; i < prefix_len / 8; i++) {
                    prefix[i] = *p++;

                    // =================================================
                    // 20190416
                    // Taylor
                    //
                    // Set Subnet Mask from prefix

                    netinfo->sn6[i] = 0xFF;

                    // =================================================
                }

                memcpy(netinfo->gua, prefix, 16);

                p = end_point;
                AAC_PRINTF("prefix : ");
                for (i = 0; i < prefix_len / 8; i++) {
                    AAC_PRINTF("%.2x", prefix[i]);
                    if (1 == (i % 2)) {
                        AAC_PRINTF(":");
                    }
                }
                AAC_PRINTF(":\r\n");
                break;
            case RAO_RH:
                o_type = *p++;
                AAC_PRINTF("Option Type : %d (Redirected Header) \r\n", o_type);
                o_len = (*p++) * 8;
                AAC_PRINTF("Option length : %d \r\n", o_len);
                p += (o_len - 2);
                break;
            case RAO_MTU:
                o_type = *p++;
                AAC_PRINTF("Option Type : %d (MTU) \r\n", o_type);
                o_len = (*p++) * 8;
                AAC_PRINTF("Option length : %d \r\n", o_len);
                p += (o_len - 2);
                break;
            case RAO_RDNS:
                o_type = *p++;
                AAC_PRINTF("Option Type : %d (Recursive DNS Server) \r\n", o_type);
                o_len = (*p++) * 8;
                AAC_PRINTF("Option length : %d \r\n", o_len);
                end_point = p - 2 + o_len;
                if (o_len < 24) {
                    p = end_point;      // no address: ignored
                    break;
                }
                p++;
                p++; //reserved
                dnstime = ((uint32_t)(*p++) << 24);
                dnstime += (*p++ << 16);
                dnstime += (*p++ << 8);
                dnstime += (*p++);
                AAC_PRINTF("DNS lifetime : %d \r\n", dnstime);
                if (dnstime == 0) {
                    p = end_point;      // lifetime 0: not to be used (RFC 8106 section 5.1)
                    break;
                }
                AAC_lifetimes.rdnss = dnstime;
                DNS6_Address[0] = *p++;
                DNS6_Address[1] = *p++;
                DNS6_Address[2] = *p++;
                DNS6_Address[3] = *p++;
                DNS6_Address[4] = *p++;
                DNS6_Address[5] = *p++;
                DNS6_Address[6] = *p++;
                DNS6_Address[7] = *p++;
                DNS6_Address[8] = *p++;
                DNS6_Address[9] = *p++;
                DNS6_Address[10] = *p++;
                DNS6_Address[11] = *p++;
                DNS6_Address[12] = *p++;
                DNS6_Address[13] = *p++;
                DNS6_Address[14] = *p++;
                DNS6_Address[15] = *p++;
                p = end_point;
                AAC_PRINTF("DNS IP : ");
                for (i = 0; i < 15; i++) {
                    AAC_PRINTF("%.2x", DNS6_Address[i]);
                    if (1 == (i % 2)) {
                        AAC_PRINTF(":");
                    }
                }
                AAC_PRINTF("%x\r\n", DNS6_Address[15]);
                break;
            default:
                AAC_PRINTF("default\r\n");
                o_type = *p++;
                AAC_PRINTF("o_type : %d \r\n", o_type);
                o_len = (*p++) * 8;
                AAC_PRINTF("o_len : %d \r\n", o_len);
#if 1
                // 20231106 taylor
                if (o_len > 0) {
                    p += (o_len - 2);
                } else {
                    p ++;
                }
#else
                p += (o_len - 2);
#endif
                break;
            } // ICMP option
        }	 //while
    }

    close(sn);

    AAC_PRINTF("RA : %x \r\n", RA_flag);

    //M_flag = RA_flag >> 7;
    MO_flag = RA_flag >> 6;

    AAC_PRINTF("MO : %x \r\n", MO_flag);

    result = MO_flag;

    return result;
}

/**
    @brief

    @param netinfo
    @return uint8_t
*/
uint8_t Duplicate_Address_Detection(wiz_NetInfo *netinfo) {
    uint8_t result;

    uint8_t WIZ_LLA[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

    uint8_t flags;
    uint8_t tmp_array[16];
    uint16_t i;
    uint32_t polls = 0;

    result = (uint8_t)ERROR_DAD_FAIL;   // also when the chip does not answer

    setSLRTR(2000);
    setSLRCR(5);

    Generate_EUI64(netinfo->mac, WIZ_LLA);

    setSLDIP6R(WIZ_LLA); //target address setting

    //setSLIMR(SLIR_TIOUT|SLIR_NS); //only external interrupt???

    if (getSLCR() != 0x00) { //check clear CMD
#if (AutoConfig_debug == debug_on)
        AAC_PRINTF("ERROR : RQCMD is not clear %x \r\n", getSLCR());
#endif
        return (uint8_t)ERROR_SLCMD;    // was an endless loop
    }

    // A result left by an earlier socket-less command (an SLIR_TOUT that came
    // after its caller had returned) ended the wait below at once with "no
    // duplicate" (W6300 board): clear the two bits this command reports.
    setSLIRCLR(SLIR_TOUT | SLIR_NS);
    setSLCR(SLCR_NS);

#if (AutoConfig_debug == debug_on)
    AAC_PRINTF("Wait RQIR.....\r\n");
#endif

    do {
        flags = getSLIR();

        if (flags & SLIR_TOUT) {
#if (AutoConfig_debug == debug_on)
            AAC_PRINTF("\r\nTimeout !!! DAD SUCCESSED\r\n");
#endif
#if 0
            // 20190401
            NETCFG_UNLOCK();
#endif
            //-- Set Link Local  Address
            memcpy(netinfo->lla, WIZ_LLA, 16);

#if 0
            // 20190404
            // Display memcpy result

            AAC_PRINTF("WIZ_LLA:\r\n");
            for (i = 0; i < 16; i += 2) {
                AAC_PRINTF("%.2x%.2x:", WIZ_LLA[i], WIZ_LLA[i + 1]);
            }
            AAC_PRINTF("\r\n");

            AAC_PRINTF("netinfo->mac:\r\n");
            for (i = 0; i < 16; i += 2) {
                AAC_PRINTF("%.2x%.2x:", netinfo->lla[i], netinfo->lla[i + 1]);
            }
            AAC_PRINTF("\r\n");
#endif

#if 0
            // 20190401
            NETCFG_LOCK();
#endif
            result = SUCCESS;
        } else if (flags & SLIR_NS) {
#if (AutoConfig_debug == debug_on)
            AAC_PRINTF("\r\nReceived NA !!! DAD FAILED\r\n");
#endif
            result = ERROR_DAD_FAIL;
        }
    } while (!((flags & SLIR_TOUT) || (flags & SLIR_NS)) &&
             ((WIZCHIP_SL_WAIT_LIMIT == 0) || (++polls < WIZCHIP_SL_WAIT_LIMIT)));
    AAC_PRINTF("\r\nflags = 0x%x\r\n", flags);
    setSLIRCLR(flags);

    return result;
}

/**
    @brief

    @param mac_addr
    @param Link_Local_Addr
*/
void Generate_EUI64(uint8_t *mac_addr, uint8_t *Link_Local_Addr) {
    *Link_Local_Addr = 0xfe;
    *(Link_Local_Addr + 1) = 0x80;
    //00:00:00:00:00:00
    *(Link_Local_Addr + 8) = *(mac_addr); //flip the 7th bit of 1st byte
    *(Link_Local_Addr + 8) ^= 1 << 1;
    *(Link_Local_Addr + 9) = *(mac_addr + 1);
    *(Link_Local_Addr + 10) = *(mac_addr + 2);
    *(Link_Local_Addr + 11) = 0xFF;
    *(Link_Local_Addr + 12) = 0xFE;
    *(Link_Local_Addr + 13) = *(mac_addr + 3);
    *(Link_Local_Addr + 14) = *(mac_addr + 4);
    *(Link_Local_Addr + 15) = *(mac_addr + 5);
}

#endif
