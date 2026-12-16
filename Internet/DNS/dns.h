//*****************************************************************************
//
//! \file dns.h
//! \brief DNS APIs Header file.
//! \details Send DNS query & Receive DNS reponse.
//! \version 1.1.0
//! \date 2013/11/18
//! \par  Revision history
//!       <2013/10/21> 1st Release
//!       <2013/12/20> V1.1.0
//!         1. Remove secondary DNS server in DNS_run
//!            If 1st DNS_run failed, call DNS_run with 2nd DNS again
//!         2. DNS_timerHandler -> DNS_time_handler
//!         3. Move the no reference define to dns.c
//!         4. Integrated dns.h dns.c & dns_parse.h dns_parse.c into dns.h & dns.c
//!       <2013/12/20> V1.1.0
//!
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

#ifndef	_DNS_H_
#define	_DNS_H_

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
/*
    @brief Define it for Debug & Monitor DNS processing.
    @note If defined, it dependens on <stdio.h>
*/
//#define _DNS_DEBUG_

/*
    @brief Size of the DNS message buffer
    @details The buffer given to DNS_init() must hold MAX_DNS_BUF_SIZE bytes.
             A reply longer than this is read only up to this size, so an address
             record past it is not found. DNS replies over UDP are at most 512 bytes
             (RFC 1035); build with -DMAX_DNS_BUF_SIZE=512, and give DNS_init() a
             512-byte buffer, to handle every reply.
*/
#ifndef MAX_DNS_BUF_SIZE
#define	MAX_DNS_BUF_SIZE	256		///< maximum size of DNS buffer. */
#endif
#if (MAX_DNS_BUF_SIZE < 64) || (MAX_DNS_BUF_SIZE > 1472)
#error "MAX_DNS_BUF_SIZE must be 64 to 1472"
#endif
/*
    @brief Maxium length of your queried Domain name
    @note Kept for compatibility. DNS_run() no longer uses it: it accepts host
          names of up to 253 characters whose query fits in @ref MAX_DNS_BUF_SIZE
          (238 characters with the default 256-byte buffer).
*/
#define  MAX_DOMAIN_NAME   128       // for example "www.google.com"

/*
    @brief Accept DNS replies from any source address.
    @details By default DNS_run() drops replies whose source address is not the
             dns_ip it queried. Define it as 1 only for networks where the server
             answers from another address; the source port, the transaction ID
             and the question are still checked.
*/
#ifndef DNS_SKIP_SERVER_IP_CHECK
#define DNS_SKIP_SERVER_IP_CHECK 0
#endif

/*
    @brief Retries and wait time of DNS_run()
    @details Both can be set at build time (for example -DDNS_WAIT_TIME=2).
             DNS_run() returns at the latest after
             (@ref MAX_DNS_RETRY + 1) * @ref DNS_WAIT_TIME seconds.
*/
#ifndef MAX_DNS_RETRY
#define	MAX_DNS_RETRY     2        ///< Requery Count
#endif
#ifndef DNS_WAIT_TIME
#define	DNS_WAIT_TIME     3        ///< Wait response time. unit 1s.
#endif
#if (MAX_DNS_RETRY < 0) || (MAX_DNS_RETRY > 255)
#error "MAX_DNS_RETRY must be 0 to 255"
#endif
#if (DNS_WAIT_TIME < 1)
#error "DNS_WAIT_TIME must be at least 1 second"
#endif

#define	IPPORT_DOMAIN     53       ///< DNS server port number

#define DNS_MSG_ID         0x1122   ///< ID for DNS message. You can be modifyed it any number
/*
    @brief DNS process initialize
    @param s   : Socket number for DNS
    @param buf : Buffer for DNS message, at least @ref MAX_DNS_BUF_SIZE bytes
*/
void DNS_init(uint8_t s, uint8_t * buf);

/*
    @brief DNS process
    @details Send DNS query and receive DNS response.
             Only a reply from dns_ip, port 53, with the query's transaction ID
             and question is accepted (see @ref DNS_SKIP_SERVER_IP_CHECK). Other
             datagrams are dropped while waiting.
    @param dns_ip        : DNS server ip
    @param name          : Domain name to be queryed. Labels of 1 to 63 characters, one trailing dot allowed.
    @param ip_from_dns   : IP address from DNS server. Written only when 1 is returned.
    @return  -1 : failed. The name is not a valid host name or its query does not fit in @ref MAX_DNS_BUF_SIZE \n
             0 : failed  (Timeout, server error, or no IPv4 address in the reply)\n
             1 : success
    @note This funtion blocks until success or fail. max time = (@ref MAX_DNS_RETRY + 1) * @ref DNS_WAIT_TIME
*/
int8_t DNS_run(uint8_t * dns_ip, uint8_t * name, uint8_t * ip_from_dns);

/*
    @brief Register a random number source for DNS transaction IDs and source ports.
    @param rand16 : function returning 16 random bits, from a hardware RNG or a CSPRNG.
                    NULL restores the default: the library's source, see reg_wizchip_rand_cbfunc().
    @note Without a DNS-only source, the one registered with reg_wizchip_rand_cbfunc() is used,
          and without that one rand() of the C library. rand() is predictable, so the ID and
          the port are then predictable, and only the source address check protects against
          forged replies from off the path. Neither stops an attacker who can see the query;
          use server authentication (for example TLS) where that matters.
*/
void reg_dns_rand_cbfunc(uint16_t (*rand16)(void));

/*
    @brief DNS 1s Tick Timer handler
    @note SHOULD BE register to your system 1s Tick timer handler
*/
void DNS_time_handler(void);

#ifdef __cplusplus
}
#endif

#endif	/* _DNS_H_ */
