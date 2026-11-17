//*****************************************************************************
//
//! \file dns.c
//! \brief DNS APIs Implement file.
//! \details Send DNS query & Receive DNS reponse.  \n
//!          It depends on stdlib.h & string.h in ansi-c library
//! \version 1.1.0
//! \date 2013/11/18
//! \par  Revision history
//!       <2013/10/21> 1st Release
//!       <2013/12/20> V1.1.0
//!         1. Remove secondary DNS server in DNS_run
//!            If 1st DNS_run failed, call DNS_run with 2nd DNS again
//!         2. DNS_timerHandler -> DNS_time_handler
//!         3. Remove the unused define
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

#include <string.h>
#include <stdlib.h>

#include "socket.h"
#include "dns.h"

#ifdef _DNS_DEBUG_
#include <stdio.h>
#endif

#define	INITRTT		2000L	/* Initial smoothed response time */

#define	TYPE_A		1	   /* Host address */
#define	TYPE_NS		2	   /* Name server */
#define	TYPE_MD		3	   /* Mail destination (obsolete) */
#define	TYPE_MF		4	   /* Mail forwarder (obsolete) */
#define	TYPE_CNAME	5	   /* Canonical name */
#define	TYPE_SOA	   6	   /* Start of Authority */
#define	TYPE_MB		7	   /* Mailbox name (experimental) */
#define	TYPE_MG		8	   /* Mail group member (experimental) */
#define	TYPE_MR		9	   /* Mail rename name (experimental) */
#define	TYPE_NULL	10	   /* Null (experimental) */
#define	TYPE_WKS	   11	   /* Well-known sockets */
#define	TYPE_PTR	   12	   /* Pointer record */
#define	TYPE_HINFO	13	   /* Host information */
#define	TYPE_MINFO	14	   /* Mailbox information (experimental)*/
#define	TYPE_MX		15	   /* Mail exchanger */
#define	TYPE_TXT	   16	   /* Text strings */
#define	TYPE_ANY	   255	/* Matches any type */

#define	CLASS_IN	   1	   /* The ARPA Internet */

/* Round trip timing parameters */
#define	AGAIN	      8     /* Average RTT gain = 1/8 */
#define	LAGAIN      3     /* Log2(AGAIN) */
#define	DGAIN       4     /* Mean deviation gain = 1/4 */
#define	LDGAIN      2     /* log2(DGAIN) */

/* Header for all domain messages */
struct dhdr {
    uint16_t id;   /* Identification */
    uint8_t	qr;      /* Query/Response */
#define	QUERY    0
#define	RESPONSE 1
    uint8_t	opcode;
#define	IQUERY   1
    uint8_t	aa;      /* Authoratative answer */
    uint8_t	tc;      /* Truncation */
    uint8_t	rd;      /* Recursion desired */
    uint8_t	ra;      /* Recursion available */
    uint8_t	rcode;   /* Response code */
#define	NO_ERROR       0
#define	FORMAT_ERROR   1
#define	SERVER_FAIL    2
#define	NAME_ERROR     3
#define	NOT_IMPL       4
#define	REFUSED        5
    uint16_t qdcount;	/* Question count */
    uint16_t ancount;	/* Answer count */
    uint16_t nscount;	/* Authority (name server) count */
    uint16_t arcount;	/* Additional record count */
};


uint8_t* pDNSMSG;       // DNS message buffer
uint8_t  DNS_SOCKET;    // SOCKET number for DNS
uint16_t DNS_MSGID;     // DNS message ID

volatile uint32_t dns_1s_tick;   // for timout of DNS processing; DNS_time_handler() is usually called from a timer interrupt
static uint8_t retry_count;

/* Size of the fixed DNS header */
#define DNS_HDR_LEN         12
/* Compression pointers followed at most while reading one name */
#define DNS_MAX_PTR_JUMPS   16
/* Longest host name accepted for a query, in characters without a trailing
   dot: 253 characters make the 255-octet wire limit of RFC 1035 */
#define DNS_NAME_TEXT_MAX   253
/* parseDNSMSG(): the message is not the reply to the current query */
#define DNS_PARSE_IGNORE    (-2)

#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
#define DNS_GET_LOCAL_PORT(sn)  getSn_PORTR(sn)
#else
#define DNS_GET_LOCAL_PORT(sn)  getSn_PORT(sn)
#endif

/* Optional source of transaction IDs and source ports, see reg_dns_rand_cbfunc() */
static uint16_t (*dns_rand16)(void) = 0;

/* converts uint16_t from network buffer to a host byte order integer. */
uint16_t get16(uint8_t * s) {
    uint16_t i;
    i = *s++ << 8;
    i = i + *s;
    return i;
}

/* copies uint16_t to the network buffer with network byte order. */
uint8_t * put16(uint8_t * s, uint16_t i) {
    *s++ = i >> 8;
    *s++ = i;
    return s;
}

static uint16_t dns_rd16(const uint8_t * p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* ASCII-only lower case, independent of the C locale. */
static char dns_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

/*
                WALK A DOMAIN NAME

    Description : Walks the (possibly compressed) domain name that starts at
                  offset 'off' of a message of 'msglen' bytes. Nothing is read
                  outside msg[0 .. msglen-1].
                  A compression pointer must point into the message body and
                  before the previous jump target, so targets strictly decrease
                  and a name cannot loop. At most DNS_MAX_PTR_JUMPS pointers are
                  followed and the name may be at most 255 octets long.
                  If 'qname' is not NULL, '*match' is set to 1 when the name
                  equals the dotted text 'qname' (ASCII case-insensitive, one
                  trailing dot in 'qname' ignored) and to 0 otherwise.
    Returns     : the offset just past the name as stored at 'off' (after its
                  zero label or its first pointer), or -1 if it is malformed.
*/
static int32_t dns_walk_name(const uint8_t * msg, uint16_t msglen, uint16_t off,
                             const char * qname, uint8_t * match) {
    uint32_t pos = off;
    uint32_t limit = msglen;    /* the next pointer must point below this */
    int32_t  next = -1;
    uint16_t wire = 0;          /* octets of the labels read so far */
    uint8_t  jumps = 0;
    uint8_t  same = 1;
    uint16_t qi = 0;            /* position in qname */

    for (;;) {
        uint8_t lab;

        if (pos >= msglen) {
            return -1;
        }
        lab = msg[pos];
        if ((lab & 0xC0) == 0xC0) {
            uint32_t ptr;
            if (pos + 1 >= msglen) {
                return -1;
            }
            ptr = ((uint32_t)(lab & 0x3F) << 8) | msg[pos + 1];
            if (next < 0) {
                next = (int32_t)(pos + 2);
            }
            if (ptr < DNS_HDR_LEN || ptr >= pos || ptr >= limit || ++jumps > DNS_MAX_PTR_JUMPS) {
                return -1;
            }
            limit = ptr;
            pos = ptr;
            continue;
        }
        if (lab & 0xC0) {
            return -1;          /* label types 0x40 and 0x80 are not defined */
        }
        if (lab == 0) {
            if (next < 0) {
                next = (int32_t)(pos + 1);
            }
            break;
        }
        if (pos + 1 + lab > msglen) {
            return -1;
        }
        wire = (uint16_t)(wire + lab + 1);
        if (wire > 254) {       /* 255 octets including the zero label */
            return -1;
        }
        if (qname && same) {
            uint8_t k;
            for (k = 0; k < lab; k++) {
                char c = qname[qi + k];
                if (c == '\0' || c == '.' || dns_lower(c) != dns_lower((char)msg[pos + 1 + k])) {
                    same = 0;
                    break;
                }
            }
            if (same) {
                qi = (uint16_t)(qi + lab);
                if (qname[qi] == '.') {
                    qi++;
                } else if (qname[qi] != '\0') {
                    same = 0;
                }
            }
        }
        pos += 1u + lab;
    }
    if (qname) {
        *match = (uint8_t)(same && qname[qi] == '\0');
    }
    return next;
}

/*
                PARSE ONE RESOURCE RECORD

    Description : Parses the resource record at offset 'off' and moves past it
                  by its RDLENGTH, whatever its type. An Internet-class A record
                  with a 4-byte address is copied to 'ip' and flagged in '*found'
                  (a later A record replaces an earlier one, as before).
    Returns     : the offset of the next record, or -1 if the record does not
                  fit in the message.
*/
static int32_t dns_answer(const uint8_t * msg, uint16_t msglen, uint16_t off,
                          uint8_t * ip, uint8_t * found) {
    int32_t  pos;
    uint16_t type, cls, rdlen;

    pos = dns_walk_name(msg, msglen, off, 0, 0);
    if (pos < 0 || (uint32_t)pos + 10 > msglen) {
        return -1;
    }
    type  = dns_rd16(&msg[pos]);
    cls   = dns_rd16(&msg[pos + 2]);
    rdlen = dns_rd16(&msg[pos + 8]);   /* after type, class and TTL */
    pos += 10;
    if ((uint32_t)pos + rdlen > msglen) {
        return -1;
    }
    if (type == TYPE_A && cls == CLASS_IN && rdlen == 4) {
        memcpy(ip, &msg[pos], 4);
        *found = 1;
    }
    return pos + rdlen;
}

/*
                PARSE THE DNS REPLY

    Description : Checks that the 'msglen' bytes in 'msg' are the reply to the
                  query with ID 'qid' for 'qname', then takes the IPv4 address
                  from the answer section.
    Returns     : DNS_PARSE_IGNORE - not the reply to this query: too short,
                                     other ID, not a response, other opcode,
                                     not exactly one question, or other question
                  0 - the server reports an error, or no A record was found
                  1 - success; only then is 'ip_from_dns' written
*/
static int8_t parseDNSMSG(const uint8_t * msg, uint16_t msglen, uint16_t qid,
                          const char * qname, uint8_t * ip_from_dns) {
    uint16_t flags, ancount, i;
    int32_t  pos;
    uint8_t  match = 0, found = 0;
    uint8_t  ip[4];

    if (msglen < DNS_HDR_LEN || dns_rd16(&msg[0]) != qid) {
        return DNS_PARSE_IGNORE;
    }
    flags = dns_rd16(&msg[2]);
    if ((flags & 0x8000) == 0 || ((flags >> 11) & 0x0F) != 0 || dns_rd16(&msg[4]) != 1) {
        return DNS_PARSE_IGNORE;
    }
    ancount = dns_rd16(&msg[6]);

    /* Question: same name, type A, class IN */
    pos = dns_walk_name(msg, msglen, DNS_HDR_LEN, qname, &match);
    if (pos < 0 || !match || (uint32_t)pos + 4 > msglen ||
            dns_rd16(&msg[pos]) != TYPE_A || dns_rd16(&msg[pos + 2]) != CLASS_IN) {
        return DNS_PARSE_IGNORE;
    }
    pos += 4;

    if ((flags & 0x000F) != NO_ERROR) {
        return 0;
    }

    /* Answers: stop at the end of the data even if ancount claims more */
    for (i = 0; i < ancount && (uint32_t)pos < msglen; i++) {
        pos = dns_answer(msg, msglen, (uint16_t)pos, ip, &found);
        if (pos < 0) {
            break;
        }
    }
    if (!found) {
        return 0;
    }
    memcpy(ip_from_dns, ip, 4);
    return 1;
}


/*
                MAKE DNS QUERY MESSAGE

    Description : This function makes a DNS query message (QTYPE A, QCLASS IN).
    Arguments   : op      - opcode
                  id      - transaction ID
                  name    - dotted host name: labels of 1 to 63 bytes, at most
                            DNS_NAME_TEXT_MAX characters, one trailing dot allowed.
                            At most DNS_NAME_TEXT_MAX + 2 bytes of it are read.
                  buf     - buffer for the DNS message
                  bufsize - size of buf
    Returns     : the length of the message, or -1 if the name is invalid or
                  the query does not fit in buf.
*/
static int16_t dns_makequery(uint16_t op, uint16_t id, const char * name, uint8_t * buf, uint16_t bufsize) {
    uint16_t n, i, start, pos, len;

    for (n = 0; name[n] != '\0'; n++) {
        if (n > DNS_NAME_TEXT_MAX) {
            return -1;
        }
    }
    if (n > 0 && name[n - 1] == '.') {
        n--;
    }
    if (n == 0 || n > DNS_NAME_TEXT_MAX || (uint32_t)DNS_HDR_LEN + n + 2 + 4 > bufsize) {
        return -1;
    }

    put16(&buf[0], id);
    put16(&buf[2], (uint16_t)((op << 11) | 0x0100));    /* Recursion desired */
    put16(&buf[4], 1);
    memset(&buf[6], 0, 6);

    pos = DNS_HDR_LEN;
    start = 0;
    for (i = 0; i <= n; i++) {
        if (i == n || name[i] == '.') {
            len = (uint16_t)(i - start);
            if (len == 0 || len > 63) {
                return -1;
            }
            buf[pos++] = (uint8_t)len;
            memcpy(&buf[pos], &name[start], len);
            pos = (uint16_t)(pos + len);
            start = (uint16_t)(i + 1);
        }
    }
    buf[pos++] = 0;
    put16(&buf[pos], 0x0001);                          /* type */
    put16(&buf[pos + 2], 0x0001);                      /* class */
    return (int16_t)(pos + 4);
}

/*
                CHECK DNS TIMEOUT

    Description : This function check the DNS timeout
    Arguments   : None.
    Returns     : -1 - timeout occurred, 0 - timer over, but no timeout, 1 - no timer over, no timeout occur
    Note        : timeout : retry count and timer both over.
*/

int8_t check_DNS_timeout(void) {

    if (dns_1s_tick >= DNS_WAIT_TIME) {
        dns_1s_tick = 0;
        if (retry_count >= MAX_DNS_RETRY) {
            retry_count = 0;
            return -1; // timeout occurred
        }
        retry_count++;
        return 0; // timer over, but no timeout
    }

    return 1; // no timer over, no timeout occur
}

/* Returns 1 if a datagram from sip:sport may be the reply of the server dns_ip. */
static uint8_t dns_from_server(const uint8_t * sip, uint16_t sport, const uint8_t * dns_ip) {
    if (sport != IPPORT_DOMAIN) {
        return 0;
    }
#if !DNS_SKIP_SERVER_IP_CHECK
    if (memcmp(sip, dns_ip, 4) != 0) {
        return 0;
    }
#else
    (void)sip;
    (void)dns_ip;
#endif
    return 1;
}

/* 16 random bits: the DNS-only source if one is registered, else the library's
   (reg_wizchip_rand_cbfunc(), or rand() without one). */
static uint16_t dns_rand(void) {
    return dns_rand16 ? dns_rand16() : wizchip_rand16();
}

/*
    Picks a random source port in 49152..65535 that no other open socket uses.
    Returns 0 (port chosen by the socket layer) when no free port was found in
    8 tries.
*/
static uint16_t dns_pick_port(void) {
    uint8_t  tries, sn;
    uint16_t port;

    for (tries = 0; tries < 8; tries++) {
        port = (uint16_t)(49152u + (dns_rand() & 0x3FFFu));
        for (sn = 0; sn < _WIZCHIP_SOCK_NUM_; sn++) {
            if (sn != DNS_SOCKET && getSn_SR(sn) != SOCK_CLOSED && DNS_GET_LOCAL_PORT(sn) == port) {
                break;
            }
        }
        if (sn == _WIZCHIP_SOCK_NUM_) {
            return port;
        }
    }
    return 0;
}

void reg_dns_rand_cbfunc(uint16_t (*rand16)(void)) {
    dns_rand16 = rand16;
}

/* DNS CLIENT INIT */
void DNS_init(uint8_t s, uint8_t * buf) {
    DNS_SOCKET = s; // SOCK_DNS
    pDNSMSG = buf; // User's shared buffer
    DNS_MSGID = DNS_MSG_ID;
}

/* DNS CLIENT RUN */
int8_t DNS_run(uint8_t * dns_ip, uint8_t * name, uint8_t * ip_from_dns) {
    int8_t ret;
    int16_t len;
    uint16_t qid, port, lport, rsr, rem;
    int32_t rlen;
    uint8_t ip[16];         // W6100/W6300 report up to 16 address bytes
    int8_t ret_check_timeout;

    retry_count = 0;
    dns_1s_tick = 0;
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    // 20231019 taylor
    uint8_t addr_len;
#endif

    qid = dns_rand();
    len = dns_makequery(0, qid, (const char *)name, pDNSMSG, MAX_DNS_BUF_SIZE);
    if (len < 0) {
        return -1;
    }

    // Socket open
    if (socket(DNS_SOCKET, Sn_MR_UDP, dns_pick_port(), 0) != (int8_t)DNS_SOCKET) {
        return 0;
    }
    lport = DNS_GET_LOCAL_PORT(DNS_SOCKET);   // to reopen on the same port

#ifdef _DNS_DEBUG_
    printf("> DNS Query to DNS Server : %d.%d.%d.%d\r\n", dns_ip[0], dns_ip[1], dns_ip[2], dns_ip[3]);
#endif

#if 1
    // 20231016 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    sendto(DNS_SOCKET, pDNSMSG, len, dns_ip, IPPORT_DOMAIN, 4);
#else
    sendto(DNS_SOCKET, pDNSMSG, len, dns_ip, IPPORT_DOMAIN);
#endif
#else
    sendto(DNS_SOCKET, pDNSMSG, len, dns_ip, IPPORT_DOMAIN);
#endif

    while (1) {
        if ((rsr = getSn_RX_RSR(DNS_SOCKET)) > 0) {
            if (rsr > MAX_DNS_BUF_SIZE) {
                rsr = MAX_DNS_BUF_SIZE;
            }
            port = 0;
#if 1
            // 20231019 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
            addr_len = 0;
            rlen = recvfrom(DNS_SOCKET, pDNSMSG, rsr, ip, &port, &addr_len);
#else
            rlen = recvfrom(DNS_SOCKET, pDNSMSG, rsr, ip, &port);
#endif
#else
            rlen = recvfrom(DNS_SOCKET, pDNSMSG, rsr, ip, &port);
#endif
#ifdef _DNS_DEBUG_
            printf("> Receive DNS message from %d.%d.%d.%d(%d). len = %d\r\n", ip[0], ip[1], ip[2], ip[3], port, (int)rlen);
#endif
            if (rlen < 0) {
                close(DNS_SOCKET);
                return 0;
            }
            rem = 0;
            getsockopt(DNS_SOCKET, SO_REMAINSIZE, &rem);

            ret = DNS_PARSE_IGNORE;
            if (rlen > 0 && dns_from_server(ip, port, dns_ip)
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
                    && addr_len == 4
#endif
               ) {
                ret = parseDNSMSG(pDNSMSG, (uint16_t)rlen, qid, (const char *)name, ip_from_dns);
            }
            if (ret != DNS_PARSE_IGNORE) {
                break;
            }
            // Not the reply to this query: drop it and keep waiting.
            // The rest of an oversized datagram is dropped by reopening the
            // socket. Datagrams queued behind it are dropped too; the query
            // is sent again when the wait times out.
            if (rem != 0) {
                close(DNS_SOCKET);
                socket(DNS_SOCKET, Sn_MR_UDP, lport, 0);
            }
        }
        // Check Timeout (also while unwanted datagrams keep arriving)
        ret_check_timeout = check_DNS_timeout();
        if (ret_check_timeout < 0) {

#ifdef _DNS_DEBUG_
            printf("> DNS Server is not responding : %d.%d.%d.%d\r\n", dns_ip[0], dns_ip[1], dns_ip[2], dns_ip[3]);
#endif
            close(DNS_SOCKET);
            return 0; // timeout occurred
        } else if (ret_check_timeout == 0) {

#ifdef _DNS_DEBUG_
            printf("> DNS Timeout\r\n");
#endif
            // The buffer may hold a dropped datagram: rebuild the same query.
            len = dns_makequery(0, qid, (const char *)name, pDNSMSG, MAX_DNS_BUF_SIZE);
#if 1
            // 20231016 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
            sendto(DNS_SOCKET, pDNSMSG, len, dns_ip, IPPORT_DOMAIN, 4);
#else
            sendto(DNS_SOCKET, pDNSMSG, len, dns_ip, IPPORT_DOMAIN);
#endif
#else
            sendto(DNS_SOCKET, pDNSMSG, len, dns_ip, IPPORT_DOMAIN);
#endif
        }
    }
    close(DNS_SOCKET);
    // Return value
    // 0 > :  failed / 1 - success
    return ret;
}


/* DNS TIMER HANDLER */
void DNS_time_handler(void) {
    dns_1s_tick++;
}
