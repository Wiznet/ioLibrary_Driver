/*
    sntp.h

    Created on: 2014. 12. 15.
        Author: Administrator
*/

#ifndef SNTP_H_
#define SNTP_H_

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

/*
    @brief Define it for Debug & Monitor DNS processing.
    @note If defined, it dependens on <stdio.h>
*/
//#define _SNTP_DEBUG_

/*
    @brief Size of the buffer given to SNTP_init(): one NTP header.
    @details SNTP_run() reads at most this many bytes of a reply and drops the
             rest (extension fields, authenticator). It used to be
             sizeof(ntpformat), which is larger than the header.
*/
#define	MAX_SNTP_BUF_SIZE	48

/*
    @brief Accept SNTP replies from any source address.
    @details By default SNTP_run() drops replies whose source address is not the
             ntp_server given to SNTP_init(). Define it as 1 only for networks
             where the server answers from another address; the source port
             (123) and the contents of the reply are still checked.
*/
#ifndef SNTP_SKIP_SERVER_IP_CHECK
#define SNTP_SKIP_SERVER_IP_CHECK 0
#endif

/*
    @brief Accept SNTP replies whose originate timestamp does not match the request.
    @details Each request carries a random value in its transmit timestamp, which
             the server copies to the originate timestamp of the reply (RFC 4330
             section 5). By default SNTP_run() drops replies without it: they are
             not the answer to the last request, or are forged by someone who did
             not see the request. Define it as 1 only for a server that does not
             copy the field. The random value comes from reg_wizchip_rand_cbfunc()
             (rand() without one, which is predictable).
*/
#ifndef SNTP_SKIP_ORIGIN_CHECK
#define SNTP_SKIP_ORIGIN_CHECK 0
#endif

/*
    @brief Send SNTP requests from local port 123.
    @details By default the client socket uses a random local port (49152..65535,
             see sock_random_port()), which RFC 4330 section 5 allows. Define it as
             1 for networks that pass NTP only between port 123 and port 123
             (RFC 2030).
*/
#ifndef SNTP_FIXED_LOCAL_PORT
#define SNTP_FIXED_LOCAL_PORT 0
#endif

/*
    @brief Shortest and longest wait between two requests, in seconds
           (RFC 4330 section 10).
    @details While there is no reply, SNTP_run() sends the request again after
             SNTP_RETRY_MIN_SEC and doubles the wait each time, up to
             SNTP_RETRY_MAX_SEC. After a reply the next request waits
             SNTP_RETRY_MAX_SEC; SNTP_init() sets the wait back to
             SNTP_RETRY_MIN_SEC, still counted from the last request.
             The time comes from SNTP_time_handler(). RFC 4330 forbids
             intervals below 15 seconds.
*/
#ifndef SNTP_RETRY_MIN_SEC
#define SNTP_RETRY_MIN_SEC 15
#endif
#ifndef SNTP_RETRY_MAX_SEC
#define SNTP_RETRY_MAX_SEC 960
#endif
#if (SNTP_RETRY_MIN_SEC < 15)
#error "SNTP_RETRY_MIN_SEC must be at least 15 seconds (RFC 4330 section 10)"
#endif
#if (SNTP_RETRY_MAX_SEC < SNTP_RETRY_MIN_SEC) || (SNTP_RETRY_MAX_SEC > 65535)
#error "SNTP_RETRY_MAX_SEC must be SNTP_RETRY_MIN_SEC to 65535"
#endif

/* for ntpclient */
typedef signed char s_char;
typedef unsigned long long tstamp;
typedef unsigned int tdist;

typedef struct _ntpformat {

    uint8_t  dstaddr[4];        /* destination (local) address */
    char    version;        /* version number */
    char    leap;           /* leap indicator */
    char    mode;           /* mode */
    char    stratum;        /* stratum */
    char    poll;           /* poll interval */
    s_char  precision;      /* precision */
    tdist   rootdelay;      /* root delay */
    tdist   rootdisp;       /* root dispersion */
    char    refid;          /* reference ID */
    tstamp  reftime;        /* reference time */
    tstamp  org;            /* origin timestamp */
    tstamp  rec;            /* receive timestamp */
    tstamp  xmt;            /* transmit timestamp */


} ntpformat;

typedef struct _datetime {
    uint16_t yy;
    uint8_t mo;
    uint8_t dd;
    uint8_t hh;
    uint8_t mm;
    uint8_t ss;
} datetime;

#define ntp_port		123                     //ntp server port number
#define SECS_PERDAY		86400UL             	// seconds in a day = 60*60*24
#define UTC_ADJ_HRS		9              	        // SEOUL : GMT+9
#define EPOCH			1900                    // NTP start year

/*
    @brief Converts the 32-bit NTP seconds at buf[idx] to the date and time of
           the time zone set by SNTP_init() (see Nowdatetime).
    @details A value with the most significant bit clear is in the NTP era that
             starts on 7 February 2036 (RFC 4330 section 3).
*/
void get_seconds_from_ntp_server(uint8_t *buf, uint16_t idx);
/*
    @brief SNTP client initialization
    @param s          socket number
    @param ntp_server server address (4 bytes)
    @param tz         time zone index (0 to 49, see sntp.c)
    @param buf        buffer of at least @ref MAX_SNTP_BUF_SIZE bytes
*/
void SNTP_init(uint8_t s, uint8_t *ntp_server, uint8_t tz, uint8_t *buf);
/*
    @brief SNTP process, to be called from the main loop
    @details Sends the request and waits for the reply. A reply is accepted only
             from ntp_server (see @ref SNTP_SKIP_SERVER_IP_CHECK) and port 123,
             answering the last request (originate timestamp, see
             @ref SNTP_SKIP_ORIGIN_CHECK), with at least 48 bytes, server mode, a stratum other than 0, a leap
             indicator other than 3 and a non-zero transmit time. Other datagrams,
             kiss-o'-death replies (stratum 0) included, are dropped.
             Requests are paced by time, not by calls (see @ref SNTP_RETRY_MIN_SEC):
             the first one goes out at once unless the last request was less than
             SNTP_RETRY_MIN_SEC ago; without a reply it is sent again with
             exponential backoff. Without SNTP_time_handler() the request is sent
             once per SNTP_init() and never again.
    @return 1 when time holds the server's time, 0 otherwise
*/
int8_t SNTP_run(datetime *time);
/*
    @brief SNTP 1 s tick
    @note Call it every second, like DHCP_time_handler(). It paces the
          requests of SNTP_run(); without it there is no retransmission.
*/
void SNTP_time_handler(void);
tstamp changedatetime_to_seconds(void);
void calcdatetime(tstamp seconds);

#ifdef __cplusplus
}
#endif

#endif /* SNTP_H_ */
