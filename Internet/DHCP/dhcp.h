//*****************************************************************************
//
//! \file dhcp.h
//! \brief DHCP APIs Header file.
//! \details Processig DHCP protocol as DISCOVER, OFFER, REQUEST, ACK, NACK and DECLINE.
//! \version 1.1.1
//! \date 2019/10/08
//! \par  Revision history
//!       <2019/10/08> compare DHCP server ip address
//!       <2013/11/18> 1st Release
//!       <2012/12/20> V1.1.0
//!         1. Move unreferenced DEFINE to dhcp.c
//!       <2012/12/26> V1.1.1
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
#ifndef _DHCP_H_
#define _DHCP_H_

#ifdef __cplusplus
extern "C" {
#endif

/*
    @brief
    @details If you want to display debug & processing message, Define _DHCP_DEBUG_
    @note    If defined, it depends on <stdio.h>
*/
#if 0
// 20231023 taylor
#define _DHCP_DEBUG_
#endif


/* Retry to processing DHCP
   A message without a reply is sent again after DHCP_WAIT_TIME seconds, and the
   wait doubles after each retransmission up to DHCP_MAX_WAIT_TIME (RFC 2131 4.1).
   After MAX_DHCP_RETRY retransmissions and one more wait the client gives up:
   a DISCOVER ends in DHCP_FAILED, a REQUEST goes back to DISCOVER. While a lease
   is still in the chip (a renewal got no answer) a DISCOVER that gives up is
   not DHCP_FAILED: the client keeps the lease and searches again until the
   lease expires (then DHCP_IP_LOST).
   With the defaults: sent at 0, 4 and 12 s, given up at 28 s.
   All three can be set at build time (for example -DDHCP_WAIT_TIME=2). */
#ifndef MAX_DHCP_RETRY
#define	MAX_DHCP_RETRY          2        ///< Maximum retry count
#endif
#ifndef DHCP_WAIT_TIME
#define	DHCP_WAIT_TIME          4        ///< Wait before the first retransmission, unit 1s
#endif
#ifndef DHCP_MAX_WAIT_TIME
#define	DHCP_MAX_WAIT_TIME      64       ///< Longest wait between retransmissions, unit 1s
#endif
#if (MAX_DHCP_RETRY < 0) || (MAX_DHCP_RETRY > 127)
#error "MAX_DHCP_RETRY must be 0 to 127"
#endif
#if (DHCP_WAIT_TIME < 1) || (DHCP_MAX_WAIT_TIME < DHCP_WAIT_TIME)
#error "DHCP_WAIT_TIME must be at least 1 and not above DHCP_MAX_WAIT_TIME"
#endif


/* UDP port numbers for DHCP */
#define DHCP_SERVER_PORT      	67	      ///< DHCP server port number
#define DHCP_CLIENT_PORT         68	      ///< DHCP client port number


#define MAGIC_COOKIE             0x63825363  ///< You should not modify it number.

#define DCHP_HOST_NAME           "WIZnet\0"

/*
    @brief return value of @ref DHCP_run()
*/
enum {
    DHCP_FAILED = 0,  ///< No server answered and the device has no lease (with a lease in use the client goes on searching instead)
    DHCP_RUNNING,     ///< Processing DHCP protocol
    DHCP_IP_ASSIGN,   ///< A new lease was written to the chip: the first one, or one after a restart (if cbfunc == null, act as default default_ip_assign)
    DHCP_IP_CHANGED,  ///< A renewal, or the search after an unanswered renewal, changed the IP address, subnet mask or gateway (if cbfunc == null, act as default default_ip_update)
    DHCP_IP_LEASED,   ///< Stand by
    DHCP_STOPPED,     ///< Stop processing DHCP protocol
    DHCP_IP_LOST      ///< The server sent a NAK or the lease expired: the address was removed from the chip and the client starts over
};

/*
    @brief DHCP client initialization (outside of the main loop)
    @param s   - socket number
    @param buf - buffer for processing DHCP message. It must hold at least 548 bytes
                 (one DHCP message); every message sent fills 548 bytes and a received
                 message is cut to 548 bytes.
*/
void DHCP_init(uint8_t s, uint8_t * buf);

/*
    @brief DHCP 1s Tick Timer handler
    @note SHOULD BE register to your system 1s Tick timer handler
*/
void DHCP_time_handler(void);

/*
    @brief Register call back function
    @param ip_assign   - callback func when IP is assigned from DHCP server first
    @param ip_update   - callback func when a renewal changes the IP address, subnet mask or gateway.
                         The default writes the new values to the chip without resetting it, so
                         other sockets and chip settings are kept. Connections that used the old
                         address stop working and have to be opened again by the application.
    @param ip_conflict - callback func when the assigned IP is conflict with others.
                         It is called after the DHCPDECLINE is sent. The declined address was
                         never written to the chip. The default does not reset the chip.
                         The client sends a new DISCOVER after about 10 seconds (RFC 2131 3.1).
    @note On the W6100 and W6300 the default ip_assign and ip_update open the network lock
          (NETLCKR) for the writes and restore it afterwards. On the W5100S, whose NETLCKR
          cannot be read, a lock shows as writes that did not take; the lock is then opened,
          the values are written again and the lock is set again.
    @note When the lease is lost (@ref DHCP_IP_LOST) the client itself writes 0.0.0.0 to the
          IP address, subnet mask and gateway registers, whatever callbacks are registered.
*/
void reg_dhcp_cbfunc(void(*ip_assign)(void), void(*ip_update)(void), void(*ip_conflict)(void));

/*
    @brief DHCP client in the main loop
    @return    The value is as the follow \n
              @ref DHCP_FAILED     \n
              @ref DHCP_RUNNING    \n
              @ref DHCP_IP_ASSIGN  \n
              @ref DHCP_IP_CHANGED \n
  			  @ref DHCP_IP_LEASED  \n
              @ref DHCP_STOPPED    \n
              @ref DHCP_IP_LOST    \n

    @note This function is always called by you main task.
    @note After @ref DHCP_IP_LOST the device has no address until the next @ref DHCP_IP_ASSIGN.
          Sockets that used the old address have to be opened again by the application.
*/
uint8_t DHCP_run(void);

/*
    @brief Stop DHCP processing
    @note If you want to restart. call DHCP_init() and DHCP_run()
*/
void    DHCP_stop(void);

/* Get Network information assigned from DHCP server */
/*
    @brief Get IP address
    @param ip  - IP address to be returned
*/
void getIPfromDHCP(uint8_t* ip);
/*
    @brief Get Gateway address
    @param ip  - Gateway address to be returned
*/
void getGWfromDHCP(uint8_t* ip);
/*
    @brief Get Subnet mask value
    @param ip  - Subnet mask to be returned
*/
void getSNfromDHCP(uint8_t* ip);
/*
    @brief Get DNS address
    @param ip  - DNS address to be returned
*/
void getDNSfromDHCP(uint8_t* ip);

/*
    @brief Get the leased time by DHCP sever
    @return unit 1s
*/
uint32_t getDHCPLeasetime(void);

#ifdef __cplusplus
}
#endif

#endif	/* _DHCP_H_ */
