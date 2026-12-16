//*****************************************************************************
//! \file mqtt_interface.c
//! \brief Paho MQTT to WIZnet Chip interface implement file.
//! \details The process of porting an interface to use paho MQTT.
//! \version 1.0.0
//! \date 2016/12/06
//! \par  Revision history
//!       <2016/12/06> 1st Release
//!
//! \author Peter Bang & Justin Kim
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

#include "mqtt_interface.h"
#include "wizchip_conf.h"
#include "socket.h"

volatile unsigned long MilliTimer;    // changed by the 1 ms tick interrupt

/*
    @brief MQTT MilliTimer handler
    @note MUST BE register to your system 1m Tick timer handler.
*/
void MilliTimer_Handler(void) {
    MilliTimer++;
}

/*
    @brief Timer Initialize
    @param  timer : pointer to a Timer structure
           that contains the configuration information for the Timer.
*/
void TimerInit(Timer* timer) {
    timer->end_time = 0;
}

/*
    MilliTimer as one value. On an 8- or 16-bit MCU a 32-bit read takes
    several accesses, and the 1 ms interrupt may change MilliTimer between
    them; two reads that agree were not split by it.
*/
static unsigned long milli_now(void) {
    unsigned long t;
    do {
        t = MilliTimer;
    } while (t != MilliTimer);
    return t;
}

/*
    @brief expired Timer
    @param  timer : pointer to a Timer structure
           that contains the configuration information for the Timer.
*/
char TimerIsExpired(Timer* timer) {
    long left = timer->end_time - milli_now();
    return (left < 0);
}

/*
    @brief Countdown millisecond Timer
    @param  timer : pointer to a Timer structure
           that contains the configuration information for the Timer.
           timeout : setting timeout millisecond.
*/
void TimerCountdownMS(Timer* timer, unsigned int timeout) {
    timer->end_time = milli_now() + timeout;
}

/*
    @brief Countdown second Timer
    @param  timer : pointer to a Timer structure
           that contains the configuration information for the Timer.
           timeout : setting timeout millisecond.
*/
void TimerCountdown(Timer* timer, unsigned int timeout) {
    // unsigned long: timeout * 1000 overflows a 16-bit unsigned int above 65 s
    timer->end_time = milli_now() + ((unsigned long)timeout * 1000UL);
}

/*
    @brief left millisecond Timer
    @param  timer : pointer to a Timer structure
           that contains the configuration information for the Timer.
*/
int TimerLeftMS(Timer* timer) {
    long left = timer->end_time - milli_now();
    return (left < 0) ? 0 : left;
}

/*
    @brief New network setting
    @param  n : pointer to a Network structure
           that contains the configuration information for the Network.
           sn : socket number where x can be (0..7).
    @retval None
*/
void NewNetwork(Network* n, int sn) {
    n->my_socket = sn;
    n->mqttread = w5x00_read;
    n->mqttwrite = w5x00_write;
    n->disconnect = w5x00_disconnect;
}

/*
    @brief read function
    @param  n : pointer to a Network structure
           that contains the configuration information for the Network.
           buffer : pointer to a read buffer.
           len : buffer length.
    @retval received data length, 0 when nothing has been received yet, or a
            negative SOCKERR code when the connection is gone
    @note Does not wait: the client waits for the rest of a packet itself.
*/
int w5x00_read(Network* n, unsigned char* buffer, int len, long time) {
    uint8_t sr = getSn_SR(n->my_socket);

    if ((sr == SOCK_ESTABLISHED) || (sr == SOCK_CLOSE_WAIT)) {
        if (getSn_RX_RSR(n->my_socket) > 0) {
            return recv(n->my_socket, buffer, (len > 0xFFFF) ? 0xFFFF : len);
        }
        if (sr == SOCK_ESTABLISHED) {
            return 0;       // nothing received yet
        }
    }

    return SOCKERR_SOCKSTATUS;  // closed, or closed by the peer with nothing left to read
}

/*
    @brief write function
    @param  n : pointer to a Network structure
           that contains the configuration information for the Network.
           buffer : pointer to a read buffer.
           len : buffer length.
    @retval length of data sent, 0 when there is no room in the TX buffer yet,
            or a negative SOCKERR code when the connection is gone
    @note Writes at most the free TX buffer space, so that the client's timer,
          not the peer's window, bounds the wait.
*/
int w5x00_write(Network* n, unsigned char* buffer, int len, long time) {
    uint32_t room;

    if (getSn_SR(n->my_socket) != SOCK_ESTABLISHED) {
        return SOCKERR_SOCKSTATUS;
    }
    room = getSn_TX_FSR(n->my_socket);
    if (room == 0) {
        return 0;
    }
    if ((uint32_t)len > room) {
        len = (int)room;
    }
    return send(n->my_socket, buffer, (len > 0xFFFF) ? 0xFFFF : len);
}

/*
    @brief disconnect function
    @param  n : pointer to a Network structure
           that contains the configuration information for the Network.
    @note Sends the disconnect request (FIN) and returns at once; the chip
          finishes the close. A peer that never closes its side cannot block
          the caller (the client calls this when a session fails).
          ConnectNetwork() may be called right after. The socket's I/O mode
          is restored afterwards.
*/
void w5x00_disconnect(Network* n) {
    uint8_t saved = SOCK_IO_BLOCK;
    uint8_t mode = SOCK_IO_NONBLOCK;

    ctlsocket(n->my_socket, CS_GET_IOMODE, &saved);
    ctlsocket(n->my_socket, CS_SET_IOMODE, &mode);
    disconnect(n->my_socket);
    ctlsocket(n->my_socket, CS_SET_IOMODE, &saved);
}

/*
    @brief connect network function
    @param  n : pointer to a Network structure
           that contains the configuration information for the Network.
           ip : server iP.
           port : server port.
    @retval SOCKOK code or SOCKERR code
*/
int ConnectNetwork(Network* n, uint8_t* ip, uint16_t port) {
    uint16_t myport = sock_random_port(n->my_socket);   // was the fixed port 12345

    if (socket(n->my_socket, Sn_MR_TCP, myport, 0) != n->my_socket) {
        return SOCK_ERROR;
    }

#if 1
    // 20231016 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    if (connect(n->my_socket, ip, port, 4) != SOCK_OK)
#else
    if (connect(n->my_socket, ip, port) != SOCK_OK)
#endif
#else
    if (connect(n->my_socket, ip, port) != SOCK_OK)
#endif
        return SOCK_ERROR;

    return SOCK_OK;
}
