/**
    @file tftp.c
    @brief TFTP Source File.
    @version 0.1.0
    @author Sang-sik Kim
*/

/* Includes -----------------------------------------------------*/
#include <string.h>
#include "tftp.h"
#include "socket.h"
#include "netutil.h"

/* define -------------------------------------------------------*/

/* typedef ------------------------------------------------------*/

/* Extern Variable ----------------------------------------------*/

/* Extern Functions ---------------------------------------------*/
#ifdef F_STORAGE
extern void save_data(uint8_t *data, uint32_t data_len, uint16_t block_number);
#endif

/* Global Variable ----------------------------------------------*/
static int		g_tftp_socket = -1;

static uint8_t g_filename[FILE_NAME_SIZE];

static uint32_t g_server_ip = 0;
static uint16_t g_server_port = 0;
static uint16_t g_local_port = 0;

static uint32_t g_tftp_state = STATE_NONE;
static uint16_t g_block_num = 0;

static uint32_t g_timeout = 5;
static uint32_t g_resend_flag = 0;
static uint32_t tftp_time_cnt = 0;
static uint32_t tftp_retry_cnt = 0;

static uint8_t *g_tftp_rcv_buf = NULL;

static TFTP_OPTION default_tftp_opt = {
    .code = (uint8_t *)"timeout",
    .value = (uint8_t *)"5"
};

uint8_t g_progress_state = TFTP_PROGRESS;

// Defined in every build: tftp.h declares it, and an application that sets
// it (dbg_level = 0 to silence the output) must still link when the debug
// output is off.
int dbg_level = (INFO_DBG | ERROR_DBG | IPC_DBG);

/* static function define ---------------------------------------*/
/* 16-bit fields in network order, one byte at a time (packets need not be aligned) */
static uint16_t tftp_rd16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void tftp_wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void set_filename(uint8_t *file, uint32_t file_size) {
    if (file != g_filename) {   // a resent request passes g_filename itself
        memcpy(g_filename, file, file_size);
    }
}

static inline void set_server_ip(uint32_t ipaddr) {
    g_server_ip = ipaddr;
}

static inline uint32_t get_server_ip() {
    return g_server_ip;
}

static inline void set_server_port(uint16_t port) {
    g_server_port = port;
}

static inline uint16_t get_server_port() {
    return g_server_port;
}

static inline void set_local_port(uint16_t port) {
    g_local_port = port;
}

static inline uint16_t get_local_port() {
    return g_local_port;
}

static inline uint16_t genernate_port() {
    /* TODO */
    return 0;
}

static inline void set_tftp_state(uint32_t state) {
    g_tftp_state = state;
}

static inline uint32_t get_tftp_state() {
    return g_tftp_state;
}

static inline void set_tftp_timeout(uint32_t timeout) {
    g_timeout = timeout;
}

static inline uint32_t get_tftp_timeout() {
    return g_timeout;
}

static inline void set_block_number(uint16_t block_number) {
    g_block_num = block_number;
}

static inline uint16_t get_block_number() {
    return g_block_num;
}

static int open_tftp_socket(uint8_t sock) {
    uint8_t sd, sck_state;

    sd = socket(sock, Sn_MR_UDP, sock_random_port(sock), SF_IO_NONBLOCK);   // random TID (RFC 1350 section 4)
    if (sd != sock) {
        //DBG_PRINT(ERROR_DBG, "[%s] socket error\r\n", __func__);
        return -1;
    }

    do {
        getsockopt(sd, SO_STATUS, &sck_state);
    } while (sck_state != SOCK_UDP);

    return sd;
}

static int send_udp_packet(int socket, uint8_t *packet, uint32_t len, uint32_t ip, uint16_t port) {
    int snd_len;

    ip = htonl(ip);

#if 1
    // 20231016 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    snd_len = sendto(socket, packet, len, (uint8_t *)&ip, port, 4);
#else
    snd_len = sendto(socket, packet, len, (uint8_t *)&ip, port);
#endif
#else
    snd_len = sendto(socket, packet, len, (uint8_t *)&ip, port);
#endif
    if (snd_len != len) {
        //DBG_PRINT(ERROR_DBG, "[%s] sendto error\r\n", __func__);
        return -1;
    }

    return snd_len;
}

/* Reads and drops the rest of a datagram longer than the receive limit.
   Returns 1 if there was a rest. */
static uint8_t drop_udp_rest(int socket, uint8_t *packet, uint32_t len) {
    uint16_t rest = 0;
    uint8_t ip[16];
    uint16_t port;
    uint8_t dropped;
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    uint8_t ip_len;
#endif

    getsockopt(socket, SO_REMAINSIZE, &rest);
    dropped = (uint8_t)(rest != 0);
    while (rest != 0) {
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
        if (recvfrom(socket, packet, (rest < len) ? rest : len, ip, &port, &ip_len) <= 0) {
#else
        if (recvfrom(socket, packet, (rest < len) ? rest : len, ip, &port) <= 0) {
#endif
            break;
        }
        rest = 0;
        getsockopt(socket, SO_REMAINSIZE, &rest);
    }
    return dropped;
}

/* Receives one datagram of at most len bytes. Returns its length, 0 when there
   is none, or -1 when the socket is not open, the read failed or the datagram
   was longer (it is dropped). */
static int recv_udp_packet(int socket, uint8_t *packet, uint32_t len, uint32_t *ip, uint16_t *port) {
    int ret;
    uint8_t sck_state;
    uint16_t recv_len;
    int32_t rlen;
#if 1
    // 20231019 taylor
    uint8_t addr_len;
#endif

    /* Receive Packet Process */
    ret = getsockopt(socket, SO_STATUS, &sck_state);
    if (ret != SOCK_OK) {
        //DBG_PRINT(ERROR_DBG, "[%s] getsockopt SO_STATUS error\r\n", __func__);
        return -1;
    }

    if (sck_state == SOCK_UDP) {
        ret = getsockopt(socket, SO_RECVBUF, &recv_len);
        if (ret != SOCK_OK) {
            //DBG_PRINT(ERROR_DBG, "[%s] getsockopt SO_RECVBUF error\r\n", __func__);
            return -1;
        }

        if (recv_len) {
#if 1
            // 20231019 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
            rlen = recvfrom(socket, packet, len, (uint8_t *)ip, port, &addr_len);
#else
            rlen = recvfrom(socket, packet, len, (uint8_t *)ip, port);
#endif
#else
            rlen = recvfrom(socket, packet, len, (uint8_t *)ip, port);
#endif
            if (rlen <= 0) {
                //DBG_PRINT(ERROR_DBG, "[%s] recvfrom error\r\n", __func__);
                return -1;
            }
            if (drop_udp_rest(socket, packet, len)) {
                return -1;          // longer than any message of this client
            }

            *ip = ntohl(*ip);

            return rlen;
        }
        return 0;       // nothing received
    }
    return -1;
}

static void close_tftp_socket(int socket) {
    close(socket);
}


static void init_tftp(void) {
    g_filename[0] = 0;

    set_server_ip(0);
    set_server_port(0);
    set_local_port(0);

    set_tftp_state(STATE_NONE);
    set_block_number(0);

    /* timeout flag */
    g_resend_flag = 0;
    tftp_retry_cnt = tftp_time_cnt = 0;

    g_progress_state = TFTP_PROGRESS;
}

static void tftp_cancel_timeout(void) {
    if (g_resend_flag) {
        g_resend_flag = 0;
        tftp_retry_cnt = tftp_time_cnt = 0;
    }
}

static void tftp_reg_timeout() {
    if (g_resend_flag == 0) {
        g_resend_flag = 1;
        tftp_retry_cnt = tftp_time_cnt = 0;
    }
}

static void process_tftp_option(uint8_t *msg, uint32_t msg_len) {
    /* TODO Option Process */
}

/* Appends the string s and its terminator at *pkt if it fits before end. */
static int tftp_put_str(uint8_t **pkt, const uint8_t *end, const uint8_t *s) {
    size_t n = strlen((const char *)s) + 1;

    if (n > (size_t)(end - *pkt)) {
        return -1;
    }
    memcpy(*pkt, s, n);
    *pkt += n;
    return 0;
}

static void send_tftp_rrq(uint8_t *filename, uint8_t *mode, TFTP_OPTION *opt, uint8_t opt_len) {
    // The request is short: opcode, a name of at most FILE_NAME_SIZE - 1
    // characters, the mode and the "timeout" option. It used to be built in
    // a MAX_MTU_SIZE (1514) byte stack buffer.
    uint8_t snd_buf[TFTP_RRQ_BUF_SIZE];
    uint8_t *pkt = snd_buf;
    const uint8_t *end = snd_buf + sizeof(snd_buf);
    uint32_t i, len;

    tftp_wr16(pkt, TFTP_RRQ);
    pkt += 2;
    // TFTP_RRQ_BUF_SIZE follows FILE_NAME_SIZE, so a request that does not
    // fit means the mode or option strings were changed. Report it instead
    // of waiting for a reply to a request that was never sent.
    if ((tftp_put_str(&pkt, end, filename) != 0) || (tftp_put_str(&pkt, end, mode) != 0)) {
        g_progress_state = TFTP_FAIL;
        return;
    }

    for (i = 0 ; i < opt_len ; i++) {
        if ((tftp_put_str(&pkt, end, opt[i].code) != 0) || (tftp_put_str(&pkt, end, opt[i].value) != 0)) {
            g_progress_state = TFTP_FAIL;
            return;
        }
    }

    len = pkt - snd_buf;

    send_udp_packet(g_tftp_socket,  snd_buf, len, get_server_ip(), TFTP_SERVER_PORT);
    set_tftp_state(STATE_RRQ);
    set_filename(filename, strlen((char *)filename) + 1);
    tftp_reg_timeout();
#ifdef __TFTP_DEBUG__
    DBG_PRINT(IPC_DBG, ">> TFTP RRQ : FileName(%s), Mode(%s)\r\n", filename, mode);
#endif
}

#if 0	// 2014.07.01 sskim
static void send_tftp_wrq(uint8_t *filename, uint8_t *mode, TFTP_OPTION *opt, uint8_t opt_len) {
    uint8_t snd_buf[MAX_MTU_SIZE];
    uint8_t *pkt = snd_buf;
    uint32_t i, len;

    *((uint16_t *)pkt) = htons((uint16_t)TFTP_WRQ);
    pkt += 2;
    strcpy((char *)pkt, (const char *)filename);
    pkt += strlen((char *)filename) + 1;
    strcpy((char *)pkt, (const char *)mode);
    pkt += strlen((char *)mode) + 1;

    for (i = 0 ; i < opt_len ; i++) {
        strcpy((char *)pkt, (const char *)opt[i].code);
        pkt += strlen((char *)opt[i].code) + 1;
        strcpy((char *)pkt, (const char *)opt[i].value);
        pkt += strlen((char *)opt[i].value) + 1;
    }

    len = pkt - snd_buf;

    send_udp_packet(g_tftp_socket, snd_buf, len, get_server_ip(), TFTP_SERVER_PORT);
    set_tftp_state(STATE_WRQ);
    set_filename(filename, strlen((char *)filename) + 1);
    tftp_reg_timeout();
#ifdef __TFTP_DEBUG__
    DBG_PRINT(IPC_DBG, ">> TFTP WRQ : FileName(%s), Mode(%s)\r\n", filename, mode);
#endif
}
#endif

#if 0	// 2014.07.01 sskim
static void send_tftp_data(uint16_t block_number, uint8_t *data, uint16_t data_len) {
    uint8_t snd_buf[MAX_MTU_SIZE];
    uint8_t *pkt = snd_buf;
    uint32_t len;

    *((uint16_t *)pkt) = htons((uint16_t)TFTP_DATA);
    pkt += 2;
    *((uint16_t *)pkt) = htons(block_number);
    pkt += 2;
    memcpy(pkt, data, data_len);
    pkt += data_len;

    len = pkt - snd_buf;

    send_udp_packet(g_tftp_socket, snd_buf, len, get_server_ip(), get_server_port());
    tftp_reg_timeout();
#ifdef __TFTP_DEBUG__
    DBG_PRINT(IPC_DBG, ">> TFTP DATA : Block Number(%d), Data Length(%d)\r\n", block_number, data_len);
#endif
}
#endif

static void send_tftp_ack(uint16_t block_number) {
    uint8_t snd_buf[4];
    uint8_t *pkt = snd_buf;

    tftp_wr16(pkt, (uint16_t)TFTP_ACK);
    pkt += 2;
    tftp_wr16(pkt, block_number);
    pkt += 2;

    send_udp_packet(g_tftp_socket, snd_buf, 4, get_server_ip(), get_server_port());
    tftp_reg_timeout();
#ifdef __TFTP_DEBUG__
    DBG_PRINT(IPC_DBG, ">> TFTP ACK : Block Number(%d)\r\n", block_number);
#endif
}

#if 0	// 2014.07.01 sskim
static void send_tftp_oack(TFTP_OPTION *opt, uint8_t opt_len) {
    uint8_t snd_buf[MAX_MTU_SIZE];
    uint8_t *pkt = snd_buf;
    uint32_t i, len;

    *((uint16_t *)pkt) = htons((uint16_t)TFTP_OACK);
    pkt += 2;

    for (i = 0 ; i < opt_len ; i++) {
        strcpy((char *)pkt, (const char *)opt[i].code);
        pkt += strlen((char *)opt[i].code) + 1;
        strcpy((char *)pkt, (const char *)opt[i].value);
        pkt += strlen((char *)opt[i].value) + 1;
    }

    len = pkt - snd_buf;

    send_udp_packet(g_tftp_socket, snd_buf, len, get_server_ip(), get_server_port());
    tftp_reg_timeout();
#ifdef __TFTP_DEBUG__
    DBG_PRINT(IPC_DBG, ">> TFTP OACK \r\n");
#endif
}
#endif

#if 0	// 2014.07.01 sskim
static void send_tftp_error(uint16_t error_number, uint8_t *error_message) {
    uint8_t snd_buf[MAX_MTU_SIZE];
    uint8_t *pkt = snd_buf;
    uint32_t len;

    *((uint16_t *)pkt) = htons((uint16_t)TFTP_ERROR);
    pkt += 2;
    *((uint16_t *)pkt) = htons(error_number);
    pkt += 2;
    strcpy((char *)pkt, (const char *)error_message);
    pkt += strlen((char *)error_message) + 1;

    len = pkt - snd_buf;

    send_udp_packet(g_tftp_socket, snd_buf, len, get_server_ip(), get_server_port());
    tftp_reg_timeout();
#ifdef __TFTP_DEBUG__
    DBG_PRINT(IPC_DBG, ">> TFTP ERROR : Error Number(%d)\r\n", error_number);
#endif
}
#endif

static void recv_tftp_rrq(uint8_t *msg, uint32_t msg_len) {
    /* When TFTP Server Mode */
}

static void recv_tftp_wrq(uint8_t *msg, uint32_t msg_len) {
    /* When TFTP Server Mode */
}

/* msg_len is at least 4 (checked by recv_tftp_packet()) */
static void recv_tftp_data(uint8_t *msg, uint32_t msg_len) {
    uint16_t block_num = tftp_rd16(&msg[2]);
    uint32_t data_len = msg_len - 4;
#ifdef __TFTP_DEBUG__
    DBG_PRINT(IPC_DBG, "<< TFTP_DATA : opcode(%d), block_num(%d)\r\n", TFTP_DATA, block_num);
#endif

    if (data_len > TFTP_BLK_SIZE) {
        return;     // larger than a block: no block size option is negotiated
    }

    switch (get_tftp_state()) {
    case STATE_RRQ :
    case STATE_OACK :
        if (block_num != 1) {
            break;  // only block 1 starts the transfer
        }
        set_tftp_state(STATE_DATA);
        set_block_number(block_num);
#ifdef F_STORAGE
        save_data(&msg[4], data_len, block_num);
#endif
        tftp_cancel_timeout();
        send_tftp_ack(block_num);

        if (data_len < TFTP_BLK_SIZE) {
            init_tftp();
            g_progress_state = TFTP_SUCCESS;
        }

        break;

    case STATE_DATA :
        if (block_num == (uint16_t)(get_block_number() + 1)) {    // block numbers wrap to 0
            set_block_number(block_num);
#ifdef F_STORAGE
            save_data(&msg[4], data_len, block_num);
#endif
            tftp_cancel_timeout();
            send_tftp_ack(block_num);

            if (data_len < TFTP_BLK_SIZE) {
                init_tftp();
                g_progress_state = TFTP_SUCCESS;
            }
        } else if (block_num == get_block_number()) {
            send_tftp_ack(block_num);   // our ACK was lost: acknowledge the block again
        }

        break;

    default :
        /* invalid message */
        break;
    }
}

static void recv_tftp_ack(uint8_t *msg, uint32_t msg_len) {
#ifdef __TFTP_DEBUG__
    DBG_PRINT(IPC_DBG, "<< TFTP_ACK : \r\n");
#endif

    switch (get_tftp_state()) {
    case STATE_WRQ :
        break;

    case STATE_ACK :
        break;

    default :
        /* invalid message */
        break;
    }
}

static void recv_tftp_oack(uint8_t *msg, uint32_t msg_len) {
#ifdef __TFTP_DEBUG__
    DBG_PRINT(IPC_DBG, "<< TFTP_OACK : \r\n");
#endif

    switch (get_tftp_state()) {
    case STATE_RRQ :
        process_tftp_option(msg, msg_len);
        set_tftp_state(STATE_OACK);
        tftp_cancel_timeout();
        send_tftp_ack(0);
        break;

    case STATE_WRQ :
        process_tftp_option(msg, msg_len);
        set_tftp_state(STATE_ACK);
        tftp_cancel_timeout();

        /* TODO DATA Transfer */
        //send_tftp_data(...);
        break;

    default :
        /* invalid message */
        break;
    }
}

/* msg_len is at least 4 (checked by recv_tftp_packet()) */
static void recv_tftp_error(uint8_t *msg, uint32_t msg_len) {
#ifdef __TFTP_DEBUG__
    // the message need not be terminated: print at most what was received
    DBG_PRINT(IPC_DBG, "<< TFTP_ERROR : %d (%.*s)\r\n", tftp_rd16(&msg[2]), (int)(msg_len - 4), &msg[4]);
    DBG_PRINT(ERROR_DBG, "[%s] Error Code : %d (%.*s)\r\n", __func__, tftp_rd16(&msg[2]), (int)(msg_len - 4), &msg[4]);
#endif
    init_tftp();
    g_progress_state = TFTP_FAIL;
}

static void recv_tftp_packet(uint8_t *packet, uint32_t packet_len, uint32_t from_ip, uint16_t from_port) {
    uint16_t opcode;

    /* Verify Server IP */
    if (from_ip != get_server_ip()) {
#ifdef __TFTP_DEBUG__
        DBG_PRINT(ERROR_DBG, "[%s] Server IP faults\r\n", __func__);
        DBG_PRINT(ERROR_DBG, "from IP : %08x, Server IP : %08x\r\n", from_ip, get_server_ip());
#endif
        return;
    }

    if (packet_len < 4) {
        return;     // every message this client handles has at least 4 bytes
    }

    opcode = tftp_rd16(packet);

    /* Set Server Port */
    if ((get_tftp_state() == STATE_WRQ) || (get_tftp_state() == STATE_RRQ)) {
        set_server_port(from_port);
#ifdef __TFTP_DEBUG__
        DBG_PRINT(INFO_DBG, "[%s] Set Server Port : %d\r\n", __func__, from_port);
#endif
    } else if (from_port != get_server_port()) {
        return;     // another transfer ID (RFC 1350 section 4)
    }

    switch (opcode) {
    case TFTP_RRQ :						/* When Server */
        recv_tftp_rrq(packet, packet_len);
        break;
    case TFTP_WRQ :						/* When Server */
        recv_tftp_wrq(packet, packet_len);
        break;
    case TFTP_DATA :
        recv_tftp_data(packet, packet_len);
        break;
    case TFTP_ACK :
        recv_tftp_ack(packet, packet_len);
        break;
    case TFTP_OACK :
        recv_tftp_oack(packet, packet_len);
        break;
    case TFTP_ERROR :
        recv_tftp_error(packet, packet_len);
        break;

    default :
        // Unknown Mesage
        break;
    }
}

/* Functions ----------------------------------------------------*/
void TFTP_init(uint8_t socket, uint8_t *buf) {
    init_tftp();

    g_tftp_socket = open_tftp_socket(socket);
    g_tftp_rcv_buf = buf;
}

void TFTP_exit(void) {
    init_tftp();

    close_tftp_socket(g_tftp_socket);
    g_tftp_socket = -1;

    g_tftp_rcv_buf = NULL;
}

int TFTP_run(void) {
    int len;
    uint16_t from_port;
    uint32_t from_ip;

    /* Timeout Process */
    if (g_resend_flag) {
        if (tftp_time_cnt >= g_timeout) {
            switch (get_tftp_state()) {
            case STATE_WRQ:						// 미구현
                break;

            case STATE_RRQ:
                send_tftp_rrq(g_filename, (uint8_t *)TRANS_BINARY, &default_tftp_opt, 1);
                break;

            case STATE_OACK:
            case STATE_DATA:
                send_tftp_ack(get_block_number());
                break;

            case STATE_ACK:						// 미구현
                break;

            default:
                break;
            }

            tftp_time_cnt = 0;
            tftp_retry_cnt++;

            if (tftp_retry_cnt >= 5) {
                init_tftp();
                g_progress_state = TFTP_FAIL;
            }
        }
    }

    /* Receive Packet Process */
    len = recv_udp_packet(g_tftp_socket, g_tftp_rcv_buf, MAX_MTU_SIZE, &from_ip, &from_port);
    if (len <= 0) {
#ifdef __TFTP_DEBUG__
        if (len < 0) {     // 0: nothing received
            DBG_PRINT(ERROR_DBG, "[%s] recv_udp_packet error\r\n", __func__);
        }
#endif
        return g_progress_state;
    }

    recv_tftp_packet(g_tftp_rcv_buf, len, from_ip, from_port);

    return g_progress_state;
}

void TFTP_read_request(uint32_t server_ip, uint8_t *filename) {
    if (memchr(filename, 0, FILE_NAME_SIZE) == NULL) {
        // the name and its terminator do not fit in g_filename
#ifdef __TFTP_DEBUG__
        DBG_PRINT(ERROR_DBG, "[%s] file name longer than %d characters\r\n", __func__, FILE_NAME_SIZE - 1);
#endif
        g_progress_state = TFTP_FAIL;
        return;
    }
    set_server_ip(server_ip);
#ifdef __TFTP_DEBUG__
    DBG_PRINT(INFO_DBG, "[%s] Set Tftp Server : %x\r\n", __func__, server_ip);
#endif

    g_progress_state = TFTP_PROGRESS;
    send_tftp_rrq(filename, (uint8_t *)TRANS_BINARY, &default_tftp_opt, 1);
}

void tftp_timeout_handler(void) {
    if (g_resend_flag) {
        tftp_time_cnt++;
    }
}
