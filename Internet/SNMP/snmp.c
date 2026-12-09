#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <stdarg.h>
#include <time.h>

#include "socket.h"
#include "snmp.h"
#include "snmp_custom.h"

/********************************************************************************************/
/* SNMP : Functions declaration                                                             */
/********************************************************************************************/
// SNMP Parsing functions
int32_t findEntry(uint8_t *oid, int32_t len);
int32_t getOID(int32_t id, uint8_t *oid, uint8_t *len);
int32_t getValue(uint8_t *vptr, int32_t vlen);
int32_t getEntry(int32_t id, uint8_t *dataType, void *ptr, int32_t *len);
int32_t setEntry(int32_t id, void *val, int32_t vlen, uint8_t dataType, int32_t index);
int32_t makeTrapVariableBindings(dataEntryType *oid_data, void *ptr, uint32_t *len);

int32_t parseSNMPMessage();

// SNMPv1 error-status values (RFC 1157) besides NO_SUCH_NAME and BAD_VALUE
#define SNMP_ERR_TOO_BIG			1
#define SNMP_ERR_GEN_ERR			5

// Debugging function
#ifdef _SNMP_DEBUG_
void dumpCode(uint8_t* header, uint8_t* tail, uint8_t *buff, int32_t len);
#endif

// Utils
void ipToByteArray(int8_t *ip, uint8_t *pDes);

/********************************************************************************************/
/* SNMP : Variable declaration                                                              */
/********************************************************************************************/
// SNMP message structures
struct messageStruct request_msg;
struct messageStruct response_msg;

// SNMP Time counter
static time_t startTime = 0;
volatile uint32_t snmp_tick_10ms = 0; //volatile uint32_t snmp_tick_1ms = 0;

// SNMP Sockets
static uint8_t SOCK_SNMP_AGENT;
static uint8_t SOCK_SNMP_TRAP;

uint8_t packet_trap[MAX_TRAPMSG_LEN] = {0,};
uint8_t errorStatus, errorIndex;


/********************************************************************************************/
/* SNMP : Time handler                                                                      */
/********************************************************************************************/
void currentUptime(void *ptr, uint8_t *len) {
    time_t curTime = getSNMPTimeTick();

    //*(uint32_t *)ptr = (uint32_t)(curTime - startTime) / 10; // calculation for 1ms tick
    *(uint32_t *)ptr = (uint32_t)(curTime - startTime); // calculation for 10ms tick
    *len = 4;
}

void SNMP_time_handler(void) {
    //snmp_tick_1ms++;
    snmp_tick_10ms++;
}

uint32_t getSNMPTimeTick(void) {
    uint32_t t;

    // Read until two reads agree: an 8- or 16-bit MCU reads the counter in
    // parts, and SNMP_time_handler() may run in between.
    do {
        t = snmp_tick_10ms;
    } while (t != snmp_tick_10ms);
    //return snmp_tick_1ms;
    return t;
}


/********************************************************************************************/
/* SNMP : Library Part                                                                      */
/********************************************************************************************/
/**
    @addtogroup snmp_module
    @{
*/

/**
    Initialize SNMP Daemon.
    This should be called just one time at first time

    @param none
    @return none
*/
void snmpd_init(uint8_t * managerIP, uint8_t * agentIP, uint8_t sn_agent, uint8_t sn_trap) {
#ifdef _SNMP_DEBUG_
    printf("\r\n - SNMP : Start SNMP Agent Daemon\r\n");
#endif
    SOCK_SNMP_AGENT = sn_agent;
    SOCK_SNMP_TRAP = sn_trap;

    if ((SOCK_SNMP_AGENT >= _WIZCHIP_SOCK_NUM_) || (SOCK_SNMP_TRAP >= _WIZCHIP_SOCK_NUM_)) {
        return;
    }

    startTime = getSNMPTimeTick(); // Start time (unit: 10ms)
    initTable(); // Settings for OID entry values

    initial_Trap(managerIP, agentIP);

    /*
        // Example Codes for SNMP Trap
        {
    		dataEntryType enterprise_oid = {0x0a, {0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0x9b, 0x19, 0x01, 0x00},
        	    									SNMPDTYPE_OBJ_ID, 0x0a, {"\x2b\x06\x01\x04\x01\x81\x9b\x19\x10\x00"},	NULL, NULL};

    		dataEntryType trap_oid1 = {8, {0x2b, 6, 1, 4, 1, 0, 11, 0}, SNMPDTYPE_OCTET_STRING, 30, {""}, NULL, NULL};
    		dataEntryType trap_oid2 = {8, {0x2b, 6, 1, 4, 1, 0, 12, 0}, SNMPDTYPE_INTEGER, 4, {""}, NULL, NULL};

    		strcpy((char *)trap_oid1.u.octetstring, "Alert!!!"); 	// String added
    		trap_oid2.u.intval = 123456;	// Integer value added

    		// Generic Trap: warmStart
    		snmp_sendTrap((void *)"192.168.0.214", (void *)"192.168.0.112", (void *)"public", enterprise_oid, SNMPTRAP_WARMSTART, 0, 0);

    		// Enterprise-Specific Trap
    		snmp_sendTrap((void *)"192.168.0.214", (void *)"192.168.0.112", (void *)"public", enterprise_oid, 6, 0, 2, &trap_oid1, &trap_oid2);
    	}
    */
}


/*
    Reads and drops the rest of a datagram that did not fit in request_msg.
    Returns 1 if there was a rest.
*/
static uint8_t snmp_drop_rest(void) {
    uint16_t rest = 0;
    uint8_t addr[16];
    uint16_t port;
    uint8_t dropped;
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
    uint8_t addr_len;
#endif

    getsockopt(SOCK_SNMP_AGENT, SO_REMAINSIZE, &rest);
    dropped = (uint8_t)(rest != 0);
    while (rest != 0) {
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
        if (recvfrom(SOCK_SNMP_AGENT, request_msg.buffer, (rest < MAX_SNMPMSG_LEN) ? rest : MAX_SNMPMSG_LEN, addr, &port, &addr_len) <= 0) {
#else
        if (recvfrom(SOCK_SNMP_AGENT, request_msg.buffer, (rest < MAX_SNMPMSG_LEN) ? rest : MAX_SNMPMSG_LEN, addr, &port) <= 0) {
#endif
            break;
        }
        rest = 0;
        getsockopt(SOCK_SNMP_AGENT, SO_REMAINSIZE, &rest);
    }
    return dropped;
}


/**
    SNMP Process Handler.
    UDP Socket and SNMP Agent transaction handling.

    @param none
    @return none
*/

int32_t snmpd_run(void) {
    int32_t ret;
    int32_t len = 0;

    uint8_t svr_addr[6];
    uint16_t  svr_port;
#if 1
    // 20231019 taylor
    uint8_t addr_len;
#endif

    if (SOCK_SNMP_AGENT >= _WIZCHIP_SOCK_NUM_) {
        return -99;
    }

    switch (getSn_SR(SOCK_SNMP_AGENT)) {
    case SOCK_UDP :
        if (getSn_RX_RSR(SOCK_SNMP_AGENT) > 0) {
            // Read at most one request buffer. A longer datagram is read to
            // its end and dropped, and so is a failed read.
#if 1
            // 20231019 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
            len = recvfrom(SOCK_SNMP_AGENT, request_msg.buffer, MAX_SNMPMSG_LEN, svr_addr, &svr_port, &addr_len);
#else
            len = recvfrom(SOCK_SNMP_AGENT, request_msg.buffer, MAX_SNMPMSG_LEN, svr_addr, &svr_port);
#endif
#else
            len = recvfrom(SOCK_SNMP_AGENT, request_msg.buffer, MAX_SNMPMSG_LEN, svr_addr, &svr_port);
#endif
            request_msg.len = (snmp_drop_rest() || (len < 0)) ? 0 : len;
        } else {
            request_msg.len = 0;
        }

        if (request_msg.len > 0) {
#ifdef _SNMP_DEBUG_
            dumpCode((void *)"\r\n[Request]\r\n", (void *)"\r\n", request_msg.buffer, request_msg.len);
#endif
            // Initialize
            request_msg.index = 0;
            response_msg.index = 0;
            errorStatus = errorIndex = 0;
            memset(response_msg.buffer, 0x00, MAX_SNMPMSG_LEN);

            // Received message parsing and send response process
            if (parseSNMPMessage() != -1) {
#if 1
                // 20231016 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
                sendto(SOCK_SNMP_AGENT, response_msg.buffer, response_msg.index, svr_addr, svr_port, 4);
#else
                sendto(SOCK_SNMP_AGENT, response_msg.buffer, response_msg.index, svr_addr, svr_port);
#endif
#else
                sendto(SOCK_SNMP_AGENT, response_msg.buffer, response_msg.index, svr_addr, svr_port);
#endif
            }

#ifdef _SNMP_DEBUG_
            dumpCode((void *)"\r\n[Response]\r\n", (void *)"\r\n", response_msg.buffer, response_msg.index);
#endif
        }
        break;

    case SOCK_CLOSED :
        if ((ret = socket(SOCK_SNMP_AGENT, Sn_MR_UDP, PORT_SNMP_AGENT, 0x00)) != SOCK_SNMP_AGENT) {
            return ret;
        }
#ifdef _SNMP_DEBUG_
        printf(" - [%d] UDP Socket for SNMP Agent, port [%d]\r\n", SOCK_SNMP_AGENT, PORT_SNMP_AGENT);
#endif
        break;

    default :
        break;
    }


    return 1;
}


int32_t findEntry(uint8_t *oid, int32_t len) {
    int32_t i;

    for (i = 0 ; i < maxData ; i++) {
        if (len == snmpData[i].oidlen) {
            if (!memcmp(snmpData[i].oid, oid, len)) {
                return (i);
            }
        }
    }

    return OID_NOT_FOUND;
}


/*
    Compares two BER-encoded object identifiers sub-identifier by
    sub-identifier, the order that GETNEXT follows (RFC 1157 4.1.3): below 0,
    0 or above 0. An OID comes before the OIDs it is a prefix of. Comparing the
    encoded bytes would not do: 16383 is FF 7F and 16384 is 81 80 00.
*/
static int32_t oidCompare(const uint8_t *a, int32_t alen, const uint8_t *b, int32_t blen) {
    int32_t i = 0, j = 0;

    while ((i < alen) && (j < blen)) {
        uint32_t x = 0, y = 0;
        do {
            x = (x << 7) | (a[i] & 0x7F);
        } while ((a[i++] & 0x80) && (i < alen));
        do {
            y = (y << 7) | (b[j] & 0x7F);
        } while ((b[j++] & 0x80) && (j < blen));
        if (x != y) {
            return (x < y) ? -1 : 1;
        }
    }
    return (int32_t)(i < alen) - (int32_t)(j < blen);
}


/* Length of the OID of entry id, at most the size of its array. */
static int32_t entryOidLen(int32_t id) {
    return (snmpData[id].oidlen > MAX_OID) ? MAX_OID : snmpData[id].oidlen;
}


/*
    The entry whose OID is the smallest one after oid, or OID_NOT_FOUND. The
    table needs no particular order, and oid need not be in it.
*/
static int32_t findNextEntry(const uint8_t *oid, int32_t len) {
    int32_t i, next = OID_NOT_FOUND;

    for (i = 0 ; i < maxData ; i++) {
        if ((oidCompare(snmpData[i].oid, entryOidLen(i), oid, len) > 0) &&
                ((next == OID_NOT_FOUND) ||
                 (oidCompare(snmpData[i].oid, entryOidLen(i), snmpData[next].oid, entryOidLen(next)) < 0))) {
            next = i;
        }
    }
    return next;
}


int32_t getOID(int32_t id, uint8_t *oid, uint8_t *len) {
    int32_t j;

    if (!((id >= 0) && (id < maxData))) {
        return INVALID_ENTRY_ID;
    }

    *len = snmpData[id].oidlen;

    for (j = 0 ; j < *len ; j++) {
        oid[j] = snmpData[id].oid[j];
    }

    return SNMP_SUCCESS;
}


int32_t getValue(uint8_t *vptr, int32_t vlen) {
    int32_t index = 0;
    // unsigned: a signed shift overflows on a 4-byte value from 0x80000000 (undefined behaviour)
    uint32_t value = 0;

    while (index < vlen) {
        value = (value << 8) | vptr[index++];
    }

    return (int32_t)value;
}


int32_t getEntry(int32_t id, uint8_t *dataType, void *ptr, int32_t *len) {
    uint8_t * ptr_8;
    int32_t value;

    uint8_t * string;
    int32_t j;

    if (!((id >= 0) && (id < maxData))) {
        return INVALID_ENTRY_ID;
    }

    *dataType = snmpData[id].dataType;

    switch (*dataType) {
    case SNMPDTYPE_OCTET_STRING :
    case SNMPDTYPE_OBJ_ID : {
        string = ptr;

        if (snmpData[id].getfunction != NULL) {
            snmpData[id].getfunction((void *)&snmpData[id].u.octetstring, &snmpData[id].dataLen);
        }

        if ((*dataType) == SNMPDTYPE_OCTET_STRING) {
            // the string ends at its terminator or at the end of the entry
            for (j = 0 ; (j < MAX_STRING) && (snmpData[id].u.octetstring[j] != 0) ; j++) {
            }
            snmpData[id].dataLen = (uint8_t)j;
        }

        *len = snmpData[id].dataLen;
        if (*len > MAX_STRING) {
            *len = MAX_STRING;
        }
        for (j = 0 ; j < *len ; j++) {
            string[j] = snmpData[id].u.octetstring[j];
        }
    }
    break;

    case SNMPDTYPE_INTEGER :
    case SNMPDTYPE_TIME_TICKS :
    case SNMPDTYPE_COUNTER :
    case SNMPDTYPE_GAUGE : {
        if (snmpData[id].getfunction != NULL) {
            snmpData[id].getfunction((void *)&snmpData[id].u.intval, &snmpData[id].dataLen);
        }

        if ((snmpData[id].dataLen) && (snmpData[id].dataLen <= sizeof(uint32_t))) {
            *len = snmpData[id].dataLen;
        } else {
            *len = sizeof(uint32_t);
        }

        /*
            // Original code (IAR, STM32)
            // This code is not working in NXP+LPCXpresso (32-bit pointer operation error)
            value = (int32_t *)ptr;
            value = HTONL(snmpData[id].u.intval);
        */

        ptr_8 = ptr;
        //value = HTONL(snmpData[id].u.intval); // Endian convert when processing 32bit pointer operation
        value = snmpData[id].u.intval;

        for (j = 0 ; j < *len ; j++) {
            ptr_8[j] = (uint8_t)((value >> ((*len - j - 1) * 8)));
        }
    }
    break;

    default :
        return INVALID_DATA_TYPE;
    }

    return SNMP_SUCCESS;
}


/*
    Checks that a SET value of dataType and vlen bytes fits entry id: the same
    type, a string of at most MAX_STRING - 1 bytes (it is kept with a
    terminator), an object identifier of at most MAX_STRING bytes, or an
    integer of 1 to 4 bytes.
*/
static int32_t checkSetValue(int32_t id, uint8_t dataType, int32_t vlen) {
    if (snmpData[id].dataType != dataType) {
        return INVALID_DATA_TYPE;
    }

    switch (dataType) {
    case SNMPDTYPE_OCTET_STRING :
        return (vlen < MAX_STRING) ? SNMP_SUCCESS : ILLEGAL_LENGTH;

    case SNMPDTYPE_OBJ_ID :
        return (vlen <= MAX_STRING) ? SNMP_SUCCESS : ILLEGAL_LENGTH;

    case SNMPDTYPE_INTEGER :
    case SNMPDTYPE_TIME_TICKS :
    case SNMPDTYPE_COUNTER :
    case SNMPDTYPE_GAUGE :
        return ((vlen >= 1) && (vlen <= (int32_t)sizeof(uint32_t))) ? SNMP_SUCCESS : ILLEGAL_LENGTH;

    default :
        return INVALID_DATA_TYPE;
    }
}


int32_t setEntry(int32_t id, void *val, int32_t vlen, uint8_t dataType, int32_t index) {

    int32_t retStatus = OID_NOT_FOUND;
    int32_t j;

    if (!((id >= 0) && (id < maxData))) {
        return INVALID_ENTRY_ID;
    }

    retStatus = checkSetValue(id, dataType, vlen);
    if (retStatus != SNMP_SUCCESS) {
        errorStatus = BAD_VALUE;
        errorIndex = index;
        return retStatus;
    }

    switch (snmpData[id].dataType) {
    case SNMPDTYPE_OCTET_STRING :
    case SNMPDTYPE_OBJ_ID : {
        uint8_t *string = val;
        for (j = 0 ; j < vlen ; j++) {
            snmpData[id].u.octetstring[j] = string[j];
        }
        if (vlen < MAX_STRING) {
            snmpData[id].u.octetstring[vlen] = 0;
        }
        snmpData[id].dataLen = vlen;
    }
    retStatus = SNMP_SUCCESS;
    break;

    case SNMPDTYPE_INTEGER :
    case SNMPDTYPE_TIME_TICKS :
    case SNMPDTYPE_COUNTER :
    case SNMPDTYPE_GAUGE : {
        const uint8_t *bytes = val;
        uint32_t value = (uint32_t)getValue((uint8_t *)val, vlen);

        /*
            An INTEGER is a signed two's-complement value: a SET of fewer than
            4 bytes with the top bit of its first byte set is negative (0xFB is
            -5, not 251). TimeTicks, Counter and Gauge are unsigned and stay
            as read. checkSetValue() has limited vlen to 1..4.
        */
        if ((snmpData[id].dataType == SNMPDTYPE_INTEGER) && (vlen < (int32_t)sizeof(uint32_t)) && (bytes[0] & 0x80)) {
            value |= 0xFFFFFFFFu << (vlen * 8);
        }

        snmpData[id].u.intval = value;
        snmpData[id].dataLen = vlen;

        if (snmpData[id].setfunction != NULL) {
            snmpData[id].setfunction(snmpData[id].u.intval);
        }

    }
    retStatus = SNMP_SUCCESS;
    break;

    default :
        retStatus = INVALID_DATA_TYPE;
        break;

    }

    return retStatus;
}


/*
    Reads the TLV that starts at request_msg.buffer[index] and must end at or
    before limit. The length is in the short form or in the long form with one
    or two bytes. Returns 0, or -1 when the TLV is malformed or does not fit.
*/
static int32_t readTLV(int32_t index, int32_t limit, tlvStructType *tlv) {
    const uint8_t *msg = request_msg.buffer;
    int32_t i = index + 1;
    int32_t len, n;

    if ((index < 0) || (limit > request_msg.len) || (limit - index < 2)) {
        return -1;
    }

    len = msg[i++];
    if (len & 0x80) {
        n = len & 0x7f;
        if ((n == 0) || (n > 2) || (n > limit - i)) {
            return -1;      // indefinite form, or longer than any request
        }
        len = 0;
        while (n--) {
            len = (len << 8) | msg[i++];
        }
    }
    if (len > limit - i) {
        return -1;
    }

    tlv->start = index;
    tlv->len = len;
    tlv->vstart = i;
    tlv->nstart = i + len;
    return 0;
}


/*
    Reads the variable binding at index: SEQUENCE { name OBJECT IDENTIFIER,
    value }, which must end at or before limit. Returns 0 or -1.
*/
static int32_t readVarBind(int32_t index, int32_t limit, tlvStructType *vb, tlvStructType *name, tlvStructType *value) {
    const uint8_t *msg = request_msg.buffer;

    if (readTLV(index, limit, vb) || (msg[vb->start] != SNMPDTYPE_SEQUENCE)) {
        return -1;
    }
    if (readTLV(vb->vstart, vb->nstart, name) || (msg[name->start] != SNMPDTYPE_OBJ_ID)) {
        return -1;
    }
    if (readTLV(name->nstart, vb->nstart, value) || (value->nstart != vb->nstart)) {
        return -1;
    }
    return 0;
}


/* Size of a BER length field for len (len < 65536). */
static int32_t lengthSize(int32_t len) {
    return (len < 0x80) ? 1 : ((len < 0x100) ? 2 : 3);
}


/* Writes a BER length field. Returns its size. */
static int32_t putLength(uint8_t *p, int32_t len) {
    if (len < 0x80) {
        p[0] = (uint8_t)len;
        return 1;
    }
    if (len < 0x100) {
        p[0] = 0x81;
        p[1] = (uint8_t)len;
        return 2;
    }
    p[0] = 0x82;
    p[1] = (uint8_t)(len >> 8);
    p[2] = (uint8_t)len;
    return 3;
}


/* Size of the INTEGER TLV that putSmallInt() writes for v. */
static int32_t smallIntSize(uint8_t v) {
    return (v < 0x80) ? 3 : 4;
}


/* Writes v (0 to 255) as an INTEGER TLV. Returns its size. */
static int32_t putSmallInt(uint8_t *p, uint8_t v) {
    p[0] = SNMPDTYPE_INTEGER;
    if (v < 0x80) {
        p[1] = 1;
        p[2] = v;
        return 3;
    }
    p[1] = 2;
    p[2] = 0;
    p[3] = v;
    return 4;
}


// Parts of a request that its response copies
typedef struct {
    tlvStructType version;
    tlvStructType community;
    tlvStructType reqid;
    tlvStructType vbl;
} snmpRequestType;


/*
    Returns the size of the response header (everything before the contents
    of the variable-bindings list) for vlen bytes of bindings, and the PDU
    and message lengths.
*/
static int32_t responseHeaderSize(const snmpRequestType *rq, int32_t vlen, uint8_t errStat, uint8_t errIdx,
                                  int32_t *pduLen, int32_t *msgLen) {
    int32_t verSize = rq->version.nstart - rq->version.start;
    int32_t comSize = rq->community.nstart - rq->community.start;
    int32_t ridSize = rq->reqid.nstart - rq->reqid.start;

    *pduLen = ridSize + smallIntSize(errStat) + smallIntSize(errIdx) + 1 + lengthSize(vlen) + vlen;
    *msgLen = verSize + comSize + 1 + lengthSize(*pduLen) + *pduLen;
    return 1 + lengthSize(*msgLen) + *msgLen - vlen;
}


/*
    Puts the response header in front of the vlen bytes of variable bindings
    at response_msg.buffer[vstart], and moves the response to the start of the
    buffer. The header repeats the version, community and request-id of the
    request. Returns 0, or -1 when the header does not fit before vstart.
*/
static int32_t finishResponse(const snmpRequestType *rq, int32_t vstart, int32_t vlen, uint8_t errStat, uint8_t errIdx) {
    uint8_t *r = response_msg.buffer;
    const uint8_t *q = request_msg.buffer;
    int32_t pduLen, msgLen, start, p, n;

    start = vstart - responseHeaderSize(rq, vlen, errStat, errIdx, &pduLen, &msgLen);
    if ((start < 0) || (vstart + vlen > MAX_SNMPMSG_LEN)) {
        return -1;
    }

    p = start;
    r[p++] = SNMPDTYPE_SEQUENCE;
    p += putLength(&r[p], msgLen);
    n = rq->version.nstart - rq->version.start;
    memcpy(&r[p], &q[rq->version.start], n);
    p += n;
    n = rq->community.nstart - rq->community.start;
    memcpy(&r[p], &q[rq->community.start], n);
    p += n;
    r[p++] = GET_RESPONSE;
    p += putLength(&r[p], pduLen);
    n = rq->reqid.nstart - rq->reqid.start;
    memcpy(&r[p], &q[rq->reqid.start], n);
    p += n;
    p += putSmallInt(&r[p], errStat);
    p += putSmallInt(&r[p], errIdx);
    r[p++] = SNMPDTYPE_SEQUENCE_OF;
    p += putLength(&r[p], vlen);

    response_msg.index = vstart + vlen - start;
    if (start != 0) {
        memmove(r, &r[start], response_msg.index);
    }
    return 0;
}


/*
    Builds a response with the request's variable bindings unchanged, as
    RFC 1157 asks for SET and for every error. Returns 0 or -1.
*/
static int32_t copyResponse(const snmpRequestType *rq, uint8_t errStat, uint8_t errIdx) {
    int32_t pduLen, msgLen;
    int32_t hdr = responseHeaderSize(rq, rq->vbl.len, errStat, errIdx, &pduLen, &msgLen);

    if (hdr + rq->vbl.len > MAX_SNMPMSG_LEN) {
        return -1;
    }
    memcpy(&response_msg.buffer[hdr], &request_msg.buffer[rq->vbl.vstart], rq->vbl.len);
    return finishResponse(rq, hdr, rq->vbl.len, errStat, errIdx);
}


/*
    Parses the request in request_msg and builds the response in
    response_msg (response_msg.index bytes). Returns 0, or -1 when the
    request is malformed, is not an SNMPv1 GET, GETNEXT or SET, or has another
    community; then nothing is sent.
*/
int32_t parseSNMPMessage() {
    const uint8_t *q = request_msg.buffer;
    uint8_t *r = response_msg.buffer;
    tlvStructType msg, pdu, tlv, vb, name, value;
    snmpRequestType rq;
    int32_t reqType, index, n, id, out, hdr, size, vlen;
    uint8_t dataType;
    uint8_t val[MAX_STRING];

    // SEQUENCE { version, community, PDU }
    if (readTLV(0, request_msg.len, &msg) || (q[msg.start] != SNMPDTYPE_SEQUENCE_OF)) {
        return -1;
    }
    if (readTLV(msg.vstart, msg.nstart, &rq.version) || (q[rq.version.start] != SNMPDTYPE_INTEGER) ||
            (rq.version.len != 1) || (q[rq.version.vstart] != SNMP_V1)) {
        return -1;
    }
    if (readTLV(rq.version.nstart, msg.nstart, &rq.community) || (q[rq.community.start] != SNMPDTYPE_OCTET_STRING) ||
            (rq.community.len != (int32_t)COMMUNITY_SIZE) ||
            memcmp(&q[rq.community.vstart], (int8_t *)COMMUNITY, COMMUNITY_SIZE)) {
        return -1;
    }
    if (readTLV(rq.community.nstart, msg.nstart, &pdu)) {
        return -1;
    }
    reqType = q[pdu.start];
    if (!VALID_REQUEST(reqType)) {
        return -1;
    }

    // PDU { request-id, error-status, error-index, variable-bindings }
    if (readTLV(pdu.vstart, pdu.nstart, &rq.reqid) || (q[rq.reqid.start] != SNMPDTYPE_INTEGER) || (rq.reqid.len == 0)) {
        return -1;
    }
    if (readTLV(rq.reqid.nstart, pdu.nstart, &tlv) || (q[tlv.start] != SNMPDTYPE_INTEGER)) {
        return -1;
    }
    if (readTLV(tlv.nstart, pdu.nstart, &tlv) || (q[tlv.start] != SNMPDTYPE_INTEGER)) {
        return -1;
    }
    if (readTLV(tlv.nstart, pdu.nstart, &rq.vbl) || (q[rq.vbl.start] != SNMPDTYPE_SEQUENCE_OF)) {
        return -1;
    }

    // every binding must be well formed before anything is answered or set
    for (index = rq.vbl.vstart ; index < rq.vbl.nstart ; index = vb.nstart) {
        if (readVarBind(index, rq.vbl.nstart, &vb, &name, &value)) {
            return -1;
        }
    }

    if (reqType == SET_REQUEST) {
        // A SET is applied whole or not at all (RFC 1157 4.1.5): check every
        // binding first.
        n = 0;
        for (index = rq.vbl.vstart ; index < rq.vbl.nstart ; index = vb.nstart, n++) {
            readVarBind(index, rq.vbl.nstart, &vb, &name, &value);
            id = findEntry((uint8_t *)&q[name.vstart], name.len);
            if (id == OID_NOT_FOUND) {
                errorStatus = NO_SUCH_NAME;
                errorIndex = n;
                break;
            }
            if (checkSetValue(id, q[value.start], value.len) != SNMP_SUCCESS) {
                errorStatus = BAD_VALUE;
                errorIndex = n;
                break;
            }
        }
        n = 0;
        for (index = rq.vbl.vstart ; (errorStatus == 0) && (index < rq.vbl.nstart) ; index = vb.nstart, n++) {
            readVarBind(index, rq.vbl.nstart, &vb, &name, &value);
            id = findEntry((uint8_t *)&q[name.vstart], name.len);
            setEntry(id, (void *)&q[value.vstart], value.len, q[value.start], n);
        }
        return copyResponse(&rq, errorStatus, errorStatus ? (uint8_t)(errorIndex + 1) : 0);
    }

    // GET and GETNEXT: the bindings are built after room for the largest header
    hdr = 4 + (rq.version.nstart - rq.version.start) + (rq.community.nstart - rq.community.start) + 4 +
          (rq.reqid.nstart - rq.reqid.start) + 4 + 4 + 4;
    out = hdr;
    n = 0;
    for (index = rq.vbl.vstart ; index < rq.vbl.nstart ; index = vb.nstart, n++) {
        readVarBind(index, rq.vbl.nstart, &vb, &name, &value);
        if (reqType == GET_NEXT_REQUEST) {
            // the entry with the next OID; the named one need not exist
            id = findNextEntry((uint8_t *)&q[name.vstart], name.len);
        } else {
            id = findEntry((uint8_t *)&q[name.vstart], name.len);
        }
        if (id == OID_NOT_FOUND) {
            errorStatus = NO_SUCH_NAME;
            errorIndex = n;
            break;
        }
        if ((snmpData[id].oidlen > MAX_OID) || (getEntry(id, &dataType, val, &vlen) != SNMP_SUCCESS)) {
            errorStatus = SNMP_ERR_GEN_ERR;
            errorIndex = n;
            break;
        }

        size = 2 + snmpData[id].oidlen + 1 + lengthSize(vlen) + vlen;   // contents of the binding
        if (1 + lengthSize(size) + size > MAX_SNMPMSG_LEN - out) {
            errorStatus = SNMP_ERR_TOO_BIG;
            break;
        }
        r[out++] = SNMPDTYPE_SEQUENCE;
        out += putLength(&r[out], size);
        r[out++] = SNMPDTYPE_OBJ_ID;
        r[out++] = snmpData[id].oidlen;
        memcpy(&r[out], snmpData[id].oid, snmpData[id].oidlen);
        out += snmpData[id].oidlen;
        r[out++] = dataType;
        out += putLength(&r[out], vlen);
        memcpy(&r[out], val, vlen);
        out += vlen;
    }

    if (errorStatus == SNMP_ERR_TOO_BIG) {
        return copyResponse(&rq, SNMP_ERR_TOO_BIG, 0);
    }
    if (errorStatus) {
        return copyResponse(&rq, errorStatus, (uint8_t)(errorIndex + 1));
    }
    return finishResponse(&rq, hdr, out - hdr, 0, 0);
}

void ipToByteArray(int8_t *ip, uint8_t *pDes) {
    uint32_t i, ip1 = 0, ip2 = 0, ip3 = 0, ip4 = 0;
    int8_t buff[32];
    uint32_t len = (uint32_t)strlen((char const*)ip);
    if (len >= sizeof(buff)) {
        pDes[0] = pDes[1] = pDes[2] = pDes[3] = 0;     // not an IPv4 address
        return;
    }
    strcpy((char *)buff, (char const*)ip);

    for (i = 0; i < len; i++) {
        if (buff[i] == '.') {
            buff[i] = ' ';
        }
    }

    sscanf((char const*)buff, "%u %u %u %u", &ip1, &ip2, &ip3, &ip4);
    pDes[0] = ip1; pDes[1] = ip2; pDes[2] = ip3; pDes[3] = ip4;
}


/*
    Returns the number of bytes makeTrapVariableBindings() writes for
    oid_data, or -1 when the entry cannot be sent.
*/
static int32_t trapBindingSize(const dataEntryType *oid_data) {
    int32_t vlen;

    if (oid_data->oidlen > MAX_OID) {
        return -1;
    }
    switch (oid_data->dataType) {
    case SNMPDTYPE_OCTET_STRING :
        for (vlen = 0 ; (vlen < MAX_STRING) && (oid_data->u.octetstring[vlen] != 0) ; vlen++) {
        }
        break;
    case SNMPDTYPE_OBJ_ID :
        vlen = oid_data->dataLen;
        if (vlen > MAX_STRING) {
            return -1;
        }
        break;
    case SNMPDTYPE_INTEGER :
    case SNMPDTYPE_TIME_TICKS :
    case SNMPDTYPE_COUNTER :
    case SNMPDTYPE_GAUGE :
        vlen = 4;
        break;
    default :
        return -1;
    }
    // at most 2 + 2 + MAX_OID + 2 + MAX_STRING bytes: every length fits in one byte
    return 4 + oid_data->oidlen + 2 + vlen;
}


int32_t makeTrapVariableBindings(dataEntryType *oid_data, void *ptr, uint32_t *len) {
    uint32_t j;
    int32_t size = trapBindingSize(oid_data);

    if (size < 0) {
        return INVALID_DATA_TYPE;
    }

    ((uint8_t*)ptr)[0] = 0x30;
    ((uint8_t*)ptr)[1] = (uint8_t)(size - 2);
    ((uint8_t*)ptr)[2] = 0x06;
    ((uint8_t*)ptr)[3] = oid_data->oidlen;

    for (j = 0 ; j < oid_data->oidlen ; j++) {
        ((uint8_t*)ptr)[j + 4] = oid_data->oid[j];
    }

    switch (oid_data->dataType) {
    case SNMPDTYPE_OCTET_STRING :
    case SNMPDTYPE_OBJ_ID : {
        uint8_t *string = &((uint8_t*)ptr)[4 + oid_data->oidlen + 2];

        if (oid_data->dataType == SNMPDTYPE_OCTET_STRING) {
            oid_data->dataLen = (uint8_t)(size - (4 + oid_data->oidlen + 2));
        }
        for (j = 0 ; j < oid_data->dataLen ; j++) {
            string[j] = oid_data->u.octetstring[j];
        }

        ((uint8_t*)ptr)[4 + oid_data->oidlen] = oid_data->dataType;
        ((uint8_t*)ptr)[4 + oid_data->oidlen + 1] = oid_data->dataLen;
        *len = (uint32_t)size;
    }
    break;

    case SNMPDTYPE_INTEGER :
    case SNMPDTYPE_TIME_TICKS :
    case SNMPDTYPE_COUNTER :
    case SNMPDTYPE_GAUGE : {
        uint8_t *value = &((uint8_t*)ptr)[4 + oid_data->oidlen + 2];

        oid_data->dataLen = 4;

        // network order, one byte at a time (the value need not be aligned)
        value[0] = (uint8_t)(oid_data->u.intval >> 24);
        value[1] = (uint8_t)(oid_data->u.intval >> 16);
        value[2] = (uint8_t)(oid_data->u.intval >> 8);
        value[3] = (uint8_t)(oid_data->u.intval);

        ((uint8_t*)ptr)[4 + oid_data->oidlen] = oid_data->dataType;
        ((uint8_t*)ptr)[4 + oid_data->oidlen + 1] = oid_data->dataLen;
        *len = (uint32_t)size;
    }
    break;

    default :
        return INVALID_DATA_TYPE;
    }

    return SNMP_SUCCESS;
}


/*
    Bytes of v as a BER INTEGER or TimeTicks content: the shortest big-endian
    form whose first bit is 0, since v is not negative (1 to 5 bytes).
*/
static int32_t uintSize(uint32_t v) {
    int32_t n = 1;

    while ((n < 5) && ((v >> (8 * n - 1)) != 0)) {
        n++;
    }
    return n;
}


/* Writes tag, length and v as uintSize(v) bytes. Returns the bytes written. */
static int32_t putUint(uint8_t *p, uint8_t tag, uint32_t v) {
    int32_t n = uintSize(v), i;

    p[0] = tag;
    p[1] = (uint8_t)n;
    for (i = 0; i < n; i++) {
        p[2 + i] = (n - 1 - i < 4) ? (uint8_t)(v >> (8 * (n - 1 - i))) : 0;
    }
    return 2 + n;
}


int32_t snmp_sendTrap(uint8_t * managerIP, uint8_t * agentIP, int8_t* community, dataEntryType enterprise_oid, uint32_t genericTrap, uint32_t specificTrap, uint32_t va_count, ...) {
    uint32_t i;
    int32_t packet_index = 0;
    int32_t comLen, size, vlen = 0, pduLen, msgLen;
    uint32_t timeStamp = (uint32_t)(getSNMPTimeTick() - startTime);     // sysUpTime, 10 ms units

    va_list ap;
    uint32_t length_buff = 0;

    comLen = (int32_t)strlen((char const*)community);
    // specific-trap is an INTEGER: a manager that reads it as a signed 32-bit
    // value rejects the 5-byte form that a code above 0x7FFFFFFF would need.
    if ((comLen > MAX_TRAPMSG_LEN) || (enterprise_oid.oidlen > MAX_OID) || (specificTrap > 0x7FFFFFFFUL)) {
        return -1;
    }

    // size of the variable bindings; the trap must fit in packet_trap
    va_start(ap, va_count);
    for (i = 0; i < va_count; i++) {
        size = trapBindingSize(va_arg(ap, dataEntryType*));
        if ((size < 0) || (size > MAX_TRAPMSG_LEN - vlen)) {
            va_end(ap);
            return -1;
        }
        vlen += size;
    }
    va_end(ap);

    pduLen = (2 + enterprise_oid.oidlen) + 6 + (2 + uintSize(genericTrap)) + (2 + uintSize(specificTrap)) +
             (2 + uintSize(timeStamp)) + 1 + lengthSize(vlen) + vlen;
    msgLen = 3 + 1 + lengthSize(comLen) + comLen + 1 + lengthSize(pduLen) + pduLen;
    if (1 + lengthSize(msgLen) + msgLen > MAX_TRAPMSG_LEN) {
        return -1;
    }

    //SNMP Trap packet generation
    packet_trap[packet_index++] = 0x30; // ASN.1 Header
    packet_index += putLength(&packet_trap[packet_index], msgLen);

    packet_trap[packet_index++] = 0x02; // Version
    packet_trap[packet_index++] = 0x01;
    packet_trap[packet_index++] = 0x00;

    packet_trap[packet_index++] = 0x04; // Community
    packet_index += putLength(&packet_trap[packet_index], comLen);
    memcpy(&(packet_trap[packet_index]), community, comLen);
    packet_index += comLen;

    packet_trap[packet_index++] = 0xa4; // trap
    packet_index += putLength(&packet_trap[packet_index], pduLen);

    packet_trap[packet_index++] = 0x06; // enterprise_oid
    packet_trap[packet_index++] = enterprise_oid.oidlen;
    for (i = 0; i < enterprise_oid.oidlen; i++) {
        packet_trap[packet_index++] = enterprise_oid.oid[i];
    }

    packet_trap[packet_index++] = 0x40; // agent ip
    packet_trap[packet_index++] = 0x04;
    packet_trap[packet_index++] = agentIP[0];
    packet_trap[packet_index++] = agentIP[1];
    packet_trap[packet_index++] = agentIP[2];
    packet_trap[packet_index++] = agentIP[3];

    packet_index += putUint(&packet_trap[packet_index], 0x02, genericTrap);         // Generic Trap
    packet_index += putUint(&packet_trap[packet_index], 0x02, specificTrap);        // Specific Trap
    packet_index += putUint(&packet_trap[packet_index], SNMPDTYPE_TIME_TICKS, timeStamp);   // Timestamp

    packet_trap[packet_index++] = 0x30; // Sequence of variable-bindings
    packet_index += putLength(&packet_trap[packet_index], vlen);

    // variable-bindings
    {
        va_start(ap, va_count);

        for (i = 0; i < va_count; i++) {
            dataEntryType* fff = va_arg(ap, dataEntryType*);
            makeTrapVariableBindings(fff, &(packet_trap[packet_index]), &length_buff);
            packet_index = packet_index + length_buff;
        }

        va_end(ap);
    }

    // Send SNMP Trap Packet to NMS
    {
        socket(SOCK_SNMP_TRAP, Sn_MR_UDP, PORT_SNMP_TRAP, 0);
#if 1
        // 20231016 taylor//teddy 240122
#if ((_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300))
        sendto(SOCK_SNMP_TRAP, packet_trap, packet_index, managerIP, PORT_SNMP_TRAP, 4);
#else
        sendto(SOCK_SNMP_TRAP, packet_trap, packet_index, managerIP, PORT_SNMP_TRAP);
#endif
#else
        sendto(SOCK_SNMP_TRAP, packet_trap, packet_index, managerIP, PORT_SNMP_TRAP);
#endif

        close(SOCK_SNMP_TRAP);
        return 0;
    }
}

#ifdef _SNMP_DEBUG_
void dumpCode(uint8_t* header, uint8_t* tail, uint8_t *buff, int32_t len) {
    int i;

    printf((char const*)header);

    for (i = 0; i < len; i++) {
        if (i % 16 == 0)	{
            printf("0x%04x : ", i);
        }
        printf("%02x ", buff[i]);

        if (i % 16 - 15 == 0) {
            int j;
            printf("  ");
            for (j = i - 15; j <= i; j++) {
                if (isprint(buff[j]))	{
                    printf("%c", buff[j]);
                } else {
                    printf(".");
                }
            }
            printf("\r\n");
        }
    }

    if (i % 16 != 0) {
        int j;
        int spaces = (len - i + 16 - i % 16) * 3 + 2;
        for (j = 0; j < spaces; j++) {
            printf(" ");
        }
        for (j = i - i % 16; j < len; j++) {
            if (isprint(buff[j]))	{
                printf("%c", buff[j]);
            } else {
                printf(".");
            }
        }
    }
    printf((char const*)tail);
}
#endif

