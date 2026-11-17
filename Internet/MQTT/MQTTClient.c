/*******************************************************************************
    Copyright (c) 2014, 2015 IBM Corp.

    All rights reserved. This program and the accompanying materials
    are made available under the terms of the Eclipse Public License v1.0
    and Eclipse Distribution License v1.0 which accompany this distribution.

    The Eclipse Public License is available at
      http://www.eclipse.org/legal/epl-v10.html
    and the Eclipse Distribution License is available at
     http://www.eclipse.org/org/documents/edl-v10.php.

    Contributors:
      Allan Stockdill-Mander/Ian Craggs - initial API and implementation and/or initial documentation
 *******************************************************************************/
#include <string.h>

#include "MQTTClient.h"

static void NewMessageData(MessageData* md, MQTTString* aTopicName, MQTTMessage* aMessage) {
    md->topicName = aTopicName;
    md->message = aMessage;
}


static int getNextPacketId(MQTTClient *c) {
    return c->next_packetid = (c->next_packetid == MAX_PACKET_ID) ? 1 : c->next_packetid + 1;
}


static int sendPacket(MQTTClient* c, int length, Timer* timer) {
    int rc = FAILURE,
        sent = 0;

    while (sent < length && !TimerIsExpired(timer)) {
        rc = c->ipstack->mqttwrite(c->ipstack, &c->buf[sent], length - sent, TimerLeftMS(timer));
        if (rc < 0) { // there was an error writing the data
            break;
        }
        sent += rc;
    }
    if (sent == length) {
        TimerCountdown(&c->ping_timer, c->keepAliveInterval); // record the fact that we have successfully sent the packet
        rc = SUCCESSS;
    } else {
        rc = FAILURE;
    }
    return rc;
}


void MQTTClientInit(MQTTClient* c, Network* network, unsigned int command_timeout_ms,
                    unsigned char* sendbuf, size_t sendbuf_size, unsigned char* readbuf, size_t readbuf_size) {
    int i;
    c->ipstack = network;

    for (i = 0; i < MAX_MESSAGE_HANDLERS; ++i) {
        c->messageHandlers[i].topicFilter = 0;
    }
    c->command_timeout_ms = command_timeout_ms;
    c->buf = sendbuf;
    c->buf_size = sendbuf_size;
    c->readbuf = readbuf;
    c->readbuf_size = readbuf_size;
    c->isconnected = 0;
    c->ping_outstanding = 0;
    c->defaultMessageHandler = NULL;
    c->next_packetid = 1;
    TimerInit(&c->ping_timer);
#if defined(MQTT_TASK)
    MutexInit(&c->mutex);
#endif
}


/*
    Reads len bytes, waiting for them until timer expires. Returns 1 when all
    of them were read, 0 when the connection failed or they did not arrive.
*/
static int readAll(MQTTClient* c, unsigned char* buf, int len, Timer* timer) {
    int got = 0, rc;

    while (got < len) {
        rc = c->ipstack->mqttread(c->ipstack, buf + got, len - got, TimerLeftMS(timer));
        if (rc < 0) {
            return 0;
        }
        got += rc;
        if ((got < len) && TimerIsExpired(timer)) {
            return 0;
        }
    }
    return 1;
}


/* Returns the number of length bytes read, or MQTTPACKET_READ_ERROR. */
static int decodePacket(MQTTClient* c, int* value, Timer* timer) {
    unsigned char i;
    int multiplier = 1;
    int len = 0;
    const int MAX_NO_OF_REMAINING_LENGTH_BYTES = 4;

    *value = 0;
    do {
        if (++len > MAX_NO_OF_REMAINING_LENGTH_BYTES) {
            len = MQTTPACKET_READ_ERROR; /* bad data */
            goto exit;
        }
        if (!readAll(c, &i, 1, timer)) {
            len = MQTTPACKET_READ_ERROR;
            goto exit;
        }
        *value += (i & 127) * multiplier;
        multiplier *= 128;
    } while ((i & 128) != 0);
exit:
    return len;
}


/*
    Reads one packet into readbuf. Returns its type, 0 when nothing has been
    received, FAILURE when the connection failed or the packet did not arrive
    whole, or BUFFER_OVERFLOW when it does not fit in readbuf. After a negative
    value the stream can no longer be parsed.
*/
static int readPacket(MQTTClient* c, Timer* timer) {
    int rc = FAILURE;
    MQTTHeader header = {0};
    int len = 0;
    int rem_len = 0;
    Timer rest;

    if (c->readbuf_size < 2) {
        rc = BUFFER_OVERFLOW;
        goto exit;
    }

    /* 1. read the header byte.  This has the packet type in it */
    rc = c->ipstack->mqttread(c->ipstack, c->readbuf, 1, TimerLeftMS(timer));
    if (rc != 1) {
        rc = (rc < 0) ? FAILURE : 0;
        goto exit;
    }

    /* the rest of the packet follows: wait for it up to the command timeout */
    TimerInit(&rest);
    TimerCountdownMS(&rest, c->command_timeout_ms);

    /* 2. read the remaining length.  This is variable in itself */
    if (decodePacket(c, &rem_len, &rest) < 0) {
        rc = FAILURE;
        goto exit;
    }
    len = 1 + ((rem_len < 128) ? 1 : ((rem_len < 16384) ? 2 : ((rem_len < 2097152) ? 3 : 4)));
    if ((size_t)len + (size_t)rem_len > c->readbuf_size) {
        rc = BUFFER_OVERFLOW;
        goto exit;
    }
    len = 1 + MQTTPacket_encode(c->readbuf + 1, rem_len); /* put the original remaining length back into the buffer */

    /* 3. read the rest of the buffer using a callback to supply the rest of the data */
    if ((rem_len > 0) && !readAll(c, c->readbuf + len, rem_len, &rest)) {
        rc = FAILURE;
        goto exit;
    }

    header.byte = c->readbuf[0];
    rc = header.bits.type;
exit:
    return rc;
}


/*
    The handler slot for topicFilter: the slot that already holds the same
    filter, else a free one; -1 when every slot holds another filter.
*/
static int findHandlerSlot(MQTTClient* c, const char* topicFilter) {
    int i, slot = -1;

    for (i = 0; i < MAX_MESSAGE_HANDLERS; ++i) {
        if (c->messageHandlers[i].topicFilter == 0) {
            if (slot < 0) {
                slot = i;
            }
        } else if (strcmp(c->messageHandlers[i].topicFilter, topicFilter) == 0) {
            return i;
        }
    }
    return slot;
}

/* Empties the slot that holds topicFilter, if any: its messages then go to
   the default handler, and the client no longer reads topicFilter. */
static void removeHandler(MQTTClient* c, const char* topicFilter) {
    int i;

    for (i = 0; i < MAX_MESSAGE_HANDLERS; ++i) {
        if ((c->messageHandlers[i].topicFilter != 0) &&
                (strcmp(c->messageHandlers[i].topicFilter, topicFilter) == 0)) {
            c->messageHandlers[i].topicFilter = 0;
            c->messageHandlers[i].fp = NULL;
        }
    }
}


// assume topic filter and name is in correct format
// # can only be at end
// + and # can only be next to separator
static char isTopicMatched(char* topicFilter, MQTTString* topicName) {
    char* curf = topicFilter;
    char* curn = topicName->lenstring.data;
    char* curn_end = curn + topicName->lenstring.len;

    while (*curf && curn < curn_end) {
        if (*curn == '/' && *curf != '/') {
            break;
        }
        if (*curf != '+' && *curf != '#' && *curf != *curn) {
            break;
        }
        if (*curf == '+') {
            // skip until we meet the next separator, or end of string
            char* nextpos = curn + 1;
            while (nextpos < curn_end && *nextpos != '/') {
                nextpos = ++curn + 1;
            }
        } else if (*curf == '#') {
            curn = curn_end - 1;    // skip until end of string
        }
        curf++;
        curn++;
    };

    return (curn == curn_end) && (*curf == '\0');
}


int deliverMessage(MQTTClient* c, MQTTString* topicName, MQTTMessage* message) {
    int i;
    int rc = FAILURE;

    // we have to find the right message handler - indexed by topic
    for (i = 0; i < MAX_MESSAGE_HANDLERS; ++i) {
        if (c->messageHandlers[i].topicFilter != 0 && (MQTTPacket_equals(topicName, (char *)c->messageHandlers[i].topicFilter) ||
                isTopicMatched((char *)c->messageHandlers[i].topicFilter, topicName))) {
            if (c->messageHandlers[i].fp != NULL) {
                MessageData md;
                NewMessageData(&md, topicName, message);
                c->messageHandlers[i].fp(&md);
                rc = SUCCESSS;
            }
        }
    }

    if (rc == FAILURE && c->defaultMessageHandler != NULL) {
        MessageData md;
        NewMessageData(&md, topicName, message);
        c->defaultMessageHandler(&md);
        rc = SUCCESSS;
    }

    return rc;
}


/* Returns FAILURE when no PINGRESP came within the keepalive interval. */
int keepalive(MQTTClient* c) {
    int rc = SUCCESSS;

    if (c->keepAliveInterval == 0) {
        goto exit;
    }

    if (TimerIsExpired(&c->ping_timer)) {
        if (c->ping_outstanding) {
            rc = FAILURE;
        } else {
            Timer timer;
            TimerInit(&timer);
            TimerCountdownMS(&timer, 1000);
            int len = MQTTSerialize_pingreq(c->buf, c->buf_size);
            if (len > 0 && (rc = sendPacket(c, len, &timer)) == SUCCESSS) { // send the ping packet
                c->ping_outstanding = 1;
            }
        }
    }

exit:
    return rc;
}


/*
    Ends the session after a failure: the connection is gone or its stream can
    no longer be parsed. The application connects again.
*/
static void closeSession(MQTTClient* c) {
    c->ping_outstanding = 0;
    c->isconnected = 0;
    if (c->ipstack->disconnect != NULL) {
        c->ipstack->disconnect(c->ipstack);
    }
}


/*
    Handles at most one received packet and the keepalive. Returns the packet
    type, 0 when nothing was received, or a negative value on a failure, which
    ends the session.
*/
int cycle(MQTTClient* c, Timer* timer) {
    // read the socket, see what work is due
    int packet_type = readPacket(c, timer);

    int len = 0,
        rc = SUCCESSS;
    Timer ack_timer;    // acknowledgements get the command timeout, not what is left of timer

    TimerInit(&ack_timer);
    TimerCountdownMS(&ack_timer, c->command_timeout_ms);

    switch (packet_type) {
    case 0:     /* nothing received */
    case CONNACK:
    case PUBACK:
    case SUBACK:
    case UNSUBACK:
        break;
    case PUBLISH: {
        MQTTString topicName = MQTTString_initializer;
        MQTTMessage msg;
        int intQoS;
        int payloadlen;
        if (MQTTDeserialize_publish(&msg.dup, &intQoS, &msg.retained, &msg.id, &topicName,
                                    (unsigned char * *)&msg.payload, &payloadlen, c->readbuf, c->readbuf_size) != 1) {
            goto exit;
        }
        msg.payloadlen = (size_t)payloadlen;
        msg.qos = (enum QoS)intQoS;
        deliverMessage(c, &topicName, &msg);
        if (msg.qos != QOS0) {
            if (msg.qos == QOS1) {
                len = MQTTSerialize_ack(c->buf, c->buf_size, PUBACK, 0, msg.id);
            } else if (msg.qos == QOS2) {
                len = MQTTSerialize_ack(c->buf, c->buf_size, PUBREC, 0, msg.id);
            }
            if (len <= 0) {
                rc = FAILURE;
            } else {
                rc = sendPacket(c, len, &ack_timer);
            }
            if (rc == FAILURE) {
                goto exit;    // there was a problem
            }
        }
        break;
    }
    case PUBREC:
    case PUBREL: {
        unsigned short mypacketid;
        unsigned char dup, type;
        if (MQTTDeserialize_ack(&type, &dup, &mypacketid, c->readbuf, c->readbuf_size) != 1) {
            rc = FAILURE;
        } else if ((len = MQTTSerialize_ack(c->buf, c->buf_size, (packet_type == PUBREC) ? PUBREL : PUBCOMP, 0, mypacketid)) <= 0) {
            rc = FAILURE;
        } else if ((rc = sendPacket(c, len, &ack_timer)) != SUCCESSS) { // send the PUBREL or PUBCOMP packet
            rc = FAILURE;    // there was a problem
        }
        if (rc == FAILURE) {
            goto exit;    // there was a problem
        }
        break;
    }
    case PUBCOMP:
        break;
    case PINGRESP:
        c->ping_outstanding = 0;
        break;
    default:
        /* the connection failed, the packet did not arrive whole or did not
           fit, or the broker sent a packet that a client never receives */
        rc = FAILURE;
        goto exit;
    }
    if (keepalive(c) != SUCCESSS) {
        rc = FAILURE;   /* no PINGRESP within the keepalive interval */
    }
exit:
    if (rc == SUCCESSS) {
        rc = packet_type;
    } else if (c->isconnected) {
        closeSession(c);
    }
    return rc;
}


/*
    Handles what has been received. Returns at once when nothing has; once a
    packet has started, waits up to command_timeout_ms for its rest. Returns
    FAILURE when the session ended (connection lost, stream error, or no
    PINGRESP), after which the application connects again.
*/
int MQTTYield(MQTTClient* c, int timeout_ms) {
    int rc = SUCCESSS;
    Timer timer;

    TimerInit(&timer);
    TimerCountdownMS(&timer, timeout_ms);

    if (cycle(c, &timer) < 0) {
        rc = FAILURE;
    }

    return rc;
}


void MQTTRun(void* parm) {
    Timer timer;
    MQTTClient* c = (MQTTClient*)parm;

    TimerInit(&timer);

    while (1) {
#if defined(MQTT_TASK)
        MutexLock(&c->mutex);
#endif
        TimerCountdownMS(&timer, 500); /* Don't wait too long if no traffic is incoming */
        cycle(c, &timer);
#if defined(MQTT_TASK)
        MutexUnlock(&c->mutex);
#endif
    }
}


#if defined(MQTT_TASK)
int MQTTStartTask(MQTTClient* client) {
    return ThreadStart(&client->thread, &MQTTRun, client);
}
#endif


int waitfor(MQTTClient* c, int packet_type, Timer* timer) {
    int rc = FAILURE;

    do {
        if (TimerIsExpired(timer)) {
            break;    // we timed out
        }
        rc = cycle(c, timer);
    } while ((rc != packet_type) && (rc >= 0));

    return rc;
}


int MQTTConnect(MQTTClient* c, MQTTPacket_connectData* options) {
    Timer connect_timer;
    int rc = FAILURE;
    MQTTPacket_connectData default_options = MQTTPacket_connectData_initializer;
    int len = 0;

#if defined(MQTT_TASK)
    MutexLock(&c->mutex);
#endif
    if (c->isconnected) { /* don't send connect packet again if we are already connected */
        goto exit;
    }

    TimerInit(&connect_timer);
    TimerCountdownMS(&connect_timer, c->command_timeout_ms);

    if (options == 0) {
        options = &default_options;    /* set default options if none were supplied */
    }

    c->keepAliveInterval = options->keepAliveInterval;
    c->ping_outstanding = 0;
    TimerCountdown(&c->ping_timer, c->keepAliveInterval);
    if ((len = MQTTSerialize_connect(c->buf, c->buf_size, options)) <= 0) {
        goto exit;
    }
    if ((rc = sendPacket(c, len, &connect_timer)) != SUCCESSS) { // send the connect packet
        goto exit;    // there was a problem
    }

    // this will be a blocking call, wait for the connack
    if (waitfor(c, CONNACK, &connect_timer) == CONNACK) {
        unsigned char connack_rc = 255;
        unsigned char sessionPresent = 0;
        if (MQTTDeserialize_connack(&sessionPresent, &connack_rc, c->readbuf, c->readbuf_size) == 1) {
            rc = connack_rc;
        } else {
            rc = FAILURE;
        }
    } else {
        rc = FAILURE;
    }

exit:
    if (rc == SUCCESSS) {
        c->isconnected = 1;
    }

#if defined(MQTT_TASK)
    MutexUnlock(&c->mutex);
#endif

    return rc;
}


int MQTTSubscribe(MQTTClient* c, const char* topicFilter, enum QoS qos, messageHandler messageHandler) {
    int rc = FAILURE;
    Timer timer;
    int len = 0;
    MQTTString topic = MQTTString_initializer;
    topic.cstring = (char *)topicFilter;
    // This was added because enum QoS was previously typed to *int which resulted in HardFault and unaligned integer read.
    // This coping below makes sure the parameter for MQTTSerialize_subscribe is always char no matter what compiler is using for enums
    char charQos = (char)qos;

#if defined(MQTT_TASK)
    MutexLock(&c->mutex);
#endif
    if (!c->isconnected || (topicFilter == NULL)) {
        goto exit;
    }
    // Without a free handler slot the broker would send messages that no
    // handler gets, so the subscription is not sent at all. A subscription
    // without a handler needs no slot: its messages go to the default handler.
    if ((messageHandler != NULL) && (findHandlerSlot(c, topicFilter) < 0)) {
        goto exit;
    }

    TimerInit(&timer);
    TimerCountdownMS(&timer, c->command_timeout_ms);

    len = MQTTSerialize_subscribe(c->buf, c->buf_size, 0, getNextPacketId(c), 1, &topic, &charQos);
    if (len <= 0) {
        goto exit;
    }
    if ((rc = sendPacket(c, len, &timer)) != SUCCESSS) { // send the subscribe packet
        goto exit;    // there was a problem
    }

    if (waitfor(c, SUBACK, &timer) == SUBACK) {    // wait for suback
        int count = 0, grantedQoS = -1;
        unsigned short mypacketid;
        rc = FAILURE;
        if ((MQTTDeserialize_suback(&mypacketid, 1, &count, &grantedQoS, c->readbuf, c->readbuf_size) == 1) && (count == 1)) {
            rc = (unsigned char)grantedQoS;    // 0, 1, 2 or 0x80
        }
        if ((rc != FAILURE) && (rc != 0x80)) {
            if (messageHandler == NULL) {
                removeHandler(c, topicFilter);           // a handler the filter had is removed
                rc = 0;
            } else {
                int i = findHandlerSlot(c, topicFilter);     // the same filter gets its new handler
                if (i >= 0) {
                    c->messageHandlers[i].topicFilter = topicFilter;
                    c->messageHandlers[i].fp = messageHandler;
                    rc = 0;
                } else {
                    rc = FAILURE;
                }
            }
        }
    } else {
        rc = FAILURE;
    }

exit:
#if defined(MQTT_TASK)
    MutexUnlock(&c->mutex);
#endif
    return rc;
}


int MQTTUnsubscribe(MQTTClient* c, const char* topicFilter) {
    int rc = FAILURE;
    Timer timer;
    MQTTString topic = MQTTString_initializer;
    topic.cstring = (char *)topicFilter;
    int len = 0;

#if defined(MQTT_TASK)
    MutexLock(&c->mutex);
#endif
    if (topicFilter == NULL) {
        goto exit;
    }
    // The handler goes first, whatever happens to the request, so that the
    // client no longer reads topicFilter and the application may release it.
    // Messages that still arrive for the filter go to the default handler.
    removeHandler(c, topicFilter);
    if (!c->isconnected) {
        goto exit;
    }

    TimerInit(&timer);
    TimerCountdownMS(&timer, c->command_timeout_ms);

    if ((len = MQTTSerialize_unsubscribe(c->buf, c->buf_size, 0, getNextPacketId(c), 1, &topic)) <= 0) {
        goto exit;
    }
    if ((rc = sendPacket(c, len, &timer)) != SUCCESSS) { // send the subscribe packet
        goto exit;    // there was a problem
    }

    if (waitfor(c, UNSUBACK, &timer) == UNSUBACK) {
        unsigned short mypacketid;  // should be the same as the packetid above
        rc = (MQTTDeserialize_unsuback(&mypacketid, c->readbuf, c->readbuf_size) == 1) ? 0 : FAILURE;
    } else {
        rc = FAILURE;
    }

exit:
#if defined(MQTT_TASK)
    MutexUnlock(&c->mutex);
#endif
    return rc;
}


int MQTTPublish(MQTTClient* c, const char* topicName, MQTTMessage* message) {
    int rc = FAILURE;
    Timer timer;
    MQTTString topic = MQTTString_initializer;
    topic.cstring = (char *)topicName;
    int len = 0;

#if defined(MQTT_TASK)
    MutexLock(&c->mutex);
#endif
    if (!c->isconnected) {
        goto exit;
    }

    TimerInit(&timer);
    TimerCountdownMS(&timer, c->command_timeout_ms);

    if (message->qos == QOS1 || message->qos == QOS2) {
        message->id = getNextPacketId(c);
    }

    len = MQTTSerialize_publish(c->buf, c->buf_size, 0, message->qos, message->retained, message->id,
                                topic, (unsigned char*)message->payload, message->payloadlen);
    if (len <= 0) {
        goto exit;
    }
    if ((rc = sendPacket(c, len, &timer)) != SUCCESSS) { // send the subscribe packet
        goto exit;    // there was a problem
    }

    if (message->qos == QOS1) {
        if (waitfor(c, PUBACK, &timer) == PUBACK) {
            unsigned short mypacketid;
            unsigned char dup, type;
            if (MQTTDeserialize_ack(&type, &dup, &mypacketid, c->readbuf, c->readbuf_size) != 1) {
                rc = FAILURE;
            }
        } else {
            rc = FAILURE;
        }
    } else if (message->qos == QOS2) {
        if (waitfor(c, PUBCOMP, &timer) == PUBCOMP) {
            unsigned short mypacketid;
            unsigned char dup, type;
            if (MQTTDeserialize_ack(&type, &dup, &mypacketid, c->readbuf, c->readbuf_size) != 1) {
                rc = FAILURE;
            }
        } else {
            rc = FAILURE;
        }
    }

exit:
#if defined(MQTT_TASK)
    MutexUnlock(&c->mutex);
#endif
    return rc;
}


int MQTTDisconnect(MQTTClient* c) {
    int rc = FAILURE;
    Timer timer;     // we might wait for incomplete incoming publishes to complete
    int len = 0;

#if defined(MQTT_TASK)
    MutexLock(&c->mutex);
#endif
    TimerInit(&timer);
    TimerCountdownMS(&timer, c->command_timeout_ms);

    len = MQTTSerialize_disconnect(c->buf, c->buf_size);
    if (len > 0) {
        rc = sendPacket(c, len, &timer);    // send the disconnect packet
    }

    c->isconnected = 0;

#if defined(MQTT_TASK)
    MutexUnlock(&c->mutex);
#endif
    return rc;
}

