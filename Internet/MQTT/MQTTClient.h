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
      Ian Craggs - documentation and platform specific header
 *******************************************************************************/

#if !defined(__MQTT_CLIENT_C_)
#define __MQTT_CLIENT_C_

#if defined(__cplusplus)
extern "C" {
#endif

#if defined(WIN32_DLL) || defined(WIN64_DLL)
#define DLLImport __declspec(dllimport)
#define DLLExport __declspec(dllexport)
#elif defined(LINUX_SO)
#define DLLImport extern
#define DLLExport  __attribute__ ((visibility ("default")))
#else
#define DLLImport
#define DLLExport
#endif

#include "./MQTTPacket/src/MQTTPacket.h"
#include "stdio.h"
#include "mqtt_interface.h"

#define MAX_PACKET_ID 65535 /* according to the MQTT specification - do not change! */

#if !defined(MAX_MESSAGE_HANDLERS)
#define MAX_MESSAGE_HANDLERS 5 /* redefinable - how many subscriptions do you want? */
#endif

enum QoS { QOS0, QOS1, QOS2 };

/* all failure return codes must be negative */
enum returnCode { BUFFER_OVERFLOW = -2, FAILURE = -1, SUCCESSS = 0 };

/*  The Platform specific header must define the Network and Timer structures and functions
    which operate on them.

    typedef struct Network
    {
	int (*mqttread)(Network*, unsigned char* read_buffer, int, int);
	int (*mqttwrite)(Network*, unsigned char* send_buffer, int, int);
    } Network;*/

/*  The Timer structure must be defined in the platform specific header,
    and have the following functions to operate on it.  */
extern void TimerInit(Timer*);
extern char TimerIsExpired(Timer*);
extern void TimerCountdownMS(Timer*, unsigned int);
extern void TimerCountdown(Timer*, unsigned int);
extern int TimerLeftMS(Timer*);

typedef struct MQTTMessage {
    enum QoS qos;
    unsigned char retained;
    unsigned char dup;
    unsigned short id;
    void *payload;
    size_t payloadlen;
} MQTTMessage;

typedef struct MessageData {
    MQTTMessage* message;
    MQTTString* topicName;
} MessageData;

/*
    A message handler runs inside MQTTYield() (or MQTTRun()) on the client's
    read buffer: md->topicName and md->message->payload point into it and are
    valid only until the handler returns.

    Inside a handler, publish only with QoS 0. MQTTPublish() with QoS 1 or 2,
    MQTTSubscribe(), MQTTUnsubscribe() and MQTTYield() wait for the broker and
    read the next packets into the same buffer: the message being handled is
    overwritten, and messages that arrive meanwhile are handled inside this
    handler, nested without a bound. With MQTT_TASK they also lock the client
    mutex that is already held. Set a flag in the handler instead, and make
    these calls after MQTTYield() returns.
*/
typedef void (*messageHandler)(MessageData*);

typedef struct MQTTClient {
    unsigned int next_packetid,
             command_timeout_ms;
    size_t buf_size,
           readbuf_size;
    unsigned char *buf,
             *readbuf;
    unsigned int keepAliveInterval;
    char ping_outstanding;
    int isconnected;

    struct MessageHandlers {
        const char* topicFilter;
        void (*fp) (MessageData*);
    } messageHandlers[MAX_MESSAGE_HANDLERS];      /* Message handlers are indexed by subscription topic */

    void (*defaultMessageHandler) (MessageData*);

    Network* ipstack;
    Timer ping_timer;
#if defined(MQTT_TASK)
    Mutex mutex;
    Thread thread;
#endif
} MQTTClient;

#define DefaultClient {0, 0, 0, 0, NULL, NULL, 0, 0, 0}


/**
    Create an MQTT client object
    @param client
    @param network
    @param command_timeout_ms
    @param
*/
DLLExport void MQTTClientInit(MQTTClient* client, Network* network, unsigned int command_timeout_ms,
                              unsigned char* sendbuf, size_t sendbuf_size, unsigned char* readbuf, size_t readbuf_size);

/** MQTT Connect - send an MQTT connect packet down the network and wait for a Connack
    The nework object must be connected to the network endpoint before calling this
    @param options - connect options
    @return success code
*/
DLLExport int MQTTConnect(MQTTClient* client, MQTTPacket_connectData* options);

/** MQTT Publish - send an MQTT publish packet and wait for all acks to complete for all QoSs
    @param client - the client object to use
    @param topic - the topic to publish to
    @param message - the message to send
    @return success code
*/
DLLExport int MQTTPublish(MQTTClient* client, const char*, MQTTMessage*);

/** MQTT Subscribe - send an MQTT subscribe packet and wait for suback before returning.
    Each topic filter with a handler takes one of MAX_MESSAGE_HANDLERS handler
    slots. Subscribing again to a filter that has a slot replaces its handler. When
    every slot holds another filter, nothing is sent and FAILURE is returned.
    A NULL messageHandler takes no slot: the filter's messages go to the default
    message handler, and a handler the filter had is removed once the broker
    accepts the subscription.
    The client keeps the topicFilter pointer, not a copy: the string must stay
    valid until MQTTUnsubscribe() for it, or MQTTClientInit(). With a NULL
    messageHandler it is not kept.
    @param client - the client object to use
    @param topicFilter - the topic filter to subscribe to
    @param qos - the requested QoS
    @param messageHandler - called for each message whose topic matches topicFilter,
           or NULL for the default message handler
    @return 0 on success, 0x80 if the broker refused the subscription, FAILURE otherwise
*/
DLLExport int MQTTSubscribe(MQTTClient* client, const char* topicFilter, enum QoS, messageHandler);

/** MQTT Unsubscribe - send an MQTT unsubscribe packet and wait for unsuback before returning.
    The handler of topicFilter is removed first, whatever the outcome, so the string
    may be released after this call. Messages that still arrive for the filter go to
    the default message handler.
    @param client - the client object to use
    @param topicFilter - the topic filter to unsubscribe from
    @return success code
*/
DLLExport int MQTTUnsubscribe(MQTTClient* client, const char* topicFilter);

/** MQTT Disconnect - send an MQTT disconnect packet and close the connection
    @param client - the client object to use
    @return success code
*/
DLLExport int MQTTDisconnect(MQTTClient* client);

/** MQTT Yield - MQTT background
    @param client - the client object to use
    @param time - the time, in milliseconds, to yield for
    @return success code
*/
DLLExport int MQTTYield(MQTTClient* client, int time);

#if defined(MQTT_TASK)
/** MQTT start background thread for a client.  After this, MQTTYield should not be called.
    @param client - the client object to use
    @return success code
*/
DLLExport int MQTTStartTask(MQTTClient* client);
#endif

#if defined(__cplusplus)
}
#endif

#endif
