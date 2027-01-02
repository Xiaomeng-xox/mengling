#define _GNU_SOURCE
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <poll.h>
#include <sys/eventfd.h>
#include "quiche.h"

// Both functions are linked from the same quiche build that owns the connection.
extern bool ml_quiche_set_ech(quiche_conn *, const uint8_t *, size_t);
extern bool ml_quiche_ech_accepted(quiche_conn *);

#define JNI(name) Java_com_example_mengling_H3Lane_##name
#define MTU 1350
#define DGRAM_SEND_CAPACITY 128
#define HDR(k, v) {(const uint8_t *)(k), sizeof(k) - 1, (const uint8_t *)(v), strlen(v)}
#define CTX struct lane *s = (struct lane *)(intptr_t)ptr
// H3Lane 串行访问 QUIC 状态，等待和唤醒通过 eventfd 在锁外协作。
struct lane {
    quiche_conn *q;
    quiche_h3_conn *h;
    int fd, wake;
    struct sockaddr_storage local, remote;
    socklen_t llen, rlen;
    uint8_t *pin;
    size_t pinlen;
    char authority[320], binding[65], authorization[72];
    jmethodID event;
    int requested, open_blocked;
    uint64_t next_stream;
    ssize_t blocked_capacity;
    uint8_t out[MTU];
    size_t pending;
    bool ech_required;
    int sent_initial, saw_peer, init_failed;
    unsigned transient_errors;
    int64_t at, deadline, next_wake;
};
static int64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static void release(struct lane *s) {
    if (!s)
        return;
    if (s->h)
        quiche_h3_conn_free(s->h);
    if (s->q)
        quiche_conn_free(s->q);
    if (s->wake >= 0)
        close(s->wake);
    free(s->pin);
    free(s);
}
static int copy_string(JNIEnv *e, jstring x, char *dst, size_t size) {
    const char *v = (*e)->GetStringUTFChars(e, x, NULL);
    if (!v)
        return 0;
    size_t n = strlen(v);
    if (n < size)
        memcpy(dst, v, n + 1);
    (*e)->ReleaseStringUTFChars(e, x, v);
    return n > 0 && n < size;
}
JNIEXPORT jlong JNICALL JNI(createBoundEch)(JNIEnv *e, jclass cls, jint fd, jstring host, jstring authority,
                                    jbyteArray pin, jbyteArray cid, jboolean hybrid, jstring ticket, jbyteArray ech) {
    struct lane *s = calloc(1, sizeof *s);
    if (!s)
        return 0;
    s->fd = fd;
    s->wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    s->llen = sizeof s->local;
    s->rlen = sizeof s->remote;
    quiche_config *c = NULL;
    s->event = (*e)->GetMethodID(e, cls, "event", "(JI[B)V");
    if (!s->event || !ticket) goto fail;
    memcpy(s->authorization, "Bearer ", 7);
    if (!copy_string(e, ticket, s->authorization + 7, 65) ||
        strlen(s->authorization + 7) != 64) goto fail;
    char name[256];
    uint8_t scid[16];
    if (s->wake < 0 || getsockname(fd, (struct sockaddr *)&s->local, &s->llen) ||
        getpeername(fd, (struct sockaddr *)&s->remote, &s->rlen) ||
        !copy_string(e, host, name, sizeof name) ||
        !copy_string(e, authority, s->authority, sizeof s->authority))
        goto fail;
    s->pinlen = (*e)->GetArrayLength(e, pin);
    if (!s->pinlen || s->pinlen > 65536 || (*e)->GetArrayLength(e, cid) != 16)
        goto fail;
    s->pin = malloc(s->pinlen);
    if (!s->pin)
        goto fail;
    (*e)->GetByteArrayRegion(e, pin, 0, s->pinlen, (jbyte *)s->pin);
    (*e)->GetByteArrayRegion(e, cid, 0, 16, (jbyte *)scid);
    if ((*e)->ExceptionCheck(e))
        goto fail;
    c = quiche_config_new(QUICHE_PROTOCOL_VERSION);
    if (!c || quiche_config_set_application_protos(c, (const uint8_t *)"\x02h3", 3))
        goto fail;
    if (hybrid) {
        if (quiche_config_set_curves_list(c, "X25519MLKEM768")) goto fail;
    } else if (quiche_config_set_curves_list(c, "X25519MLKEM768:X25519:P-256:P-384") &&
               quiche_config_set_curves_list(c, "X25519:P-256:P-384")) goto fail;
    // The trust anchor is the exact leaf DER of the authenticated H2 socket.
    // Do not create HTTP/3 or transmit application data before comparing it.
    quiche_config_verify_peer(c, false);
    quiche_config_set_max_idle_timeout(c, 75000);
    quiche_config_set_max_recv_udp_payload_size(c, MTU);
    quiche_config_set_max_send_udp_payload_size(c, MTU);
    quiche_config_set_initial_max_data(c, 65536);
    quiche_config_set_initial_max_stream_data_bidi_local(c, 16384);
    quiche_config_set_initial_max_stream_data_uni(c, 16384);
    quiche_config_set_initial_max_streams_uni(c, 3);
    quiche_config_set_disable_active_migration(c, true);
    quiche_config_enable_dgram(c, true, 128, DGRAM_SEND_CAPACITY);
    quiche_config_enable_pacing(c, true);
    s->q = quiche_connect(name, scid, sizeof scid, (struct sockaddr *)&s->local, s->llen,
                          (struct sockaddr *)&s->remote, s->rlen, c);
    if (!s->q)
        goto fail;
    if (ech) {
        uint8_t bytes[1024];
        jsize n = (*e)->GetArrayLength(e, ech);
        if (n < 7 || n > (jsize)sizeof bytes) goto fail;
        (*e)->GetByteArrayRegion(e, ech, 0, n, (jbyte *)bytes);
        if ((*e)->ExceptionCheck(e) || !ml_quiche_set_ech(s->q, bytes, (size_t)n)) goto fail;
        s->ech_required = true;
    }
    quiche_config_free(c);
    return (jlong)(intptr_t)s;
fail:
    if (c)
        quiche_config_free(c);
    release(s);
    return 0;
}
static int temporary_error(int error) {
    return error == ENOBUFS || error == ENETDOWN || error == ENETUNREACH ||
           error == EHOSTUNREACH || error == ECONNREFUSED || error == ECONNRESET;
}
static int flush(struct lane *s) {
    for (int count = 0; count < 64; count++) {
        if (!s->pending) {
            quiche_send_info info;
            ssize_t n = quiche_conn_send(s->q, s->out, MTU, &info);
            if (n == QUICHE_ERR_DONE)
                return 1;
            if (n <= 0)
                return 0;
            s->pending = (size_t)n;
            s->at = (int64_t)info.at.tv_sec * 1000000000 + info.at.tv_nsec;
        }
        if (s->at > now_ns())
            return 1;
        ssize_t n = send(s->fd, s->out, s->pending, MSG_DONTWAIT);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            s->at = now_ns() + 1000000;
            return 1;
        }
        // QUIC owns recovery for reliable frames. Never resubmit a DATAGRAM.
        if (n < 0 && errno == EMSGSIZE) {
            s->pending = 0;
            continue;
        }
        if (n < 0 && temporary_error(errno) && s->transient_errors < 6) {
            s->at = now_ns() + (1000000LL << ++s->transient_errors);
            return 1;
        }
        if (n != (ssize_t)s->pending)
            return 0;
        s->transient_errors = 0;
        s->sent_initial = 1;
        s->pending = 0;
    }
    return 2;
}
struct headers {
    int ok, capsule;
    char bind[65];
};
static int header(uint8_t *k, size_t kn, uint8_t *v, size_t vn, void *p) {
    struct headers *r = p;
    if (kn == 7 && !memcmp(k, ":status", 7)) {
        if (r->ok || vn != 3 || memcmp(v, "200", 3))
            return -1;
        r->ok = 1;
    }
    if (kn == 9 && !memcmp(k, "x-ml-bind", 9)) {
        if (r->bind[0] || vn != 64)
            return -1;
        for (size_t i = 0; i < vn; i++)
            if (!((v[i] >= '0' && v[i] <= '9') || (v[i] >= 'a' && v[i] <= 'f')))
                return -1;
        memcpy(r->bind, v, 64);
    }
    if (kn == 16 && !memcmp(k, "capsule-protocol", 16)) {
        if (r->capsule || vn != 2 || memcmp(v, "?1", 2))
            return -1;
        r->capsule = 1;
    }
    return 0;
}
static int drive(JNIEnv *e, jobject obj, struct lane *s) {
    if (!quiche_conn_is_established(s->q))
        return 1;
    if (!s->h) {
        if (s->ech_required && !ml_quiche_ech_accepted(s->q)) return 0;
        const uint8_t *der = NULL, *proto = NULL;
        size_t len = 0, pn = 0;
        quiche_conn_peer_cert(s->q, &der, &len);
        quiche_conn_application_proto(s->q, &proto, &pn);
        if (!der || len != s->pinlen || memcmp(der, s->pin, len) || !proto || pn != 2 ||
            memcmp(proto, "h3", 2))
            return 0;
        quiche_h3_config *cfg = quiche_h3_config_new();
        if (!cfg) {
            s->init_failed = 1;
            return 0;
        }
        quiche_h3_config_set_max_field_section_size(cfg, 8192);
        s->h = quiche_h3_conn_new_with_transport(s->q, cfg);
        quiche_h3_config_free(cfg);
        if (!s->h) {
            s->init_failed = 1;
            return 0;
        }
    }
    jmethodID event = s->event;
    for (;;) {
        quiche_h3_event *ev = NULL;
        int64_t id = quiche_h3_conn_poll(s->h, s->q, &ev);
        if (id == QUICHE_H3_ERR_DONE)
            break;
        if (id < 0 || !ev)
            return 0;
        enum quiche_h3_event_type type = quiche_h3_event_type(ev);
        int state = 0;
        if (type == QUICHE_H3_EVENT_HEADERS) {
            struct headers r = {0};
            int ok = quiche_h3_event_for_each_header(ev, header, &r) == 0 && r.ok;
            if (id == 0) {
                if (!ok || !r.bind[0] || s->binding[0]) {
                    quiche_h3_event_free(ev);
                    return 0;
                }
                memcpy(s->binding, r.bind, sizeof r.bind);
            } else
                state = ok && r.capsule ? 1 : -1;
        } else if (type == QUICHE_H3_EVENT_GOAWAY) {
            if (!s->binding[0]) {
                quiche_h3_event_free(ev);
                return 0;
            }
            state = 3;
        } else if (type == QUICHE_H3_EVENT_DATA) {
            if (!id) {
                quiche_h3_event_free(ev);
                return 0;
            }
            uint8_t chunk[4096];
            ssize_t n;
            while ((n = quiche_h3_recv_body(s->h, s->q, id, chunk, sizeof chunk)) > 0) {
                jbyteArray data = (*e)->NewByteArray(e, n);
                if (!data) {
                    quiche_h3_event_free(ev);
                    return 0;
                }
                (*e)->SetByteArrayRegion(e, data, 0, n, (jbyte *)chunk);
                (*e)->CallVoidMethod(e, obj, event, (jlong)id, (jint)4, data);
                (*e)->DeleteLocalRef(e, data);
                if ((*e)->ExceptionCheck(e)) {
                    quiche_h3_event_free(ev);
                    return 0;
                }
            }
            if (n < 0 && n != QUICHE_H3_ERR_DONE)
                state = -1;
        } else if (type == QUICHE_H3_EVENT_RESET || type == QUICHE_H3_EVENT_FINISHED)
            state = -1;
        quiche_h3_event_free(ev);
        if (state && (id || state == 3)) {
            (*e)->CallVoidMethod(e, obj, event, (jlong)id, (jint)state, NULL);
            if ((*e)->ExceptionCheck(e))
                return 0;
        }
    }
    if (!s->requested && quiche_h3_extended_connect_enabled_by_peer(s->h) &&
        quiche_h3_dgram_enabled_by_peer(s->h, s->q)) {
        quiche_h3_header headers[] = {HDR(":method", "GET"), HDR(":scheme", "https"),
                                      HDR(":authority", s->authority), HDR(":path", "/v3/h3/bind"),
                                      HDR("authorization", s->authorization)};
        if (quiche_h3_send_request(s->h, s->q, headers, 5, true) != 0)
            return 0;
        memset(s->authorization, 0, sizeof s->authorization);
        s->requested = 1;
        s->next_stream = 4;
    }
    if (s->open_blocked) {
        int available = s->open_blocked == QUICHE_H3_TRANSPORT_ERR_STREAM_LIMIT
            ? quiche_conn_peer_streams_left_bidi(s->q) > 0
            : quiche_conn_stream_capacity(s->q, s->next_stream) > s->blocked_capacity;
        if (available) {
            s->open_blocked = 0;
            (*e)->CallVoidMethod(e, obj, event, (jlong)0, (jint)5, NULL);
            if ((*e)->ExceptionCheck(e))
                return 0;
        }
    }
    uint8_t buf[MTU];
    ssize_t n;
    while ((n = quiche_conn_dgram_recv(s->q, buf, sizeof buf)) >= 0) {
        uint64_t q, ctx;
        ssize_t a = quiche_get_varint(buf, n, &q);
        if (a <= 0 || a >= n || q >= (UINT64_C(1) << 60))
            continue;
        ssize_t b = quiche_get_varint(buf + a, n - a, &ctx);
        if (b <= 0 || ctx != 0 || a + b > n)
            continue;
        jbyteArray data = (*e)->NewByteArray(e, n - a - b);
        if (!data)
            return 0;
        if (n > a + b)
            (*e)->SetByteArrayRegion(e, data, 0, n - a - b, (jbyte *)(buf + a + b));
        (*e)->CallVoidMethod(e, obj, event, (jlong)(q * 4), (jint)2, data);
        (*e)->DeleteLocalRef(e, data);
        if ((*e)->ExceptionCheck(e))
            return 0;
    }
    return 1;
}
// 处理到期定时器和一批收发事件，返回距下次唤醒的纳秒数。
JNIEXPORT jlong JNICALL JNI(step)(JNIEnv *e, jobject obj, jlong ptr) {
    CTX;
    if (s->deadline && now_ns() >= s->deadline)
        quiche_conn_on_timeout(s->q);
    uint8_t packet[MTU + 1];
    quiche_recv_info from = {(struct sockaddr *)&s->remote, s->rlen, (struct sockaddr *)&s->local,
                             s->llen};
    for (int i = 0; i < 32; i++) {
        ssize_t n = recv(s->fd, packet, sizeof packet, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EMSGSIZE) continue;
            if (errno == EAGAIN || errno == EINTR || temporary_error(errno))
                break;
            return -1;
        }
        s->saw_peer = 1;
        if (n > 0 && n <= MTU)
            quiche_conn_recv(s->q, packet, n, &from);
    }
    if (quiche_conn_is_closed(s->q) || quiche_conn_is_draining(s->q) || !drive(e, obj, s))
        return -1;
    int sent = flush(s);
    if (!sent)
        return -1;
    uint64_t wait = quiche_conn_timeout_as_nanos(s->q);
    int64_t now = now_ns();
    s->deadline = wait > 90000000000ULL ? 0 : now + (int64_t)wait;
    int64_t next = s->deadline ? s->deadline : now + 90000000000LL;
    if (s->pending && s->at < next)
        next = s->at;
    s->next_wake = next;
    return sent == 2 || next < now ? 0 : next - now;
}
// 0: unknown or security-sensitive failure. 1: no reply. 2: local init.
// 3: pinned peer, no extended CONNECT/DATAGRAM negotiation before deadline.
JNIEXPORT jint JNICALL JNI(startupFailure)(JNIEnv *e, jclass cls, jlong ptr, jboolean expired) {
    (void)e;
    (void)cls;
    if (!ptr) return 0;
    CTX;
    if (!s->saw_peer) return s->sent_initial ? 1 : 2;
    if (s->init_failed) return 2;
    if (expired && s->h && !s->requested &&
        (!quiche_h3_extended_connect_enabled_by_peer(s->h) ||
         !quiche_h3_dgram_enabled_by_peer(s->h, s->q))) return 3;
    return 0;
}
JNIEXPORT void JNICALL JNI(sleepIO)(JNIEnv *e, jclass cls, jlong ptr, jlong ns) {
    (void)e;
    (void)cls;
    CTX;
    struct pollfd p[2] = {{s->fd, POLLIN, 0}, {s->wake, POLLIN, 0}};
    // 扣除 step 返回后到进入 ppoll 之前的调度耗时。
    int64_t remaining = s->next_wake - now_ns();
    if (remaining <= 0 || ns <= 0)
        return;
    if (remaining < ns)
        ns = remaining;
    struct timespec delay = {ns / 1000000000, ns % 1000000000};
    if (ppoll(p, 2, &delay, NULL) > 0 && p[1].revents & POLLIN) {
        uint64_t v;
        ssize_t n = read(s->wake, &v, sizeof v);
        (void)n;
    }
}
JNIEXPORT void JNICALL JNI(wake)(JNIEnv *e, jclass cls, jlong ptr) {
    (void)e;
    (void)cls;
    CTX;
    uint64_t v = 1;
    // 被信号打断时尚未写入，重试以免关闭请求等到下个 QUIC 定时器。
    ssize_t n;
    do {
        n = write(s->wake, &v, sizeof v);
    } while (n < 0 && errno == EINTR);
}
JNIEXPORT jstring JNICALL JNI(binding)(JNIEnv *e, jclass cls, jlong ptr) {
    (void)cls;
    CTX;
    return s->binding[0] ? (*e)->NewStringUTF(e, s->binding) : NULL;
}
JNIEXPORT jlong JNICALL JNI(connectUdp)(JNIEnv *e, jclass cls, jlong ptr, jstring ticket,
                                        jstring path) {
    (void)cls;
    CTX;
    char t[65], p[256];
    if (!s->h || !s->binding[0] || !copy_string(e, ticket, t, sizeof t) ||
        !copy_string(e, path, p, sizeof p))
        return -1;
    quiche_h3_header headers[] = {HDR(":method", "CONNECT"), HDR(":protocol", "connect-udp"),
                                  HDR(":scheme", "https"),   HDR(":authority", s->authority),
                                  HDR(":path", p),           HDR("capsule-protocol", "?1"),
                                  HDR("x-ml-ticket", t)};
    int64_t id = quiche_h3_send_request(s->h, s->q, headers, 7, false);
    if (id == QUICHE_H3_ERR_STREAM_BLOCKED || id == QUICHE_H3_TRANSPORT_ERR_STREAM_LIMIT) {
        s->open_blocked = (int)id;
        if (id == QUICHE_H3_ERR_STREAM_BLOCKED)
            s->blocked_capacity = quiche_conn_stream_capacity(s->q, s->next_stream);
        return id == QUICHE_H3_ERR_STREAM_BLOCKED ? -2 : -3;
    }
    if (id >= 0) {
        s->next_stream = (uint64_t)id + 4;
        s->open_blocked = 0;
    }
    return id < 0 ? -1 : id;
}
JNIEXPORT jint JNICALL JNI(sendSlots)(JNIEnv *e, jclass cls, jlong ptr) {
    (void)e;
    (void)cls;
    CTX;
    ssize_t used = quiche_conn_dgram_send_queue_len(s->q);
    if (used < 0 || used >= DGRAM_SEND_CAPACITY)
        return 0;
    return (jint)(DGRAM_SEND_CAPACITY - used);
}

// 提交一批 UDP 数据报，低 16 位标记已接收项，高 16 位标记超长项。
JNIEXPORT jint JNICALL JNI(submit)(JNIEnv *e, jclass cls, jlong ptr, jlong id, jobjectArray batch,
                                   jint count) {
    (void)cls;
    CTX;
    uint8_t buf[MTU];
    if (id <= 0 || id % 4 || count < 0 || count > 16 || count > (*e)->GetArrayLength(e, batch) ||
        quiche_put_varint(buf, MTU, (uint64_t)id / 4))
        return 0;
    size_t head = 1u << (buf[0] >> 6);
    buf[head++] = 0;
    uint32_t sent = 0;
    for (jint i = 0; i < count; i++) {
        if (quiche_conn_is_dgram_send_queue_full(s->q))
            break;
        jbyteArray data = (*e)->GetObjectArrayElement(e, batch, i);
        if (!data)
            break;
        jsize n = (*e)->GetArrayLength(e, data);
        ssize_t room = quiche_conn_dgram_max_writable_len(s->q);
        if (head + n > MTU || (room >= 0 && (ssize_t)(head + n) > room)) {
            sent |= UINT32_C(1) << (16 + i);
        } else if (room >= 0) {
            if (n)
                (*e)->GetByteArrayRegion(e, data, 0, n, (jbyte *)(buf + head));
            if (!(*e)->ExceptionCheck(e) &&
                quiche_conn_dgram_send(s->q, buf, head + n) == (ssize_t)(head + n))
                sent |= (1 << i);
        }
        (*e)->DeleteLocalRef(e, data);
        if ((*e)->ExceptionCheck(e))
            break;
    }
    return sent;
}
JNIEXPORT void JNICALL JNI(resetStream)(JNIEnv *e, jclass cls, jlong ptr, jlong id) {
    (void)e;
    (void)cls;
    CTX;
    quiche_conn_stream_shutdown(s->q, id, QUICHE_SHUTDOWN_READ, 0x10c);
    quiche_conn_stream_shutdown(s->q, id, QUICHE_SHUTDOWN_WRITE, 0x10c);
}
JNIEXPORT void JNICALL JNI(destroy)(JNIEnv *e, jclass cls, jlong ptr) {
    (void)e;
    (void)cls;
    CTX;
    if (s->h && !quiche_conn_is_closed(s->q)) {
        quiche_conn_close(s->q, true, 0x100, (const uint8_t *)"", 0);
        s->pending = 0;
        (void)flush(s);
    }
    release(s);
}

// 仅检查已入队的 QUIC v1 Initial。独立 quiche 状态不发包，不使用节点凭据，
// 不修改转发缓冲区。名称仅作为额外的拒绝依据，不能授权、改变目标或建立信任。
#include <netinet/in.h>
JNIEXPORT jstring JNICALL JNI(inspectInitial)(JNIEnv *env, jclass cls, jobjectArray packets) {
    (void)cls;
    if (!packets) return NULL;
    jsize count = (*env)->GetArrayLength(env, packets);
    if (count < 1 || count > 4) return NULL;
    struct sockaddr_in local = {.sin_family=AF_INET, .sin_port=htons(443),
                                .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    struct sockaddr_in remote = local;
    remote.sin_port = htons(50001);
    quiche_recv_info info = {(struct sockaddr *)&remote, sizeof remote,
                             (struct sockaddr *)&local, sizeof local};
    quiche_config *cfg = NULL;
    quiche_conn *conn = NULL;
    jstring result = NULL;
    uint8_t dcid[20], copy[2048];
    size_t idlen = 0;
    for (jsize i=0; i<count; ++i) {
        jbyteArray packet = (jbyteArray)(*env)->GetObjectArrayElement(env, packets, i);
        if (!packet) break;
        jsize n = (*env)->GetArrayLength(env, packet);
        if (n < 1200 || n > (jsize)sizeof copy) break;
        (*env)->GetByteArrayRegion(env, packet, 0, n, (jbyte *)copy);
        (*env)->DeleteLocalRef(env, packet);
        if ((*env)->ExceptionCheck(env)) break;
        if ((copy[0] & 0xf0) != 0xc0 || copy[1] || copy[2] || copy[3] || copy[4] != 1 ||
                copy[5]<8 || copy[5]>sizeof dcid) break;
        if (!conn) {
            idlen = copy[5];
            memcpy(dcid,copy+6,idlen);
            cfg=quiche_config_new(QUICHE_PROTOCOL_VERSION);
            if (!cfg || quiche_config_set_application_protos(cfg,(const uint8_t *)"\x02h3",3)) break;
            conn=quiche_accept(dcid,idlen,NULL,0,info.to,info.to_len,info.from,info.from_len,cfg);
            if (!conn) break;
        } else if (idlen!=copy[5] || memcmp(copy+6,dcid,idlen)) break;
        // 此解析上下文没有证书。握手可能在读完 ClientHello 后终止。
        ssize_t rc=quiche_conn_recv(conn,copy,(size_t)n,&info);
        const uint8_t *name=NULL;
        size_t len=0;
        quiche_conn_server_name(conn,&name,&len);
        if (name && len && len<=253) {
            char text[254];
            for (size_t k=0;k<len;k++) {
                if (name[k]<33 || name[k]>126) goto cleanup;
                text[k]=(char)name[k];
            }
            text[len]=0;
            result=(*env)->NewStringUTF(env,text);
            break;
        }
        if (rc<0) break;
    }
cleanup:
    if (conn) quiche_conn_free(conn);
    if (cfg) quiche_config_free(cfg);
    return result;
}

// Statistics are read only on demand. No payloads or endpoint identifiers cross JNI.
#include <linux/tcp.h>
#include <stddef.h>
JNIEXPORT jlongArray JNICALL JNI(measure)(JNIEnv *e, jclass cls, jlong ptr, jint fd) {
    (void)cls;
    // RTT (us), sent, retransmitted/lost, received, cwnd, pending/PTO, PMTU, datagrams
    jlong v[8] = {0};
    if (ptr) {
        CTX;
        quiche_path_stats p;
        for (size_t i = 0; ; ++i) {
            if (quiche_conn_path_stats(s->q, i, &p) != 0) return NULL;
            if (p.active) break;
        }
        if (!p.rtt || !p.recv) return NULL;
        v[0] = p.rtt / 1000;
        v[1] = p.sent;
        v[2] = p.lost;
        v[3] = p.recv;
        v[4] = p.cwnd;
        v[5] = p.total_pto_count;
        v[6] = p.pmtu;
        v[7] = p.dgram_sent;
    } else {
        struct tcp_info t = {0};
        socklen_t size = sizeof t;
        if (fd < 0 || getsockopt(fd, IPPROTO_TCP, TCP_INFO, &t, &size) ||
            size < offsetof(struct tcp_info, tcpi_data_segs_out) + sizeof t.tcpi_data_segs_out ||
            !t.tcpi_rtt) return NULL;
        v[0] = t.tcpi_rtt;
        v[1] = t.tcpi_data_segs_out;
        v[2] = t.tcpi_total_retrans;
        v[3] = t.tcpi_data_segs_in;
        v[4] = t.tcpi_snd_cwnd;
        v[5] = t.tcpi_unacked;
    }
    jlongArray result = (*e)->NewLongArray(e, 8);
    if (result) (*e)->SetLongArrayRegion(e, result, 0, 8, v);
    return result;
}
