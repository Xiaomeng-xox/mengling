// Test-only translation unit. Reuse production connection creation and peer checks.
#include "../../android/app/src/main/cpp/mlh3.c"
JNIEXPORT jint JNICALL Java_com_example_mengling_ProbeActivity_probe(
        JNIEnv *e, jclass cls, jint fd, jstring host, jbyteArray pin, jbyteArray cid,
        jboolean hybrid, jbyteArray ech) {
    // The lane constructor expects a ticket. Never open a request stream or send this placeholder.
    jstring dummy = (*e)->NewStringUTF(e,"0000000000000000000000000000000000000000000000000000000000000000");
    if (!dummy) return 1;
    jlong ptr = JNI(createBoundEch)(e,cls,fd,host,host,pin,cid,hybrid,dummy,ech);
    CTX;
    if (!s) return 1;
    int code = 2;
    uint8_t packet[65536];
    int64_t deadline = now_ns() + 9000000000LL;
    while (now_ns() < deadline) {
        quiche_send_info info;
        ssize_t n;
        while ((n = quiche_conn_send(s->q,packet,MTU,&info)) > 0) {
            if (send(fd,packet,n,MSG_DONTWAIT)!=n) goto end;
        }
        if (n!=QUICHE_ERR_DONE || quiche_conn_is_closed(s->q)) {code=3;break;}
        if (quiche_conn_is_established(s->q)) {
            const uint8_t *der=NULL, *proto=NULL;
            size_t size=0,pn=0;
            quiche_conn_peer_cert(s->q,&der,&size);
            quiche_conn_application_proto(s->q,&proto,&pn);
            code=ml_quiche_ech_accepted(s->q) && der && size==s->pinlen &&
                !memcmp(der,s->pin,size) && proto && pn==2 && !memcmp(proto,"h3",2) ? 0:4;
            break;
        }
        struct pollfd p={fd,POLLIN,0};
        uint64_t ms=quiche_conn_timeout_as_millis(s->q);
        int ready=poll(&p,1,ms>400?400:(int)ms);
        if (ready==0) { if(ms<=400) quiche_conn_on_timeout(s->q); continue; }
        if (ready<0 || !(p.revents&POLLIN)) break;
        n=recv(fd,packet,sizeof packet,MSG_DONTWAIT);
        if(n<=0) break;
        quiche_recv_info ri={.from=(struct sockaddr *)&s->remote,.from_len=s->rlen,
            .to=(struct sockaddr *)&s->local,.to_len=s->llen};
        ssize_t ret=quiche_conn_recv(s->q,packet,n,&ri);
        if (ret<0 && ret!=QUICHE_ERR_DONE) {code=3;break;}
    }
end:
    release(s);
    return code;
}
