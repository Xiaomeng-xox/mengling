/* Linux, OpenSSL 3. Local TLS interoperability check; no HTTP or credentials. */
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

/* A HelloRetryRequest selects only a group (two bytes). Count the
   server key_share extension only when the response carries key material. */
static void extension(SSL *ssl, int server, int type, const unsigned char *data,
                      int len, void *arg) {
    (void)ssl;
    (void)data;
    if (server && type == TLSEXT_TYPE_key_share && len > 4) *(int *)arg = 1;
}

static int observe(SSL_CTX *ctx, const char *name, int port, SSL_SESSION *offer,
                   SSL_SESSION **ticket) {
    const struct timeval timeout = {.tv_sec = 2};
    const struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    const unsigned char alpn[] = {2, 'h', '2'};
    const unsigned char *negotiated = NULL;
    unsigned int len = 0;
    int result = 1;
    SSL *ssl = SSL_new(ctx);
    int key_share = 0;
    if (ssl) {
        SSL_set_tlsext_debug_callback(ssl, extension);
        SSL_set_tlsext_debug_arg(ssl, &key_share);
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (!ssl || fd < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) ||
        !SSL_set_fd(ssl, fd) || !SSL_set_tlsext_host_name(ssl, name) ||
        !SSL_set1_host(ssl, name) || SSL_set_alpn_protos(ssl, alpn, sizeof(alpn)) ||
        (offer && !SSL_set_session(ssl, offer)) || SSL_connect(ssl) != 1 ||
        SSL_get_verify_result(ssl) != X509_V_OK)
        goto done;
    SSL_get0_alpn_selected(ssl, &negotiated, &len);
    if (len != 2 || memcmp(negotiated, "h2", 2)) goto done;

    int resumed = SSL_session_reused(ssl);
    printf("tls=1.3 alpn=h2 resumed=%d server_key_share=%d group_id=%ld\n",
           resumed, key_share, (long)SSL_get_negotiated_group(ssl));
    if (ticket) {
        /* NewSessionTicket arrives after Finished. Limit the read even if the
           server sends unsolicited application data. Never persist the session. */
        unsigned char buf[4096];
        for (int i = 0; i < 4; ++i) {
            int n = SSL_read(ssl, buf, sizeof(buf));
            SSL_SESSION *current = SSL_get_session(ssl);
            if (current && SSL_SESSION_is_resumable(current) && SSL_SESSION_has_ticket(current)) {
                if (SSL_SESSION_get_max_early_data(current) != 0) {
                    fputs("ticket_early_data=enabled\n", stderr);
                    goto done;
                }
                *ticket = SSL_SESSION_dup(current);
                if (!*ticket) goto done;
                puts("ticket_early_data=disabled");
                break;
            }
            if (n <= 0) break;
        }
    }
    result = key_share && resumed == (offer != NULL) ? 0 : 2;
done:
    if (ssl && SSL_is_init_finished(ssl)) SSL_shutdown(ssl);
    SSL_free(ssl);
    if (fd >= 0) close(fd);
    return result;
}

int main(int argc, char **argv) {
    char name[256], *end;
    if (argc < 2 || argc > 3 || !fgets(name, sizeof(name), stdin)) return 1;
    name[strcspn(name, "\r\n")] = 0;
    long port = strtol(argv[1], &end, 10);
    if (*end || port < 1 || port > 65535 || !name[0] || strchr(name, '*')) return 1;
    signal(SIGPIPE, SIG_IGN);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_SESSION *ticket = NULL;
    int status = 1;
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) ||
        !(argc == 3 ? SSL_CTX_load_verify_locations(ctx, argv[2], NULL)
                    : SSL_CTX_set_default_verify_paths(ctx))) goto done;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    status = observe(ctx, name, (int)port, NULL, &ticket);
    if (status != 1) {
        if (ticket) {
            int second = observe(ctx, name, (int)port, ticket, NULL);
            if (second) status = second;
        } else {
            puts("resumption=not_observed");
            status = 2;
        }
    }
done:
    if (status == 1) fputs("handshake_or_policy_error\n", stderr);
    SSL_SESSION_free(ticket);
    SSL_CTX_free(ctx);
    return status;
}
