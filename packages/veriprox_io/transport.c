// Linux and OpenSSL adapters. File descriptors remain owned by Blood.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <curl/curl.h>

int32_t vp_peer(int32_t fd, unsigned char *dest, size_t len) {
    struct sockaddr_storage ss;
    socklen_t size = sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &size) != 0 || len < INET6_ADDRSTRLEN) return -1;
    int family = ss.ss_family;
    const void *addr;
    if (family == AF_INET) {
        addr = &((struct sockaddr_in *)&ss)->sin_addr;
    } else if (family == AF_INET6) {
        const struct in6_addr *ip = &((struct sockaddr_in6 *)&ss)->sin6_addr;
        addr = ip;
        if (IN6_IS_ADDR_V4MAPPED(ip)) {
            family = AF_INET;
            addr = ip->s6_addr + 12;
        }
    } else return -1;
    if (!inet_ntop(family, addr, (char *)dest, len)) return -1;
    return (int32_t)strlen((char *)dest);
}

// All stream I/O uses nonblocking sockets and absolute monotonic deadlines.
// A published shutdown deadline also caps a blocked origin or WebSocket.
static _Atomic uint64_t drain_ms;
static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
void vp_drain(uint64_t timeout) {
    atomic_store(&drain_ms, now_ms() + timeout);
}
int32_t vp_init(void) {
    signal(SIGPIPE, SIG_IGN);
    return OPENSSL_init_ssl(0, NULL) && curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
}
int32_t vp_nonblock(int32_t fd) {
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}
static int wait_until(struct pollfd *fds, nfds_t n, uint64_t end) {
    for (;;) {
        uint64_t now = now_ms(), stop = atomic_load(&drain_ms);
        if (stop && stop < end) end = stop;
        if (stop && now >= stop) return -1;
        int ms = now >= end ? 0 : end - now > 250 ? 250 : (int)(end - now);
        int rc = poll(fds, n, ms);
        if (rc < 0 && errno == EINTR) continue;
        if (rc != 0 || now_ms() >= end) return rc;
    }
}
int32_t vp_wait(int32_t first, SSL *a, int32_t second, SSL *b, uint64_t ms) {
    struct pollfd fds[2] = {{first, POLLIN, 0}, {second, POLLIN, 0}};
    int ready = (a && SSL_pending(a) > 0 ? 1 : 0) | (b && SSL_pending(b) > 0 ? 2 : 0);
    int n = wait_until(fds, 2, now_ms() + (ready ? 0 : ms));
    if (n < 0) return -1;
    return ready | (fds[0].revents ? 1 : 0) | (fds[1].revents ? 2 : 0);
}
static int ssl_wait(int fd, SSL *ssl, int rc, uint64_t end) {
    int err = SSL_get_error(ssl, rc);
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return -1;
    struct pollfd p = {fd, err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, 0};
    if (now_ms() >= end) return -2;
    int n = wait_until(&p, 1, end);
    return n > 0 ? 1 : n == 0 ? -2 : -1;
}
int32_t vp_read(int32_t fd, SSL *ssl, unsigned char *out, size_t cap, uint64_t ms) {
    if (!cap || cap > INT_MAX) return -1;
    uint64_t end = now_ms() + ms;
    for (;;) {
        if (ssl) {
            ERR_clear_error();
            int rc = SSL_read(ssl, out, (int)cap);
            if (rc > 0) return rc;
            int next = ssl_wait(fd, ssl, rc, end);
            if (next <= 0) return next;
        } else {
            ssize_t n = recv(fd, out, cap, MSG_DONTWAIT);
            if (n >= 0) return (int32_t)n;
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) return -1;
            struct pollfd p = {fd, POLLIN, 0};
            int rc = wait_until(&p, 1, end);
            if (rc <= 0) return rc == 0 ? -2 : -1;
        }
    }
}
int32_t vp_write(int32_t fd, SSL *ssl, const unsigned char *src, size_t len, uint64_t ms) {
    uint64_t end = now_ms() + ms;
    while (len) {
        if (now_ms() >= end) return -2;
        int count = len > INT_MAX ? INT_MAX : (int)len;
        int rc;
        if (ssl) {
            ERR_clear_error();
            rc = SSL_write(ssl, src, count);
            if (rc <= 0) {
                int next = ssl_wait(fd, ssl, rc, end);
                if (next <= 0) return next == -2 ? -2 : -1;
                continue;
            }
        } else {
            rc = (int)send(fd, src, count, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (rc < 0 && errno == EINTR) continue;
            if (rc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                struct pollfd p = {fd, POLLOUT, 0};
                int n = wait_until(&p, 1, end);
                if (n <= 0) return n == 0 ? -2 : -1;
                continue;
            }
            if (rc <= 0) return -1;
        }
        src += rc;
        len -= (size_t)rc;
    }
    return 0;
}

static int alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl; (void)arg;
    static const unsigned char protocols[] = "\002h2\010http/1.1";
    unsigned char *selected;
    if (SSL_select_next_proto(&selected, outlen, protocols, sizeof(protocols) - 1, in, inlen)
        != OPENSSL_NPN_NEGOTIATED) return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = selected;
    return SSL_TLSEXT_ERR_OK;
}

// Read only PEM material supplied by the Blood host. No implicit password
// prompts, default trust paths, hostname fallback or wildcard matching.
static int no_prompt(char *b, int n, int rw, void *data) {
    (void)b; (void)n; (void)rw; (void)data; return 0;
}
static BIO *mem(const unsigned char *data, size_t len) {
    return data && len && len <= INT_MAX ? BIO_new_mem_buf(data, (int)len) : NULL;
}
static int load_identity(SSL_CTX *ctx, const unsigned char *pem, size_t len,
                         const unsigned char *key, size_t klen) {
    BIO *certs = mem(pem, len), *keys = mem(key, klen);
    X509 *leaf = certs ? PEM_read_bio_X509_AUX(certs, NULL, no_prompt, NULL) : NULL;
    EVP_PKEY *priv = keys ? PEM_read_bio_PrivateKey(keys, NULL, no_prompt, NULL) : NULL;
    int ok = leaf && priv && SSL_CTX_use_certificate(ctx, leaf) == 1
        && SSL_CTX_use_PrivateKey(ctx, priv) == 1 && SSL_CTX_check_private_key(ctx) == 1;
    if (ok) {
        X509 *chain;
        while ((chain = PEM_read_bio_X509(certs, NULL, no_prompt, NULL)) != NULL) {
            if (SSL_CTX_add1_chain_cert(ctx, chain) != 1) ok = 0;
            X509_free(chain);
        }
    }
    EVP_PKEY_free(priv);
    X509_free(leaf);
    BIO_free(certs);
    BIO_free(keys);
    ERR_clear_error();
    return ok;
}
SSL_CTX *vp_context(const unsigned char *cert, size_t clen, const unsigned char *key, size_t klen,
                    const unsigned char *ca, size_t ca_len, int32_t server) {
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!ctx) return NULL;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        !load_identity(ctx, cert, clen, key, klen)) goto bad;
    X509 *leaf = SSL_CTX_get0_certificate(ctx);
    if (!leaf || X509_cmp_current_time(X509_get0_notBefore(leaf)) >= 0 ||
        X509_cmp_current_time(X509_get0_notAfter(leaf)) <= 0) goto bad;
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    if (server) {
        SSL_CTX_set_alpn_select_cb(ctx, alpn, NULL);
    } else {
        BIO *roots = mem(ca, ca_len);
        if (!roots) goto bad;
        int count = 0;
        X509 *root;
        while ((root = PEM_read_bio_X509_AUX(roots, NULL, no_prompt, NULL)) != NULL) {
            int added = X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), root);
            X509_free(root);
            if (added != 1) { count = 0; break; }
            count++;
        }
        BIO_free(roots);
        if (count == 0) goto bad;
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }
    ERR_clear_error();
    return ctx;
bad:
    SSL_CTX_free(ctx);
    ERR_clear_error();
    return NULL;
}
void vp_context_free(SSL_CTX *ctx) { SSL_CTX_free(ctx); }

struct hello_buf { unsigned char *buf; size_t len; };
// OpenSSL delivers an assembled handshake message even across TLS records.
// Restore the record header expected by the capability-free profiler.
static void capture_hello(int write_p, int version, int kind, const void *data, size_t n,
                          SSL *ssl, void *arg) {
    (void)version; (void)ssl;
    struct hello_buf *h = arg;
    if (!write_p && kind == SSL3_RT_HANDSHAKE && n >= 4 && n <= 65535 &&
        ((const unsigned char *)data)[0] == SSL3_MT_CLIENT_HELLO && h && h->len >= n + 5) {
        unsigned char *out = h->buf;
        out[0] = 22; out[1] = 3; out[2] = 3; out[3] = n >> 8; out[4] = n & 255;
        memcpy(out + 5, data, n);
    }
}
SSL *vp_handshake(SSL_CTX *ctx, int32_t fd, const unsigned char *expected, size_t n,
                  unsigned char *hello, size_t cap, uint64_t ms) {
    SSL *ssl = SSL_new(ctx);
    if (!ssl) return NULL;
    if (SSL_set_fd(ssl, fd) != 1) goto bad;
    struct hello_buf h = {hello, cap};
    if (n) {
        char dns[254];
        if (n >= sizeof(dns) || memchr(expected, 0, n)) goto bad;
        memcpy(dns, expected, n); dns[n] = 0;
        SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (SSL_set1_host(ssl, dns) != 1 || SSL_set_tlsext_host_name(ssl, dns) != 1) goto bad;
        SSL_set_connect_state(ssl);
    } else {
        SSL_set_msg_callback(ssl, capture_hello);
        SSL_set_msg_callback_arg(ssl, &h);
        SSL_set_accept_state(ssl);
    }
    uint64_t end = now_ms() + ms;
    for (;;) {
        ERR_clear_error();
        int rc = SSL_do_handshake(ssl);
        if (rc == 1) break;
        if (ssl_wait(fd, ssl, rc, end) <= 0) goto bad;
    }
    SSL_set_msg_callback(ssl, NULL);
    SSL_set_msg_callback_arg(ssl, NULL);
    if (n && (!SSL_get0_peer_certificate(ssl) || SSL_get_verify_result(ssl) != X509_V_OK)) goto bad;
    return ssl;
bad:
    SSL_free(ssl);
    ERR_clear_error();
    return NULL;
}
int32_t vp_h2(SSL *ssl) {
    const unsigned char *p = NULL;
    unsigned int len = 0;
    SSL_get0_alpn_selected(ssl, &p, &len);
    return len == 2 && memcmp(p, "h2", 2) == 0;
}
int32_t vp_sni(SSL *ssl, unsigned char *dest, size_t cap) {
    const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!name) return 0;
    size_t len = strlen(name);
    if (len > cap) return -1;
    memcpy(dest, name, len);
    return (int32_t)len;
}
void vp_tls_free(SSL *ssl) {
    // Nonblocking, one best-effort close_notify. The descriptor is still
    // owned by the linear stream and closed by its caller.
    if (ssl) { (void)SSL_shutdown(ssl); SSL_free(ssl); }
    ERR_clear_error();
}
static int64_t cert_end(X509 *cert) {
    struct tm t = {0};
    return cert && ASN1_TIME_to_tm(X509_get0_notAfter(cert), &t) ? (int64_t)timegm(&t) : -1;
}
int64_t vp_cert_end(const unsigned char *src, size_t len) {
    BIO *bio = mem(src, len);
    X509 *cert = bio ? PEM_read_bio_X509(bio, NULL, no_prompt, NULL) : NULL;
    int64_t end = cert_end(cert);
    X509_free(cert);
    BIO_free(bio);
    return end;
}
int64_t vp_peer_end(SSL *ssl) { return cert_end(SSL_get0_peer_certificate(ssl)); }

// Ephemeral loopback development identity, generated once at startup.
// Both the TCP and QUIC listeners receive the same PEM buffers.
int32_t vp_dev_identity(unsigned char *cert, size_t cap, unsigned char *key, size_t kcap,
                        uint32_t *clen, uint32_t *klen) {
    EVP_PKEY *priv = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    X509 *x = X509_new();
    BIO *cb = BIO_new(BIO_s_mem()), *kb = BIO_new(BIO_s_mem());
    X509_EXTENSION *ext = NULL;
    int ok = 0;
    if (!priv || !x || !cb || !kb || !X509_set_version(x, 2)
        || !ASN1_INTEGER_set(X509_get_serialNumber(x), 1)
        || !X509_gmtime_adj(X509_getm_notBefore(x), -60)
        || !X509_gmtime_adj(X509_getm_notAfter(x), 86400)
        || !X509_set_pubkey(x, priv)) goto out;
    X509_NAME *subject = X509_get_subject_name(x);
    if (!X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                    (const unsigned char *)"localhost", -1, -1, 0)
        || !X509_set_issuer_name(x, subject)) goto out;
    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
                              "DNS:localhost,IP:127.0.0.1,IP:::1");
    if (!ext || X509_add_ext(x, ext, -1) != 1 || X509_sign(x, priv, EVP_sha256()) <= 0
        || !PEM_write_bio_X509(cb, x) || !PEM_write_bio_PrivateKey(kb, priv, NULL, NULL, 0, NULL, NULL)) goto out;
    char *cdata = NULL, *kdata = NULL;
    long nc = BIO_get_mem_data(cb, &cdata), nk = BIO_get_mem_data(kb, &kdata);
    if (nc < 1 || nk < 1 || (size_t)nc > cap || (size_t)nk > kcap) goto out;
    memcpy(cert, cdata, nc);
    memcpy(key, kdata, nk);
    *clen = (uint32_t)nc;
    *klen = (uint32_t)nk;
    ok = 1;
out:
    X509_EXTENSION_free(ext);
    BIO_free(cb);
    BIO_free(kb);
    X509_free(x);
    EVP_PKEY_free(priv);
    ERR_clear_error();
    return ok;
}
