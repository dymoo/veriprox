// Narrow host adapter for control-plane HTTP and OpenSSL public-key verification.
// URL selection, key lookup, claim validation and all policy live in Blood.
#include <curl/curl.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct response {
    unsigned char *bytes;
    size_t len, cap;
};

static size_t collect(char *src, size_t width, size_t count, void *data) {
    struct response *r = data;
    if (width && count > SIZE_MAX / width) return 0;
    size_t n = width * count;
    if (n > r->cap - r->len) return 0;
    memcpy(r->bytes + r->len, src, n);
    r->len += n;
    return n;
}

static char *value(const unsigned char *src, size_t n, const char *prefix) {
    size_t before = strlen(prefix);
    if (!n || n > 65536 || !src || memchr(src, 0, n) || memchr(src, '\r', n) || memchr(src, '\n', n)) return NULL;
    char *s = malloc(before + n + 1);
    if (s) {
        memcpy(s, prefix, before);
        memcpy(s + before, src, n);
        s[before + n] = 0;
    }
    return s;
}

int32_t vp_request(const unsigned char *url, size_t url_len, const unsigned char *ca, size_t ca_len,
                   const unsigned char *token, size_t token_len, const unsigned char *json, size_t json_len,
                   unsigned char *out, size_t cap, uint32_t *written, uint32_t timeout_ms, int32_t local_metrics) {
    CURL *client = curl_easy_init();
    if (!client) return -1;
    int32_t result = -1;
    char *uri = value(url, url_len, ""), *trust = value(ca, ca_len, "");
    char *auth = value(token, token_len, "Authorization: Bearer ");
    struct curl_slist *headers = NULL;
    struct response response = {out, 0, cap};
    if (!uri || !out || !written || (token_len && !auth) || (ca_len && !trust)) goto done;
    if ((json_len && token_len) || (local_metrics && (token_len || json_len || ca_len))) goto done;
    if (auth || json_len) {
        headers = curl_slist_append(NULL, auth ? auth : "Content-Type: application/json");
        if (!headers) goto done;
    }
#define SET(opt, v) do { if (curl_easy_setopt(client, opt, v) != CURLE_OK) goto done; } while (0)
    SET(CURLOPT_URL, uri);
    SET(CURLOPT_PROTOCOLS_STR, local_metrics ? "http" : json_len ? "http,https" : "https");
    SET(CURLOPT_PROXY, "");
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_NETRC, (long)CURL_NETRC_IGNORED);
    SET(CURLOPT_TIMEOUT_MS, (long)timeout_ms);
    SET(CURLOPT_CONNECTTIMEOUT_MS, (long)timeout_ms);
    SET(CURLOPT_SSL_VERIFYHOST, 2L);
    SET(CURLOPT_SSL_VERIFYPEER, 1L);
    if (trust) {
        SET(CURLOPT_CAINFO, trust);
        SET(CURLOPT_CAPATH, (char *)NULL);
    }
    if (headers) SET(CURLOPT_HTTPHEADER, headers);
    SET(CURLOPT_WRITEFUNCTION, collect);
    SET(CURLOPT_WRITEDATA, &response);
    if (json_len) {
        SET(CURLOPT_POSTFIELDS, json);
        SET(CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)json_len);
    }
#undef SET
    if (curl_easy_perform(client) == CURLE_OK) {
        long code = 0;
        if (curl_easy_getinfo(client, CURLINFO_RESPONSE_CODE, &code) == CURLE_OK && response.len <= UINT32_MAX) {
            *written = (uint32_t)response.len;
            result = (int32_t)code;
        }
    }
done:
    curl_easy_cleanup(client);
    curl_slist_free_all(headers);
    if (auth) OPENSSL_cleanse(auth, strlen(auth));
    free(auth);
    free(trust);
    free(uri);
    return result;
}

static EVP_PKEY *public_key(int ec, const unsigned char *first, size_t a, const unsigned char *second, size_t b) {
    if (!first || !second) return NULL;
    if (ec ? (a != 32 || b != 32) : (a < 256 || a > 1024 || !b || b > 8)) return NULL;
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, ec ? "EC" : "RSA", NULL);
    EVP_PKEY *key = NULL;
    OSSL_PARAM *params = NULL;
    BIGNUM *n = NULL, *e = NULL;
    unsigned char point[65] = {4};
    if (!builder || !ctx) goto done;
    if (ec) {
        memcpy(point + 1, first, a);
        memcpy(point + 33, second, b);
        if (!OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0)
            || !OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, point, sizeof(point))) goto done;
    } else {
        n = BN_bin2bn(first, (int)a, NULL);
        e = BN_bin2bn(second, (int)b, NULL);
        if (!n || !e || BN_num_bits(n) < 2048
            || !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n)
            || !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e)) goto done;
    }
    params = OSSL_PARAM_BLD_to_param(builder);
    if (!params || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }
done:
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    BN_free(n);
    BN_free(e);
    return key;
}

// JOSE encodes the two P-256 signature components as fixed-width integers.
// Use OpenSSL for both the DER conversion and the signature check.
int32_t vp_verify(int32_t ec, const unsigned char *first, size_t a, const unsigned char *second, size_t b,
                  const unsigned char *message, size_t len, const unsigned char *sig, size_t siglen) {
    if (!sig || !message || (ec ? siglen != 64 : siglen != a)) return 0;
    int valid = 0;
    EVP_PKEY *key = public_key(ec, first, a, second, b);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    unsigned char *der = NULL;
    if (!ctx || !key) goto done;
    if (ec) {
        ECDSA_SIG *pair = ECDSA_SIG_new();
        BIGNUM *r = BN_bin2bn(sig, 32, NULL), *s = BN_bin2bn(sig + 32, 32, NULL);
        if (!pair || !r || !s || !ECDSA_SIG_set0(pair, r, s)) {
            BN_free(r);
            BN_free(s);
            ECDSA_SIG_free(pair);
            goto done;
        }
        int count = i2d_ECDSA_SIG(pair, &der);
        ECDSA_SIG_free(pair);
        if (count <= 0) goto done;
        sig = der;
        siglen = (size_t)count;
    }
    if (EVP_DigestVerifyInit(ctx, &pctx, EVP_sha256(), NULL, key) != 1) goto done;
    if (!ec && EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) != 1) goto done;
    valid = EVP_DigestVerify(ctx, sig, siglen, message, len) == 1;
done:
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    OPENSSL_free(der);
    ERR_clear_error();
    return valid;
}
