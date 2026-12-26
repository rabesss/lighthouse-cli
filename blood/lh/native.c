#include <gio/gio.h>
#include <glib.h>
#include <libsecret/secret.h>
#include <libsoup/soup.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// Narrow native bindings: crypto primitives, TLS HTTP, loopback WebSocket,
// keyring access and a few POSIX file-mode/time primitives. Application
// decisions stay in Blood.

static char *lh_ca_path = NULL;

int lh_umask(uint32_t mode) {
    return (int)umask((mode_t)mode);
}

int lh_isatty(int fd) {
    return isatty(fd) == 1 ? 1 : 0;
}

int64_t lh_now_unix(void) {
    return (int64_t)time(NULL);
}

int lh_random(uint8_t *out, size_t n) {
    if (!out || n == 0 || n > (size_t)INT32_MAX) return 0;
    return RAND_bytes(out, (int)n) == 1 ? 1 : 0;
}

int lh_cleanse(uint8_t *buf, size_t n) {
    if (buf && n) OPENSSL_cleanse(buf, n);
    return 1;
}

int lh_pbkdf2(const uint8_t *pass, size_t pass_len,
              const uint8_t *salt, size_t salt_len,
              uint64_t iterations, uint8_t *out, size_t out_len) {
    if (!pass || !salt || !out || pass_len > (size_t)INT32_MAX ||
        salt_len > (size_t)INT32_MAX || out_len == 0 || out_len > 1024 ||
        iterations < 100000 || iterations > 2000000) {
        return 0;
    }
    return PKCS5_PBKDF2_HMAC((const char *)pass, (int)pass_len,
                             salt, (int)salt_len, (int)iterations,
                             EVP_sha256(), (int)out_len, out) == 1 ? 1 : 0;
}

int lh_aes_gcm_seal(const uint8_t *key, size_t key_len,
                    const uint8_t *nonce, size_t nonce_len,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *plain, size_t plain_len,
                    uint8_t *out, size_t out_cap,
                    uint64_t *out_len, size_t out_len_count) {
    if (!key || key_len != 32 || !nonce || nonce_len != 12 ||
        !out || !out_len || out_len_count != 1 ||
        plain_len > (size_t)INT32_MAX || aad_len > (size_t)INT32_MAX ||
        plain_len > out_cap || out_cap - plain_len < 16) {
        return 0;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;
    int len = 0, tail = 0;
    int ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
             (aad_len == 0 || EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1) &&
             (plain_len == 0 || EVP_EncryptUpdate(ctx, out, &len, plain, (int)plain_len) == 1) &&
             EVP_EncryptFinal_ex(ctx, out + len, &tail) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out + len + tail) == 1;
    if (ok) *out_len = (uint64_t)(len + tail + 16);
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 1 : 0;
}

int lh_aes_gcm_open(const uint8_t *key, size_t key_len,
                    const uint8_t *nonce, size_t nonce_len,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *sealed, size_t sealed_len,
                    uint8_t *out, size_t out_cap,
                    uint64_t *out_len, size_t out_len_count) {
    if (!key || key_len != 32 || !nonce || nonce_len != 12 ||
        !sealed || sealed_len < 16 || !out || !out_len || out_len_count != 1 ||
        sealed_len > (size_t)INT32_MAX || aad_len > (size_t)INT32_MAX) {
        return 0;
    }
    size_t cipher_len = sealed_len - 16;
    if (cipher_len > out_cap) return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;
    int len = 0, tail = 0;
    int ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
             (aad_len == 0 || EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1) &&
             (cipher_len == 0 || EVP_DecryptUpdate(ctx, out, &len, sealed, (int)cipher_len) == 1) &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                 (void *)(sealed + cipher_len)) == 1 &&
             EVP_DecryptFinal_ex(ctx, out + len, &tail) == 1;
    if (ok) *out_len = (uint64_t)(len + tail);
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 1 : 0;
}

int lh_hmac_sha1(const uint8_t *key, size_t key_len,
                 const uint8_t *msg, size_t msg_len,
                 uint8_t *out, size_t out_len) {
    if (!key || !msg || !out || out_len != 20 ||
        key_len > (size_t)INT32_MAX || msg_len > (size_t)INT32_MAX) {
        return 0;
    }
    unsigned int written = 0;
    unsigned char *got = HMAC(EVP_sha1(), key, (int)key_len, msg, msg_len, out, &written);
    return got && written == 20 ? 1 : 0;
}

int lh_sha256(const uint8_t *msg, size_t msg_len,
              uint8_t *out, size_t out_len) {
    if (!msg || !out || out_len != 32 || msg_len > (size_t)INT32_MAX) {
        return 0;
    }
    unsigned int written = 0;
    int ok = EVP_Digest(msg, msg_len, out, &written, EVP_sha256(), NULL);
    return ok == 1 && written == 32 ? 1 : 0;
}

int lh_set_ca_file(const uint8_t *path, size_t n) {
    if (!path || n == 0 || n > 4096 || memchr(path, 0, n) != NULL) return 0;
    char *candidate = g_strndup((const char *)path, n);
    GError *err = NULL;
    GTlsDatabase *db = g_tls_file_database_new(candidate, &err);
    if (!db) {
        g_clear_error(&err);
        g_free(candidate);
        return 0;
    }
    g_object_unref(db);
    g_free(lh_ca_path);
    lh_ca_path = candidate;
    return 1;
}

int lh_chmod_nofollow(const uint8_t *path, size_t n, uint32_t mode) {
    if (!path || n == 0 || n > 4096 || memchr(path, 0, n) != NULL) return 0;
    char *copy = g_strndup((const char *)path, n);
    int fd = open(copy, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    g_free(copy);
    if (fd < 0) return 0;
    int ok = fchmod(fd, (mode_t)mode) == 0 ? 1 : 0;
    close(fd);
    return ok;
}

// Acquire an exclusive flock on a regular file without following symlinks.
// Returns the locked descriptor (>= 0), -1 for an unusable path/file, or -2
// when the timeout expires while another process holds the lock.
int lh_file_lock(const uint8_t *path, size_t n, uint64_t timeout_ms) {
    if (!path || n == 0 || n > 4096 || memchr(path, 0, n) != NULL) return -1;
    char *copy = g_strndup((const char *)path, n);
    int fd = open(copy, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                  (mode_t)0600);
    g_free(copy);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) return fd;
        if (errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR) {
            close(fd);
            return -1;
        }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        uint64_t elapsed = (uint64_t)(now.tv_sec - start.tv_sec) * 1000;
        if (now.tv_nsec >= start.tv_nsec) {
            elapsed += (uint64_t)(now.tv_nsec - start.tv_nsec) / 1000000;
        } else {
            elapsed = elapsed - 1000 + (uint64_t)(1000000000L + now.tv_nsec - start.tv_nsec) / 1000000;
        }
        if (elapsed >= timeout_ms) {
            close(fd);
            return -2;
        }
        uint64_t remaining = timeout_ms - elapsed;
        uint64_t nap = remaining < 250 ? remaining : 250;
        if (nap == 0) nap = 1;
        struct timespec ts;
        ts.tv_sec = (time_t)(nap / 1000);
        ts.tv_nsec = (long)((nap % 1000) * 1000000);
        nanosleep(&ts, NULL);
    }
}

int lh_file_unlock(int fd) {
    if (fd < 0) return 0;
    flock(fd, LOCK_UN);
    close(fd);
    return 1;
}

// New-state keyring entry uses its own schema/service attributes so it never
// reads or overwrites an old Python CLI keyring entry.
static const SecretSchema lh_keyring_schema = {
    "lh.credential-key",
    SECRET_SCHEMA_NONE,
    {
        { "service", SECRET_SCHEMA_ATTRIBUTE_STRING },
        { "username", SECRET_SCHEMA_ATTRIBUTE_STRING },
        { NULL, 0 },
    },
};

// Returns 1 and copies the stored key into out/out_len when found, 0 when no
// entry exists, or -1 when the keyring is unavailable or unreadable.
int lh_keyring_get(uint8_t *out, size_t out_cap, uint64_t *out_len) {
    if (!out || !out_len || out_cap == 0) return -1;
    *out_len = 0;
    GError *err = NULL;
    gchar *value = secret_password_lookup_sync(
        &lh_keyring_schema, NULL, &err,
        "service", "lh", "username", "credential-key", NULL);
    if (!value) {
        if (err) {
            g_clear_error(&err);
            return -1;
        }
        return 0;
    }
    gsize n = strlen(value);
    if (n == 0 || n > out_cap) {
        secret_password_free(value);
        return -1;
    }
    memcpy(out, value, n);
    *out_len = (uint64_t)n;
    secret_password_free(value);
    return 1;
}

// Returns 1 when the new keyring entry was stored, 0 otherwise.
int lh_keyring_set(const uint8_t *value, size_t n) {
    if (!value || n == 0 || n > 4096 || memchr(value, 0, n) != NULL) return 0;
    char *copy = g_strndup((const char *)value, n);
    GError *err = NULL;
    gboolean ok = secret_password_store_sync(
        &lh_keyring_schema, SECRET_COLLECTION_DEFAULT,
        "lh credential key", copy, NULL, &err,
        "service", "lh", "username", "credential-key", NULL);
    if (err) g_clear_error(&err);
    g_free(copy);
    return ok ? 1 : 0;
}

static gboolean header_name_eq(const char *line, size_t name_len, const char *want) {
    size_t wl = strlen(want);
    if (name_len != wl) return FALSE;
    for (size_t i = 0; i < name_len; i++) {
        if (g_ascii_tolower((unsigned char)line[i]) != g_ascii_tolower((unsigned char)want[i]))
            return FALSE;
    }
    return TRUE;
}

static int method_is_post(const uint8_t *method, size_t n) {
    return n == 4 &&
           g_ascii_toupper(method[0]) == 'P' && g_ascii_toupper(method[1]) == 'O' &&
           g_ascii_toupper(method[2]) == 'S' && g_ascii_toupper(method[3]) == 'T';
}

// Synchronous HTTP/HTTPS request with redirects disabled, caller-supplied
// headers/cookies, bounded response body and header capture. Return codes:
// 0 ok, -1 TLS/certificate failure, -2 network/transport failure,
// -3 response body over limit, -4 response headers over limit,
// -5 invalid request or TLS setup failure.
int lh_http_request(const uint8_t *method, size_t method_len,
                    const uint8_t *url, size_t url_len,
                    const uint8_t *headers, size_t headers_len,
                    const uint8_t *body, size_t body_len,
                    uint64_t timeout_ms, uint64_t max_body,
                    uint8_t *resp_headers, size_t resp_headers_cap,
                    uint8_t *resp_body, size_t resp_body_cap,
                    uint64_t *meta, size_t meta_count) {
    if (!method || method_len == 0 || method_len > 16 ||
        !url || url_len == 0 || url_len > 4096 ||
        !resp_body || meta_count != 4 ||
        (body_len > 0 && !body) || body_len > (size_t)INT32_MAX ||
        headers_len > (size_t)INT32_MAX || max_body > (size_t)INT32_MAX) {
        return -5;
    }
    if (memchr(method, 0, method_len) || memchr(url, 0, url_len) ||
        memchr(method, '\r', method_len) || memchr(method, '\n', method_len) ||
        memchr(url, '\r', url_len) || memchr(url, '\n', url_len)) {
        return -5;
    }
    char *method_s = g_strndup((const char *)method, method_len);
    char *url_s = g_strndup((const char *)url, url_len);
    for (const char *p = method_s; *p; p++) {
        if (!g_ascii_isalpha(*p)) {
            g_free(method_s);
            g_free(url_s);
            return -5;
        }
    }
    SoupSession *session = soup_session_new();
    soup_session_set_proxy_resolver(session, NULL);
    uint64_t secs = timeout_ms == 0 ? 30 : (timeout_ms + 999) / 1000;
    if (secs == 0) secs = 1;
    if (secs > 600) secs = 600;
    soup_session_set_timeout(session, (guint)secs);
    if (lh_ca_path) {
        GError *err = NULL;
        GTlsDatabase *trust = g_tls_file_database_new(lh_ca_path, &err);
        if (!trust) {
            g_clear_error(&err);
            g_object_unref(session);
            g_free(method_s);
            g_free(url_s);
            return -5;
        }
        soup_session_set_tls_database(session, trust);
        g_object_unref(trust);
    }
    SoupMessage *msg = soup_message_new(method_s, url_s);
    g_free(method_s);
    g_free(url_s);
    if (!msg) {
        g_object_unref(session);
        return -5;
    }
    soup_message_add_flags(msg, SOUP_MESSAGE_NO_REDIRECT);
    SoupMessageHeaders *req_h = soup_message_get_request_headers(msg);
    g_autofree char *content_type = NULL;
    if (headers && headers_len > 0) {
        size_t at = 0;
        while (at < headers_len) {
            size_t end = at;
            while (end < headers_len && headers[end] != '\n') end++;
            size_t line_end = end;
            if (line_end > at && headers[line_end - 1] == '\r') line_end--;
            if (line_end > at) {
                if (memchr(headers + at, '\0', line_end - at) != NULL) {
                    g_object_unref(msg);
                    g_object_unref(session);
                    return -5;
                }
                size_t colon = at;
                while (colon < line_end && headers[colon] != ':') colon++;
                if (colon == at || colon >= line_end) {
                    g_object_unref(msg);
                    g_object_unref(session);
                    return -5;
                }
                size_t name_len = colon - at;
                while (name_len > 0 && (headers[at + name_len - 1] == ' ' ||
                                        headers[at + name_len - 1] == '\t')) name_len--;
                size_t val_at = colon + 1;
                while (val_at < line_end && (headers[val_at] == ' ' || headers[val_at] == '\t')) val_at++;
                size_t val_len = line_end - val_at;
                if (name_len == 0) {
                    g_object_unref(msg);
                    g_object_unref(session);
                    return -5;
                }
                char *name = g_strndup((const char *)headers + at, name_len);
                char *val = g_strndup((const char *)headers + val_at, val_len);
                if (header_name_eq(name, name_len, "content-type")) {
                    g_free(content_type);
                    content_type = g_strdup(val);
                } else {
                    soup_message_headers_append(req_h, name, val);
                }
                g_free(name);
                g_free(val);
            }
            at = end + 1;
        }
    }
    if (body_len > 0 || method_is_post(method, method_len)) {
        GBytes *bytes = g_bytes_new(body ? body : (const uint8_t *)"", body_len);
        soup_message_set_request_body_from_bytes(msg, content_type, bytes);
        g_bytes_unref(bytes);
    }
    GError *err = NULL;
    GInputStream *stream = soup_session_send(session, msg, NULL, &err);
    if (!stream) {
        int code = -2;
        if (err && err->domain == G_TLS_ERROR) code = -1;
        g_clear_error(&err);
        g_object_unref(msg);
        g_object_unref(session);
        return code;
    }
    uint64_t status = (uint64_t)soup_message_get_status(msg);
    size_t h_at = 0;
    SoupMessageHeadersIter iter;
    soup_message_headers_iter_init(&iter, soup_message_get_response_headers(msg));
    const char *hname = NULL, *hval = NULL;
    int h_overflow = 0;
    while (soup_message_headers_iter_next(&iter, &hname, &hval)) {
        size_t nl = strlen(hname), vl = strlen(hval);
        if (h_at + nl + 2 + vl + 2 > resp_headers_cap) {
            h_overflow = 1;
            break;
        }
        memcpy(resp_headers + h_at, hname, nl);
        h_at += nl;
        resp_headers[h_at++] = ':';
        resp_headers[h_at++] = ' ';
        memcpy(resp_headers + h_at, hval, vl);
        h_at += vl;
        resp_headers[h_at++] = '\r';
        resp_headers[h_at++] = '\n';
    }
    if (h_overflow) {
        g_input_stream_close(stream, NULL, NULL);
        g_object_unref(stream);
        g_object_unref(msg);
        g_object_unref(session);
        meta[0] = status;
        meta[1] = 0;
        meta[2] = 0;
        meta[3] = 0;
        return -4;
    }
    size_t b_at = 0;
    int b_overflow = 0;
    uint8_t chunk[8192];
    for (;;) {
        gssize got = g_input_stream_read(stream, chunk, sizeof chunk, NULL, &err);
        if (got < 0) {
            int code = (err && err->domain == G_TLS_ERROR) ? -1 : -2;
            g_clear_error(&err);
            g_input_stream_close(stream, NULL, NULL);
            g_object_unref(stream);
            g_object_unref(msg);
            g_object_unref(session);
            return code;
        }
        if (got == 0) break;
        size_t add = (size_t)got;
        if (add > max_body || add > resp_body_cap ||
            b_at > max_body - add || b_at > resp_body_cap - add) {
            b_overflow = 1;
            break;
        }
        memcpy(resp_body + b_at, chunk, add);
        b_at += add;
    }
    g_input_stream_close(stream, NULL, NULL);
    g_object_unref(stream);
    g_object_unref(msg);
    g_object_unref(session);
    meta[0] = status;
    meta[1] = (uint64_t)h_at;
    meta[2] = (uint64_t)b_at;
    meta[3] = 0;
    return b_overflow ? -3 : 0;
}

typedef struct {
    SoupWebsocketConnection *socket;
    uint8_t *reply;
    size_t reply_cap;
    size_t reply_len;
    gboolean done;
    gboolean timed_out;
    gboolean overflow;
} WsExchange;

static void ws_connected(GObject *source, GAsyncResult *res, gpointer data) {
    WsExchange *ex = data;
    ex->socket = soup_session_websocket_connect_finish(SOUP_SESSION(source), res, NULL);
    ex->done = TRUE;
}

static void ws_received(SoupWebsocketConnection *ws, int type, GBytes *msg, gpointer data) {
    (void)ws;
    WsExchange *ex = data;
    if (type == SOUP_WEBSOCKET_DATA_TEXT) {
        gsize n = 0;
        const void *data_ptr = g_bytes_get_data(msg, &n);
        if (n <= ex->reply_cap && !ex->overflow) {
            memcpy(ex->reply, data_ptr, n);
            ex->reply_len = n;
        } else {
            ex->overflow = TRUE;
        }
    }
    ex->done = TRUE;
}

static gboolean ws_timed_out(gpointer data) {
    WsExchange *ex = data;
    ex->timed_out = TRUE;
    ex->done = TRUE;
    return G_SOURCE_REMOVE;
}

static void ws_closed(SoupWebsocketConnection *ws, gpointer data) {
    (void)ws;
    WsExchange *ex = data;
    ex->done = TRUE;
}

// Loopback-only CDP WebSocket exchange. Accepts ws://127.0.0.1:<port><path>
// only, sends one text request and receives one text reply. Returns reply
// bytes or 0 on failure/overflow/timeout.
uint64_t lh_ws_exchange(const uint8_t *url, size_t url_len,
                        const uint8_t *request, size_t request_len,
                        uint8_t *reply, size_t reply_cap,
                        uint64_t timeout_ms) {
    if (!url || !request || !reply || url_len == 0 || url_len > 2048 ||
        request_len == 0 || request_len > (size_t)INT32_MAX ||
        memchr(url, 0, url_len) != NULL || memchr(request, 0, request_len) != NULL)
        return 0;
    char *url_s = g_strndup((const char *)url, url_len);
    if (!g_str_has_prefix(url_s, "ws://127.0.0.1:")) {
        g_free(url_s);
        return 0;
    }
    SoupSession *session = soup_session_new();
    soup_session_set_proxy_resolver(session, NULL);
    SoupMessage *msg = soup_message_new("GET", url_s);
    g_free(url_s);
    if (!msg) {
        g_object_unref(session);
        return 0;
    }
    if (timeout_ms == 0) timeout_ms = 5000;
    if (timeout_ms > 60000) timeout_ms = 60000;
    WsExchange ex = {0};
    ex.reply = reply;
    ex.reply_cap = reply_cap;
    soup_session_websocket_connect_async(session, msg, NULL, NULL, G_PRIORITY_DEFAULT,
                                         NULL, ws_connected, &ex);
    guint timer = g_timeout_add((guint)timeout_ms, ws_timed_out, &ex);
    while (!ex.done) g_main_context_iteration(NULL, TRUE);
    if (!ex.timed_out) g_source_remove(timer);
    g_object_unref(msg);
    g_object_unref(session);
    if (!ex.socket || ex.overflow) {
        if (ex.socket) g_object_unref(ex.socket);
        return 0;
    }
    ex.done = FALSE;
    ex.timed_out = FALSE;
    gulong handler = g_signal_connect(ex.socket, "message", G_CALLBACK(ws_received), &ex);
    gulong closed_handler = g_signal_connect(ex.socket, "closed", G_CALLBACK(ws_closed), &ex);
    char *text = g_strndup((const char *)request, request_len);
    soup_websocket_connection_send_text(ex.socket, text);
    g_free(text);
    timer = g_timeout_add((guint)timeout_ms, ws_timed_out, &ex);
    while (!ex.done) g_main_context_iteration(NULL, TRUE);
    if (!ex.timed_out) g_source_remove(timer);
    g_signal_handler_disconnect(ex.socket, handler);
    g_signal_handler_disconnect(ex.socket, closed_handler);
    soup_websocket_connection_close(ex.socket, SOUP_WEBSOCKET_CLOSE_NORMAL, NULL);
    g_object_unref(ex.socket);
    return ex.overflow ? 0 : (uint64_t)ex.reply_len;
}
