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

// Deriving a key takes about 0.2 s of CPU, and a command that reads many
// courses opens the same sealed file once per request. The last few keys are
// kept for the life of the process, found by a digest of their inputs.
int lh_pbkdf2(const uint8_t *pass, size_t pass_len,
              const uint8_t *salt, size_t salt_len,
              uint64_t iterations,
              uint8_t *out, size_t out_len) {
    static struct { uint8_t id[32]; uint8_t key[32]; int used; } kept[4];
    static unsigned next;
    if (!pass || !salt || !out || pass_len > (size_t)INT32_MAX ||
        salt_len > (size_t)INT32_MAX || iterations < 100000 || iterations > 2000000 ||
        out_len != sizeof kept[0].key) {
        return 0;
    }
    uint64_t numbers[2] = { (uint64_t)pass_len, iterations };
    uint8_t id[32];
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
             EVP_DigestUpdate(ctx, numbers, sizeof numbers) == 1 &&
             EVP_DigestUpdate(ctx, pass, pass_len) == 1 &&
             EVP_DigestUpdate(ctx, salt, salt_len) == 1 &&
             EVP_DigestFinal_ex(ctx, id, NULL) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) return 0;
    for (unsigned i = 0; i < 4; i++) {
        if (kept[i].used && memcmp(kept[i].id, id, sizeof id) == 0) {
            memcpy(out, kept[i].key, out_len);
            return 1;
        }
    }
    if (PKCS5_PBKDF2_HMAC((const char *)pass, (int)pass_len, salt, (int)salt_len,
                          (int)iterations, EVP_sha256(), (int)out_len, out) != 1) {
        return 0;
    }
    memcpy(kept[next].id, id, sizeof id);
    memcpy(kept[next].key, out, out_len);
    kept[next].used = 1;
    next = (next + 1) % 4;
    return 1;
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

// Write one image over an existing regular file without following symlinks or
// blocking on special files, then make the result private.
int lh_write_image_file(const uint8_t *path, size_t path_len,
                        const uint8_t *data, size_t data_len) {
    if (!path || path_len == 0 || path_len > 4096 || memchr(path, 0, path_len) != NULL ||
        (data_len > 0 && !data) || data_len > (size_t)INT32_MAX) {
        return 0;
    }
    char *copy = g_strndup((const char *)path, path_len);
    int fd = open(copy, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                  (mode_t)0600);
    g_free(copy);
    if (fd < 0) return 0;
    struct stat st;
    int ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && fchmod(fd, 0600) == 0;
    size_t offset = 0;
    while (ok && offset < data_len) {
        ssize_t written = write(fd, data + offset, data_len - offset);
        if (written < 0) {
            if (errno == EINTR) continue;
            ok = 0;
            break;
        }
        if (written == 0) {
            ok = 0;
            break;
        }
        offset += (size_t)written;
    }
    if (close(fd) != 0) ok = 0;
    return ok ? 1 : 0;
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
// A response body larger than the caller's buffer waits here until
// lh_http_take_body; the CLI makes one request at a time.
static GByteArray *lh_spill;

// Reads share one session, so its open connection and the loaded certificate
// store are reused. A write always gets a new one: a kept connection that the
// server has already closed would leave the write's outcome unknown.
static SoupSession *lh_read_session;
static guint lh_read_session_secs;

static SoupSession *lh_session_new(guint secs) {
    SoupSession *session = soup_session_new();
    soup_session_set_proxy_resolver(session, NULL);
    soup_session_set_timeout(session, secs);
    if (lh_ca_path) {
        GError *err = NULL;
        GTlsDatabase *trust = g_tls_file_database_new(lh_ca_path, &err);
        if (!trust) {
            g_clear_error(&err);
            g_object_unref(session);
            return NULL;
        }
        soup_session_set_tls_database(session, trust);
        g_object_unref(trust);
    }
    return session;
}

static SoupSession *lh_session_take(int is_read, guint secs) {
    if (!is_read) return lh_session_new(secs);
    if (lh_read_session && lh_read_session_secs == secs) {
        SoupSession *session = lh_read_session;
        lh_read_session = NULL;
        return session;
    }
    g_clear_object(&lh_read_session);
    return lh_session_new(secs);
}

// Only a read whose reply was received in full gives its session back.
static void lh_session_keep(SoupSession *session, guint secs) {
    g_clear_object(&lh_read_session);
    lh_read_session = session;
    lh_read_session_secs = secs;
}

static int lh_http_execute(const uint8_t *method, size_t method_len,
                           const uint8_t *url, size_t url_len,
                           const uint8_t *headers, size_t headers_len,
                           const uint8_t *body, size_t body_len,
                           GInputStream *upload, gssize upload_len,
                           uint64_t timeout_ms, uint64_t max_body,
                           uint8_t *resp_headers, size_t resp_headers_cap,
                           uint8_t *resp_body, size_t resp_body_cap,
                           uint64_t *meta, size_t meta_count) {
    if (!method || method_len == 0 || method_len > 16 ||
        !url || url_len == 0 || url_len > 4096 ||
        !resp_body || meta_count != 4 ||
        (upload ? (body_len != 0 || upload_len <= 0)
                : ((body_len > 0 && !body) || body_len > (size_t)INT32_MAX)) ||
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
    uint64_t secs = timeout_ms == 0 ? 30 : (timeout_ms + 999) / 1000;
    if (secs == 0) secs = 1;
    if (secs > 600) secs = 600;
    int is_read = !upload && strcmp(method_s, "GET") == 0;
    SoupSession *session = lh_session_take(is_read, (guint)secs);
    if (!session) {
        g_free(method_s);
        g_free(url_s);
        return -5;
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
    if (upload) {
        soup_message_set_request_body(msg, content_type, upload, upload_len);
    } else if (body_len > 0 || method_is_post(method, method_len)) {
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
    GByteArray *spill = NULL;
    // A declared length over the limit is refused without reading the body.
    SoupMessageHeaders *resp_h = soup_message_get_response_headers(msg);
    if (status >= 200 && status < 300 &&
        soup_message_headers_get_encoding(resp_h) == SOUP_ENCODING_CONTENT_LENGTH) {
        goffset declared = soup_message_headers_get_content_length(resp_h);
        if (declared > 0 && (uint64_t)declared > max_body) b_overflow = 1;
    }
    uint8_t chunk[8192];
    while (!b_overflow) {
        gssize got = g_input_stream_read(stream, chunk, sizeof chunk, NULL, &err);
        if (got < 0) {
            int code = (err && err->domain == G_TLS_ERROR) ? -1 : -2;
            g_clear_error(&err);
            if (spill) g_byte_array_unref(spill);
            g_input_stream_close(stream, NULL, NULL);
            g_object_unref(stream);
            g_object_unref(msg);
            g_object_unref(session);
            return code;
        }
        if (got == 0) break;
        size_t add = (size_t)got;
        if (add > max_body || b_at > max_body - add) {
            b_overflow = 1;
            break;
        }
        if (!spill && add > resp_body_cap - b_at) {
            spill = g_byte_array_new();
            g_byte_array_append(spill, resp_body, (guint)b_at);
        }
        if (spill) g_byte_array_append(spill, chunk, (guint)add);
        else memcpy(resp_body + b_at, chunk, add);
        b_at += add;
    }
    g_input_stream_close(stream, NULL, NULL);
    g_object_unref(stream);
    g_object_unref(msg);
    if (is_read && !b_overflow) lh_session_keep(session, (guint)secs);
    else g_object_unref(session);
    meta[0] = status;
    meta[1] = (uint64_t)h_at;
    meta[2] = (uint64_t)b_at;
    meta[3] = 0;
    if (b_overflow) {
        if (spill) g_byte_array_unref(spill);
        return -3;
    }
    lh_spill = spill;
    return spill ? 1 : 0;
}

// Hands over the body of the last request that returned 1.
int lh_http_take_body(uint8_t *out, size_t out_len) {
    GByteArray *spill = lh_spill;
    lh_spill = NULL;
    if (!spill) return -1;
    int ok = out && out_len == spill->len;
    if (ok) memcpy(out, spill->data, out_len);
    g_byte_array_unref(spill);
    return ok ? 0 : -1;
}

int lh_http_request(const uint8_t *method, size_t method_len,
                    const uint8_t *url, size_t url_len,
                    const uint8_t *headers, size_t headers_len,
                    const uint8_t *body, size_t body_len,
                    uint64_t timeout_ms, uint64_t max_body,
                    uint8_t *resp_headers, size_t resp_headers_cap,
                    uint8_t *resp_body, size_t resp_body_cap,
                    uint64_t *meta, size_t meta_count) {
    return lh_http_execute(method, method_len, url, url_len, headers, headers_len,
                           body, body_len, NULL, 0, timeout_ms, max_body,
                           resp_headers, resp_headers_cap, resp_body, resp_body_cap,
                           meta, meta_count);
}

typedef struct {
    GInputStream parent_instance;
    guchar *head;
    gsize head_len;
    gsize head_at;
    int fd;
    guint64 file_len;
    guint64 file_at;
    guchar *tail;
    gsize tail_len;
    gsize tail_at;
} LhUploadStream;

typedef struct {
    GInputStreamClass parent_class;
} LhUploadStreamClass;

G_DEFINE_TYPE(LhUploadStream, lh_upload_stream, G_TYPE_INPUT_STREAM)

static void lh_upload_stream_init(LhUploadStream *self) {
    self->fd = -1;
}

static gssize lh_upload_stream_read(GInputStream *stream, void *buffer, gsize count,
                                    GCancellable *cancellable, GError **error) {
    LhUploadStream *self = (LhUploadStream *)stream;
    if (g_cancellable_set_error_if_cancelled(cancellable, error)) return -1;
    if (count > (gsize)G_MAXSSIZE) count = (gsize)G_MAXSSIZE;
    guchar *out = buffer;
    gsize at = 0;
    while (at < count) {
        if (self->head_at < self->head_len) {
            gsize take = MIN(count - at, self->head_len - self->head_at);
            memcpy(out + at, self->head + self->head_at, take);
            self->head_at += take;
            at += take;
            continue;
        }
        if (self->file_at < self->file_len) {
            guint64 remain = self->file_len - self->file_at;
            gsize want = (guint64)(count - at) < remain ? count - at : (gsize)remain;
            ssize_t got;
            do {
                got = read(self->fd, out + at, want);
            } while (got < 0 && errno == EINTR);
            if (got < 0) {
                g_set_error(error, G_IO_ERROR, g_io_error_from_errno(errno),
                            "Could not read upload file: %s", g_strerror(errno));
                return -1;
            }
            if (got == 0) {
                g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_PARTIAL_INPUT,
                                    "Upload file changed while sending.");
                return -1;
            }
            self->file_at += (guint64)got;
            at += (gsize)got;
            continue;
        }
        if (self->tail_at < self->tail_len) {
            gsize take = MIN(count - at, self->tail_len - self->tail_at);
            memcpy(out + at, self->tail + self->tail_at, take);
            self->tail_at += take;
            at += take;
            continue;
        }
        break;
    }
    return (gssize)at;
}

static gboolean lh_upload_stream_close(GInputStream *stream, GCancellable *cancellable,
                                       GError **error) {
    (void)cancellable;
    LhUploadStream *self = (LhUploadStream *)stream;
    if (self->fd >= 0) {
        int fd = self->fd;
        self->fd = -1;
        if (close(fd) != 0) {
            g_set_error(error, G_IO_ERROR, g_io_error_from_errno(errno),
                        "Could not close upload file: %s", g_strerror(errno));
            return FALSE;
        }
    }
    return TRUE;
}

static void lh_upload_stream_finalize(GObject *object) {
    LhUploadStream *self = (LhUploadStream *)object;
    if (self->fd >= 0) close(self->fd);
    g_free(self->head);
    g_free(self->tail);
    G_OBJECT_CLASS(lh_upload_stream_parent_class)->finalize(object);
}

static void lh_upload_stream_class_init(LhUploadStreamClass *klass) {
    GObjectClass *object_class = G_OBJECT_CLASS(klass);
    GInputStreamClass *stream_class = G_INPUT_STREAM_CLASS(klass);
    stream_class->read_fn = lh_upload_stream_read;
    stream_class->close_fn = lh_upload_stream_close;
    object_class->finalize = lh_upload_stream_finalize;
}

static LhUploadStream *lh_upload_stream_new(const uint8_t *head, size_t head_len,
                                            int fd, uint64_t file_len,
                                            const uint8_t *tail, size_t tail_len) {
    LhUploadStream *self = g_object_new(lh_upload_stream_get_type(), NULL);
    if (head_len > 0) {
        self->head = g_malloc(head_len);
        memcpy(self->head, head, head_len);
        self->head_len = head_len;
    }
    if (tail_len > 0) {
        self->tail = g_malloc(tail_len);
        memcpy(self->tail, tail, tail_len);
        self->tail_len = tail_len;
    }
    self->fd = fd;
    self->file_len = file_len;
    return self;
}

// Streamed upload body: prefix + regular file + tail. Returns -6 when the
// file cannot be opened or no longer matches the stat size before sending.
int lh_http_request_file(const uint8_t *method, size_t method_len,
                         const uint8_t *url, size_t url_len,
                         const uint8_t *headers, size_t headers_len,
                         const uint8_t *prefix, size_t prefix_len,
                         const uint8_t *file_path, size_t file_path_len,
                         uint64_t file_size,
                         const uint8_t *tail, size_t tail_len,
                         uint64_t timeout_ms, uint64_t max_body,
                         uint8_t *resp_headers, size_t resp_headers_cap,
                         uint8_t *resp_body, size_t resp_body_cap,
                         uint64_t *meta, size_t meta_count) {
    if (!file_path || file_path_len == 0 || file_path_len > 4096 ||
        memchr(file_path, 0, file_path_len) != NULL ||
        (prefix_len > 0 && !prefix) || prefix_len > 65536 ||
        (tail_len > 0 && !tail) || tail_len > 65536 ||
        !resp_body || meta_count != 4) {
        return -5;
    }
    uint64_t total = (uint64_t)prefix_len;
    if (file_size > (uint64_t)G_MAXSSIZE - total) return -5;
    total += file_size;
    if ((uint64_t)tail_len > (uint64_t)G_MAXSSIZE - total) return -5;
    total += (uint64_t)tail_len;
    if (total == 0) return -5;
    char *path_s = g_strndup((const char *)file_path, file_path_len);
    int fd = open(path_s, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    g_free(path_s);
    if (fd < 0) return -6;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size != file_size) {
        close(fd);
        return -6;
    }
    LhUploadStream *upload = lh_upload_stream_new(prefix, prefix_len, fd, file_size,
                                                  tail, tail_len);
    if (!upload) {
        close(fd);
        return -5;
    }
    int rc = lh_http_execute(method, method_len, url, url_len, headers, headers_len,
                             NULL, 0, G_INPUT_STREAM(upload), (gssize)total,
                             timeout_ms, max_body, resp_headers, resp_headers_cap,
                             resp_body, resp_body_cap, meta, meta_count);
    // Once the whole body was handed to the connection the server may have
    // accepted it, so a lost reply is an unknown outcome, not a failed request.
    if ((rc == -1 || rc == -2) && upload->head_at == upload->head_len &&
        upload->file_at == upload->file_len && upload->tail_at == upload->tail_len) {
        rc = -7;
    }
    g_object_unref(upload);
    return rc;
}

typedef struct {
    SoupWebsocketConnection *socket;
    uint8_t *reply;
    size_t reply_cap;
    size_t reply_len;
    gboolean done;
    gboolean connect_finished;
    gboolean timed_out;
    gboolean overflow;
} WsExchange;

static void ws_connected(GObject *source, GAsyncResult *res, gpointer data) {
    WsExchange *ex = data;
    ex->socket = soup_session_websocket_connect_finish(SOUP_SESSION(source), res, NULL);
    ex->connect_finished = TRUE;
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
    // The port must be digits followed by the path, so nothing after the
    // prefix can turn the loopback address into user information.
    static const char ws_prefix[] = "ws://127.0.0.1:";
    const char *port = url_s + sizeof ws_prefix - 1;
    if (!g_str_has_prefix(url_s, ws_prefix) ||
        strspn(port, "0123456789") == 0 || port[strspn(port, "0123456789")] != '/') {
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
    soup_message_add_flags(msg, SOUP_MESSAGE_NO_REDIRECT);
    if (timeout_ms == 0) timeout_ms = 5000;
    if (timeout_ms > 60000) timeout_ms = 60000;
    WsExchange ex = {0};
    ex.reply = reply;
    ex.reply_cap = reply_cap;
    GCancellable *cancel = g_cancellable_new();
    soup_session_websocket_connect_async(session, msg, NULL, NULL, G_PRIORITY_DEFAULT,
                                         cancel, ws_connected, &ex);
    guint timer = g_timeout_add((guint)timeout_ms, ws_timed_out, &ex);
    while (!ex.done) g_main_context_iteration(NULL, TRUE);
    if (ex.timed_out) g_cancellable_cancel(cancel);
    else g_source_remove(timer);
    // ws_connected still points at ex, so it must have run before returning.
    while (!ex.connect_finished) g_main_context_iteration(NULL, TRUE);
    g_object_unref(cancel);
    g_object_unref(msg);
    g_object_unref(session);
    if (!ex.socket || ex.timed_out) {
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
