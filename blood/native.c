#include <libsecret/secret.h>
#include <libsoup/soup.h>
#include <libxml/HTMLparser.h>
#include <libxml/xpath.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <string.h>

int lh_isolated(void) {
    g_autofree char *cwd = g_get_current_dir();
    g_autofree char *address = g_strdup_printf("unix:path=%s/bus", cwd);
    return g_str_has_prefix(cwd, "/tmp/lh-native-") &&
           !g_strcmp0(cwd, g_getenv("HOME")) &&
           !g_strcmp0(address, g_getenv("DBUS_SESSION_BUS_ADDRESS"));
}

static const SecretSchema schema = {
    .name = "org.example.LhProof",
    .attributes = {{"scope", SECRET_SCHEMA_ATTRIBUTE_STRING}}
};

static int hex64(const uint8_t *s, size_t n) {
    if (n != 64) return 0;
    for (size_t i = 0; i < n; ++i)
        if (!g_ascii_isxdigit(s[i])) return 0;
    return 1;
}

int lh_store(const uint8_t *key, size_t n) {
    if (!hex64(key, n)) return 0;
    char value[65] = {0};
    memcpy(value, key, n);
    int ok = secret_password_store_sync(&schema, SECRET_COLLECTION_SESSION,
        "Native fixture", value, NULL, NULL, "scope", "proof", NULL);
    OPENSSL_cleanse(value, sizeof value);
    return ok;
}

int lh_lookup(uint8_t *key, size_t n) {
    g_autoptr(GError) err = NULL;
    char *value = secret_password_lookup_sync(&schema, NULL, &err, "scope", "proof", NULL);
    if (!value) return err ? -1 : 0;
    int valid = n == 64 && hex64((const uint8_t *)value, strlen(value));
    if (valid) memcpy(key, value, n);
    secret_password_free(value);
    return valid ? 1 : -1;
}

int lh_remove(void) {
    return secret_password_clear_sync(&schema, NULL, NULL, "scope", "proof", NULL);
}

// Synthetic envelope: 12-byte nonce, 64 bytes of ciphertext, 16-byte GCM tag.
int lh_open_session(const uint8_t *hex, size_t n, const uint8_t *sealed, size_t size,
                    uint8_t *cookie, size_t capacity) {
    if (!hex64(hex, n) || size != 92 || capacity != 64) return 0;
    uint8_t key[32], plain[64 + EVP_MAX_BLOCK_LENGTH];
    for (size_t i = 0; i < sizeof key; ++i)
        key[i] = 16 * g_ascii_xdigit_value(hex[2*i]) + g_ascii_xdigit_value(hex[2*i+1]);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, tail;
    int ok = ctx &&
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, sealed) == 1 &&
        EVP_DecryptUpdate(ctx, plain, &len, sealed + 12, 64) == 1 && len == 64 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(sealed + 76)) == 1 &&
        EVP_DecryptFinal_ex(ctx, plain + len, &tail) == 1 && tail == 0 && hex64(plain, len);
    if (ok) memcpy(cookie, plain, len);
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(plain, sizeof plain);
    return ok;
}

static SoupSession *local_session(void) {
    SoupSession *session = soup_session_new();
    soup_session_set_proxy_resolver(session, NULL);
    soup_session_set_timeout(session, 5);
    return session;
}

static size_t copy_bytes(GBytes *src, uint8_t *out, size_t cap) {
    size_t n;
    const void *data = g_bytes_get_data(src, &n);
    if (!n || n > cap) return 0;
    memcpy(out, data, n);
    return n;
}

int lh_get(uint16_t port, const char *path, const uint8_t *cookie, size_t n,
           uint8_t *body, size_t cap, uint64_t *size, size_t count) {
    if (!hex64(cookie, n) || count != 1) return 0;
    g_autoptr(SoupSession) session = local_session();
    g_autofree char *ca = g_canonicalize_filename("ca.pem", NULL);
    g_autoptr(GTlsDatabase) trust = g_tls_file_database_new(ca, NULL);
    if (!trust) return 0;
    soup_session_set_tls_database(session, trust);
    g_autofree char *url = g_strdup_printf("https://127.0.0.1:%u%s", port, path);
    g_autoptr(SoupMessage) msg = soup_message_new("GET", url);
    soup_message_add_flags(msg, SOUP_MESSAGE_NO_REDIRECT);
    g_autofree char *header = g_strdup_printf("session=%.*s", (int)n, cookie);
    soup_message_headers_replace(soup_message_get_request_headers(msg), "Cookie", header);
    g_autoptr(GError) err = NULL;
    g_autoptr(GBytes) response = soup_session_send_and_read(session, msg, NULL, &err);
    if (!response) return g_error_matches(err, G_TLS_ERROR, G_TLS_ERROR_BAD_CERTIFICATE) ? -1 : 0;
    *size = copy_bytes(response, body, cap);
    return soup_message_get_status(msg);
}

uint64_t lh_xpath(const uint8_t *page, size_t n, const char *query, uint8_t *value, size_t cap) {
    if (n > G_MAXINT) return 0;
    htmlDocPtr doc = htmlReadMemory((const char *)page, n, NULL, "UTF-8",
        HTML_PARSE_NONET | HTML_PARSE_NOERROR | HTML_PARSE_NOWARNING);
    if (!doc) return 0;
    xmlXPathContextPtr ctx = xmlXPathNewContext(doc);
    xmlXPathObjectPtr obj = ctx ? xmlXPathEvalExpression(BAD_CAST query, ctx) : NULL;
    size_t len = obj && obj->stringval ? xmlStrlen(obj->stringval) : 0;
    if (len > cap) len = 0;
    if (len) memcpy(value, obj->stringval, len);
    xmlXPathFreeObject(obj);
    xmlXPathFreeContext(ctx);
    xmlFreeDoc(doc);
    return len;
}

typedef struct {
    SoupWebsocketConnection *socket;
    GBytes *reply;
    gboolean done;
} Exchange;

static void connected(GObject *session, GAsyncResult *res, gpointer data) {
    Exchange *ex = data;
    ex->socket = soup_session_websocket_connect_finish(SOUP_SESSION(session), res, NULL);
    ex->done = TRUE;
}

static void received(SoupWebsocketConnection *ws, int type, GBytes *msg, Exchange *ex) {
    if (type == SOUP_WEBSOCKET_DATA_TEXT) ex->reply = g_bytes_ref(msg);
    ex->done = TRUE;
}

static gboolean timed_out(gpointer data) {
    Exchange *ex = data;
    ex->done = TRUE;
    return G_SOURCE_CONTINUE;
}

uint64_t lh_exchange(uint16_t port, const uint8_t *request, size_t n, uint8_t *reply, size_t cap) {
    g_autoptr(SoupSession) session = local_session();
    g_autofree char *url = g_strdup_printf("ws://127.0.0.1:%u/devtools/browser/proof", port);
    g_autoptr(SoupMessage) msg = soup_message_new("GET", url);
    Exchange ex = {0};
    soup_session_websocket_connect_async(session, msg, NULL, NULL, G_PRIORITY_DEFAULT,
                                         NULL, connected, &ex);
    while (!ex.done) g_main_context_iteration(NULL, TRUE);
    if (!ex.socket) return 0;
    ex.done = FALSE;
    g_signal_connect(ex.socket, "message", G_CALLBACK(received), &ex);
    guint timer = g_timeout_add_seconds(5, timed_out, &ex);
    g_autofree char *text = g_strndup((const char *)request, n);
    soup_websocket_connection_send_text(ex.socket, text);
    while (!ex.done) g_main_context_iteration(NULL, TRUE);
    g_source_remove(timer);
    g_signal_handlers_disconnect_by_data(ex.socket, &ex);
    soup_websocket_connection_close(ex.socket, SOUP_WEBSOCKET_CLOSE_NORMAL, NULL);
    g_object_unref(ex.socket);
    if (!ex.reply) return 0;
    size_t len = copy_bytes(ex.reply, reply, cap);
    g_bytes_unref(ex.reply);
    return len;
}
