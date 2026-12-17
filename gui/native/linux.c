/* GTK/WebKitGTK platform adapter for the pinned CrossWeb IPC/plug runtime. */
#include "devnet.h"
#ifdef SCRUPLE_GUI_SOLO
#include "solo_gtk.h"
#endif
#include "ipc.h"
#include "plugin.h"
#include "vault_backup_gtk.h"
#include "vault_qr_gtk.h"
#include "vault_cosign_gtk.h"
#ifdef SCRUPLE_GUI_WALLET
#include "wallet_gtk.h"
#endif

#include <gtk/gtk.h>
#include <glib-unix.h>
#include <signal.h>
#include <libsoup/soup.h>
#include <webkit2/webkit2.h>
#include <string.h>

typedef struct {
    char message[SCRUPLE_IPC_MESSAGE_CAP];
    char id[IPC_MAX_ID_LEN];
    char *reply;
    unsigned generation;
} Read;

typedef struct {
    WebKitWebView *view;
    GQueue reads;
    gboolean busy;
    gboolean closing;
    unsigned generation;
    const char *assets;
    char *authority;
    char *origin;
#ifdef SCRUPLE_GUI_SMOKE
    const char *smoke;
    int exit_status;
#endif
} App;

static const char *const app_scripts[] = {"app.js", "contract.js", "transport.js", "difficulty.js", "dominance.js", "supply.js", "multisig.js", NULL};
static const char *const basedom_scripts[] = {
    "components.js", "directives.js", "expression.js", "fetch.js", "form.js", "html.js",
    "index.js", "lifecycle.js", "navigation.js", "parser.js", "paths.js", "registry.js",
    "render.js", "router.js", "state.js", "store.js", "validation.js", NULL
};
static const char *const routes[] = {"/", "/overview", "/node", "/explorer", "/mempool", "/wallet", "/visualizer", "/multisig", NULL};

static gboolean listed(const char *name, const char *const names[])
{
    for (size_t i = 0; names[i]; ++i) if (!strcmp(name, names[i])) return TRUE;
    return FALSE;
}

static gboolean app_uri(App *app, const char *uri)
{
    return uri && g_str_has_prefix(uri, app->origin) && uri[strlen(app->origin)] == '/';
}

static void asset(SoupServer *server, SoupServerMessage *message, const char *path,
                  GHashTable *query, gpointer user_data)
{
    (void)server;
    (void)query;
    App *app = user_data;
    SoupMessageHeaders *request = soup_server_message_get_request_headers(message);
    SoupMessageHeaders *reply = soup_server_message_get_response_headers(message);
    const char *host = soup_message_headers_get_one(request, "Host");
    if (!host || strcmp(host, app->authority) || strcmp(soup_server_message_get_method(message), "GET")) {
        soup_server_message_set_status(message, SOUP_STATUS_FORBIDDEN, NULL);
        return;
    }
    const char *file = path + 1;
    const char *mime = "text/javascript; charset=utf-8";
    if (listed(path, routes)) {
        file = "index.html";
        mime = "text/html; charset=utf-8";
    } else if (!strcmp(path, "/style.css")) mime = "text/css; charset=utf-8";
    else if (!((g_str_has_prefix(path, "/src/") && listed(path + 5, app_scripts)) ||
               (g_str_has_prefix(path, "/vendor/basedom/") && listed(path + 16, basedom_scripts)) ||
               !strcmp(path, "/vendor/crossweb/ipc.js"))) {
        soup_server_message_set_status(message, SOUP_STATUS_NOT_FOUND, NULL);
        return;
    }
    char *disk = g_build_filename(app->assets, file, NULL);
    char *contents = NULL;
    gsize size = 0;
    gboolean ok = g_file_get_contents(disk, &contents, &size, NULL);
    g_free(disk);
    if (!ok || size > 1024 * 1024) {
        g_free(contents);
        soup_server_message_set_status(message, SOUP_STATUS_NOT_FOUND, NULL);
        return;
    }
    soup_message_headers_replace(reply, "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
    soup_message_headers_replace(reply, "X-Content-Type-Options", "nosniff");
    soup_message_headers_replace(reply, "Cache-Control", "no-store");
    soup_server_message_set_response(message, mime, SOUP_MEMORY_TAKE, contents, size);
    soup_server_message_set_status(message, SOUP_STATUS_OK, NULL);
}

static gboolean policy(WebKitWebView *view, WebKitPolicyDecision *decision,
                       WebKitPolicyDecisionType type, gpointer user_data)
{
    (void)view;
    App *app = user_data;
    const char *uri = NULL;
    if (type == WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION) {
        WebKitNavigationAction *nav = webkit_navigation_policy_decision_get_navigation_action(
            WEBKIT_NAVIGATION_POLICY_DECISION(decision));
        uri = webkit_uri_request_get_uri(webkit_navigation_action_get_request(nav));
    } else if (type == WEBKIT_POLICY_DECISION_TYPE_RESPONSE) {
        WebKitURIRequest *request = webkit_response_policy_decision_get_request(
            WEBKIT_RESPONSE_POLICY_DECISION(decision));
        uri = webkit_uri_request_get_uri(request);
    }
    if (app_uri(app, uri)) webkit_policy_decision_use(decision);
    else webkit_policy_decision_ignore(decision);
    return TRUE;
}

static void read_free(gpointer data)
{
    Read *read = data;
    g_free(read->reply);
    g_free(read);
}

/* One worker enters the CrossWeb broker at a time. The pinned runtime supplies
 * a synchronous per-message response callback, independent of WebKit itself. */
static Read *current;
static void responding_id(const char *id) { g_strlcpy(current->id, id, sizeof current->id); }
static void respond(const char *reply) { g_free(current->reply); current->reply = g_strdup(reply); }

static void worker(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    (void)cancel;
    current = data;
    if (ipc_route_external_message("webkitgtk", current->message, respond)) ipc_process_queue();
    current = NULL;
    g_task_return_boolean(task, TRUE);
}

static void schedule(App *app);
static void completed(GObject *source, GAsyncResult *result, gpointer user_data)
{
    (void)source;
    App *app = user_data;
    Read *read = g_task_get_task_data(G_TASK(result));
    app->busy = FALSE;
    if (app->closing) {
        gtk_main_quit();
        return;
    }
    if (read->reply && read->id[0] && read->generation == app->generation &&
        app_uri(app, webkit_web_view_get_uri(app->view))) {
        /* Arbitrary daemon bytes never become JavaScript source. Validated
         * response IDs and Base64 are the only interpolated values. */
        char *encoded = g_base64_encode((const guchar *)read->reply, strlen(read->reply));
        char *script = g_strdup_printf(
            "window.external.onMessage('%s',JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode("
            "Uint8Array.from(atob('%s'),c=>c.charCodeAt(0)))));", read->id, encoded);
        webkit_web_view_evaluate_javascript(app->view, script, -1, NULL, NULL, NULL, NULL, NULL);
        g_free(script);
        g_free(encoded);
    }
    schedule(app);
}

static void schedule(App *app)
{
    if (app->busy || app->closing || g_queue_is_empty(&app->reads)) return;
    app->busy = TRUE;
    GTask *task = g_task_new(NULL, NULL, completed, app);
    g_task_set_task_data(task, g_queue_pop_head(&app->reads), read_free);
    g_task_run_in_thread(task, worker);
    g_object_unref(task);
}

static void message_received(WebKitUserContentManager *manager, WebKitJavascriptResult *value,
                             gpointer user_data)
{
    (void)manager;
    App *app = user_data;
    if (app->closing || !app_uri(app, webkit_web_view_get_uri(app->view)) ||
        g_queue_get_length(&app->reads) >= 8) return;
    JSCValue *v = webkit_javascript_result_get_js_value(value);
    if (!jsc_value_is_string(v)) return;
    GBytes *bytes = jsc_value_to_string_as_bytes(v);
    gsize len = 0;
    const char *wire = g_bytes_get_data(bytes, &len);
    if (len > 0 && len < SCRUPLE_IPC_MESSAGE_CAP && !memchr(wire, 0, len)) {
        char buffer[SCRUPLE_IPC_MESSAGE_CAP];
        memcpy(buffer, wire, len);
        buffer[len] = 0;
        Read *read = g_new0(Read, 1);
        if (scruple_gui_ipc_message(buffer, read->message, sizeof read->message)) {
            read->generation = app->generation;
            g_queue_push_tail(&app->reads, read);
            schedule(app);
        } else read_free(read);
    }
    g_bytes_unref(bytes);
}

#ifdef SCRUPLE_GUI_SMOKE
static gboolean test_timeout(gpointer data)
{
    App *app = data;
    g_printerr("Native smoke test timed out\n");
    app->exit_status = 1;
    if (!app->closing) gtk_widget_destroy(gtk_widget_get_toplevel(GTK_WIDGET(app->view)));
    return G_SOURCE_REMOVE;
}

static void test_result(GObject *source, GAsyncResult *result, gpointer data)
{
    App *app = data;
    GError *error = NULL;
    JSCValue *value = webkit_web_view_call_async_javascript_function_finish(WEBKIT_WEB_VIEW(source), result, &error);
    if (value && jsc_value_is_string(value)) {
        char *text = jsc_value_to_string(value);
        g_print("%s\n", text);
        app->exit_status = strcmp(text, "Scruple native GUI smoke passed") != 0;
        g_free(text);
    } else {
        g_printerr("Native smoke test failed: %s\n", error ? error->message : "no result");
        app->exit_status = 1;
    }
    g_clear_object(&value);
    g_clear_error(&error);
    if (!app->closing) gtk_widget_destroy(gtk_widget_get_toplevel(GTK_WIDGET(app->view)));
}
#endif

static void loaded(WebKitWebView *view, WebKitLoadEvent event, gpointer data)
{
    (void)view;
    App *app = data;
    if (event == WEBKIT_LOAD_STARTED) {
        ++app->generation;
        g_queue_clear_full(&app->reads, read_free);
    }
#ifdef SCRUPLE_GUI_SMOKE
    if (event == WEBKIT_LOAD_FINISHED && app->smoke) {
        char *body = NULL;
        const char *file = app->smoke;
        app->smoke = NULL;
        if (!g_file_get_contents(file, &body, NULL, NULL)) {
            g_printerr("Could not read native smoke test\n");
            app->exit_status = 1;
            gtk_widget_destroy(gtk_widget_get_toplevel(GTK_WIDGET(app->view)));
            return;
        }
        webkit_web_view_call_async_javascript_function(app->view, body, -1, NULL, NULL,
                                                       NULL, NULL, test_result, app);
        g_free(body);
    }
#endif
}

static gboolean close_on_signal(gpointer window)
{
    gtk_widget_destroy(GTK_WIDGET(window));
    return G_SOURCE_REMOVE;
}

static void remove_signal(guint id)
{
    if (id && g_main_context_find_source_by_id(NULL, id)) g_source_remove(id);
}

static void closed(GtkWidget *widget, gpointer data)
{
    (void)widget;
    App *app = data;
    app->closing = TRUE;
    g_queue_clear_full(&app->reads, read_free);
    if (!app->busy) gtk_main_quit();
}

int main(int argc, char **argv)
{
    App app = {0};
    if (argc > 1 && !strcmp(argv[1], "--help")) {
        g_print("Usage: %s ASSETS_DIRECTORY NUMERIC_LOOPBACK_RPC_ENDPOINT RPC_COOKIE_FILE\n"
                "       %s ASSETS_DIRECTORY --devnet /path/to/scruple-c-node\n", argv[0], argv[0]);
#ifdef SCRUPLE_GUI_WALLET
        g_print("Add --wallets DIRECTORY for discovery, --wallet FILE to open an existing wallet,\n"
                "or --open NAME to load a named wallet from the discovery directory.\n");
#endif
        return 0;
    }
#ifdef SCRUPLE_GUI_WALLET
    const char *wallets_path = NULL, *wallet_file = NULL, *wallet_name = NULL;
    int extra = 4;
#ifdef SCRUPLE_GUI_SMOKE
    if (argc > extra && strncmp(argv[extra], "--", 2)) ++extra;
#endif
    for (int i = extra; i < argc; i += 2) {
        const char **target = !strcmp(argv[i], "--wallets") ? &wallets_path :
                              !strcmp(argv[i], "--wallet") ? &wallet_file :
                              !strcmp(argv[i], "--open") ? &wallet_name : NULL;
        if (!target || *target || i + 1 >= argc || !*argv[i + 1] ||
            !strncmp(argv[i + 1], "--", 2)) {
            g_printerr("Invalid wallet option. See --help.\n");
            return 2;
        }
        *target = argv[i + 1];
    }
    if (argc > extra) argc = extra;
#endif
    if (argc != 4
#ifdef SCRUPLE_GUI_SMOKE
        && argc != 5
#endif
       ) {
        g_printerr("Specify the app assets, local node RPC endpoint and private cookie file. See --help.\n");
        return 2;
    }
    app.assets = argv[1];
#ifdef SCRUPLE_GUI_SMOKE
    if (argc == 5) {
        app.smoke = argv[4];
        app.exit_status = 1;
    }
#endif
    int managed = !strcmp(argv[2], "--devnet");
    ScrupleDevnet node = {.pid = -1};
    if (!gtk_init_check(NULL, NULL)) {
        g_printerr("Could not open a GTK display. The native GUI requires a desktop session.\n");
        return 1;
    }
    GError *error = NULL;
    SoupServer *server = soup_server_new(NULL, NULL);
    if (!soup_server_listen_local(server, 0, SOUP_SERVER_LISTEN_IPV4_ONLY, &error)) {
        g_printerr("Could not open the local app asset server: %s\n", error->message);
        g_error_free(error);
        g_object_unref(server);
        return 1;
    }
    GSList *uris = soup_server_get_uris(server);
    app.authority = g_strdup_printf("127.0.0.1:%d", g_uri_get_port(uris->data));
    app.origin = g_strdup_printf("http://%s", app.authority);
    g_slist_free_full(uris, (GDestroyNotify)g_uri_unref);
    soup_server_add_handler(server, NULL, asset, &app, NULL);

    WebKitWebContext *context = webkit_web_context_new_ephemeral();
    webkit_website_data_manager_set_network_proxy_settings(
        webkit_web_context_get_website_data_manager(context), WEBKIT_NETWORK_PROXY_MODE_NO_PROXY, NULL);
    WebKitUserContentManager *manager = webkit_user_content_manager_new();
    app.view = g_object_new(WEBKIT_TYPE_WEB_VIEW, "web-context", context,
                           "user-content-manager", manager, NULL);
    GtkWidget *window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(window), managed ? "Scruple · managed devnet" : "Scruple");
    gtk_window_set_default_size(GTK_WINDOW(window), 1050, 750);
    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
#ifdef SCRUPLE_GUI_WALLET
    gtk_box_pack_start(GTK_BOX(content), scruple_gui_wallet_toolbar(GTK_WINDOW(window), managed), FALSE, FALSE, 0);
#endif
#ifdef SCRUPLE_GUI_SOLO
    if (managed) {
        GtkWidget *mine = scruple_gui_solo_button(GTK_WINDOW(window), &node);
        gtk_widget_set_halign(mine, GTK_ALIGN_START);
        gtk_box_pack_start(GTK_BOX(content), mine, FALSE, FALSE, 6);
    }
#endif
#ifdef SCRUPLE_GUI_WALLET
    GtkWidget *backup = scruple_gui_vault_backup_button_with_restore(GTK_WINDOW(window), managed,
        scruple_gui_wallet_restore_vault);
#else
    GtkWidget *backup = scruple_gui_vault_backup_button(GTK_WINDOW(window), managed);
#endif
    gtk_widget_set_halign(backup, GTK_ALIGN_START);
    GtkWidget *vault_controls = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(GTK_BOX(vault_controls), backup, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vault_controls),
        scruple_gui_vault_qr_button(GTK_WINDOW(window), managed), FALSE, FALSE, 0);
#ifdef SCRUPLE_GUI_WALLET
    if (managed) gtk_box_pack_start(GTK_BOX(vault_controls),
        scruple_gui_vault_cosign_button(&node), FALSE, FALSE, 0);
#endif
    gtk_box_pack_start(GTK_BOX(content), vault_controls, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(content), GTK_WIDGET(app.view), TRUE, TRUE, 0);
    gtk_container_add(GTK_CONTAINER(window), content);
    guint on_term = g_unix_signal_add(SIGTERM, close_on_signal, window);
    guint on_int = g_unix_signal_add(SIGINT, close_on_signal, window);

    if (managed) {
        if (!scruple_devnet_start(&node, argv[3])) {
            g_printerr("Could not start a private devnet; diagnostic directory: %s\n", node.directory);
            remove_signal(on_term);
            remove_signal(on_int);
            gtk_widget_destroy(window);
            g_object_unref(manager);
            g_object_unref(context);
            soup_server_disconnect(server);
            g_object_unref(server);
            g_free(app.authority);
            g_free(app.origin);
            return 1;
        }
        g_print("Started private devnet. Data directory: %s\n", node.directory);
        scruple_gui_configure(node.endpoint, node.cookie);
    } else scruple_gui_configure(argv[2], argv[3]);

#ifdef SCRUPLE_GUI_WALLET
    scruple_gui_wallet_rpc(managed ? node.endpoint : argv[2], managed ? node.cookie : argv[3],
                           managed ? node.directory : NULL);
    if (wallets_path) scruple_gui_wallet_catalog_directory(wallets_path);
#endif
    ipc_init(app.view);
    plug_init(app.view);
    ipc_register_platform_response_fns(responding_id, NULL);
    g_signal_connect(manager, "script-message-received::scruple", G_CALLBACK(message_received), &app);
    webkit_user_content_manager_register_script_message_handler(manager, "scruple");
    char *bridge = g_strdup_printf(
        "if(location.origin==='%s'){"
        "window.external=window.external||{};"
        "window.external.invoke=message=>window.webkit.messageHandlers.scruple.postMessage(message);"
        "window.external.onMessage=()=>{};"
        "Object.defineProperty(window,'scrupleDesktop',{value:true});"
        "}", app.origin);
    WebKitUserScript *script = webkit_user_script_new(bridge, WEBKIT_USER_CONTENT_INJECT_TOP_FRAME,
                        WEBKIT_USER_SCRIPT_INJECT_AT_DOCUMENT_START, NULL, NULL);
    webkit_user_content_manager_add_script(manager, script);
    webkit_user_script_unref(script);
    g_free(bridge);
    g_signal_connect(app.view, "decide-policy", G_CALLBACK(policy), &app);
    g_signal_connect(app.view, "load-changed", G_CALLBACK(loaded), &app);
    g_signal_connect(window, "destroy", G_CALLBACK(closed), &app);
    gtk_widget_show_all(window);
#ifdef SCRUPLE_GUI_WALLET
    scruple_gui_wallet_startup(GTK_WINDOW(window), wallet_file, wallet_name);
#endif
    char *start = g_strconcat(app.origin, "/", NULL);
    webkit_web_view_load_uri(app.view, start);
    g_free(start);
#ifdef SCRUPLE_GUI_SMOKE
    guint watchdog = app.smoke ? g_timeout_add_seconds(25, test_timeout, &app) : 0;
#endif
    gtk_main();
    remove_signal(on_term);
    remove_signal(on_int);
    scruple_gui_vault_backup_drain();
    scruple_gui_vault_qr_drain();
#ifdef SCRUPLE_GUI_WALLET
    scruple_gui_wallet_drain();
#endif
#ifdef SCRUPLE_GUI_SOLO
    scruple_gui_solo_drain();
#endif
    int stopped = scruple_devnet_stop(&node);
    if (!stopped) g_printerr("Could not stop the owned devnet process.\n");
#ifdef SCRUPLE_GUI_SMOKE
    if (watchdog && g_main_context_find_source_by_id(NULL, watchdog)) g_source_remove(watchdog);
#endif
    ipc_deinit();
    plug_cleanup(NULL);
    g_object_unref(manager);
    g_object_unref(context);
    soup_server_disconnect(server);
    g_object_unref(server);
    g_free(app.authority);
    g_free(app.origin);
#ifdef SCRUPLE_GUI_SMOKE
    return stopped ? app.exit_status : 1;
#else
    return stopped ? 0 : 1;
#endif
}
