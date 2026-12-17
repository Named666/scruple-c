#include "solo_gtk.h"
#include "address.h"
#include "rpc_client.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    int state, failed;
    char payout[XSL_ADDRESS_TEXT_MAX], other_network[XSL_ADDRESS_TEXT_MAX];
} Fixture;

static GtkWidget *child(GtkWidget *w, GType type, const char *contains)
{
    if (G_TYPE_CHECK_INSTANCE_TYPE(w, type) &&
        (!contains || strstr(gtk_label_get_text(GTK_LABEL(w)), contains))) return w;
    if (!GTK_IS_CONTAINER(w)) return NULL;
    GList *items = gtk_container_get_children(GTK_CONTAINER(w));
    GtkWidget *match = NULL;
    for (GList *it = items; it && !match; it = it->next) match = child(it->data, type, contains);
    g_list_free(items);
    return match;
}

static gboolean drive(gpointer data)
{
    Fixture *f = data;
    GList *windows = gtk_window_list_toplevels();
    GtkWidget *d = NULL;
    for (GList *it = windows; it; it = it->next) {
        GtkWidget *w = it->data;
        if (GTK_IS_DIALOG(w) && gtk_widget_get_visible(w) &&
            !g_strcmp0(gtk_window_get_title(GTK_WINDOW(w)), "Mine one private devnet block")) {
            d = w;
            break;
        }
    }
    g_list_free(windows);
    if (!d) return G_SOURCE_CONTINUE;
    GtkWidget *input = child(d, GTK_TYPE_ENTRY, NULL);
    if (f->state == 0 && input) {
        gtk_entry_set_text(GTK_ENTRY(input), f->other_network);
        ++f->state;
        gtk_dialog_response(GTK_DIALOG(d), GTK_RESPONSE_ACCEPT);
    } else if (f->state == 1 && input && child(d, GTK_TYPE_LABEL, "valid checksummed devnet")) {
        gtk_entry_set_text(GTK_ENTRY(input), f->payout);
        ++f->state;
        gtk_dialog_response(GTK_DIALOG(d), GTK_RESPONSE_ACCEPT);
    } else if (f->state == 2 && child(d, GTK_TYPE_LABEL, "Verified active devnet block #1")) {
        ++f->state;
        gtk_dialog_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
    } else if (f->state == 3 && input) {
        ++f->state;
        gtk_dialog_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean expired(gpointer data)
{
    Fixture *f = data;
    f->failed = 1;
    GList *windows = gtk_window_list_toplevels();
    for (GList *it = windows; it; it = it->next)
        if (GTK_IS_DIALOG(it->data)) gtk_widget_destroy(it->data);
    g_list_free(windows);
    return G_SOURCE_REMOVE;
}

int main(int argc, char **argv)
{
    if (argc != 2 || !gtk_init_check(NULL, NULL)) return 2;
    ScrupleDevnet node = {.pid = -1};
    if (!scruple_devnet_start(&node, argv[1])) return 2;
    Fixture f = {0};
    XslHash address = {0x37};
    if (!xsl_address_format_bech32m(XSL_DEVNET, 1, address, f.payout, sizeof f.payout) ||
        !xsl_address_format_bech32m(XSL_MAINNET, 1, address, f.other_network, sizeof f.other_network)) {
        (void)scruple_devnet_stop(&node);
        return 2;
    }
    GtkWidget *window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    GtkWidget *button = scruple_gui_solo_button(GTK_WINDOW(window), &node);
    gtk_container_add(GTK_CONTAINER(window), button);
    gtk_widget_show_all(window);
    guint watchdog = g_timeout_add_seconds(25, expired, &f);
    guint driver = g_timeout_add(20, drive, &f);
    gtk_button_clicked(GTK_BUTTON(button));
    if (f.state == 3 && !f.failed) gtk_button_clicked(GTK_BUTTON(button));
    g_source_remove(driver);
    if (!f.failed) g_source_remove(watchdog);
    gtk_widget_destroy(window);
    scruple_gui_solo_drain();

    const XslRpcClient rpc = {node.endpoint, node.cookie, 2500};
    XslRpcAnswer answer = {0};
    const char *const names[] = {"height", "network"};
    XslJsonView fields[2];
    uint64_t height = 0;
    char network[12];
    int verified = xsl_rpc_client_read(&rpc, XSL_RPC_READ_INFO, 0, NULL, 0, &answer) == XSL_RPC_CALL_OK &&
        xsl_json_fields(answer.result, names, fields, 2) && xsl_json_uint(fields[0], &height) &&
        xsl_rpc_json_text(&fields[1], network, sizeof network, NULL) && !strcmp(network, "devnet") && height == 1;
    xsl_rpc_answer_free(&answer);
    int stopped = scruple_devnet_stop(&node);
    if (f.failed || f.state != 4 || !verified || !stopped) {
        fprintf(stderr, "Solo mining dialog fixture failed: stage %d, height %llu, timeout %d\n",
                f.state, (unsigned long long)height, f.failed);
        return 1;
    }
    puts("Managed GTK solo dialog verified wrong-network refusal, one active block, and canceled second job.");
    return 0;
}
