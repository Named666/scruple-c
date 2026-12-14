#include "vault_qr_gtk.h"

#include <stdio.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "vault-gtk:%d: %s\n", __LINE__, #v); return 1; } } while (0)

static GtkWidget *at(GtkWidget *root, const char *name)
{
    if (!strcmp(gtk_widget_get_name(root), name)) return root;
    if (!GTK_IS_CONTAINER(root)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(root));
    GtkWidget *result = NULL;
    for (GList *node = children; node && !result; node = node->next) result = at(node->data, name);
    g_list_free(children);
    return result;
}

static GtkWidget *dialog(void)
{
    GList *windows = gtk_window_list_toplevels();
    GtkWidget *result = NULL;
    for (GList *entry = windows; entry; entry = entry->next) {
        GtkWindow *window = GTK_WINDOW(entry->data);
        if (!g_strcmp0(gtk_window_get_title(window), "Preview final-vault code")) {
            result = GTK_WIDGET(window);
            break;
        }
    }
    g_list_free(windows);
    return result;
}

static int wait_label(GtkWidget *status, const char *text)
{
    gint64 deadline = g_get_monotonic_time() + 8 * G_TIME_SPAN_SECOND;
    do {
        while (g_main_context_iteration(NULL, FALSE)) {}
        if (strstr(gtk_label_get_text(GTK_LABEL(status)), text)) return 1;
        g_usleep(1000);
    } while (g_get_monotonic_time() < deadline);
    fprintf(stderr, "Expected %s; got %s\n", text, gtk_label_get_text(GTK_LABEL(status)));
    return 0;
}

static void feed(GtkWidget *dialog, GtkWidget *entry, const char *value)
{
    gtk_entry_set_text(GTK_ENTRY(entry), value);
    gtk_dialog_response(GTK_DIALOG(dialog), GTK_RESPONSE_APPLY);
}

int main(int argc, char **argv)
{
    REQUIRE(argc >= 7 && gtk_init_check(NULL, NULL));
    GtkWidget *parent = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    GtkWidget *button = scruple_gui_vault_qr_button(GTK_WINDOW(parent), FALSE);
    gtk_container_add(GTK_CONTAINER(parent), button);
    gtk_widget_show_all(parent);
    gtk_button_clicked(GTK_BUTTON(button));
    GtkWidget *window = dialog();
    REQUIRE(window && gtk_widget_get_visible(window));
    GtkWidget *net = at(window, "vault-qr-network");
    GtkWidget *entry = at(window, "vault-qr-code");
    GtkWidget *status = at(window, "vault-qr-result");
    REQUIRE(net && entry && status && gtk_combo_box_get_active(GTK_COMBO_BOX(net)) == 0);
    feed(window, entry, argv[1]);
    REQUIRE(wait_label(status, "Choose the expected network"));
    gtk_combo_box_set_active(GTK_COMBO_BOX(net), 2);
    feed(window, entry, argv[1]);
    REQUIRE(wait_label(status, "different network"));
    gtk_combo_box_set_active(GTK_COMBO_BOX(net), 3);
    feed(window, entry, argv[1]);
    REQUIRE(wait_label(status, argv[2]) && wait_label(status, argv[3]));
    REQUIRE(wait_label(status, "no wallet was changed"));
    REQUIRE(wait_label(status, "No pairing session or key ownership was checked"));
    gtk_entry_set_text(GTK_ENTRY(entry), argv[4]);
    REQUIRE(!strstr(gtk_label_get_text(GTK_LABEL(status)), argv[2]));
    gtk_dialog_response(GTK_DIALOG(window), GTK_RESPONSE_APPLY);
    REQUIRE(wait_label(status, "not a valid final-vault code"));
    feed(window, entry, argv[argc-1]);
    REQUIRE(wait_label(status, "received 1 of"));
    feed(window, entry, argv[argc-1]);
    REQUIRE(wait_label(status, "received 1 of"));
    gtk_combo_box_set_active(GTK_COMBO_BOX(net), 2);
    gtk_combo_box_set_active(GTK_COMBO_BOX(net), 3);
    feed(window, entry, argv[argc-2]);
    REQUIRE(wait_label(status, "received 1 of"));
    char *bad = g_strdup(argv[argc-1]);
    size_t n = strlen(bad);
    bad[n-1] = bad[n-1] == 'A' ? 'B' : 'A';
    feed(window, entry, bad);
    g_free(bad);
    for (int i = argc-3; i >= 5; --i) feed(window, entry, argv[i]);
    REQUIRE(wait_label(status, "Transfer checksum did not match"));
    for (int i = argc-1; i >= 5; --i) feed(window, entry, argv[i]);
    REQUIRE(wait_label(status, argv[2]) && wait_label(status, argv[3]));
    feed(window, entry, argv[1]);
    gtk_widget_destroy(parent);
    scruple_gui_vault_qr_drain();
    REQUIRE(!dialog());
    puts("Rendered GTK final-vault code and out-of-order frames matched the Rust address and security code.");
    return 0;
}
