#include "vault_backup_gtk.h"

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
        if (!g_strcmp0(gtk_window_get_title(window), "Preview public vault backup")) {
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

static int wait_file(GtkWidget *file, const char *expected)
{
    gint64 deadline = g_get_monotonic_time() + 4 * G_TIME_SPAN_SECOND;
    do {
        while (g_main_context_iteration(NULL, FALSE)) {}
        gchar *filename = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(file));
        gboolean selected = !g_strcmp0(filename, expected);
        g_free(filename);
        if (selected) return 1;
        g_usleep(1000);
    } while (g_get_monotonic_time() < deadline);
    return 0;
}

int main(int argc, char **argv)
{
    REQUIRE(argc == 3 && gtk_init_check(NULL, NULL));
    GtkWidget *parent = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    GtkWidget *button = scruple_gui_vault_backup_button(GTK_WINDOW(parent), FALSE);
    gtk_container_add(GTK_CONTAINER(parent), button);
    gtk_widget_show_all(parent);
    gtk_button_clicked(GTK_BUTTON(button));
    GtkWidget *window = dialog();
    REQUIRE(window && gtk_widget_get_visible(window));
    GtkWidget *net = at(window, "vault-backup-network");
    GtkWidget *file = at(window, "vault-backup-file");
    GtkWidget *status = at(window, "vault-backup-result");
    REQUIRE(net && file && status && gtk_combo_box_get_active(GTK_COMBO_BOX(net)) == 0);
    gtk_dialog_response(GTK_DIALOG(window), GTK_RESPONSE_APPLY);
    REQUIRE(wait_label(status, "Choose the expected network"));
    gtk_combo_box_set_active(GTK_COMBO_BOX(net), 3);
    REQUIRE(gtk_file_chooser_set_filename(GTK_FILE_CHOOSER(file), argv[1]) && wait_file(file, argv[1]));
    gtk_dialog_response(GTK_DIALOG(window), GTK_RESPONSE_APPLY);
    REQUIRE(wait_label(status, argv[2]));
    REQUIRE(wait_label(status, "No wallet was opened or changed."));
    gtk_combo_box_set_active(GTK_COMBO_BOX(net), 2);
    REQUIRE(!strstr(gtk_label_get_text(GTK_LABEL(status)), argv[2]));
    gtk_dialog_response(GTK_DIALOG(window), GTK_RESPONSE_APPLY);
    REQUIRE(wait_label(status, "not a valid public vault backup for the selected network"));
    gtk_combo_box_set_active(GTK_COMBO_BOX(net), 3);
    gtk_dialog_response(GTK_DIALOG(window), GTK_RESPONSE_APPLY);
    gtk_widget_destroy(parent);
    scruple_gui_vault_backup_drain();
    REQUIRE(!dialog());
    puts("Rendered GTK vault backup preview verified the exact Rust address, rejected another network and drained on close.");
    return 0;
}
