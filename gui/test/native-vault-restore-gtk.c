#include "vault_backup_gtk.h"
#include "wallet_gtk.h"

#include <stdio.h>
#include <string.h>

enum { RESTORE = 1 };
#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "vault-restore-gtk:%d: %s\n", __LINE__, #v); return 1; } } while (0)

typedef struct {
    const char *password;
    const char *result;
    const char *export_directory, *export_path;
    gboolean export_cancel, export_requested;
    gboolean cancel, opened, reviewed, unlocked, finished;
} Driver;

static GtkWidget *find(GtkWidget *root, const char *name, GType type)
{
    if ((!name || !strcmp(gtk_widget_get_name(root), name)) &&
        (!type || g_type_is_a(G_OBJECT_TYPE(root), type))) return root;
    if (!GTK_IS_CONTAINER(root)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(root));
    GtkWidget *child = NULL;
    for (GList *entry = children; entry && !child; entry = entry->next) child = find(entry->data, name, type);
    g_list_free(children);
    return child;
}

static GtkWidget *named_dialog(const char *title)
{
    GList *windows = gtk_window_list_toplevels();
    GtkWidget *result = NULL;
    for (GList *entry = windows; entry; entry = entry->next) {
        GtkWidget *window = entry->data;
        if (GTK_IS_DIALOG(window) && gtk_widget_get_visible(window) &&
            !g_strcmp0(gtk_window_get_title(GTK_WINDOW(window)), title)) { result = window; break; }
    }
    g_list_free(windows);
    return result;
}

static void unlock(GtkWidget *window, const char *passphrase)
{
    GtkWidget *entry = find(window, NULL, GTK_TYPE_ENTRY);
    g_assert_nonnull(entry);
    g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(entry)));
    gtk_entry_set_text(GTK_ENTRY(entry), passphrase);
    gtk_dialog_response(GTK_DIALOG(window), GTK_RESPONSE_ACCEPT);
}

static gboolean drive(gpointer data)
{
    Driver *s = data;
    GtkWidget *window;
    if (!s->opened && (window = named_dialog("Open Scruple wallet"))) {
        s->opened = TRUE;
        unlock(window, s->password);
    }
    if (!s->reviewed && (window = named_dialog("Save restored vault"))) {
        s->reviewed = TRUE;
        gtk_dialog_response(GTK_DIALOG(window), s->cancel ? GTK_RESPONSE_CANCEL : GTK_RESPONSE_ACCEPT);
    }
    if (!s->unlocked && (window = named_dialog("Unlock wallet for vault restore"))) {
        s->unlocked = TRUE;
        unlock(window, s->password);
    }
    if (!s->unlocked && (window = named_dialog("Read saved vaults"))) {
        s->unlocked = TRUE;
        unlock(window, s->password);
    }
    if (s->export_directory && (window = named_dialog("Save public vault backup"))) {
        GtkFileChooser *chooser = GTK_FILE_CHOOSER(window);
        if (s->export_cancel) {
            gtk_dialog_response(GTK_DIALOG(window), GTK_RESPONSE_CANCEL);
        } else if (!s->export_requested) {
            s->export_requested = TRUE;
            g_assert_true(gtk_file_chooser_set_current_folder(chooser, s->export_directory));
            gtk_file_chooser_set_current_name(chooser, "exported.scruple-vault.json");
        } else {
            gchar *path = gtk_file_chooser_get_filename(chooser);
            if (!g_strcmp0(path, s->export_path)) gtk_dialog_response(GTK_DIALOG(window), GTK_RESPONSE_ACCEPT);
            g_free(path);
        }
    }
    if (s->result && !s->finished) {
        GList *windows = gtk_window_list_toplevels();
        for (GList *entry = windows; entry; entry = entry->next) {
            GtkWidget *dialog = entry->data;
            if (!GTK_IS_MESSAGE_DIALOG(dialog) || !gtk_widget_get_visible(dialog)) continue;
            gchar *primary = NULL;
            g_object_get(dialog, "text", &primary, NULL);
            gboolean found = !g_strcmp0(primary, s->result);
            g_free(primary);
            if (found) {
                s->finished = TRUE;
                gtk_dialog_response(GTK_DIALOG(dialog), GTK_RESPONSE_CLOSE);
                break;
            }
        }
        g_list_free(windows);
    }
    return G_SOURCE_CONTINUE;
}

static void pump(void)
{
    while (g_main_context_iteration(NULL, FALSE)) {}
    g_usleep(1000);
}

static int await_file(GtkWidget *chooser, const char *path)
{
    gint64 end = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
    do {
        pump();
        gchar *selected = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(chooser));
        gboolean found = !g_strcmp0(selected, path);
        g_free(selected);
        if (found) return 1;
    } while (g_get_monotonic_time() < end);
    return 0;
}

static GtkWidget *open_verified(GtkWidget *button, const char *path, const char *address)
{
    gtk_button_clicked(GTK_BUTTON(button));
    GtkWidget *w = named_dialog("Preview public vault backup");
    if (!w) return NULL;
    GtkWidget *chooser = find(w, "vault-backup-file", 0);
    GtkWidget *status = find(w, "vault-backup-result", 0);
    GtkWidget *restore = gtk_dialog_get_widget_for_response(GTK_DIALOG(w), RESTORE);
    if (!chooser || !status || !restore || gtk_widget_is_sensitive(restore) ||
        !gtk_file_chooser_set_filename(GTK_FILE_CHOOSER(chooser), path) || !await_file(chooser, path)) return NULL;
    gtk_dialog_response(GTK_DIALOG(w), GTK_RESPONSE_APPLY);
    gint64 end = g_get_monotonic_time() + 8 * G_TIME_SPAN_SECOND;
    do {
        pump();
        if (gtk_widget_is_sensitive(restore) && strstr(gtk_label_get_text(GTK_LABEL(status)), address)) return w;
    } while (g_get_monotonic_time() < end);
    return NULL;
}

static gboolean contains_label(GtkWidget *root, const char *text)
{
    if (GTK_IS_LABEL(root) && strstr(gtk_label_get_text(GTK_LABEL(root)), text)) return TRUE;
    if (!GTK_IS_CONTAINER(root)) return FALSE;
    GList *children = gtk_container_get_children(GTK_CONTAINER(root));
    gboolean found = FALSE;
    for (GList *entry = children; entry && !found; entry = entry->next)
        found = contains_label(entry->data, text);
    g_list_free(children);
    return found;
}

static int await_label(GtkWidget *window, const char *caption)
{
    gint64 end = g_get_monotonic_time() + 12 * G_TIME_SPAN_SECOND;
    do {
        pump();
        if (contains_label(window, caption)) return 1;
    } while (g_get_monotonic_time() < end);
    return 0;
}

static int same_bytes(const char *path, const char *before, gsize length)
{
    char *now = NULL;
    gsize size = 0;
    gboolean same = g_file_get_contents(path, &now, &size, NULL) && size == length && !memcmp(now, before, size);
    g_free(now);
    return same;
}

int main(int argc, char **argv)
{
    REQUIRE(argc == 6 && gtk_init_check(NULL, NULL));
    const char *wallet = argv[1], *pass = argv[2], *backup = argv[3], *address = argv[4], *directory = argv[5];
    scruple_gui_wallet_rpc("127.0.0.1:0", NULL, directory);
    GtkWidget *parent = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    GtkWidget *layout = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *toolbar = scruple_gui_wallet_toolbar(GTK_WINDOW(parent), TRUE);
    GtkWidget *button = scruple_gui_vault_backup_button_with_restore(GTK_WINDOW(parent), TRUE,
        scruple_gui_wallet_restore_vault);
    gtk_container_add(GTK_CONTAINER(parent), layout);
    gtk_box_pack_start(GTK_BOX(layout), toolbar, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(layout), button, FALSE, FALSE, 0);
    gtk_widget_show_all(parent);
    Driver state = {.password = pass};
    guint tick = g_timeout_add(20, drive, &state);
    scruple_gui_wallet_startup(GTK_WINDOW(parent), wallet, NULL);
    gint64 end = g_get_monotonic_time() + 12 * G_TIME_SPAN_SECOND;
    do { pump(); } while (!state.opened && g_get_monotonic_time() < end);
    REQUIRE(state.opened);
    char *bytes;
    gsize length;
    REQUIRE(g_file_get_contents(wallet, &bytes, &length, NULL));
    GtkWidget *preview = open_verified(button, backup, address);
    REQUIRE(preview && same_bytes(wallet, bytes, length));
    state.cancel = TRUE;
    gtk_dialog_response(GTK_DIALOG(preview), RESTORE);
    REQUIRE(state.reviewed && !state.unlocked && same_bytes(wallet, bytes, length));
    for (int attempt = 0; attempt < 2; ++attempt) {
        state = (Driver){.opened = TRUE, .password = attempt ? pass : "not-the-disposable-password",
            .result = attempt ? "Restored vault saved" : "Vault was not saved"};
        gtk_dialog_response(GTK_DIALOG(preview), RESTORE);
        end = g_get_monotonic_time() + 14 * G_TIME_SPAN_SECOND;
        do { pump(); } while (!state.finished && g_get_monotonic_time() < end);
        REQUIRE(state.reviewed && state.unlocked && state.finished);
        REQUIRE(same_bytes(wallet, bytes, length) == !attempt);
        if (!attempt) {
            preview = open_verified(button, backup, address);
            REQUIRE(preview);
        }
    }
    g_free(bytes);
    REQUIRE(g_file_get_contents(wallet, &bytes, &length, NULL));
    GtkWidget *list_button = find(toolbar, "wallet-saved-vaults", 0);
    REQUIRE(list_button && gtk_widget_is_sensitive(list_button));
    state = (Driver){.opened = TRUE, .reviewed = TRUE, .password = pass};
    gtk_button_clicked(GTK_BUTTON(list_button));
    GtkWidget *saved = named_dialog("Saved multisig vaults");
    REQUIRE(saved && state.unlocked);
    end = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;
    do { pump(); } while (!contains_label(saved, address) && g_get_monotonic_time() < end);
    REQUIRE(contains_label(saved, address) && contains_label(saved, "not checked for use"));
    GtkWidget *copy = find(saved, "saved-vault-copy", GTK_TYPE_BUTTON);
    REQUIRE(copy);
    gtk_button_clicked(GTK_BUTTON(copy));
    REQUIRE(await_label(saved, "Copied public vault backup JSON"));
    GtkClipboard *clipboard = gtk_widget_get_clipboard(saved, GDK_SELECTION_CLIPBOARD);
    gchar *copied = gtk_clipboard_wait_for_text(clipboard);
    REQUIRE(copied && strstr(copied, "scruple-vault-config-v1"));
    gchar *export_path = g_build_filename(directory, "exported.scruple-vault.json", NULL);
    state.export_directory = directory;
    state.export_path = export_path;
    state.export_cancel = TRUE;
    GtkWidget *save = find(saved, "saved-vault-save", GTK_TYPE_BUTTON);
    REQUIRE(save);
    gtk_button_clicked(GTK_BUTTON(save));
    REQUIRE(!g_file_test(export_path, G_FILE_TEST_EXISTS));
    state.export_cancel = FALSE;
    gtk_button_clicked(GTK_BUTTON(save));
    REQUIRE(await_label(saved, "Saved new public vault backup file"));
    REQUIRE(same_bytes(export_path, copied, strlen(copied)));
    g_free(export_path);
    g_free(copied);
    gtk_clipboard_clear(clipboard);
    gtk_dialog_response(GTK_DIALOG(saved), GTK_RESPONSE_CLOSE);
    REQUIRE(same_bytes(wallet, bytes, length));
    g_source_remove(tick);
    g_free(bytes);
    gtk_widget_destroy(parent);
    scruple_gui_vault_backup_drain();
    scruple_gui_wallet_drain();
    puts("Rendered vault restore: reviewed exact address, canceled unchanged, refused bad password, saved explicitly, listed the vault, and copied/saved only its public backup.");
    return 0;
}
