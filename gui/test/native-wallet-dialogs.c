/* Render the production GTK toolbar with a disposable, unfunded wallet.
 * Drive the same buttons, file chooser and masked entries a user sees. */
#define _POSIX_C_SOURCE 200809L
#include "wallet.h"
#include "wallet_gtk.h"

#include <glib/gstdio.h>
#include <string.h>
#include <sys/stat.h>

#define PASSWORD "desktop-fixture-only"
typedef enum { CREATE, OPEN, RECEIVE } Action;
typedef struct {
    GtkWidget *toolbar;
    char *directory, *path;
    Action action;
    gboolean saw_chooser, saw_prompt, saw_result;
} Test;

static GtkWidget *find_type(GtkWidget *widget, GType type, const char *text)
{
    if (G_TYPE_CHECK_INSTANCE_TYPE(widget, type)) {
        if (!text) return widget;
        const char *label = GTK_IS_BUTTON(widget) ? gtk_button_get_label(GTK_BUTTON(widget)) :
                            GTK_IS_ENTRY(widget) ? gtk_entry_get_placeholder_text(GTK_ENTRY(widget)) :
                            GTK_IS_LABEL(widget) ? gtk_label_get_text(GTK_LABEL(widget)) : NULL;
        if (label && !strcmp(label, text)) return widget;
    }
    if (!GTK_IS_CONTAINER(widget)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(widget));
    GtkWidget *match = NULL;
    for (GList *it = children; it && !match; it = it->next)
        match = find_type(GTK_WIDGET(it->data), type, text);
    g_list_free(children);
    return match;
}

static GtkDialog *dialog_named(const char *title)
{
    GList *windows = gtk_window_list_toplevels();
    GtkDialog *match = NULL;
    for (GList *it = windows; it && !match; it = it->next) {
        GtkWidget *w = GTK_WIDGET(it->data);
        if (GTK_IS_DIALOG(w) && gtk_widget_get_visible(w) &&
            !g_strcmp0(gtk_window_get_title(GTK_WINDOW(w)), title)) match = GTK_DIALOG(w);
    }
    g_list_free(windows);
    return match;
}

static gboolean handle_dialog(gpointer data)
{
    Test *test = data;
    const gboolean creating = test->action == CREATE;
    GtkDialog *d = test->action == RECEIVE ? NULL :
                   dialog_named(creating ? "Create wallet file" : "Open wallet file");
    if (d) {
        GtkFileChooser *chooser = GTK_FILE_CHOOSER(d);
        char *selected = gtk_file_chooser_get_filename(chooser);
        if (!g_strcmp0(selected, test->path)) {
            test->saw_chooser = TRUE;
            gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        } else if (creating) {
            char *folder = gtk_file_chooser_get_current_folder(chooser);
            if (g_strcmp0(folder, test->directory))
                (void)gtk_file_chooser_set_current_folder(chooser, test->directory);
            else gtk_file_chooser_set_current_name(chooser, "desktop-fixture.json");
            g_free(folder);
        } else {
            (void)gtk_file_chooser_set_filename(chooser, test->path);
        }
        g_free(selected);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named(creating ? "Create Scruple wallet" : test->action == OPEN ?
                     "Open Scruple wallet" : "Generate a new receive address");
    if (d) {
        GtkWidget *p = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(p);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(p)));
        gtk_entry_set_text(GTK_ENTRY(p), PASSWORD);
        if (creating) {
            GtkWidget *again = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Confirm passphrase");
            g_assert_nonnull(again);
            g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(again)));
            gtk_entry_set_text(GTK_ENTRY(again), PASSWORD);
        }
        test->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named(creating ? "Back up your recovery words offline" : test->action == OPEN ?
                     "Encrypted wallet opened" : "New receive address saved");
    if (d) {
        if (creating) {
            GtkWidget *box = gtk_dialog_get_content_area(d);
            GList *children = gtk_container_get_children(GTK_CONTAINER(box));
            GtkWidget *label = GTK_WIDGET(g_list_nth_data(children, 1));
            g_assert_true(GTK_IS_LABEL(label));
            g_assert_false(gtk_label_get_selectable(GTK_LABEL(label)));
            unsigned spaces = 0;
            for (const char *c = gtk_label_get_text(GTK_LABEL(label)); *c; ++c) spaces += *c == ' ';
            g_assert_cmpuint(spaces, ==, 23);
            g_list_free(children);
        } else {
            XslWalletReceive value;
            int encrypted;
            g_assert_cmpint(scruple_gui_wallet_open(test->path, PASSWORD, &value, &encrypted), ==, XSL_WALLET_VIEW_OK);
            g_assert_true(encrypted);
            g_assert_cmpuint(value.index, ==, test->action == OPEN ? 0 : 2);
            GtkWidget *label = find_type(GTK_WIDGET(d), GTK_TYPE_LABEL, value.address);
            g_assert_nonnull(label);
            g_assert_true(gtk_label_get_selectable(GTK_LABEL(label)));
        }
        test->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean timeout(gpointer data)
{
    Test *test = data;
    GList *windows = gtk_window_list_toplevels();
    g_printerr("Native wallet dialog test stalled (action %d, chooser=%d, prompt=%d, result=%d).\n",
               (int)test->action, test->saw_chooser, test->saw_prompt, test->saw_result);
    for (GList *it = windows; it; it = it->next) {
        if (gtk_widget_get_visible(GTK_WIDGET(it->data)))
            g_printerr("Visible GTK window: %s\n", gtk_window_get_title(GTK_WINDOW(it->data)));
    }
    g_list_free(windows);
    g_error("Rendered wallet dialog did not complete");
    return G_SOURCE_REMOVE;
}

static gboolean exercise(gpointer data)
{
    Test *test = data;
    static const char *const labels[] = {"_Create wallet", "_Open wallet", "_New receive address"};
    for (unsigned i = 0; i < G_N_ELEMENTS(labels); ++i) {
        test->action = (Action)i;
        test->saw_chooser = test->saw_prompt = test->saw_result = FALSE;
        GtkWidget *button = find_type(test->toolbar, GTK_TYPE_BUTTON, labels[i]);
        g_assert_nonnull(button);
        guint tick = g_timeout_add(40, handle_dialog, test);
        guint watchdog = g_timeout_add_seconds(15, timeout, test);
        gtk_button_clicked(GTK_BUTTON(button));
        g_source_remove(tick);
        g_source_remove(watchdog);
        if (i != RECEIVE) g_assert_true(test->saw_chooser);
        g_assert_true(test->saw_prompt);
        g_assert_true(test->saw_result);
    }
    gtk_main_quit();
    return G_SOURCE_REMOVE;
}

int main(int argc, char **argv)
{
    gtk_init(&argc, &argv);
    Test test = {0};
    GError *error = NULL;
    test.directory = g_dir_make_tmp("scruple-gtk-wallet.XXXXXX", &error);
    g_assert_no_error(error);
    test.path = g_build_filename(test.directory, "desktop-fixture.json", NULL);
    GtkWidget *window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    test.toolbar = scruple_gui_wallet_toolbar(GTK_WINDOW(window));
    gtk_container_add(GTK_CONTAINER(window), test.toolbar);
    gtk_widget_show_all(window);
    g_idle_add(exercise, &test);
    gtk_main();
    gtk_widget_destroy(window);
    struct stat st;
    g_assert_cmpint(g_stat(test.path, &st), ==, 0);
    g_assert_cmpuint(st.st_mode & 0777, ==, 0600);
    char *lock = g_strconcat(test.path, ".lock", NULL);
    g_assert_cmpint(g_unlink(lock), ==, 0);
    g_assert_cmpint(g_unlink(test.path), ==, 0);
    g_assert_cmpint(g_rmdir(test.directory), ==, 0);
    g_free(lock);
    g_free(test.path);
    g_free(test.directory);
    g_print("Rendered GTK wallet create, open and receive dialogs passed.\n");
    return 0;
}
