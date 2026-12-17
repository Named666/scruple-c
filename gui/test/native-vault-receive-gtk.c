#include "wallet_gtk.h"

#include <stdio.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "vault-receive-gtk:%d: %s\n", __LINE__, #v); return 1; } } while (0)

static GtkWidget *find(GtkWidget *root, const char *name)
{
    if (!strcmp(gtk_widget_get_name(root), name)) return root;
    if (!GTK_IS_CONTAINER(root)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(root));
    GtkWidget *child = NULL;
    for (GList *entry = children; entry && !child; entry = entry->next) child = find(entry->data, name);
    g_list_free(children);
    return child;
}

static GtkWidget *visible_dialog(const char *title)
{
    GList *windows = gtk_window_list_toplevels();
    GtkWidget *found = NULL;
    for (GList *entry = windows; entry; entry = entry->next) {
        GtkWidget *window = entry->data;
        if (GTK_IS_DIALOG(window) && gtk_widget_get_visible(window) &&
            !g_strcmp0(gtk_window_get_title(GTK_WINDOW(window)), title)) {
            found = window;
            break;
        }
    }
    g_list_free(windows);
    return found;
}

static void pump(void)
{
    while (g_main_context_iteration(NULL, FALSE)) {}
    g_usleep(5000);
}

static GtkWidget *passphrase_entry(GtkWidget *root)
{
    if (GTK_IS_ENTRY(root) &&
        !g_strcmp0(gtk_entry_get_placeholder_text(GTK_ENTRY(root)), "Passphrase")) return root;
    if (!GTK_IS_CONTAINER(root)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(root));
    GtkWidget *entry = NULL;
    for (GList *i = children; i && !entry; i = i->next) entry = passphrase_entry(i->data);
    g_list_free(children);
    return entry;
}

static gboolean unlock_fixture(gpointer data)
{
    unsigned *answered = data;
    const char *title = *answered ? "Read saved vaults" : "Open Scruple wallet";
    GtkWidget *dialog = visible_dialog(title);
    if (!dialog) return G_SOURCE_CONTINUE;
    GtkWidget *entry = passphrase_entry(dialog);
    if (!entry) return G_SOURCE_CONTINUE;
    gtk_entry_set_text(GTK_ENTRY(entry), "fixture");
    gtk_dialog_response(GTK_DIALOG(dialog), GTK_RESPONSE_ACCEPT);
    return ++*answered == 2 ? G_SOURCE_REMOVE : G_SOURCE_CONTINUE;
}

typedef struct { const char *password; gboolean seen, stored; } ApprovalPrompt;

static gboolean answer_approval(gpointer data)
{
    ApprovalPrompt *reply = data;
    GtkWidget *dialog = visible_dialog("Approve reviewed private devnet spend");
    if (!dialog) return G_SOURCE_CONTINUE;
    GtkWidget *entry = find(dialog,reply->stored ? "cosign-stored-password" : "cosign-hd-password");
    if (!entry) return G_SOURCE_CONTINUE;
    reply->seen = TRUE;
    if (reply->password) gtk_entry_set_text(GTK_ENTRY(entry),reply->password);
    gtk_dialog_response(GTK_DIALOG(dialog),reply->password ? GTK_RESPONSE_ACCEPT : GTK_RESPONSE_CANCEL);
    return G_SOURCE_REMOVE;
}

static gboolean review_ready(GtkWidget *review)
{
    gint64 end = g_get_monotonic_time() + 15 * G_TIME_SPAN_SECOND;
    do { pump(); } while (!gtk_widget_is_sensitive(review) && g_get_monotonic_time() < end);
    return gtk_widget_is_sensitive(review);
}

static gboolean confirm_fixture(GtkWidget *button, const char *password, gboolean stored)
{
    ApprovalPrompt reply = {.password=password,.stored=stored};
    guint source = g_timeout_add(20,answer_approval,&reply);
    gtk_button_clicked(GTK_BUTTON(button));
    if (g_main_context_find_source_by_id(NULL,source)) g_source_remove(source);
    return reply.seen;
}

int main(int argc, char **argv)
{
    REQUIRE((argc == 8 || argc == 10) && gtk_init_check(NULL, NULL));
    const char *wallet = argv[1], *endpoint = argv[2], *cookie = argv[3], *directory = argv[4];
    const char *caption = argv[5], *expected = argv[6], *saved_address = argv[7];
    scruple_gui_wallet_rpc(endpoint, cookie, directory);
    GtkWidget *parent = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    GtkWidget *toolbar = scruple_gui_wallet_toolbar(GTK_WINDOW(parent), TRUE);
    gtk_container_add(GTK_CONTAINER(parent), toolbar);
    gtk_widget_show_all(parent);
    gboolean approved = argc == 10 && !strcmp(argv[9], "approved-hd");
    gboolean hd = argc == 10 && (approved || !strcmp(argv[9], "hd") || !strcmp(argv[9], "wrong-hd"));
    gboolean stored = argc == 10 && g_str_has_prefix(argv[9],"stored-");
    unsigned prompts = 0;
    if (hd || stored) g_timeout_add(20, unlock_fixture, &prompts);
    scruple_gui_wallet_startup(GTK_WINDOW(parent), wallet, NULL);
    GtkWidget *button = find(toolbar, "wallet-saved-vaults");
    REQUIRE(button);
    gint64 end = g_get_monotonic_time() + 6 * G_TIME_SPAN_SECOND;
    do { pump(); } while (!gtk_widget_is_sensitive(button) && g_get_monotonic_time() < end);
    REQUIRE(gtk_widget_is_sensitive(button));
    gtk_button_clicked(GTK_BUTTON(button));
    GtkWidget *saved = visible_dialog("Saved multisig vaults");
    REQUIRE(saved);
    GtkWidget *status = find(saved, "saved-vault-status"), *check = NULL;
    REQUIRE(status && GTK_IS_LABEL(status));
    end = g_get_monotonic_time() + 6 * G_TIME_SPAN_SECOND;
    do { pump(); check = find(saved, "saved-vault-check"); }
    while (!check && g_get_monotonic_time() < end);
    REQUIRE(check && gtk_widget_is_sensitive(check));
    REQUIRE(strstr(gtk_label_get_text(GTK_LABEL(status)), "not checked for use"));
    GtkWidget *open_review = find(saved, "saved-vault-review");
    REQUIRE(open_review && gtk_widget_is_sensitive(open_review));
    gtk_button_clicked(GTK_BUTTON(open_review));
    GtkWidget *review = visible_dialog("Review spend against selected vault");
    REQUIRE(review && gtk_window_get_transient_for(GTK_WINDOW(review)) == GTK_WINDOW(saved));
    if (argc == 10) {
        GtkWidget *input = find(review, "cosign-code"), *submit = find(review, "cosign-review"),
                  *summary = find(review, "cosign-summary");
        REQUIRE(input && submit && summary);
        gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(input)), argv[8], -1);
        gtk_button_clicked(GTK_BUTTON(submit));
        end = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;
        do { pump(); } while (!gtk_widget_is_sensitive(submit) && g_get_monotonic_time() < end);
        REQUIRE(gtk_widget_is_sensitive(submit));
        const char *review_text = gtk_label_get_text(GTK_LABEL(summary));
        REQUIRE(strstr(review_text, argv[5]) && strstr(review_text, argv[6]) && strstr(review_text, argv[7]));
        if (stored) {
            REQUIRE(prompts == 2);
        } else if (!strcmp(argv[9], "match") || hd) {
            REQUIRE(strstr(review_text, "over 5% of outputs outside the selected vault"));
            REQUIRE(!strstr(review_text, "over 0.01 XSL"));
            if (hd) {
                REQUIRE(prompts == 2);
                REQUIRE((strstr(review_text, "already approved") != NULL) == approved);
                if (approved) REQUIRE(strstr(review_text, "1 of 2 approvals") &&
                                      !strstr(review_text, "no approval from it"));
                const char *expected_hd = approved ? "Local HD key already approved (vault slot #2)" :
                    !strcmp(argv[9], "hd") ?
                    "Matching local HD key; no approval from it (vault slot #2)" :
                    "No matching local HD key (vault slot #2)";
                REQUIRE(strstr(review_text, expected_hd));
            } else REQUIRE(strstr(review_text, "Local HD key not checked"));
        } else {
            REQUIRE(!strstr(review_text, "returns to selected saved vault"));
            REQUIRE(!strstr(review_text, "High fee:"));
            REQUIRE(!strstr(review_text, "Matching local HD key"));
        }
        GtkWidget *sign_hd = find(review,"cosign-approve-hd"), *copy = find(review,"cosign-copy-code");
        GtkWidget *sign_stored = find(review,"cosign-approve-stored");
        gboolean ready_stored = !strcmp(argv[9],"stored-ready");
        REQUIRE(sign_hd && sign_stored && copy);
        REQUIRE(gtk_widget_is_sensitive(sign_hd) == !strcmp(argv[9],"hd"));
        REQUIRE(gtk_widget_is_sensitive(sign_stored) == ready_stored);
        GtkWidget *sign = stored ? sign_stored : sign_hd;
        if (ready_stored || !strcmp(argv[9],"hd")) {
            GtkClipboard *board = gtk_widget_get_clipboard(review,GDK_SELECTION_CLIPBOARD);
            gtk_clipboard_set_text(board,"fixture clipboard sentinel",-1);
            REQUIRE(confirm_fixture(sign,NULL,stored));
            REQUIRE(gtk_widget_is_sensitive(sign) && gtk_widget_is_sensitive(copy));
            REQUIRE(confirm_fixture(sign,"wrong",stored));
            REQUIRE(review_ready(submit));
            REQUIRE(strstr(gtk_label_get_text(GTK_LABEL(summary)),"Wrong wallet passphrase"));
            REQUIRE(!gtk_widget_is_sensitive(sign) && !gtk_widget_is_sensitive(copy));
            gchar *clipboard = gtk_clipboard_wait_for_text(board);
            REQUIRE(clipboard && !strcmp(clipboard,"fixture clipboard sentinel"));
            g_free(clipboard);
            gtk_button_clicked(GTK_BUTTON(submit));
            REQUIRE(review_ready(submit) && gtk_widget_is_sensitive(sign));
            REQUIRE(confirm_fixture(sign,"fixture",stored));
            REQUIRE(review_ready(submit));
            REQUIRE(strstr(gtk_label_get_text(GTK_LABEL(summary)),stored ?
                "Added one stored-key approval. Nothing broadcast." :
                "Added one local HD approval. Nothing broadcast."));
            REQUIRE(strstr(gtk_label_get_text(GTK_LABEL(summary)),"1 of 2 approvals"));
            REQUIRE(!gtk_widget_is_sensitive(sign) && gtk_widget_is_sensitive(copy));
            gtk_button_clicked(GTK_BUTTON(copy));
            clipboard = gtk_clipboard_wait_for_text(board);
            REQUIRE(clipboard && g_str_has_prefix(clipboard,"xslms1:p:"));
            puts(clipboard);
            g_free(clipboard);
            gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(input)),argv[8],-1);
            REQUIRE(!gtk_widget_is_sensitive(copy) && !gtk_widget_is_sensitive(sign));
        }
        gtk_dialog_response(GTK_DIALOG(review), GTK_RESPONSE_CLOSE);
        gtk_dialog_response(GTK_DIALOG(saved), GTK_RESPONSE_CLOSE);
        gtk_widget_destroy(parent);
        scruple_gui_wallet_drain();
        return 0;
    }
    gtk_dialog_response(GTK_DIALOG(review), GTK_RESPONSE_CLOSE);
    pump();
    gtk_button_clicked(GTK_BUTTON(check));
    end = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;
    do { pump(); } while (!strstr(gtk_label_get_text(GTK_LABEL(status)), caption) &&
                          g_get_monotonic_time() < end);
    const gchar *text = gtk_label_get_text(GTK_LABEL(status));
    REQUIRE(strstr(text, caption));
    if (*expected) REQUIRE(strstr(text, expected) && strstr(text, "No wallet index changed."));
    else REQUIRE(!strstr(text, saved_address));
    gtk_dialog_response(GTK_DIALOG(saved), GTK_RESPONSE_CLOSE);
    gtk_widget_destroy(parent);
    scruple_gui_wallet_drain();
    return 0;
}
