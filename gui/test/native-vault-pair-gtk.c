#define _POSIX_C_SOURCE 200809L
#include "vault_pair_gtk.h"
#include "camera_scan_gtk.h"
#include "multisig_chunks.h"
#include "wallet_create.h"
#include "wallet_file.h"
#include "wallet_vault_save.h"

#include <stdio.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr,"pair gtk:%d: %s\n",__LINE__,#v); abort(); } } while (0)

typedef struct {
    const char *oracle, *wallet;
    struct stat before;
    char **answers;
    unsigned phase;
    gboolean rotating, paper, raw;
    char *seen_frame;
    gint64 deadline;
} Driver;

static const char *camera_fixture;
static gboolean camera_animated;
static unsigned camera_cancels, camera_inputs;

void __wrap_scruple_gui_camera_scan(GtkWindow *window, ScrupleCameraCode receive, void *context)
{
    REQUIRE(window && receive && context);
    REQUIRE(!receive("xslms1:p:unrelated", context));
    REQUIRE(!receive("xslms1:r:invalid", context));
    if (!camera_fixture) { ++camera_cancels; return; }
    if (!camera_animated) {
        REQUIRE(receive(camera_fixture, context));
    } else {
        XslMsQrChunkPlan plan;
        REQUIRE(xsl_msqr_chunk_plan(camera_fixture,strlen(camera_fixture),180,&plan) && plan.count > 1);
        char frame[512];
        size_t written;
        for (size_t i = plan.count; i != 0; --i) {
            REQUIRE(xsl_msqr_chunk_frame(&plan,i-1,frame,sizeof frame,&written));
            REQUIRE(strlen(frame) == written);
            REQUIRE(receive(frame, context) == (i == 1));
            if (i == plan.count) REQUIRE(!receive(frame, context));
        }
    }
    ++camera_inputs;
}

static GtkWidget *find(GtkWidget *root, const char *name)
{
    if (!strcmp(gtk_widget_get_name(root), name)) return root;
    if (!GTK_IS_CONTAINER(root)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(root));
    GtkWidget *child = NULL;
    for (GList *e = children; e && !child; e = e->next) child = find(e->data, name);
    g_list_free(children);
    return child;
}

static gboolean drive(gpointer data)
{
    Driver *d = data;
    REQUIRE(g_get_monotonic_time() < d->deadline);
    GList *windows = gtk_window_list_toplevels();
    GtkWidget *win = NULL, *review = NULL, *unsigned_key = NULL;
    for (GList *e = windows; e; e = e->next) {
        const char *title = gtk_window_get_title(GTK_WINDOW(e->data));
        if (!g_strcmp0("Set up offline devnet vault", title)) win = e->data;
        else if (!g_strcmp0("Review devnet vault save", title)) review = e->data;
        else if (!g_strcmp0("Confirm unsigned paper public key", title)) unsigned_key = e->data;
    }
    g_list_free(windows);
    if (!win) return G_SOURCE_CONTINUE;
    if (unsigned_key) {
        REQUIRE(d->raw);
        if (d->phase == 31) {
            d->phase = 32;
            gtk_dialog_response(GTK_DIALOG(unsigned_key), GTK_RESPONSE_CANCEL);
        } else {
            if (d->phase == 33) d->phase = 4;
            else REQUIRE(d->phase == 30 || d->phase == 5);
            gtk_dialog_response(GTK_DIALOG(unsigned_key), GTK_RESPONSE_ACCEPT);
        }
        return G_SOURCE_CONTINUE;
    }
    if (review) {
        GtkWidget *entry = find(review, "pair-vault-save-password");
        REQUIRE(entry && !gtk_entry_get_visibility(GTK_ENTRY(entry)));
        if (d->phase == 7) {
            d->phase = 8;
            gtk_dialog_response(GTK_DIALOG(review), GTK_RESPONSE_CANCEL);
        } else if (d->phase == 9 || d->phase == 11) {
            gtk_entry_set_text(GTK_ENTRY(entry), d->phase == 9 ? "wrong" : "fixture");
            ++d->phase;
            gtk_dialog_response(GTK_DIALOG(review), GTK_RESPONSE_ACCEPT);
        }
        return G_SOURCE_CONTINUE;
    }
    GtkWidget *input = find(win, "pair-vault-code");
    GtkWidget *pass = find(win, "pair-vault-password");
    GtkWidget *status = find(win, "pair-vault-result");
    const char *detail = gtk_label_get_text(GTK_LABEL(status));
    if (d->phase == 0) {
        REQUIRE(!gtk_entry_get_visibility(GTK_ENTRY(pass)));
        gtk_entry_set_text(GTK_ENTRY(find(win, "pair-vault-name")), "Rust GUI fixture");
        gtk_spin_button_set_value(GTK_SPIN_BUTTON(find(win, "pair-vault-pool")), d->rotating || d->paper ? 16 : 2);
        gtk_entry_set_text(GTK_ENTRY(pass), "wrong");
        ++d->phase;
        gtk_dialog_response(GTK_DIALOG(win), 1);
    } else if (d->phase == 1 && strstr(detail, "did not unlock")) {
        REQUIRE(!*gtk_entry_get_text(GTK_ENTRY(pass)));
        gtk_entry_set_text(GTK_ENTRY(pass), "fixture");
        ++d->phase;
        gtk_dialog_response(GTK_DIALOG(win), 1);
    } else if (d->phase == 2 && strstr(detail, "still needed")) {
        GtkWidget *invite = find(win, "pair-vault-invite");
        char *code = g_strdup(gtk_label_get_text(GTK_LABEL(invite)));
        REQUIRE(g_str_has_prefix(code, "xslms1:i:"));
        char *args[] = {(char *)d->oracle, code, d->raw ? "paper-hex" : d->paper ? "paper" : d->rotating ? "rotating" : "legacy", NULL};
        gchar *output = NULL;
        gint exit_status;
        REQUIRE(g_spawn_sync(NULL, args, NULL, 0, NULL, NULL, &output, NULL, &exit_status, NULL));
        REQUIRE(g_spawn_check_wait_status(exit_status, NULL));
        d->answers = g_strsplit(output, "\n", -1);
        REQUIRE(g_strv_length(d->answers) >= 7);
        g_free(output);
        g_free(code);
        if (d->paper) {
            GtkWidget *paper = gtk_dialog_get_widget_for_response(GTK_DIALOG(win), 5);
            REQUIRE(paper && gtk_widget_get_sensitive(paper));
            gtk_entry_set_text(GTK_ENTRY(input), d->answers[0]);
            d->phase = 30;
            gtk_dialog_response(GTK_DIALOG(win), 5);
            return G_SOURCE_CONTINUE;
        }
        GtkWidget *camera = find(win, "pair-vault-scan-camera");
        REQUIRE(camera && gtk_widget_get_sensitive(camera));
        gtk_button_clicked(GTK_BUTTON(camera));
        REQUIRE(camera_cancels == 1 && !camera_inputs && !*gtk_entry_get_text(GTK_ENTRY(input)));
        struct stat unchanged;
        REQUIRE(!lstat(d->wallet,&unchanged) && xsl_wallet_file_identity_equal(&d->before,&unchanged));
        camera_fixture = d->answers[0];
        ++d->phase;
        gtk_button_clicked(GTK_BUTTON(camera));
        camera_fixture = NULL;
    } else if (d->raw && d->phase == 30 && strstr(detail,"not a valid SQIsign")) {
        gtk_entry_set_text(GTK_ENTRY(input), d->answers[1]);
        d->phase = 31;
        gtk_dialog_response(GTK_DIALOG(win), 5);
    } else if (d->raw && d->phase == 32) {
        struct stat unchanged;
        REQUIRE(!strcmp(gtk_entry_get_text(GTK_ENTRY(input)), d->answers[1]));
        REQUIRE(!gtk_widget_is_sensitive(gtk_dialog_get_widget_for_response(GTK_DIALOG(win), 3)));
        REQUIRE(!lstat(d->wallet,&unchanged) && xsl_wallet_file_identity_equal(&d->before,&unchanged));
        d->phase = 33;
        gtk_dialog_response(GTK_DIALOG(win), 5);
    } else if (d->phase == 30 && strstr(detail, "different network")) {
        struct stat unchanged;
        REQUIRE(!lstat(d->wallet,&unchanged) && xsl_wallet_file_identity_equal(&d->before,&unchanged));
        gtk_entry_set_text(GTK_ENTRY(input), d->answers[1]);
        d->phase = 4;
        gtk_dialog_response(GTK_DIALOG(win), 5);
    } else if (d->phase == 3 && strstr(detail, "different pairing session")) {
        GtkWidget *camera = find(win, "pair-vault-scan-camera");
        REQUIRE(camera && gtk_widget_get_sensitive(camera) && camera_inputs == 1);
        camera_fixture = d->answers[1];
        camera_animated = TRUE;
        d->phase = d->rotating ? 6 : 4;
        gtk_button_clicked(GTK_BUTTON(camera));
        camera_fixture = NULL;
    } else if (d->phase == 4 && strstr(detail, "verified response supplies only one address")) {
        REQUIRE(!strstr(detail, d->answers[2]));
        GtkWidget *accept = gtk_dialog_get_widget_for_response(GTK_DIALOG(win), 3);
        REQUIRE(gtk_widget_get_sensitive(accept));
        gtk_entry_set_text(GTK_ENTRY(input), d->answers[0]);
        REQUIRE(!gtk_widget_get_sensitive(accept));
        gtk_entry_set_text(GTK_ENTRY(input), d->answers[1]);
        ++d->phase;
        gtk_dialog_response(GTK_DIALOG(win), d->paper ? 5 : 2);
    } else if (d->phase == 5 && strstr(detail, "verified response supplies only one address")) {
        ++d->phase;
        gtk_dialog_response(GTK_DIALOG(win), 3);
    } else if (d->phase == 6 && strstr(detail, "Verified devnet setup")) {
        REQUIRE(strstr(detail,d->answers[2]) && strstr(detail,d->answers[3]));
        REQUIRE(strstr(detail,"Nothing was saved"));
        GtkWidget *qr = find(win, "pair-vault-qr");
        if (!gtk_widget_get_mapped(qr)) return G_SOURCE_CONTINUE;
        GtkWidget *label = find(win, "pair-vault-frame-status");
        const char *frame_label = gtk_label_get_text(GTK_LABEL(label));
        if (d->rotating) {
            REQUIRE(strstr(frame_label, "Animated QR"));
            if (!d->seen_frame) {
                d->seen_frame = g_strdup(frame_label);
                return G_SOURCE_CONTINUE;
            }
            if (!strcmp(d->seen_frame, frame_label)) return G_SOURCE_CONTINUE;
        } else REQUIRE(!strcmp(frame_label, "Final vault QR"));
        GtkWidget *frame = find(win, "pair-vault-copy-frame");
        GtkWidget *full = find(win, "pair-vault-copy-final");
        GtkClipboard *clipboard = gtk_widget_get_clipboard(full, GDK_SELECTION_CLIPBOARD);
        REQUIRE(gtk_widget_get_sensitive(frame));
        gtk_button_clicked(GTK_BUTTON(frame));
        char *text = gtk_clipboard_wait_for_text(clipboard);
        gboolean matched = FALSE;
        for (size_t i = 5; d->answers[i] && *d->answers[i]; ++i)
            if (!g_strcmp0(text, d->answers[i])) matched = TRUE;
        REQUIRE(matched);
        g_free(text);
        gtk_button_clicked(GTK_BUTTON(full));
        text = gtk_clipboard_wait_for_text(clipboard);
        REQUIRE(!g_strcmp0(text, d->answers[4]));
        g_free(text);
        gtk_clipboard_clear(clipboard);
        d->phase = 7;
        gtk_dialog_response(GTK_DIALOG(win), 4);
    } else if (d->phase == 8 || (d->phase == 10 && strstr(detail,"did not unlock"))) {
        struct stat seen;
        REQUIRE(!lstat(d->wallet,&seen) && xsl_wallet_file_identity_equal(&d->before,&seen));
        ++d->phase;
        gtk_dialog_response(GTK_DIALOG(win), 4);
    } else if (d->phase == 12 && strstr(detail, "Devnet vault saved.")) {
        REQUIRE(strstr(detail,d->answers[2]) && strstr(detail,d->answers[3]));
        d->phase = 13;
        gtk_dialog_response(GTK_DIALOG(win), GTK_RESPONSE_CLOSE);
        return G_SOURCE_REMOVE;
    }
    return G_SOURCE_CONTINUE;
}

static const char *pass(void *context) { return context; }

int main(int argc, char **argv)
{
    REQUIRE((argc == 3 || argc == 4) && gtk_init_check(NULL, NULL));
    char phrase[XSL_BIP39_PHRASE_MAX], address[XSL_ADDRESS_TEXT_MAX];
    const uint8_t entropy[16] = {0};
    REQUIRE(xsl_wallet_create(argv[1], entropy, sizeof entropy, 1, "fixture", phrase, address) == XSL_WALLET_CREATE_OK);
    memset(phrase, 0, sizeof phrase);
    struct stat revision, after;
    REQUIRE(lstat(argv[1], &revision) == 0);
    XslWalletLock lock;
    REQUIRE(xsl_wallet_lock_acquire(argv[1], &lock) == XSL_WALLET_LOCK_OK);
    GtkWidget *parent = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_widget_show(parent);
    Driver d = {.oracle=argv[2],.wallet=argv[1],.before=revision,.rotating=argc == 4 && !strcmp(argv[3],"rotating"),.paper=argc == 4 && (!strcmp(argv[3],"paper") || !strcmp(argv[3],"paper-hex")),.raw=argc == 4 && !strcmp(argv[3],"paper-hex"),.deadline=g_get_monotonic_time()+60*G_TIME_SPAN_SECOND};
    g_timeout_add(40, drive, &d);
    scruple_gui_vault_pair_run(GTK_WINDOW(parent), argv[1], &lock, &revision);
    REQUIRE(d.phase == 13 && camera_cancels == (d.paper ? 0u : 1u) && camera_inputs == (d.paper ? 0u : 2u));
    char *args[] = {argv[2], "read", argv[1], NULL};
    char *expected_address = NULL;
    gint status;
    REQUIRE(g_spawn_sync(NULL,args,NULL,0,NULL,NULL,&expected_address,NULL,&status,NULL));
    REQUIRE(g_spawn_check_wait_status(status,NULL));
    REQUIRE(!strcmp(g_strstrip(expected_address),d.answers[2]));
    g_free(expected_address);
    XslMultisigFinal *final = NULL;
    REQUIRE(xsl_multisig_final_decode(d.answers[4],strlen(d.answers[4]),&final));
    REQUIRE(!lstat(argv[1], &after) && !xsl_wallet_file_identity_equal(&revision,&after));
    size_t local = final->roles[0] == 0 ? 0 : 1;
    size_t remote = 1-local;
    REQUIRE(xsl_wallet_save_new_vault_leased(argv[1],pass,"fixture",&lock,&after,
        final,final->session,final->pools[remote].active,1,NULL,NULL) == XSL_VAULT_SAVE_INVALID);
    REQUIRE(xsl_wallet_save_new_vault_leased(argv[1],pass,"fixture",&lock,&revision,
        final,final->session,final->pools[local].active,1,NULL,NULL) == XSL_VAULT_SAVE_STALE);
    REQUIRE(xsl_wallet_save_new_vault_leased(argv[1],pass,"fixture",&lock,&after,
        final,final->session,final->pools[local].active,1,NULL,NULL) == XSL_VAULT_SAVE_EXISTS);
    REQUIRE(!lstat(argv[1], &revision) && xsl_wallet_file_identity_equal(&after,&revision));
    xsl_multisig_final_free(final);
    g_strfreev(d.answers);
    g_free(d.seen_frame);
    REQUIRE(xsl_wallet_lock_matches(&lock,argv[1]));
    gtk_widget_destroy(parent);
    xsl_wallet_lock_release(&lock);
    if (d.raw) puts("Rendered raw paper public key: invalid Rust curve rejected, unsigned-key cancel inert, exact Rust vault.");
    else if (d.paper) puts("Rendered signed paper share: wrong network rejected, explicit downgrade, exact Rust backup role and vault.");
    else puts("Rendered pairing camera handoff: exact compact and animated Rust response, wrong session refused, cancel inert.");
    puts("Rendered offline pairing and reviewed save: Rust identity, cancel, wrong passphrase, Rust reopen, stale and duplicate refusal.");
    return 0;
}
