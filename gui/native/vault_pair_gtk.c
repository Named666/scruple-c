#define _POSIX_C_SOURCE 200809L
#include "vault_pair_gtk.h"
#include "camera_scan_gtk.h"
#include "multisig_chunks.h"
#include "multisig_pair_session.h"
#include "sqi_verify_ref.h"
#include "wallet_crypto.h"
#include "wallet_file.h"
#include "wallet_multisig_pool.h"
#include "wallet_vault_save.h"
#include <time.h>
#include "qrcodegen.h"

#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

enum { PREPARE = 1, VERIFY, DOWNGRADE, SAVE, IMPORT_PAPER, ENTRY_LIMIT = 4096,
       QR_SINGLE_MAX = 2953, QR_INTERVAL_MS = 360, QR_BORDER = 4,
       CAMERA_PAIR_MAX = (XSL_VAULT_MAX_POOL * XSL_SQISIGN_KEY_BYTES * 4u + 2u)/3u + 1024u };

typedef struct {
    GtkWidget *dialog, *config, *name, *account, *threshold, *total, *pool, *password;
    GtkWidget *input, *scan, *invitation, *result, *transfer, *drawing, *frame_status, *copy_frame;
    char *full, *compact, frame[QR_SINGLE_MAX+1];
    size_t frame_index;
    XslMsQrChunkPlan plan;
    guint timer;
    uint8_t qr[qrcodegen_BUFFER_LEN_MAX];
    gboolean qr_ok;
    const char *path;
    const XslWalletLock *lease;
    struct stat revision;
    gboolean destroyed, busy;
    GCancellable *cancel;
    XslMsQrAssembler *frames;
    XslMultisigPairSession *session;
    XslMultisigResponse *pending;
    XslMultisigKeyShare paper;
    gboolean has_paper, paper_is_hex;
    char *password_copy;
    XslMultisigInvite invite;
    XslWalletMultisigPoolStatus prepare_result;
    XslMultisigPairStatus accept_result;
    XslMultisigProofStatus proof;
    gboolean allow_downgrade, final_verified, saving;
    XslVaultSave save_result;
    XslMultisigFinal final;
    XslMultisigFinalView view;
} Pair;

static int cancelled(void *data) { return g_cancellable_is_cancelled(data); }
static const char *password(void *data) { return data; }

static void wipe_password(Pair *p)
{
    if (p->password_copy) xsl_wallet_crypto_wipe(p->password_copy, strlen(p->password_copy));
    g_clear_pointer(&p->password_copy, g_free);
}

static gboolean current(const Pair *p)
{
    struct stat seen;
    return xsl_wallet_lock_matches(p->lease, p->path) && !lstat(p->path, &seen) &&
        S_ISREG(seen.st_mode) && xsl_wallet_file_identity_equal(&p->revision, &seen);
}

static void status(Pair *p, const char *text)
{
    gtk_label_set_text(GTK_LABEL(p->result), text);
}

static void set_action(Pair *p, gint action, gboolean enabled)
{
    gtk_dialog_set_response_sensitive(GTK_DIALOG(p->dialog), action, enabled);
    if (action == VERIFY) {
        if (p->scan) gtk_widget_set_sensitive(p->scan, enabled);
        gtk_dialog_set_response_sensitive(GTK_DIALOG(p->dialog), IMPORT_PAPER, enabled);
    }
}

static int fresh(uint8_t session[static 8])
{
    static const uint8_t zero[8] = {0};
    for (unsigned i = 0; i < 3; ++i) {
        if (RAND_bytes(session, 8) != 1) return 0;
        if (memcmp(zero, session, 8)) return 1;
    }
    return 0;
}

static char *encode_final(const XslMultisigFinal *f, size_t *length)
{
    size_t n;
    if (!xsl_multisig_final_encode(f, NULL, 0, &n)) return NULL;
    char *code = malloc(n+1);
    if (code && !xsl_multisig_final_encode(f, code, n+1, length)) {
        free(code);
        return NULL;
    }
    return code;
}

static void prepare_transfer(Pair *p)
{
    XslMultisigFinal full;
    size_t n;
    if (!xsl_multisig_pair_final(p->session, 0, &full)) return;
    p->full = encode_final(&full, &n);
    if (!p->full) return;
    p->compact = encode_final(&p->final, &n);
    if (p->compact)
        (void)xsl_msqr_chunk_plan(p->compact, n,
            n <= QR_SINGLE_MAX ? QR_SINGLE_MAX : XSL_MSQR_CHUNK_DEFAULT, &p->plan);
}

static void work(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    Pair *p = data;
    if (p->saving) {
        XslMultisigFinal full;
        const time_t now = time(NULL);
        p->save_result = xsl_multisig_pair_final(p->session, 0, &full) ?
            xsl_wallet_save_new_vault_leased(p->path, password, p->password_copy, p->lease, &p->revision,
                &full, p->invite.session, p->invite.public_key, now < 0 ? 0 : (uint64_t)now,
                cancelled, cancel) : XSL_VAULT_SAVE_INVALID;
        wipe_password(p);
    } else if (!p->session) {
        uint8_t *keys = NULL;
        p->prepare_result = xsl_wallet_multisig_pool_leased(p->path, password, p->password_copy,
            p->lease, &p->revision, p->invite.account, p->invite.pool_size, cancelled, NULL, cancel, &keys);
        wipe_password(p);
        if (p->prepare_result == XSL_WALLET_MS_POOL_OK) {
            XslMultisigPublicPool local = {keys, NULL, p->invite.pool_size, 0};
            memcpy(p->invite.public_key, keys, sizeof p->invite.public_key);
            p->session = xsl_multisig_pair_new(&p->invite, &local, cancelled, cancel);
        }
        free(keys);
    } else {
        if (p->has_paper && p->paper_is_hex)
            p->accept_result = xsl_multisig_pair_accept_paper_key(p->session, 0, p->paper.key,
                p->allow_downgrade, cancelled, cancel);
        else if (p->has_paper)
            p->accept_result = xsl_multisig_pair_accept_share(p->session, 0, &p->paper, p->allow_downgrade,
                xsl_verify_signature_reference, NULL, cancelled, cancel, &p->proof);
        else
            p->accept_result = xsl_multisig_pair_accept(p->session, 0, p->pending, p->allow_downgrade,
                xsl_verify_signature_reference, NULL, cancelled, cancel, &p->proof);
        if (p->accept_result == XSL_MS_PAIR_OK && !xsl_multisig_pair_pending(p->session))
            p->final_verified = xsl_multisig_pair_final(p->session, 1, &p->final) &&
                xsl_multisig_final_inspect(&p->final, XSL_DEVNET, p->invite.session, p->invite.public_key,
                    cancelled, cancel, &p->view) == XSL_MS_FINAL_OK && p->view.known_key_index >= 0;
        if (p->final_verified && !cancelled(cancel)) prepare_transfer(p);
    }
    g_task_return_boolean(task, TRUE);
}

static const char *rejection(const Pair *p)
{
    if (p->has_paper && p->paper_is_hex && p->accept_result == XSL_MS_PAIR_INVALID)
        return "The paper public key is not a valid SQIsign Level 1 curve.";
    if (p->accept_result == XSL_MS_PAIR_POOL) return "The response has the wrong number of address keys.";
    if (p->accept_result == XSL_MS_PAIR_COLLISION) return "This device duplicates an existing vault key.";
    if (p->accept_result == XSL_MS_PAIR_PROOF && p->proof == XSL_MS_POP_WRONG_NETWORK)
        return "This response is for a different network.";
    if (p->accept_result == XSL_MS_PAIR_PROOF && p->proof == XSL_MS_POP_WRONG_SESSION)
        return "This response belongs to a different pairing session.";
    return "Could not verify the cosigner response. No slot was changed.";
}

static gboolean draw_qr(GtkWidget *widget, cairo_t *cr, gpointer data)
{
    Pair *p = data;
    if (!p->qr_ok) return FALSE;
    int side = qrcodegen_getSize(p->qr), extent = side + 2*QR_BORDER;
    int width = gtk_widget_get_allocated_width(widget), height = gtk_widget_get_allocated_height(widget);
    int scale = (width < height ? width : height) / extent;
    if (scale < 1) return FALSE;
    int x = (width-extent*scale)/2, y = (height-extent*scale)/2;
    cairo_set_source_rgb(cr, 1, 1, 1);
    cairo_rectangle(cr, x, y, extent*scale, extent*scale);
    cairo_fill(cr);
    cairo_set_source_rgb(cr, 0, 0, 0);
    for (int row = 0; row < side; ++row)
        for (int col = 0; col < side; ++col)
            if (qrcodegen_getModule(p->qr, col, row))
                cairo_rectangle(cr, x+(col+QR_BORDER)*scale, y+(row+QR_BORDER)*scale, scale, scale);
    cairo_fill(cr);
    return FALSE;
}

static void render_frame(Pair *p)
{
    size_t n;
    uint8_t work[qrcodegen_BUFFER_LEN_MAX];
    p->qr_ok = xsl_msqr_chunk_frame(&p->plan, p->frame_index, p->frame, sizeof p->frame, &n) &&
        qrcodegen_encodeText(p->frame, work, p->qr, n > 260 ? qrcodegen_Ecc_LOW : qrcodegen_Ecc_MEDIUM,
                             1, qrcodegen_VERSION_MAX, qrcodegen_Mask_AUTO, false);
    if (p->qr_ok) {
        gchar *label = p->plan.count == 1 ? g_strdup("Final vault QR") :
            g_strdup_printf("Animated QR · Frame %zu / %zu", p->frame_index+1, p->plan.count);
        gtk_label_set_text(GTK_LABEL(p->frame_status), label);
        g_free(label);
    } else gtk_label_set_text(GTK_LABEL(p->frame_status), "QR unavailable. You can still copy the complete code.");
    gtk_widget_set_visible(p->drawing, p->qr_ok);
    gtk_widget_set_sensitive(p->copy_frame, p->qr_ok);
    gtk_widget_queue_draw(p->drawing);
}

static gboolean advance_frame(gpointer data)
{
    Pair *p = data;
    if (p->destroyed || !current(p)) {
        p->timer = 0;
        if (!p->destroyed) gtk_widget_hide(p->transfer);
        return G_SOURCE_REMOVE;
    }
    p->frame_index = (p->frame_index+1) % p->plan.count;
    render_frame(p);
    return G_SOURCE_CONTINUE;
}

static void copy_code(GtkButton *button, gpointer data)
{
    Pair *p = data;
    if (!p->full || !p->final_verified || !current(p)) return;
    const char *content = GTK_WIDGET(button) == p->copy_frame ? (p->qr_ok ? p->frame : NULL) : p->full;
    if (content) gtk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(button), GDK_SELECTION_CLIPBOARD),
                                        content, -1);
}

static void show_session(Pair *p)
{
    size_t remaining = xsl_multisig_pair_pending(p->session), count;
    if (remaining) {
        XslMultisigInvite i;
        char code[XSL_MS_INVITE_TEXT];
        if (!xsl_multisig_pair_invite(p->session, &i) ||
            !xsl_multisig_invite_encode(&i, code, sizeof code, &count)) {
            status(p, "Could not prepare an invitation.");
            return;
        }
        gtk_label_set_text(GTK_LABEL(p->invitation), code);
        gchar *detail = g_strdup_printf("%zu cosigner response(s) still needed. Share the public invitation with your intended cosigner only.", remaining);
        status(p, detail);
        g_free(detail);
        gtk_widget_set_sensitive(p->input, TRUE);
        set_action(p, VERIFY, TRUE);
        return;
    }
    gtk_label_set_text(GTK_LABEL(p->invitation), "");
    if (!p->final_verified) {
        status(p, "Could not assemble the verified final vault.");
        return;
    }
    gchar *detail = g_strdup_printf(
        "Verified devnet setup: %u of %u cosigners, %u active address(es)\n%s\nSecurity code: %s\n"
        "Compare these with your cosigners independently. Nothing was saved to the wallet.",
        (unsigned)p->final.threshold, (unsigned)p->final.count, (unsigned)p->final.pools[0].active_count,
        p->view.identity.address, p->view.identity.security_code);
    status(p, detail);
    g_free(detail);
    set_action(p, SAVE, TRUE);
    if (p->full) {
        gtk_widget_show(p->transfer);
        render_frame(p);
        if (p->plan.count > 1) p->timer = g_timeout_add(QR_INTERVAL_MS, advance_frame, p);
    }
}

static void report_save(Pair *p)
{
    const char *message = "Could not save the verified vault. Reopen setup before retrying.";
    switch (p->save_result) {
    case XSL_VAULT_SAVE_OK:
        message = "Devnet vault saved. Reopen Saved vaults to view it. No funds were moved.";
        break;
    case XSL_VAULT_SAVE_EXISTS:
        message = "This vault is already saved. The existing record and its cursors were left unchanged.";
        break;
    case XSL_VAULT_SAVE_UNCERTAIN:
        message = "Could not confirm the save. Reopen the wallet and check Saved vaults before trying again.";
        break;
    case XSL_VAULT_SAVE_LOCK:
    case XSL_VAULT_SAVE_STALE:
        message = "The reviewed wallet changed or its lock was lost. The setup cannot save it.";
        break;
    case XSL_VAULT_SAVE_AUTH:
        message = "The passphrase did not unlock the wallet. Nothing was saved.";
        set_action(p, SAVE, TRUE);
        break;
    case XSL_VAULT_SAVE_CANCELLED:
        message = "Save was canceled before commit.";
        set_action(p, SAVE, TRUE);
        break;
    default: break;
    }
    if (!current(p)) {
        if (p->timer) { g_source_remove(p->timer); p->timer = 0; }
        gtk_widget_hide(p->transfer);
        set_action(p, SAVE, FALSE);
    }
    /* Preserve the independently checked identity while reporting the write. */
    gchar *text = g_strdup_printf("%s\nSecurity code: %s\n%s",
        p->view.identity.address, p->view.identity.security_code, message);
    status(p, text);
    g_free(text);
}

static void complete(GObject *source, GAsyncResult *result, gpointer data)
{
    (void)source;
    Pair *p = data;
    gboolean ok = g_task_propagate_boolean(G_TASK(result), NULL);
    g_clear_object(&p->cancel);
    p->busy = FALSE;
    if (p->destroyed) return;
    if (p->saving) {
        p->saving = FALSE;
        set_action(p, GTK_RESPONSE_CLOSE, TRUE);
        report_save(p);
        return;
    }
    if (!ok || !current(p)) {
        status(p, "The selected wallet changed or its lock was lost. Close and reopen setup.");
        return;
    }
    if (!p->session) {
        status(p, p->prepare_result == XSL_WALLET_MS_POOL_AUTH ? "The passphrase did not unlock the wallet." :
            "Could not prepare the local public keys. Verify the selected encrypted wallet.");
        gtk_widget_set_sensitive(p->config, TRUE);
        set_action(p, PREPARE, TRUE);
    } else if ((p->pending || p->has_paper) && p->accept_result == XSL_MS_PAIR_DOWNGRADE) {
        status(p, "This verified response supplies only one address. Continue with one address for the entire vault, or paste a different response.");
        gtk_widget_set_sensitive(p->input, TRUE);
        set_action(p, VERIFY, TRUE);
        set_action(p, DOWNGRADE, TRUE);
        return;
    } else if ((p->pending || p->has_paper) && p->accept_result != XSL_MS_PAIR_OK) {
        status(p, rejection(p));
        gtk_widget_set_sensitive(p->input, TRUE);
        set_action(p, VERIFY, TRUE);
    } else show_session(p);
    xsl_multisig_response_free(p->pending);
    p->pending = NULL;
    p->has_paper = FALSE;
}

static void launch(Pair *p)
{
    p->busy = TRUE;
    p->cancel = g_cancellable_new();
    gtk_widget_set_sensitive(p->config, FALSE);
    gtk_widget_set_sensitive(p->input, FALSE);
    set_action(p, PREPARE, FALSE);
    set_action(p, VERIFY, FALSE);
    set_action(p, DOWNGRADE, FALSE);
    set_action(p, SAVE, FALSE);
    if (p->saving) set_action(p, GTK_RESPONSE_CLOSE, FALSE);
    status(p, p->saving ? "Checking the wallet and saving the reviewed vault…" : p->session ? "Verifying the cosigner…" : "Preparing public keys. You can close to cancel.");
    GTask *task = g_task_new(NULL, p->cancel, complete, p);
    g_task_set_task_data(task, p, NULL);
    g_task_run_in_thread(task, work);
    g_object_unref(task);
}

static void review_save(Pair *p)
{
    GtkWidget *review = gtk_dialog_new_with_buttons("Review devnet vault save", GTK_WINDOW(p->dialog),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "_Cancel", GTK_RESPONSE_CANCEL,
        "_Save new vault", GTK_RESPONSE_ACCEPT, NULL);
    g_object_ref_sink(review);
    gtk_dialog_set_default_response(GTK_DIALOG(review), GTK_RESPONSE_CANCEL);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(review));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    gtk_box_set_spacing(GTK_BOX(box), 6);
    gchar *display = g_strdup_printf("Wallet: %s\n\n%s\nSecurity code: %s\n\n"
        "Compare the address and code with your cosigners before saving. "
        "This adds a public vault record only. It does not replace a saved vault or move funds.",
        p->path, p->view.identity.address, p->view.identity.security_code);
    GtkWidget *label = gtk_label_new(display);
    g_free(display);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 70);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 0);
    GtkWidget *entry = gtk_entry_new();
    g_object_ref(entry);
    gtk_widget_set_name(entry, "pair-vault-save-password");
    gtk_entry_set_visibility(GTK_ENTRY(entry), FALSE);
    gtk_entry_set_placeholder_text(GTK_ENTRY(entry), "Re-enter wallet passphrase");
    gtk_box_pack_start(GTK_BOX(box), entry, FALSE, FALSE, 0);
    gtk_widget_show_all(review);
    const int response = gtk_dialog_run(GTK_DIALOG(review));
    if (response == GTK_RESPONSE_ACCEPT && !p->destroyed && current(p)) {
        const char *value = gtk_entry_get_text(GTK_ENTRY(entry));
        if (*value) p->password_copy = g_strdup(value);
    }
    gtk_entry_set_text(GTK_ENTRY(entry), "");
    gtk_widget_destroy(review);
    g_object_unref(entry);
    g_object_unref(review);
    if (p->password_copy) {
        p->saving = TRUE;
        launch(p);
    }
}

static void prepare(Pair *p)
{
    const char *name = gtk_entry_get_text(GTK_ENTRY(p->name)), *pass = gtk_entry_get_text(GTK_ENTRY(p->password));
    const size_t n = strlen(name);
    XslMultisigInvite i = {.network=XSL_DEVNET, .role=0, .label="Desktop PC"};
    i.threshold = (uint8_t)gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(p->threshold));
    i.total_keys = (uint8_t)gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(p->total));
    i.pool_size = (uint16_t)gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(p->pool));
    i.account = (uint32_t)gtk_spin_button_get_value(GTK_SPIN_BUTTON(p->account));
    if (!n || n > XSL_MS_INVITE_LABEL || !*pass || i.threshold > i.total_keys || !fresh(i.session)) {
        status(p, "Enter a vault name of up to 32 UTF-8 bytes, a valid threshold and the wallet passphrase.");
        return;
    }
    memcpy(i.name, name, n+1);
    size_t written;
    if (!xsl_multisig_invite_encode(&i, NULL, 0, &written)) {
        status(p, "The vault name contains a character that the invitation does not support.");
        return;
    }
    p->invite = i;
    p->password_copy = g_strdup(pass);
    gtk_entry_set_text(GTK_ENTRY(p->password), "");
    launch(p);
}

static void paste(Pair *p)
{
    p->has_paper = FALSE;
    xsl_multisig_response_free(p->pending);
    p->pending = NULL;
    set_action(p, DOWNGRADE, FALSE);
    if (gtk_entry_get_text_length(GTK_ENTRY(p->input)) >= ENTRY_LIMIT) {
        status(p, "Use the animated frames for a response this long.");
        return;
    }
    gchar *input = g_strdup(gtk_entry_get_text(GTK_ENTRY(p->input)));
    g_strstrip(input);
    gtk_entry_set_text(GTK_ENTRY(p->input), "");
    XslMsQrProgress progress = {0};
    if (!g_ascii_strncasecmp(input, "xslms1:r:", 9)) {
        (void)xsl_multisig_response_decode(input, strlen(input), &p->pending);
        xsl_msqr_assembler_reset(p->frames);
    } else {
        const XslMsQrChunkStatus result = xsl_msqr_assembler_feed(p->frames, input, strlen(input), &progress);
        if (result == XSL_MSQR_CHUNK_OK && !progress.completed) {
            gchar *detail = g_strdup_printf("Received %zu of %zu frames.", progress.received, progress.total);
            status(p, detail);
            g_free(detail);
            g_free(input);
            return;
        }
        if (result == XSL_MSQR_CHUNK_OK)
            (void)xsl_multisig_response_decode(progress.completed, progress.length, &p->pending);
        free(progress.completed);
    }
    g_free(input);
    if (!p->pending) {
        status(p, "Paste a valid pairing response or its animated QR frames.");
        return;
    }
    p->allow_downgrade = FALSE;
    launch(p);
}

static gboolean paper_hex(const char *input, uint8_t key[XSL_SQISIGN_KEY_BYTES])
{
    if (strlen(input) != 2u*XSL_SQISIGN_KEY_BYTES) return FALSE;
    for (size_t i = 0; i < XSL_SQISIGN_KEY_BYTES; ++i) {
        int hi = g_ascii_xdigit_value(input[2*i]), lo = g_ascii_xdigit_value(input[2*i+1]);
        if (hi < 0 || lo < 0) return FALSE;
        key[i] = (uint8_t)(hi*16+lo);
    }
    return TRUE;
}

static gboolean confirm_paper_hex(Pair *p, const char *hex)
{
    GtkWidget *dialog = gtk_dialog_new_with_buttons("Confirm unsigned paper public key",
        GTK_WINDOW(p->dialog), GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "_Cancel", GTK_RESPONSE_CANCEL, "_Use this public key", GTK_RESPONSE_ACCEPT, NULL);
    g_object_ref_sink(dialog);
    gtk_dialog_set_default_response(GTK_DIALOG(dialog), GTK_RESPONSE_CANCEL);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    GtkWidget *notice = gtk_label_new("This key has no signed proof of ownership or network tag. Compare the full public key with your paper backup before using it.");
    gtk_label_set_line_wrap(GTK_LABEL(notice), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(notice), 60);
    gtk_box_pack_start(GTK_BOX(box), notice, FALSE, FALSE, 6);
    GtkWidget *key = gtk_label_new(hex);
    gtk_label_set_selectable(GTK_LABEL(key), TRUE);
    gtk_label_set_line_wrap(GTK_LABEL(key), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(key), PANGO_WRAP_CHAR);
    gtk_label_set_max_width_chars(GTK_LABEL(key), 56);
    gtk_box_pack_start(GTK_BOX(box), key, FALSE, FALSE, 6);
    gtk_widget_show_all(dialog);
    int response = gtk_dialog_run(GTK_DIALOG(dialog));
    if (!p->destroyed) gtk_widget_destroy(dialog);
    g_object_unref(dialog);
    return response == GTK_RESPONSE_ACCEPT && !p->destroyed && current(p);
}

static void import_paper(Pair *p)
{
    gchar *input = g_strdup(gtk_entry_get_text(GTK_ENTRY(p->input)));
    g_strstrip(input);
    XslMultisigKeyShare share = {0};
    const gboolean raw_key = paper_hex(input, share.key);
    const gboolean ok = raw_key || (strlen(input) < ENTRY_LIMIT &&
        xsl_multisig_key_share_decode(input, strlen(input), &share));
    if (raw_key && !confirm_paper_hex(p, input)) { g_free(input); return; }
    g_free(input);
    /* Role and label describe the locally chosen slot, not the input. */
    gtk_entry_set_text(GTK_ENTRY(p->input), "");
    xsl_multisig_response_free(p->pending);
    p->pending = NULL;
    p->has_paper = FALSE;
    set_action(p, DOWNGRADE, FALSE);
    if (!ok) {
        status(p, "Paste 166 public-key hex characters or a signed Key Share (xslms1:k:). Do not enter recovery words.");
        return;
    }
    share.role = 2; /* Rust CosignerRole::OfflineBackup */
    g_strlcpy(share.label, "Paper Backup", sizeof share.label);
    p->paper = share;
    p->has_paper = TRUE;
    p->paper_is_hex = raw_key;
    p->allow_downgrade = FALSE;
    xsl_msqr_assembler_reset(p->frames);
    launch(p);
}

typedef struct {
    XslMsQrAssembler *frames;
    XslMultisigResponse *response;
} CameraPair;

static gboolean receive_pair_code(const char *text, void *context)
{
    CameraPair *input = context;
    size_t n = strlen(text);
    if (!g_ascii_strncasecmp(text, "xslms1:r:", 9))
        return xsl_multisig_response_decode(text, n, &input->response) != 0;
    if (g_ascii_strncasecmp(text, "xslms1:c:", 9)) return FALSE;
    XslMsQrProgress progress = {0};
    XslMsQrChunkStatus result = xsl_msqr_assembler_feed(input->frames, text, n, &progress);
    gboolean ok = result == XSL_MSQR_CHUNK_OK && progress.completed &&
        xsl_multisig_response_decode(progress.completed, progress.length, &input->response);
    free(progress.completed);
    return ok;
}

static void scan_pair_code(GtkButton *button, Pair *p)
{
    (void)button;
    if (p->destroyed || p->busy || !p->session || !xsl_multisig_pair_pending(p->session)) return;
    if (!current(p)) {
        status(p, "The selected wallet changed. Close and reopen setup.");
        return;
    }
    CameraPair camera = {.frames=xsl_msqr_assembler_new_limited(CAMERA_PAIR_MAX)};
    if (!camera.frames) { status(p, "Cannot collect camera frames. Paste the response instead."); return; }
    scruple_gui_camera_scan(GTK_WINDOW(p->dialog), receive_pair_code, &camera);
    xsl_msqr_assembler_free(camera.frames);
    if (!camera.response) return;
    if (p->destroyed || !current(p)) {
        xsl_multisig_response_free(camera.response);
        if (!p->destroyed) status(p, "The selected wallet changed. Close and reopen setup.");
        return;
    }
    xsl_multisig_response_free(p->pending);
    p->pending = NULL;
    gtk_entry_set_text(GTK_ENTRY(p->input), "");
    xsl_msqr_assembler_reset(p->frames);
    p->has_paper = FALSE;
    p->pending = camera.response;
    p->allow_downgrade = FALSE;
    launch(p);
}

static void destroyed(GtkWidget *widget, gpointer data)
{
    (void)widget;
    Pair *p = data;
    p->destroyed = TRUE;
    if (p->timer) { g_source_remove(p->timer); p->timer = 0; }
    if (p->cancel) g_cancellable_cancel(p->cancel);
}

static void invalidate_downgrade(GtkEditable *entry, gpointer data)
{
    (void)entry;
    Pair *p = data;
    if (!p->busy && (p->pending || p->has_paper)) {
        xsl_multisig_response_free(p->pending);
        p->pending = NULL;
        p->has_paper = FALSE;
        set_action(p, DOWNGRADE, FALSE);
        status(p, "Verify the newly entered response before continuing.");
    }
}

static GtkWidget *number(GtkWidget *box, const char *label, double low, double high, double def)
{
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *spin = gtk_spin_button_new_with_range(low, high, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(spin), def);
    gtk_box_pack_start(GTK_BOX(row), gtk_label_new(label), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(row), spin, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), row, FALSE, FALSE, 0);
    return spin;
}

void scruple_gui_vault_pair_run(GtkWindow *parent, const char *path,
    const XslWalletLock *lease, const struct stat *revision)
{
    Pair p = {.path=path,.lease=lease,.revision=*revision,.frames=xsl_msqr_assembler_new()};
    if (!p.frames || !current(&p)) { xsl_msqr_assembler_free(p.frames); return; }
    p.dialog = gtk_dialog_new_with_buttons("Set up offline devnet vault", parent,
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "_Close", GTK_RESPONSE_CLOSE, "_Prepare invitation", PREPARE,
        "_Verify response", VERIFY, "_Import paper public key", IMPORT_PAPER,
        "Use one address for the _entire vault", DOWNGRADE,
        "_Save verified vault…", SAVE, NULL);
    g_object_ref_sink(p.dialog);
    g_signal_connect(p.dialog, "destroy", G_CALLBACK(destroyed), &p);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(p.dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    gtk_box_set_spacing(GTK_BOX(box), 8);
    p.config = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_pack_start(GTK_BOX(box), p.config, FALSE, FALSE, 0);
    p.name = gtk_entry_new();
    gtk_widget_set_name(p.name, "pair-vault-name");
    gtk_entry_set_max_length(GTK_ENTRY(p.name), XSL_MS_INVITE_LABEL);
    gtk_entry_set_placeholder_text(GTK_ENTRY(p.name), "Vault name");
    gtk_box_pack_start(GTK_BOX(p.config), p.name, FALSE, FALSE, 0);
    p.account = number(p.config, "Multisig account", 0, UINT32_MAX, 0);
    p.threshold = number(p.config, "Required signatures", 1, XSL_MAX_MULTISIG_KEYS, 2);
    p.total = number(p.config, "Total cosigners, including this desktop", 2, XSL_MAX_MULTISIG_KEYS, 2);
    p.pool = number(p.config, "Address keys per cosigner", 1, XSL_VAULT_MAX_POOL, 1);
    gtk_widget_set_name(p.pool, "pair-vault-pool");
    p.password = gtk_entry_new();
    gtk_widget_set_name(p.password, "pair-vault-password");
    gtk_entry_set_visibility(GTK_ENTRY(p.password), FALSE);
    gtk_entry_set_placeholder_text(GTK_ENTRY(p.password), "Passphrase for the selected encrypted wallet");
    gtk_box_pack_start(GTK_BOX(p.config), p.password, FALSE, FALSE, 0);
    p.invitation = gtk_label_new("");
    gtk_widget_set_name(p.invitation, "pair-vault-invite");
    gtk_label_set_max_width_chars(GTK_LABEL(p.invitation), 62);
    gtk_label_set_line_wrap(GTK_LABEL(p.invitation), TRUE);
    gtk_label_set_selectable(GTK_LABEL(p.invitation), TRUE);
    gtk_box_pack_start(GTK_BOX(box), p.invitation, FALSE, FALSE, 0);
    p.input = gtk_entry_new();
    gtk_widget_set_name(p.input, "pair-vault-code");
    gtk_entry_set_max_length(GTK_ENTRY(p.input), ENTRY_LIMIT);
    gtk_entry_set_placeholder_text(GTK_ENTRY(p.input), "Paste a pairing response or one animated QR frame");
    gtk_box_pack_start(GTK_BOX(box), p.input, FALSE, FALSE, 0);
    g_signal_connect(p.input, "changed", G_CALLBACK(invalidate_downgrade), &p);
    p.scan = gtk_button_new_with_label("Scan pairing response with camera…");
    gtk_widget_set_name(p.scan, "pair-vault-scan-camera");
    gtk_box_pack_start(GTK_BOX(box), p.scan, FALSE, FALSE, 0);
    g_signal_connect(p.scan, "clicked", G_CALLBACK(scan_pair_code), &p);
    p.result = gtk_label_new("Private devnet only. This previews an offline setup; it does not save a vault or move funds.");
    gtk_widget_set_name(p.result, "pair-vault-result");
    gtk_label_set_max_width_chars(GTK_LABEL(p.result), 62);
    gtk_label_set_line_wrap(GTK_LABEL(p.result), TRUE);
    gtk_label_set_selectable(GTK_LABEL(p.result), TRUE);
    gtk_box_pack_start(GTK_BOX(box), p.result, FALSE, FALSE, 0);
    gtk_widget_set_sensitive(p.input, FALSE);
    set_action(&p, VERIFY, FALSE);
    set_action(&p, DOWNGRADE, FALSE);
    set_action(&p, SAVE, FALSE);
    p.transfer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_pack_start(GTK_BOX(box), p.transfer, FALSE, FALSE, 0);
    p.drawing = gtk_drawing_area_new();
    gtk_widget_set_name(p.drawing, "pair-vault-qr");
    gtk_widget_set_size_request(p.drawing, 280, 280);
    gtk_box_pack_start(GTK_BOX(p.transfer), p.drawing, FALSE, FALSE, 0);
    g_signal_connect(p.drawing, "draw", G_CALLBACK(draw_qr), &p);
    p.frame_status = gtk_label_new("");
    gtk_widget_set_name(p.frame_status, "pair-vault-frame-status");
    gtk_box_pack_start(GTK_BOX(p.transfer), p.frame_status, FALSE, FALSE, 0);
    GtkWidget *copy_full = gtk_button_new_with_label("Copy complete public vault code");
    gtk_widget_set_name(copy_full, "pair-vault-copy-final");
    gtk_box_pack_start(GTK_BOX(p.transfer), copy_full, FALSE, FALSE, 0);
    g_signal_connect(copy_full, "clicked", G_CALLBACK(copy_code), &p);
    p.copy_frame = gtk_button_new_with_label("Copy current QR frame");
    gtk_widget_set_name(p.copy_frame, "pair-vault-copy-frame");
    gtk_box_pack_start(GTK_BOX(p.transfer), p.copy_frame, FALSE, FALSE, 0);
    g_signal_connect(p.copy_frame, "clicked", G_CALLBACK(copy_code), &p);
    gtk_widget_show_all(p.dialog);
    gtk_widget_hide(p.transfer);
    while (!p.destroyed) {
        const gint response = gtk_dialog_run(GTK_DIALOG(p.dialog));
        if (p.busy && p.saving && !p.destroyed) continue;
        if (response != PREPARE && response != VERIFY && response != DOWNGRADE && response != SAVE && response != IMPORT_PAPER) break;
        if (p.destroyed || p.busy) continue;
        if (!current(&p)) { status(&p, "The selected wallet changed. Close and reopen setup."); continue; }
        if (response == SAVE && p.final_verified &&
            gtk_widget_get_sensitive(gtk_dialog_get_widget_for_response(GTK_DIALOG(p.dialog), SAVE))) review_save(&p);
        if (response == PREPARE && !p.session) prepare(&p);
        if (response == VERIFY && p.session && xsl_multisig_pair_pending(p.session)) paste(&p);
        if (response == IMPORT_PAPER && p.session && xsl_multisig_pair_pending(p.session)) import_paper(&p);
        if (response == DOWNGRADE && (p.pending || p.has_paper) && p.accept_result == XSL_MS_PAIR_DOWNGRADE) {
            p.allow_downgrade = TRUE;
            launch(&p);
        }
    }
    if (!p.destroyed) gtk_widget_destroy(p.dialog);
    while (p.busy) g_main_context_iteration(NULL, TRUE);
    wipe_password(&p);
    xsl_multisig_response_free(p.pending);
    xsl_multisig_pair_free(p.session);
    xsl_msqr_assembler_free(p.frames);
    free(p.compact);
    free(p.full);
    g_object_unref(p.dialog);
}
