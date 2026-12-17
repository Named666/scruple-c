#define _POSIX_C_SOURCE 200809L
#include "vault_cosign_gtk.h"
#include "camera_scan_gtk.h"
#include "address.h"
#include "cosign_fee.h"
#include "multisig_chunks.h"
#include "multisig_cosign_json.h"
#include "sqi_verify_ref.h"
#include "wallet_cosign_inspect.h"
#include "wallet_cosign_submit.h"
#include "wallet_file.h"
#include "wallet_qr.h"
#include "wallet_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

enum { CODE_CAP = 2 * 1024 * 1024, FRAME_CAP = 4096 };

typedef struct {
    char *text, *tagged, *json;
    XslCosignInspection *inspect;
    size_t owner, stored_owner;
    uint32_t slot, stored_slot;
    uint8_t stored_key[XSL_SQISIGN_KEY_BYTES];
    gboolean has_hd, has_stored;
    XslCosignAnchor tip;
    XslHash digest, txid;
    uint64_t fee;
    gboolean ready, merged, signed_now;
} ReviewResult;

typedef struct {
    const ScrupleDevnet *node;
    GtkWindow *owner;
    XslRpcClient selected_rpc;
    ScrupleGuiVaultMatch match;
    ScrupleGuiVaultSign sign;
    void *match_context;
    GDestroyNotify release_context;
    GtkWidget *dialog, *input, *review, *review_json, *summary, *reset, *open_json;
    GtkWidget *copy_code, *copy_json, *copy_notice, *save_json, *sign_hd, *sign_stored, *finalize, *copy_final, *submit, *phone_qr;
    char *final_hex;
    GtkWidget *merge_panel, *merge_input, *merge_code, *merge_json, *merge_scan;
    ReviewResult *result;
    XslMsQrAssembler *frames;
    GCancellable *cancel;
    gboolean destroyed, saving, managed, submitting, attempted;
} Dialog;

typedef struct {
    char *code, *endpoint, *cookie, *base, *file;
    int timeout_ms;
    gboolean json;
    char *password;
    XslCosignInspection *approval;
    size_t owner;
    gboolean stored;
    uint8_t stored_key[XSL_SQISIGN_KEY_BYTES];
} ReadRequest;

static void release_request(gpointer data)
{
    ReadRequest *r = data;
    g_free(r->code);
    g_free(r->endpoint);
    g_free(r->cookie);
    g_free(r->base);
    g_free(r->file);
    if (r->password) xsl_wallet_crypto_wipe(r->password,strlen(r->password));
    g_free(r->password);
    g_free(r->approval);
    g_free(r);
}

static void release_result(gpointer data)
{
    ReviewResult *r = data;
    if (!r) return;
    g_free(r->text);
    g_free(r->inspect);
    free(r->tagged);
    free(r->json);
    g_free(r);
}

static void set_copy_state(Dialog *ui)
{
    gtk_widget_set_sensitive(ui->copy_code,ui->result && ui->result->tagged);
    gtk_widget_set_sensitive(ui->copy_json,ui->result && ui->result->json);
    gtk_widget_set_sensitive(ui->phone_qr,ui->result && ui->result->tagged &&
                             !ui->result->ready && !ui->cancel && !ui->saving);
    gtk_widget_set_sensitive(ui->finalize,ui->result && ui->result->ready && !ui->cancel && !ui->saving);
    gtk_widget_set_sensitive(ui->copy_final,ui->final_hex && !ui->cancel);
    gtk_widget_set_sensitive(ui->submit,ui->managed && ui->final_hex && !ui->cancel && !ui->saving && !ui->attempted);
    gtk_widget_set_sensitive(ui->sign_hd,ui->sign && ui->result && ui->result->has_hd &&
                             !ui->result->ready && !ui->cancel && !ui->saving);
    gtk_widget_set_sensitive(ui->sign_stored,ui->managed && ui->sign && ui->result && ui->result->has_stored &&
                             !ui->result->ready && !ui->cancel && !ui->saving);
    gtk_widget_set_sensitive(ui->save_json,ui->result && ui->result->tagged && !ui->cancel && !ui->saving);
    gtk_widget_set_sensitive(ui->merge_panel,ui->result && ui->result->tagged && !ui->cancel);
}

static void invalidate_copy(Dialog *ui)
{
    g_clear_pointer(&ui->result,release_result);
    g_clear_pointer(&ui->final_hex,g_free);
    set_copy_state(ui);
    gtk_label_set_text(GTK_LABEL(ui->copy_notice),"");
}

static void copy_review(GtkButton *button, Dialog *ui)
{
    if (!ui->result || ui->cancel || ui->destroyed) return;
    gboolean json = GTK_WIDGET(button) == ui->copy_json;
    const char *value = json ? ui->result->json : ui->result->tagged;
    if (!value) return;
    GtkClipboard *board = gtk_widget_get_clipboard(ui->dialog,GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(board,value,-1);
    gtk_label_set_text(GTK_LABEL(ui->copy_notice),json ?
        "Copied request JSON. It has no network tag." : "Copied the reviewed private devnet request code.");
}

static gboolean draw_phone_qr(GtkWidget *widget, cairo_t *cr, gpointer data)
{
    const ScrupleCosignQr *qr = data;
    const int border = SCRUPLE_RECEIVE_QR_BORDER, side = (int)qr->side;
    const int extent = side + 2*border;
    const int width = gtk_widget_get_allocated_width(widget), height = gtk_widget_get_allocated_height(widget);
    const int scale = (width < height ? width : height) / extent;
    if (scale < 1) return FALSE;
    const int x = (width - extent*scale)/2, y = (height - extent*scale)/2;
    cairo_set_source_rgb(cr,1,1,1);
    cairo_rectangle(cr,x,y,extent*scale,extent*scale);
    cairo_fill(cr);
    cairo_set_source_rgb(cr,0,0,0);
    for (int row = 0; row < side; ++row)
        for (int col = 0; col < side; ++col)
            if (qr->modules[row * side + col])
                cairo_rectangle(cr,x+(col+border)*scale,y+(row+border)*scale,scale,scale);
    cairo_fill(cr);
    return FALSE;
}

static void show_phone_qr(GtkButton *button, Dialog *ui)
{
    (void)button;
    if (ui->destroyed || ui->cancel || ui->saving ||
        !ui->result || !ui->result->tagged || ui->result->ready) return;
    GtkWidget *parent = g_object_ref(ui->dialog);
    char *code = g_strdup(ui->result->tagged);
    ScrupleCosignQr *qr = g_new(ScrupleCosignQr,1);
    const ScrupleCosignQrStatus status = scruple_cosign_qr(code,qr);
    GtkWidget *dialog = gtk_dialog_new_with_buttons("Phone cosign code",GTK_WINDOW(parent),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,"Close",GTK_RESPONSE_CLOSE,
        "Copy complete code",GTK_RESPONSE_ACCEPT,NULL);
    g_object_ref_sink(dialog);
    gtk_dialog_set_default_response(GTK_DIALOG(dialog),GTK_RESPONSE_CLOSE);
    gtk_widget_set_name(dialog,"cosign-phone-qr-dialog");
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box),12);
    gtk_box_set_spacing(GTK_BOX(box),8);
    const char *message = status == SCRUPLE_COSIGN_QR_OK ?
        "Scan the reviewed private-devnet spend with the next cosigner. This app does not submit it." :
        status == SCRUPLE_COSIGN_QR_TOO_LARGE ?
        "This request is too large for one QR. Copy the complete code instead." :
        "QR unavailable. Copy the complete code instead.";
    GtkWidget *caption = gtk_label_new(message);
    gtk_label_set_line_wrap(GTK_LABEL(caption),TRUE);
    gtk_box_pack_start(GTK_BOX(box),caption,FALSE,FALSE,0);
    if (status == SCRUPLE_COSIGN_QR_OK) {
        GtkWidget *image = gtk_drawing_area_new();
        gtk_widget_set_name(image,"cosign-phone-qr-image");
        gtk_widget_set_size_request(image,400,400);
        g_signal_connect(image,"draw",G_CALLBACK(draw_phone_qr),qr);
        gtk_box_pack_start(GTK_BOX(box),image,TRUE,TRUE,0);
    }
    gtk_widget_show_all(dialog);
    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT && !ui->destroyed &&
        ui->result && !g_strcmp0(ui->result->tagged,code)) {
        GtkClipboard *clipboard = gtk_widget_get_clipboard(parent,GDK_SELECTION_CLIPBOARD);
        gtk_clipboard_set_text(clipboard,code,-1);
        gtk_label_set_text(GTK_LABEL(ui->copy_notice),"Copied the reviewed private devnet request code.");
    }
    gtk_widget_destroy(dialog);
    g_object_unref(dialog);
    g_object_unref(parent);
    g_free(qr);
    g_free(code);
}

static void release_dialog(gpointer data)
{
    Dialog *ui = data;
    release_result(ui->result);
    g_free(ui->final_hex);
    xsl_msqr_assembler_free(ui->frames);
    g_free((char *)ui->selected_rpc.loopback);
    g_free((char *)ui->selected_rpc.cookie_path);
    if (ui->release_context) ui->release_context(ui->match_context);
    g_clear_object(&ui->owner);
    g_free(ui);
}

static int is_cancelled(void *state)
{
    return g_cancellable_is_cancelled(state);
}

static void append_hash(GString *text, const XslHash hash)
{
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) g_string_append_printf(text, "%02x", (unsigned)hash[i]);
}

static char *summary(const XslCosignInspection *r,
    const XslWalletSavedVaultReview *wallet, const char *note)
{
    const XslSavedVaultOutputMatch *match = wallet ? &wallet->outputs : NULL;
    GString *text = g_string_new("Transaction ID: ");
    append_hash(text, r->transaction.txid);
    g_string_append(text, "\nSigning digest: ");
    append_hash(text, r->transaction.digest);
    g_string_append_printf(text, "\nFee: %" PRIu64 " grains\nEstimated signed size: %zu bytes"
        "\nComplete authorizations: %zu of %zu",
        r->transaction.amounts.fee, r->transaction.amounts.final_bytes,
        r->transaction.complete_authorizations, r->transaction.authorizations);
    const XslCosignMeasure *amounts = &r->transaction.amounts;
    int fee_flags = xsl_cosign_fee_flags(amounts, match ? match->external_total : amounts->output_total);
    if (fee_flags < 0) {
        g_string_free(text, TRUE);
        return g_strdup("Could not verify the request's fee totals.");
    }
    char rate[G_ASCII_DTOSTR_BUF_SIZE];
    g_ascii_formatd(rate,sizeof rate,"%.2f",(double)amounts->fee / (double)amounts->final_bytes);
    g_string_append_printf(text,"\nFee rate: %s grains per byte",rate);
    if (fee_flags) {
        g_string_append(text,"\nHigh fee: ");
        if (fee_flags & XSL_COSIGN_FEE_ABSOLUTE) g_string_append(text,"over 0.01 XSL");
        if (fee_flags == (XSL_COSIGN_FEE_ABSOLUTE | XSL_COSIGN_FEE_RELATIVE))
            g_string_append(text," and ");
        if (fee_flags & XSL_COSIGN_FEE_RELATIVE)
            g_string_append(text, !match ? "over 5% even counting all outputs" :
                match->external_total ? "over 5% of outputs outside the selected vault" :
                "over 5% of all outputs (none outside the selected vault)");
        g_string_append(text,". Verify every output before proceeding.");
    }
    if (note) g_string_append_printf(text, "\n%s", note);
    if (match) g_string_append_printf(text, "\nReturns to selected vault: %" PRIu64
        " grains; other outputs: %" PRIu64 " grains.", match->vault_total, match->external_total);
    g_string_append(text, match ? "\n\nRequested outputs:" :
        "\n\nRequested outputs (no change inferred):");
    for (size_t i = 0; i < r->output_count; ++i) {
        char address[XSL_ADDRESS_TEXT_MAX];
        const XslOutput *out = &r->outputs[i];
        if (!xsl_address_format_bech32m(XSL_DEVNET, out->version, out->address, address, sizeof address)) {
            g_string_free(text, TRUE);
            return g_strdup("Could not format a requested devnet output.");
        }
        g_string_append_printf(text, "\n%zu. %" PRIu64 " grains to %s",i + 1,out->amount,address);
        if (match && match->returns_to_vault[i])
            g_string_append(text, " (returns to selected saved vault)");
    }
    g_string_append(text, "\n\nApprovals by input owner:");
    for (size_t i = 0; i < r->transaction.authorizations; ++i) {
        char address[XSL_ADDRESS_TEXT_MAX];
        const XslCosignApproval *row = &r->transaction.approvals[i];
        if (!xsl_address_format_bech32m(XSL_DEVNET,row->version,row->address,address,sizeof address)) {
            g_string_free(text, TRUE);
            return g_strdup("Could not format an input owner.");
        }
        g_string_append_printf(text,"\n%s: %u of %u approvals",address,
            (unsigned)row->valid,(unsigned)row->threshold);
        if (wallet) {
            const XslWalletHdOwnerApproval *local = &wallet->owners[i];
            if (!local->hd_checked)
                g_string_append(text, " · Local HD key not checked");
            else if (local->approved_local_mask)
                g_string_append_printf(text, " · Local HD key already approved (vault slot #%u)",
                    (unsigned)local->index);
            else if (local->local_mask)
                g_string_append_printf(text, " · Matching local HD key; no approval from it (vault slot #%u)",
                    (unsigned)local->index);
            else
                g_string_append_printf(text, " · No matching local HD key (vault slot #%u)",
                    (unsigned)local->index);
            if (!local->stored_checked)
                g_string_append(text," · Stored keys not checked");
            else if (local->stored_mask & (uint16_t)~local->approved_stored_mask)
                g_string_append_printf(text," · Matching stored key awaiting approval (vault slot #%u)",
                    (unsigned)local->index);
            else if (local->approved_stored_mask)
                g_string_append(text," · Stored key already approved");
        }
    }
    g_string_append_printf(text, "\n\nChecked private devnet tip: height %" PRIu64 "\n", r->checked_tip.height);
    append_hash(text, r->checked_tip.hash);
    g_string_append(text, "\nInputs matched the active chain at that tip. Pending spends were not checked. "
                          "This review does not authorize signing or broadcast.");
    return g_string_free(text, FALSE);
}

static const char *message(XslCosignInspectionStatus status)
{
    if (status.review == XSL_COSIGN_REVIEW_INVALID)
        return "Invalid request or wrong network. Use one complete private devnet cosign code.";
    if (status.review != XSL_COSIGN_REVIEW_OK) return "Could not verify this request.";
    switch (status.anchor) {
    case XSL_COSIGN_ANCHOR_IMMATURE: return "A coinbase input is not yet mature.";
    case XSL_COSIGN_ANCHOR_MISSING: return "An input is absent or spent on the active chain.";
    case XSL_COSIGN_ANCHOR_MISMATCH: return "An input does not match the node's active-chain record.";
    case XSL_COSIGN_ANCHOR_STALE: return "The active tip changed during review. Review again.";
    case XSL_COSIGN_ANCHOR_LIMIT: return "Too many active-chain records to check this request.";
    default: return "Could not verify inputs on the authenticated private devnet.";
    }
}

/* The Rust PartialTx::load limit is 4 MiB. Open only regular local files,
 * read the original descriptor, and reject changes while reading. */
static char *read_json_file(const char *path, GCancellable *cancel, size_t *length)
{
    int fd = open(path,O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat before, after;
    char *bytes = NULL, *result = NULL;
    if (fstat(fd,&before) || !S_ISREG(before.st_mode) ||
        before.st_size <= 0 || before.st_size > XSL_COSIGN_JSON_MAX) goto done;
    size_t size = (size_t)before.st_size;
    bytes = g_malloc(size);
    for (size_t offset = 0; offset < size;) {
        if (g_cancellable_is_cancelled(cancel)) goto done;
        size_t left = size - offset;
        ssize_t got = read(fd,bytes + offset,left > 65536 ? 65536 : left);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) goto done;
        offset += (size_t)got;
    }
    if (fstat(fd,&after) || before.st_size != after.st_size ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
        before.st_ctim.tv_sec != after.st_ctim.tv_sec || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec ||
        !g_utf8_validate(bytes,(gssize)size,NULL)) goto done;
    *length = size;
    result = g_steal_pointer(&bytes);
done:
    g_free(bytes);
    (void)close(fd);
    return result;
}

static const char *sign_failure(XslWalletVaultPageStatus status)
{
    switch (status) {
    case XSL_VAULT_PAGE_AUTH: return "Wrong wallet passphrase. Review again before signing.";
    case XSL_VAULT_PAGE_TIP_CHANGED: return "The reviewed chain tip changed. Review again before signing.";
    case XSL_VAULT_PAGE_PENDING: return "An input is already spent by a pending transaction. No approval exported.";
    case XSL_VAULT_PAGE_STALE:
    case XSL_VAULT_PAGE_LOST_LEASE: return "The selected wallet changed. Reopen Saved vaults.";
    default: return "Could not authorize the exact wallet approval. No approval exported.";
    }
}

static void pick_single_choices(ReviewResult *r, const XslCosignInspection *result,
    const XslWalletSavedVaultReview *match)
{
    size_t hd_count = 0, stored_count = 0;
    for (size_t i = 0; i < result->transaction.authorizations; ++i) {
        const XslWalletHdOwnerApproval *owner = &match->owners[i];
        if (owner->hd_checked && owner->local_mask && !owner->approved_local_mask) {
            ++hd_count;
            r->owner = i;
            r->slot = owner->index;
        }
        uint16_t mask = owner->stored_mask & (uint16_t)~owner->approved_stored_mask;
        if (!owner->stored_checked || !mask) continue;
        if (mask & (mask - 1u)) { stored_count += 2; continue; }
        ++stored_count;
        r->stored_owner = i;
        r->stored_slot = owner->index;
        memcpy(r->stored_key,owner->single_stored_key,sizeof r->stored_key);
    }
    r->has_hd = hd_count == 1;
    r->has_stored = stored_count == 1;
    if (r->has_hd || r->has_stored) {
        r->inspect = g_new(XslCosignInspection,1);
        *r->inspect = *result;
    }
}

static void read_request(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    const Dialog *ui = g_object_get_data(source, "scruple-cosign");
    const ReadRequest *r = data;
    const XslRpcClient config = {r->endpoint, r->cookie, r->timeout_ms};
    XslRpcPin *pin = NULL;
    char *text, *normalized = NULL, *merged = NULL, *signed_code = NULL;
    size_t added = 0;
    ReviewResult *reviewed = g_new0(ReviewResult,1);
    const char *code = r->code;
    size_t length = code ? strlen(code) : 0;
    if (r->json) {
        char *file = r->file ? read_json_file(r->file,cancel,&length) : NULL;
        if (r->file) code = file;
        gboolean readable = code != NULL;
        gboolean valid = readable && xsl_cosign_json_to_code(code,length,XSL_DEVNET,&normalized,&length);
        g_free(file);
        if (!valid) {
            reviewed->text = g_strdup(r->file && !readable ?
                "Could not read a stable UTF-8 local file within the 4 MiB limit." :
                "Invalid Rust PartialTx JSON for private devnet review.");
            g_task_return_pointer(task,reviewed,release_result);
            return;
        }
        code = normalized;
    }
    if (r->base && !g_cancellable_is_cancelled(cancel)) {
        XslCosignRequest *base = NULL, *other = NULL;
        XslCosignReviewStatus status = XSL_COSIGN_REVIEW_INVALID;
        if (xsl_cosign_decode(r->base,strlen(r->base),&base) &&
            xsl_cosign_decode(code,length,&other))
            status = xsl_cosign_merge(base,other,XSL_DEVNET,xsl_verify_signature_reference,NULL,
                is_cancelled,cancel,&merged,&length,&added);
        xsl_cosign_free(base);
        xsl_cosign_free(other);
        if (status != XSL_COSIGN_REVIEW_OK) {
            reviewed->text = g_strdup(status == XSL_COSIGN_REVIEW_INVALID ?
                "Could not merge: the response must match the reviewed private devnet spend exactly. Base request unchanged." :
                "Could not verify the incoming approvals. Base request unchanged.");
            free(normalized);
            g_task_return_pointer(task,reviewed,release_result);
            return;
        }
        code = merged;
    }
    if (g_cancellable_is_cancelled(cancel)) {
        free(merged);
        free(normalized);
        release_result(reviewed);
        g_task_return_pointer(task,NULL,release_result);
        return;
    }
    if (xsl_rpc_pin(&config, &pin) == XSL_RPC_CALL_OK) {
        if (r->approval) {
            XslCosignRequest *q = NULL;
            XslWalletVaultPageStatus signed_status = XSL_VAULT_PAGE_INVALID;
            if (ui->sign && xsl_cosign_decode(code,length,&q))
                signed_status = ui->sign(ui->match_context,r->password,pin,q,r->approval,r->owner,r->stored ? r->stored_key : NULL,cancel,
                    &signed_code,&length,&added);
            xsl_cosign_free(q);
            if (signed_status != XSL_VAULT_PAGE_OK || added != 1) {
                xsl_rpc_unpin(pin);
                free(signed_code);
                reviewed->text = g_strdup(sign_failure(signed_status));
                g_task_return_pointer(task,reviewed,release_result);
                return;
            }
            code = signed_code;
        }
        XslCosignInspection result;
        XslCosignInspectionStatus status = xsl_wallet_cosign_inspect(pin, code, length,
                xsl_verify_signature_reference, NULL, is_cancelled, cancel, &result);
        xsl_rpc_unpin(pin);
        if (r->approval && (status.review != XSL_COSIGN_REVIEW_OK ||
            status.anchor != XSL_COSIGN_ANCHOR_OK ||
            result.checked_tip.height != r->approval->checked_tip.height ||
            memcmp(result.checked_tip.hash,r->approval->checked_tip.hash,XSL_HASH_SIZE))) {
            free(signed_code);
            reviewed->text = g_strdup("The signed result no longer matches the reviewed tip. No approval exported.");
            g_task_return_pointer(task,reviewed,release_result);
            return;
        }
        if (status.review == XSL_COSIGN_REVIEW_OK && status.anchor == XSL_COSIGN_ANCHOR_OK &&
            !g_cancellable_is_cancelled(cancel)) {
            XslCosignRequest *parsed = NULL;
            if (xsl_cosign_decode(code,length,&parsed)) {
                size_t n;
                (void)xsl_cosign_encode(parsed,&reviewed->tagged,&n);
                (void)xsl_cosign_json_encode(parsed,&reviewed->json,&n);
                if (reviewed->tagged && result.transaction.authorizations &&
                    result.transaction.authorizations == result.transaction.complete_authorizations) {
                    reviewed->ready = TRUE;
                    reviewed->tip = result.checked_tip;
                    memcpy(reviewed->digest,result.transaction.digest,XSL_HASH_SIZE);
                    memcpy(reviewed->txid,result.transaction.txid,XSL_HASH_SIZE);
                    reviewed->fee = result.transaction.amounts.fee;
                }
                xsl_cosign_free(parsed);
            }
        }
        if (status.review != XSL_COSIGN_REVIEW_OK || status.anchor != XSL_COSIGN_ANCHOR_OK)
            text = g_strdup(message(status));
        else if (!ui->match) text = summary(&result, NULL, NULL);
        else {
            XslWalletSavedVaultReview matched;
            XslWalletVaultPageStatus membership = ui->match(ui->match_context, &result, cancel, &matched);
            if (membership == XSL_VAULT_PAGE_OK && ui->sign && reviewed->tagged)
                pick_single_choices(reviewed,&result,&matched);
            if (r->approval && membership != XSL_VAULT_PAGE_OK) {
                release_result(reviewed);
                reviewed = g_new0(ReviewResult,1);
            }
            text = membership == XSL_VAULT_PAGE_OK ? summary(&result, &matched, NULL) :
                summary(&result, NULL, membership == XSL_VAULT_PAGE_UNRELATED ?
                    "No input belongs to the selected vault." :
                    "Could not confirm the selected vault. Close this review and reopen Saved vaults.");
        }
    } else text = g_strdup("Could not authenticate the managed private devnet.");
    free(normalized);
    free(merged);
    free(signed_code);
    if (r->approval && reviewed->tagged && reviewed->json) {
        reviewed->signed_now = TRUE;
        char *labeled = g_strconcat(r->stored ? "Added one stored-key approval. Nothing broadcast.\n" :
            "Added one local HD approval. Nothing broadcast.\n",text,NULL);
        g_free(text);
        text = labeled;
    } else if (r->approval) {
        g_clear_pointer(&reviewed->tagged,free);
        g_clear_pointer(&reviewed->json,free);
        g_clear_pointer(&reviewed->inspect,g_free);
        reviewed->ready = reviewed->has_hd = reviewed->has_stored = FALSE;
    }
    if (r->base) {
        reviewed->merged = reviewed->tagged != NULL;
        char *labeled = reviewed->merged ?
            g_strdup_printf("Merged %zu new approved signature%s. Nothing signed or sent.\n%s",added,added == 1 ? "" : "s",text) :
            g_strdup_printf("Base request unchanged: %s",text);
        g_free(text);
        text = labeled;
    }
    if (r->json) {
        char *labeled = g_strconcat("PartialTx JSON has no network tag. Reviewed as private devnet.\n",text,NULL);
        g_free(text);
        text = labeled;
    }
    reviewed->text = text;
    g_task_return_pointer(task,reviewed,release_result);
}

static void finished(GObject *source, GAsyncResult *result, gpointer unused)
{
    (void)unused;
    Dialog *ui = g_object_get_data(source, "scruple-cosign");
    ReviewResult *reviewed = g_task_propagate_pointer(G_TASK(result), NULL);
    g_clear_object(&ui->cancel);
    if (!ui->destroyed) {
        gtk_widget_set_sensitive(ui->review, TRUE);
        gtk_widget_set_sensitive(ui->review_json, TRUE);
        gtk_widget_set_sensitive(ui->open_json, TRUE);
        gtk_widget_set_sensitive(ui->reset, TRUE);
        gtk_text_view_set_editable(GTK_TEXT_VIEW(ui->input), TRUE);
        const ReadRequest *request = g_task_get_task_data(G_TASK(result));
        if (reviewed && request->file && reviewed->tagged) {
            GtkTextBuffer *input = gtk_text_view_get_buffer(GTK_TEXT_VIEW(ui->input));
            gtk_text_buffer_set_text(input,reviewed->tagged,-1);
        }
        if (reviewed && (reviewed->merged || reviewed->signed_now)) {
            gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(ui->input)),reviewed->tagged,-1);
            gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(ui->merge_input)),"",0);
        }
        ui->result = reviewed;
        set_copy_state(ui);
        gtk_label_set_text(GTK_LABEL(ui->summary), reviewed ? reviewed->text : "Review cancelled.");
    } else release_result(reviewed);
}

static void destroyed(GtkWidget *dialog, Dialog *ui)
{
    (void)dialog;
    ui->destroyed = TRUE;
    if (ui->cancel) g_cancellable_cancel(ui->cancel);
}

static void changed(GtkTextBuffer *buffer, Dialog *ui)
{
    (void)buffer;
    invalidate_copy(ui);
    gtk_label_set_text(GTK_LABEL(ui->summary), "");
}

static void bound_paste(GtkTextBuffer *buffer, GtkTextIter *where, gchar *text, gint len, Dialog *ui)
{
    (void)where;
    gboolean valid = len >= 0 && len <= CODE_CAP - gtk_text_buffer_get_char_count(buffer) &&
        g_utf8_validate(text,len,NULL);
    if (!valid) {
        g_signal_stop_emission_by_name(buffer, "insert-text");
        gtk_label_set_text(GTK_LABEL(ui->summary), "Paste a valid UTF-8 request within the size limit.");
    }
}

static void reset_frames(GtkButton *button, Dialog *ui)
{
    (void)button;
    if (ui->cancel) return;
    invalidate_copy(ui);
    xsl_msqr_assembler_reset(ui->frames);
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(ui->input)), "", 0);
    gtk_label_set_text(GTK_LABEL(ui->summary), "Cleared request and collected frames.");
}

/* Transport checks are not transaction verification. Only the fully joined
 * code goes to the normal authenticated review path. */
static char *request_code(Dialog *ui, GtkTextBuffer *buffer, char *code)
{
    if (g_ascii_strncasecmp(code, "xslms1:c:", 9)) {
        xsl_msqr_assembler_reset(ui->frames);
        return code;
    }
    const size_t n = strlen(code);
    if (!ui->frames || n > FRAME_CAP) {
        g_free(code);
        gtk_label_set_text(GTK_LABEL(ui->summary), "Cannot collect this animated QR frame.");
        return NULL;
    }
    XslMsQrProgress result;
    XslMsQrChunkStatus status = xsl_msqr_assembler_feed(ui->frames,code,n,&result);
    g_free(code);
    gtk_text_buffer_set_text(buffer,"",0);
    if (status != XSL_MSQR_CHUNK_OK) {
        gtk_label_set_text(GTK_LABEL(ui->summary),
            status == XSL_MSQR_CHUNK_INTEGRITY ? "Transfer checksum did not match. Collect the frames again." :
            status == XSL_MSQR_CHUNK_RESOURCE ? "The collected frames exceed the review limit." :
                                                "Invalid animated QR frame.");
        return NULL;
    }
    if (!result.completed) {
        char *text = g_strdup_printf("Transfer %02X%02X: received %zu of %zu frames.",
            (unsigned)result.id[0],(unsigned)result.id[1],result.received,result.total);
        gtk_label_set_text(GTK_LABEL(ui->summary),text);
        g_free(text);
        return NULL;
    }
    char *joined = g_strndup(result.completed,result.length);
    gboolean valid = strlen(joined) == result.length;
    free(result.completed);
    if (!valid) {
        g_free(joined);
        gtk_label_set_text(GTK_LABEL(ui->summary),"Invalid animated cosign request.");
        return NULL;
    }
    return joined;
}

typedef struct {
    XslMsQrAssembler *frames;
    char *code;
} CameraSpend;

static gboolean scanned_spend(const char *raw, void *context)
{
    CameraSpend *scan = context;
    const char *code = raw;
    size_t n = strlen(raw);
    XslMsQrProgress result = {0};
    if (!g_ascii_strncasecmp(raw, "xslms1:c:", 9)) {
        if (n > FRAME_CAP || xsl_msqr_assembler_feed(scan->frames, raw, n, &result) != XSL_MSQR_CHUNK_OK ||
            !result.completed) return FALSE;
        code = result.completed;
        n = result.length;
    }
    XslCosignRequest *decoded = NULL;
    gboolean valid = n <= CODE_CAP && strlen(code) == n &&
        !g_ascii_strncasecmp(code, "xslms1:p:", 9) && xsl_cosign_decode(code, n, &decoded);
    if (valid) scan->code = g_strndup(code, n);
    xsl_cosign_free(decoded);
    free(result.completed);
    return valid;
}

static void scan_request(GtkButton *button, Dialog *ui)
{
    gboolean merge = GTK_WIDGET(button) == ui->merge_scan;
    if (ui->cancel || ui->destroyed || ui->submitting || ui->saving ||
        (merge && (!ui->result || !ui->result->tagged))) return;
    GtkWidget *parent = g_object_ref(ui->dialog);
    CameraSpend scan = {.frames=xsl_msqr_assembler_new_limited(CODE_CAP)};
    if (scan.frames) {
        scruple_gui_camera_scan(GTK_WINDOW(parent), scanned_spend, &scan);
        xsl_msqr_assembler_free(scan.frames);
        if (scan.code && !ui->destroyed && !ui->cancel) {
            GtkWidget *destination = merge ? ui->merge_input : ui->input;
            gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(destination)), scan.code, -1);
            if (!merge) xsl_msqr_assembler_reset(ui->frames);
            gtk_label_set_text(GTK_LABEL(ui->summary), merge ?
                "Scanned cosigner response. Choose Merge tagged response to verify it against the reviewed spend." :
                "Scanned cosign request. Choose Review request to check it.");
        }
        g_free(scan.code);
    }
    g_object_unref(parent);
}

static void launch_read(Dialog *ui, ReadRequest *r, const char *notice)
{
    invalidate_copy(ui);
    ui->cancel = g_cancellable_new();
    gtk_widget_set_sensitive(ui->review, FALSE);
    gtk_widget_set_sensitive(ui->review_json, FALSE);
    gtk_widget_set_sensitive(ui->open_json, FALSE);
    gtk_widget_set_sensitive(ui->reset, FALSE);
    gtk_text_view_set_editable(GTK_TEXT_VIEW(ui->input), FALSE);
    gtk_label_set_text(GTK_LABEL(ui->summary), notice);
    GTask *task = g_task_new(ui->dialog, ui->cancel, finished, NULL);
    g_task_set_task_data(task, r, release_request);
    g_task_run_in_thread(task, read_request);
    g_object_unref(task);
}

static void inspect_input(Dialog *ui, gboolean merge, gboolean json, char *file)
{
    if (ui->cancel || ui->destroyed || (merge && (!ui->result || !ui->result->tagged))) {
        g_free(file);
        return;
    }
    const XslRpcClient rpc = ui->node ?
        (XslRpcClient){ui->node->endpoint, ui->node->cookie, 3000} : ui->selected_rpc;
    if ((ui->node && ui->node->pid <= 0) || !rpc.loopback || !*rpc.loopback ||
        !rpc.cookie_path || !*rpc.cookie_path) {
        gtk_label_set_text(GTK_LABEL(ui->summary), "The managed private devnet is not available.");
        g_free(file);
        return;
    }
    char *code = NULL;
    if (!file) {
        GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(merge ? ui->merge_input : ui->input));
        GtkTextIter begin, end;
        gtk_text_buffer_get_bounds(buffer, &begin, &end);
        code = g_strstrip(gtk_text_buffer_get_text(buffer, &begin, &end, TRUE));
        if (!*code) {
            gtk_label_set_text(GTK_LABEL(ui->summary), "Paste a cosign request first.");
            g_free(code);
            return;
        }
        if (strlen(code) > CODE_CAP) {
            gtk_label_set_text(GTK_LABEL(ui->summary), "The pasted request exceeds the desktop size limit.");
            g_free(code);
            return;
        }
        if (merge || json) xsl_msqr_assembler_reset(ui->frames);
        else code = request_code(ui, buffer, code);
        if (!code) { invalidate_copy(ui); return; }
    } else xsl_msqr_assembler_reset(ui->frames);
    ReadRequest *r = g_new0(ReadRequest, 1);
    *r = (ReadRequest){.code=code,.endpoint=g_strdup(rpc.loopback),.cookie=g_strdup(rpc.cookie_path),
        .base=merge ? g_strdup(ui->result->tagged) : NULL,.file=file,.timeout_ms=rpc.timeout_ms,.json=json};
    launch_read(ui,r,merge ? "Checking incoming approvals and active-chain inputs…" : "Checking request and active-chain inputs…");
}

static void inspect(GtkButton *button, Dialog *ui)
{
    GtkWidget *w = GTK_WIDGET(button);
    inspect_input(ui,w == ui->merge_code || w == ui->merge_json,
        w == ui->review_json || w == ui->merge_json,NULL);
}

static void open_json(GtkButton *button, Dialog *ui)
{
    (void)button;
    if (ui->cancel || ui->destroyed) return;
    GtkWidget *parent = g_object_ref(ui->dialog);
    GtkWidget *chooser = gtk_file_chooser_dialog_new("Open Rust PartialTx JSON as private devnet",
        GTK_WINDOW(parent),GTK_FILE_CHOOSER_ACTION_OPEN,"Cancel",GTK_RESPONSE_CANCEL,
        "Review as private devnet",GTK_RESPONSE_ACCEPT,NULL);
    g_object_ref_sink(chooser);
    gtk_widget_set_name(chooser,"cosign-file-picker");
    gtk_window_set_destroy_with_parent(GTK_WINDOW(chooser),TRUE);
    gtk_file_chooser_set_local_only(GTK_FILE_CHOOSER(chooser),TRUE);
    char *path = gtk_dialog_run(GTK_DIALOG(chooser)) == GTK_RESPONSE_ACCEPT ?
        gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(chooser)) : NULL;
    gtk_widget_destroy(chooser);
    g_object_unref(chooser);
    if (path) inspect_input(ui,FALSE,TRUE,path);
    g_object_unref(parent);
}

typedef struct { char *path, *code; } SaveRequest;

static void release_save(gpointer data)
{
    SaveRequest *r = data;
    g_free(r->path);
    g_free(r->code);
    g_free(r);
}

static void write_reviewed(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    (void)cancel;
    SaveRequest *r = data;
    XslCosignRequest *q = NULL;
    char *pretty = NULL;
    size_t size = 0;
    gboolean ok = xsl_cosign_decode(r->code,strlen(r->code),&q) &&
        xsl_cosign_json_encode_pretty(q,&pretty,&size) &&
        xsl_wallet_file_create_atomic_0600(r->path,pretty,size) == XSL_WALLET_FILE_OK;
    xsl_cosign_free(q);
    free(pretty);
    g_task_return_boolean(task,ok);
}

static void save_finished(GObject *source, GAsyncResult *result, gpointer unused)
{
    (void)unused;
    Dialog *ui = g_object_get_data(source,"scruple-cosign");
    gboolean ok = g_task_propagate_boolean(G_TASK(result),NULL);
    ui->saving = FALSE;
    if (ui->destroyed) return;
    set_copy_state(ui);
    gtk_label_set_text(GTK_LABEL(ui->copy_notice),ok ?
        "Saved reviewed PartialTx JSON to a new file. It has no network tag." :
        "Could not create a new PartialTx file. Choose an unused filename.");
}

static void save_json(GtkButton *button, Dialog *ui)
{
    (void)button;
    if (ui->destroyed || ui->cancel || ui->saving || !ui->result || !ui->result->tagged) return;
    GtkWidget *parent = g_object_ref(ui->dialog);
    char *code = g_strdup(ui->result->tagged);
    GtkWidget *chooser = gtk_file_chooser_dialog_new("Save reviewed PartialTx JSON",
        GTK_WINDOW(parent),GTK_FILE_CHOOSER_ACTION_SAVE,"Cancel",GTK_RESPONSE_CANCEL,
        "Save new file",GTK_RESPONSE_ACCEPT,NULL);
    g_object_ref_sink(chooser);
    gtk_widget_set_name(chooser,"cosign-save-picker");
    gtk_window_set_destroy_with_parent(GTK_WINDOW(chooser),TRUE);
    gtk_file_chooser_set_local_only(GTK_FILE_CHOOSER(chooser),TRUE);
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(chooser),"partial-tx.json");
    gtk_file_chooser_set_do_overwrite_confirmation(GTK_FILE_CHOOSER(chooser),FALSE);
    char *path = gtk_dialog_run(GTK_DIALOG(chooser)) == GTK_RESPONSE_ACCEPT ?
        gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(chooser)) : NULL;
    gtk_widget_destroy(chooser);
    g_object_unref(chooser);
    if (path && !ui->destroyed && !ui->cancel && !ui->saving && ui->result &&
        !g_strcmp0(ui->result->tagged,code)) {
        SaveRequest *r = g_new0(SaveRequest,1);
        r->path = g_steal_pointer(&path);
        r->code = g_steal_pointer(&code);
        ui->saving = TRUE;
        set_copy_state(ui);
        gtk_label_set_text(GTK_LABEL(ui->copy_notice),"Saving reviewed PartialTx JSON…");
        GTask *task = g_task_new(parent,NULL,save_finished,NULL);
        g_task_set_task_data(task,r,release_save);
        g_task_run_in_thread(task,write_reviewed);
        g_object_unref(task);
    }
    g_free(path);
    g_free(code);
    g_object_unref(parent);
}

static void approve_key(GtkButton *button, Dialog *ui)
{
    const gboolean stored = GTK_WIDGET(button) == ui->sign_stored;
    if (!ui->sign || ui->destroyed || ui->cancel || ui->saving || !ui->result || !ui->result->inspect ||
        ui->result->ready || !(stored ? ui->managed && ui->result->has_stored : ui->result->has_hd)) return;
    GtkWidget *parent = g_object_ref(ui->dialog);
    const ReviewResult *displayed = ui->result;
    ReadRequest *r = g_new0(ReadRequest,1);
    r->approval = g_new(XslCosignInspection,1);
    *r->approval = *displayed->inspect;
    r->stored = stored;
    r->owner = stored ? displayed->stored_owner : displayed->owner;
    if (stored) memcpy(r->stored_key,displayed->stored_key,sizeof r->stored_key);
    r->code = g_strdup(displayed->tagged);
    r->endpoint = g_strdup(ui->selected_rpc.loopback);
    r->cookie = g_strdup(ui->selected_rpc.cookie_path);
    r->timeout_ms = ui->selected_rpc.timeout_ms;

    GtkWidget *confirm = gtk_dialog_new_with_buttons("Approve reviewed private devnet spend",
        GTK_WINDOW(parent),GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,"Cancel",GTK_RESPONSE_CANCEL,
        stored ? "Add stored-key approval" : "Add HD approval",GTK_RESPONSE_ACCEPT,NULL);
    g_object_ref_sink(confirm);
    gtk_widget_set_name(confirm,stored ? "cosign-stored-prompt" : "cosign-hd-prompt");
    gtk_dialog_set_default_response(GTK_DIALOG(confirm),GTK_RESPONSE_CANCEL);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(confirm));
    gtk_container_set_border_width(GTK_CONTAINER(box),12);
    gtk_box_set_spacing(GTK_BOX(box),8);
    GString *detail = g_string_new("Private devnet only. Nothing will be broadcast.\nTransaction ID: ");
    append_hash(detail,r->approval->transaction.txid);
    g_string_append(detail,"\nDigest: ");
    append_hash(detail,r->approval->transaction.digest);
    g_string_append_printf(detail,"\nSelected vault slot #%" PRIu32,stored ? displayed->stored_slot : displayed->slot);
    if (stored) {
        g_string_append(detail,"\nStored public key:\n");
        for (size_t i = 0; i < sizeof r->stored_key; ++i) {
            if (i == 28 || i == 56) g_string_append_c(detail,'\n');
            g_string_append_printf(detail,"%02x",(unsigned)r->stored_key[i]);
        }
    }
    g_string_append(detail,"\nEnter the encrypted wallet passphrase.");
    GtkWidget *caption = gtk_label_new(detail->str);
    gtk_label_set_selectable(GTK_LABEL(caption),TRUE);
    gtk_box_pack_start(GTK_BOX(box),caption,FALSE,FALSE,0);
    g_string_free(detail,TRUE);
    GtkWidget *pass = gtk_entry_new();
    gtk_widget_set_name(pass,stored ? "cosign-stored-password" : "cosign-hd-password");
    gtk_entry_set_visibility(GTK_ENTRY(pass),FALSE);
    gtk_entry_set_input_purpose(GTK_ENTRY(pass),GTK_INPUT_PURPOSE_PASSWORD);
    gtk_entry_set_placeholder_text(GTK_ENTRY(pass),"Passphrase");
    gtk_box_pack_start(GTK_BOX(box),pass,FALSE,FALSE,0);
    g_object_ref(pass);
    gtk_widget_show_all(confirm);
    if (gtk_dialog_run(GTK_DIALOG(confirm)) == GTK_RESPONSE_ACCEPT)
        r->password = g_strdup(gtk_entry_get_text(GTK_ENTRY(pass)));
    gtk_entry_set_text(GTK_ENTRY(pass),"");
    g_object_unref(pass);
    gtk_widget_destroy(confirm);
    g_object_unref(confirm);

    if (!ui->destroyed && !ui->cancel && ui->result == displayed && r->password && *r->password)
        launch_read(ui,r,stored ? "Checking the reviewed spend and adding the stored-key approval…" :
                    "Checking the reviewed spend and adding the local HD approval…");
    else release_request(r);
    g_object_unref(parent);
}

typedef struct {
    char *code, *endpoint, *cookie;
    int timeout_ms;
    XslCosignAnchor tip;
    XslHash digest;
} FinalizeRequest;

static void release_finalize(gpointer data)
{
    FinalizeRequest *r = data;
    g_free(r->code);
    g_free(r->endpoint);
    g_free(r->cookie);
    g_free(r);
}

static void finalize_worker(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    const FinalizeRequest *r = data;
    const XslRpcClient rpc = {r->endpoint,r->cookie,r->timeout_ms};
    XslCosignRequest *q = NULL;
    XslRpcPin *pin = NULL;
    uint8_t *wire = NULL;
    size_t size = 0;
    char *hex = NULL;
    XslCosignReview *review = g_new(XslCosignReview,1);
    if (!xsl_cosign_decode(r->code,strlen(r->code),&q) || xsl_rpc_pin(&rpc,&pin) != XSL_RPC_CALL_OK)
        goto done;
    if (xsl_cosign_review(q,XSL_DEVNET,xsl_verify_signature_reference,NULL,is_cancelled,cancel,
        review,&wire,&size) != XSL_COSIGN_REVIEW_OK || !wire || !size ||
        memcmp(review->digest,r->digest,XSL_HASH_SIZE) ||
        xsl_wallet_cosign_sign_guard(pin,q,&r->tip,is_cancelled,cancel) != XSL_COSIGN_SIGN_GUARD_OK)
        goto done;
    if (!g_cancellable_is_cancelled(cancel)) {
        static const char digits[] = "0123456789abcdef";
        hex = g_malloc(2*size + 1);
        for (size_t i = 0; i < size; ++i) {
            hex[2*i] = digits[wire[i] >> 4];
            hex[2*i+1] = digits[wire[i] & 15];
        }
        hex[2*size] = 0;
    }
done:
    xsl_rpc_unpin(pin);
    xsl_cosign_free(q);
    g_free(review);
    free(wire);
    g_task_return_pointer(task,hex,g_free);
}

static void finalized_wire(GObject *source, GAsyncResult *result, gpointer unused)
{
    (void)unused;
    Dialog *ui = g_object_get_data(source,"scruple-cosign");
    char *hex = g_task_propagate_pointer(G_TASK(result),NULL);
    g_clear_object(&ui->cancel);
    if (ui->destroyed) { g_free(hex); return; }
    gtk_widget_set_sensitive(ui->review,TRUE);
    gtk_widget_set_sensitive(ui->review_json,TRUE);
    gtk_widget_set_sensitive(ui->open_json,TRUE);
    gtk_widget_set_sensitive(ui->reset,TRUE);
    gtk_text_view_set_editable(GTK_TEXT_VIEW(ui->input),TRUE);
    if (!hex) invalidate_copy(ui);
    ui->final_hex = hex;
    set_copy_state(ui);
    gtk_label_set_text(GTK_LABEL(ui->copy_notice),hex ?
        "Finalized private devnet transaction. Nothing broadcast. Hex does not carry a network tag." :
        "Could not finalize at the reviewed tip. Check input availability and review again.");
}

static void finalize_review(GtkButton *button, Dialog *ui)
{
    (void)button;
    if (ui->destroyed || ui->cancel || ui->saving || !ui->result || !ui->result->ready) return;
    const XslRpcClient rpc = ui->node ?
        (XslRpcClient){ui->node->endpoint,ui->node->cookie,3000} : ui->selected_rpc;
    if ((ui->node && ui->node->pid <= 0) || !rpc.loopback || !rpc.cookie_path) return;
    FinalizeRequest *r = g_new0(FinalizeRequest,1);
    r->code = g_strdup(ui->result->tagged);
    r->endpoint = g_strdup(rpc.loopback);
    r->cookie = g_strdup(rpc.cookie_path);
    r->timeout_ms = rpc.timeout_ms;
    r->tip = ui->result->tip;
    memcpy(r->digest,ui->result->digest,XSL_HASH_SIZE);
    g_clear_pointer(&ui->final_hex,g_free);
    ui->cancel = g_cancellable_new();
    set_copy_state(ui);
    gtk_widget_set_sensitive(ui->review,FALSE);
    gtk_widget_set_sensitive(ui->review_json,FALSE);
    gtk_widget_set_sensitive(ui->open_json,FALSE);
    gtk_widget_set_sensitive(ui->reset,FALSE);
    gtk_text_view_set_editable(GTK_TEXT_VIEW(ui->input),FALSE);
    gtk_label_set_text(GTK_LABEL(ui->copy_notice),"Rechecking all approvals and inputs before finalization…");
    GTask *task = g_task_new(ui->dialog,ui->cancel,finalized_wire,NULL);
    g_task_set_task_data(task,r,release_finalize);
    g_task_run_in_thread(task,finalize_worker);
    g_object_unref(task);
}

static void copy_final_wire(GtkButton *button, Dialog *ui)
{
    (void)button;
    if (ui->destroyed || ui->cancel || !ui->final_hex) return;
    GtkClipboard *clipboard = gtk_widget_get_clipboard(ui->dialog,GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(clipboard,ui->final_hex,-1);
    gtk_label_set_text(GTK_LABEL(ui->copy_notice),"Copied finalized private devnet hex. It has no network tag. Nothing broadcast.");
}

typedef struct {
    FinalizeRequest checked;
    char *hex;
} SubmitRequest;

typedef struct {
    XslCosignSubmitStatus status;
    XslCosignSubmitReceipt receipt;
} SubmitResult;

static void release_submit(gpointer data)
{
    SubmitRequest *r = data;
    g_free(r->checked.code);
    g_free(r->checked.endpoint);
    g_free(r->checked.cookie);
    g_free(r->hex);
    g_free(r);
}

static void submit_worker(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    const SubmitRequest *r = data;
    const FinalizeRequest *checked = &r->checked;
    const XslRpcClient rpc = {checked->endpoint,checked->cookie,checked->timeout_ms};
    XslCosignRequest *request = NULL;
    XslRpcPin *pin = NULL;
    SubmitResult *result = g_new0(SubmitResult,1);
    result->status = XSL_COSIGN_SUBMIT_BLOCKED;
    if (xsl_cosign_decode(checked->code,strlen(checked->code),&request) &&
        xsl_rpc_pin(&rpc,&pin) == XSL_RPC_CALL_OK)
        result->status = xsl_wallet_cosign_submit_devnet(pin,request,&checked->tip,checked->digest,
            r->hex,xsl_verify_signature_reference,NULL,is_cancelled,cancel,&result->receipt);
    xsl_rpc_unpin(pin);
    xsl_cosign_free(request);
    g_task_return_pointer(task,result,g_free);
}

static void submitted_wire(GObject *source, GAsyncResult *result, gpointer unused)
{
    (void)unused;
    Dialog *ui = g_object_get_data(source,"scruple-cosign");
    SubmitResult *r = g_task_propagate_pointer(G_TASK(result),NULL);
    g_clear_object(&ui->cancel);
    ui->submitting = FALSE;
    if (ui->destroyed) { g_free(r); return; }
    gtk_widget_set_sensitive(ui->review,TRUE);
    gtk_widget_set_sensitive(ui->review_json,TRUE);
    gtk_widget_set_sensitive(ui->open_json,TRUE);
    gtk_widget_set_sensitive(ui->reset,TRUE);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog),GTK_RESPONSE_CLOSE,TRUE);
    gtk_text_view_set_editable(GTK_TEXT_VIEW(ui->input),TRUE);
    ui->attempted = !r || r->status != XSL_COSIGN_SUBMIT_BLOCKED;
    invalidate_copy(ui);
    const char *message = "Stopped before submission. Review the current private devnet state again.";
    if (!r || r->status == XSL_COSIGN_SUBMIT_UNCERTAIN)
        message = "Acceptance unknown. Check this transaction ID on the private devnet before considering another send. Not retried.";
    else if (r->status == XSL_COSIGN_SUBMIT_MEMPOOL)
        message = "Exact transaction observed in the private devnet mempool. Not yet confirmed.";
    else if (r->status == XSL_COSIGN_SUBMIT_CONFIRMED)
        message = "Exact transaction observed in an active private devnet block.";
    else if (r->status == XSL_COSIGN_SUBMIT_REJECTED)
        message = "The private devnet node rejected the transaction. Not retried.";
    char *caption = r && r->receipt.txid[0] ?
        g_strdup_printf("%s\nTransaction ID: %s",message,r->receipt.txid) : g_strdup(message);
    gtk_label_set_text(GTK_LABEL(ui->copy_notice),caption);
    g_free(caption);
    g_free(r);
}

static void submit_review(GtkButton *button, Dialog *ui)
{
    (void)button;
    if (!ui->managed || ui->destroyed || ui->cancel || ui->saving || ui->attempted ||
        !ui->result || !ui->result->ready || !ui->final_hex) return;
    const XslRpcClient rpc = ui->node ?
        (XslRpcClient){ui->node->endpoint,ui->node->cookie,3000} : ui->selected_rpc;
    if ((ui->node && ui->node->pid <= 0) || !rpc.loopback || !rpc.cookie_path) return;

    GtkWidget *parent = g_object_ref(ui->dialog);
    const ReviewResult *displayed = ui->result;
    SubmitRequest *r = g_new0(SubmitRequest,1);
    r->checked.code = g_strdup(displayed->tagged);
    r->checked.endpoint = g_strdup(rpc.loopback);
    r->checked.cookie = g_strdup(rpc.cookie_path);
    r->checked.timeout_ms = rpc.timeout_ms;
    r->checked.tip = displayed->tip;
    memcpy(r->checked.digest,displayed->digest,XSL_HASH_SIZE);
    r->hex = g_strdup(ui->final_hex);

    GString *detail = g_string_new("Send the exact finalized transaction to this isolated private devnet?\n"
                                   "The outputs are as reviewed. This does not sign again.\nTransaction ID: ");
    append_hash(detail,displayed->txid);
    g_string_append_printf(detail,"\nFee: %" PRIu64 " grains",displayed->fee);
    GtkWidget *confirm = gtk_message_dialog_new(GTK_WINDOW(parent),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, GTK_MESSAGE_WARNING, GTK_BUTTONS_NONE,
        "%s",detail->str);
    gtk_window_set_title(GTK_WINDOW(confirm),"Confirm private devnet vault submission");
    gtk_widget_set_name(confirm,"cosign-submit-prompt");
    gtk_dialog_add_buttons(GTK_DIALOG(confirm),"Cancel",GTK_RESPONSE_CANCEL,
        "Submit to private devnet",GTK_RESPONSE_ACCEPT,NULL);
    gtk_dialog_set_default_response(GTK_DIALOG(confirm),GTK_RESPONSE_CANCEL);
    g_object_ref_sink(confirm);
    g_string_free(detail,TRUE);
    int decision = gtk_dialog_run(GTK_DIALOG(confirm));
    gtk_widget_destroy(confirm);
    g_object_unref(confirm);
    if (decision != GTK_RESPONSE_ACCEPT || ui->destroyed || ui->cancel || ui->saving ||
        ui->attempted || ui->result != displayed || g_strcmp0(ui->final_hex,r->hex)) {
        release_submit(r);
        g_object_unref(parent);
        return;
    }

    ui->submitting = TRUE;
    ui->cancel = g_cancellable_new();
    set_copy_state(ui);
    gtk_widget_set_sensitive(ui->review,FALSE);
    gtk_widget_set_sensitive(ui->review_json,FALSE);
    gtk_widget_set_sensitive(ui->open_json,FALSE);
    gtk_widget_set_sensitive(ui->reset,FALSE);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(parent),GTK_RESPONSE_CLOSE,FALSE);
    gtk_text_view_set_editable(GTK_TEXT_VIEW(ui->input),FALSE);
    gtk_label_set_text(GTK_LABEL(ui->copy_notice),"Checking and submitting once on the isolated private devnet…");
    GTask *task = g_task_new(parent,ui->cancel,submitted_wire,NULL);
    /* An accepted send cannot be retroactively marked cancelled. */
    g_task_set_check_cancellable(task,FALSE);
    g_task_set_task_data(task,r,release_submit);
    g_task_run_in_thread(task,submit_worker);
    g_object_unref(task);
    g_object_unref(parent);
}

static void close_review(GtkDialog *dialog, gint response, Dialog *ui)
{
    (void)response;
    if (!ui->submitting) gtk_widget_destroy(GTK_WIDGET(dialog));
}

static gboolean delete_review(GtkWidget *dialog, GdkEvent *event, Dialog *ui)
{
    (void)dialog;
    (void)event;
    return ui->submitting;
}

static void open_review(GtkWindow *parent, const ScrupleDevnet *node,
    const XslRpcClient *rpc, const char *vault_code, ScrupleGuiVaultMatch match, ScrupleGuiVaultSign sign,
    void *context, GDestroyNotify release_context, gboolean selected_managed)
{
    GtkWidget *dialog = gtk_dialog_new_with_buttons(match ?
        "Review spend against selected vault" : "Review vault spend", parent,
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "_Close", GTK_RESPONSE_CLOSE, NULL);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 710, 560);
    Dialog *ui = g_new0(Dialog, 1);
    ui->node = node;
    ui->managed = node || selected_managed;
    if (match) {
        ui->owner = g_object_ref(parent);
        ui->selected_rpc = (XslRpcClient){g_strdup(rpc->loopback),
            g_strdup(rpc->cookie_path), rpc->timeout_ms};
        ui->match = match;
        ui->sign = sign;
        ui->match_context = context;
        ui->release_context = release_context;
    }
    ui->dialog = dialog;
    ui->frames = xsl_msqr_assembler_new_limited(CODE_CAP);
    g_object_set_data_full(G_OBJECT(dialog), "scruple-cosign", ui, release_dialog);
    g_signal_connect(dialog, "destroy", G_CALLBACK(destroyed), ui);
    g_signal_connect(dialog, "response", G_CALLBACK(close_review), ui);
    g_signal_connect(dialog, "delete-event", G_CALLBACK(delete_review), ui);

    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    gtk_box_set_spacing(GTK_BOX(box), 8);
    gchar *hint_text = g_strdup_printf("%s%s%sPaste a cosign code, one animated QR frame at a time, or Rust PartialTx JSON. JSON has no network tag; choose the private devnet review button for JSON. This does not sign or submit.",
        vault_code ? "Selected saved vault: " : "", vault_code ? vault_code : "", vault_code ? "\n" : "");
    GtkWidget *hint = gtk_label_new(hint_text);
    g_free(hint_text);
    gtk_label_set_line_wrap(GTK_LABEL(hint), TRUE);
    gtk_label_set_xalign(GTK_LABEL(hint), 0);
    gtk_box_pack_start(GTK_BOX(box), hint, FALSE, FALSE, 0);

    GtkWidget *input_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(input_scroll, -1, 96);
    ui->input = gtk_text_view_new();
    gtk_widget_set_name(ui->input, "cosign-code");
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(ui->input), GTK_WRAP_CHAR);
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(ui->input));
    g_signal_connect(buffer, "insert-text", G_CALLBACK(bound_paste), ui);
    g_signal_connect(buffer, "changed", G_CALLBACK(changed), ui);
    gtk_container_add(GTK_CONTAINER(input_scroll), ui->input);
    gtk_box_pack_start(GTK_BOX(box), input_scroll, FALSE, TRUE, 0);

    ui->review = gtk_button_new_with_mnemonic("_Review request");
    gtk_widget_set_name(ui->review, "cosign-review");
    g_signal_connect(ui->review, "clicked", G_CALLBACK(inspect), ui);
    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    gtk_box_pack_start(GTK_BOX(actions),ui->review,FALSE,FALSE,0);
    ui->review_json = gtk_button_new_with_mnemonic("Review _JSON as private devnet");
    gtk_widget_set_name(ui->review_json,"cosign-review-json");
    g_signal_connect(ui->review_json,"clicked",G_CALLBACK(inspect),ui);
    gtk_box_pack_start(GTK_BOX(actions),ui->review_json,FALSE,FALSE,0);
    ui->open_json = gtk_button_new_with_label("Open PartialTx JSON file…");
    gtk_widget_set_name(ui->open_json,"cosign-open-json");
    g_signal_connect(ui->open_json,"clicked",G_CALLBACK(open_json),ui);
    gtk_box_pack_start(GTK_BOX(actions),ui->open_json,FALSE,FALSE,0);
    ui->reset = gtk_button_new_with_mnemonic("_Clear request and frames");
    gtk_widget_set_name(ui->reset,"cosign-clear");
    g_signal_connect(ui->reset,"clicked",G_CALLBACK(reset_frames),ui);
    gtk_box_pack_start(GTK_BOX(actions),ui->reset,FALSE,FALSE,0);
    gtk_box_pack_start(GTK_BOX(box),actions,FALSE,FALSE,0);

    GtkWidget *camera = gtk_button_new_with_label("Scan request with camera…");
    gtk_widget_set_name(camera, "cosign-scan-camera");
    g_signal_connect(camera, "clicked", G_CALLBACK(scan_request), ui);
    gtk_box_pack_start(GTK_BOX(box), camera, FALSE, FALSE, 0);

    GtkWidget *copies = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    ui->copy_code = gtk_button_new_with_label("Copy reviewed code");
    ui->copy_json = gtk_button_new_with_label("Copy reviewed JSON");
    ui->save_json = gtk_button_new_with_label("Save reviewed JSON…");
    gtk_widget_set_name(ui->save_json,"cosign-save-json");
    gtk_widget_set_tooltip_text(ui->save_json,"Save an untagged Rust PartialTx JSON file without replacing an existing file.");
    g_signal_connect(ui->save_json,"clicked",G_CALLBACK(save_json),ui);
    ui->copy_notice = gtk_label_new("");
    gtk_label_set_line_wrap(GTK_LABEL(ui->copy_notice),TRUE);
    gtk_label_set_selectable(GTK_LABEL(ui->copy_notice),TRUE);
    gtk_label_set_xalign(GTK_LABEL(ui->copy_notice),0);
    gtk_widget_set_name(ui->copy_code,"cosign-copy-code");
    gtk_widget_set_name(ui->copy_json,"cosign-copy-json");
    gtk_widget_set_name(ui->copy_notice,"cosign-copy-notice");
    gtk_widget_set_tooltip_text(ui->copy_code,"Copy the request and existing approvals. This does not sign or send.");
    gtk_widget_set_tooltip_text(ui->copy_json,"Copy offline request JSON and existing approvals, without a network tag.");
    g_signal_connect(ui->copy_code,"clicked",G_CALLBACK(copy_review),ui);
    g_signal_connect(ui->copy_json,"clicked",G_CALLBACK(copy_review),ui);
    gtk_box_pack_start(GTK_BOX(copies),ui->copy_code,FALSE,FALSE,0);
    gtk_box_pack_start(GTK_BOX(copies),ui->copy_json,FALSE,FALSE,0);
    gtk_box_pack_start(GTK_BOX(copies),ui->save_json,FALSE,FALSE,0);
    ui->sign_hd = gtk_button_new_with_label("Add local HD approval…");
    gtk_widget_set_name(ui->sign_hd,"cosign-approve-hd");
    gtk_widget_set_no_show_all(ui->sign_hd,!ui->sign);
    g_signal_connect(ui->sign_hd,"clicked",G_CALLBACK(approve_key),ui);
    gtk_box_pack_start(GTK_BOX(copies),ui->sign_hd,FALSE,FALSE,0);
    gtk_box_pack_start(GTK_BOX(box),copies,FALSE,FALSE,0);
    ui->sign_stored = gtk_button_new_with_label("Add stored-key approval…");
    gtk_widget_set_name(ui->sign_stored,"cosign-approve-stored");
    gtk_widget_set_no_show_all(ui->sign_stored,!ui->managed || !ui->sign);
    g_signal_connect(ui->sign_stored,"clicked",G_CALLBACK(approve_key),ui);
    gtk_box_pack_start(GTK_BOX(box),ui->sign_stored,FALSE,FALSE,0);
    GtkWidget *final_actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    ui->finalize = gtk_button_new_with_label("Finalize without broadcasting");
    gtk_widget_set_name(ui->finalize,"cosign-finalize");
    ui->copy_final = gtk_button_new_with_label("Copy finalized hex");
    gtk_widget_set_name(ui->copy_final,"cosign-copy-final");
    g_signal_connect(ui->finalize,"clicked",G_CALLBACK(finalize_review),ui);
    g_signal_connect(ui->copy_final,"clicked",G_CALLBACK(copy_final_wire),ui);
    gtk_box_pack_start(GTK_BOX(final_actions),ui->finalize,FALSE,FALSE,0);
    gtk_box_pack_start(GTK_BOX(final_actions),ui->copy_final,FALSE,FALSE,0);
    ui->submit = gtk_button_new_with_label("Submit finalized spend…");
    gtk_widget_set_name(ui->submit,"cosign-submit");
    gtk_widget_set_no_show_all(ui->submit,!ui->managed);
    g_signal_connect(ui->submit,"clicked",G_CALLBACK(submit_review),ui);
    gtk_box_pack_start(GTK_BOX(final_actions),ui->submit,FALSE,FALSE,0);
    ui->phone_qr = gtk_button_new_with_label("Show Phone QR…");
    gtk_widget_set_name(ui->phone_qr,"cosign-phone-qr");
    g_signal_connect(ui->phone_qr,"clicked",G_CALLBACK(show_phone_qr),ui);
    gtk_box_pack_start(GTK_BOX(final_actions),ui->phone_qr,FALSE,FALSE,0);
    gtk_box_pack_start(GTK_BOX(box),final_actions,FALSE,FALSE,0);
    gtk_box_pack_start(GTK_BOX(box),ui->copy_notice,FALSE,FALSE,0);

    ui->merge_panel = gtk_expander_new("Merge a cosigner response");
    gtk_widget_set_name(ui->merge_panel,"cosign-merge-panel");
    GtkWidget *merge_box = gtk_box_new(GTK_ORIENTATION_VERTICAL,6);
    GtkWidget *merge_hint = gtk_label_new("Paste a response for the exact reviewed request. JSON has no network tag.");
    gtk_label_set_xalign(GTK_LABEL(merge_hint),0);
    gtk_label_set_line_wrap(GTK_LABEL(merge_hint),TRUE);
    gtk_box_pack_start(GTK_BOX(merge_box),merge_hint,FALSE,FALSE,0);
    ui->merge_input = gtk_text_view_new();
    gtk_widget_set_name(ui->merge_input,"cosign-merge-input");
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(ui->merge_input),GTK_WRAP_CHAR);
    GtkTextBuffer *merge_buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(ui->merge_input));
    g_signal_connect(merge_buffer,"insert-text",G_CALLBACK(bound_paste),ui);
    GtkWidget *merge_scroll = gtk_scrolled_window_new(NULL,NULL);
    gtk_widget_set_size_request(merge_scroll,-1,70);
    gtk_container_add(GTK_CONTAINER(merge_scroll),ui->merge_input);
    gtk_box_pack_start(GTK_BOX(merge_box),merge_scroll,FALSE,TRUE,0);
    GtkWidget *merge_actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    ui->merge_code = gtk_button_new_with_label("Merge tagged response");
    ui->merge_json = gtk_button_new_with_label("Merge JSON as private devnet");
    gtk_widget_set_name(ui->merge_code,"cosign-merge-code");
    gtk_widget_set_name(ui->merge_json,"cosign-merge-json");
    g_signal_connect(ui->merge_code,"clicked",G_CALLBACK(inspect),ui);
    g_signal_connect(ui->merge_json,"clicked",G_CALLBACK(inspect),ui);
    gtk_box_pack_start(GTK_BOX(merge_actions),ui->merge_code,FALSE,FALSE,0);
    gtk_box_pack_start(GTK_BOX(merge_actions),ui->merge_json,FALSE,FALSE,0);
    ui->merge_scan = gtk_button_new_with_label("Scan cosigner response…");
    gtk_widget_set_name(ui->merge_scan,"cosign-scan-response");
    g_signal_connect(ui->merge_scan,"clicked",G_CALLBACK(scan_request),ui);
    gtk_box_pack_start(GTK_BOX(merge_actions),ui->merge_scan,FALSE,FALSE,0);
    gtk_box_pack_start(GTK_BOX(merge_box),merge_actions,FALSE,FALSE,0);
    gtk_container_add(GTK_CONTAINER(ui->merge_panel),merge_box);
    gtk_box_pack_start(GTK_BOX(box),ui->merge_panel,FALSE,FALSE,0);
    set_copy_state(ui);

    GtkWidget *out_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(out_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    ui->summary = gtk_label_new("");
    gtk_widget_set_name(ui->summary, "cosign-summary");
    gtk_label_set_line_wrap(GTK_LABEL(ui->summary), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(ui->summary), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(ui->summary), TRUE);
    gtk_label_set_xalign(GTK_LABEL(ui->summary), 0);
    gtk_label_set_yalign(GTK_LABEL(ui->summary), 0);
    gtk_container_add(GTK_CONTAINER(out_scroll), ui->summary);
    gtk_box_pack_start(GTK_BOX(box), out_scroll, TRUE, TRUE, 0);
    gtk_widget_show_all(dialog);
}

void scruple_gui_vault_cosign_open_selected(GtkWindow *parent,
    const XslRpcClient *rpc, const char *vault_code, ScrupleGuiVaultMatch match, ScrupleGuiVaultSign sign,
    void *context, GDestroyNotify release_context, gboolean managed)
{
    g_return_if_fail(rpc && match);
    open_review(parent, NULL, rpc, vault_code, match, sign, context, release_context, managed);
}

static void open_dialog(GtkButton *button, const ScrupleDevnet *node)
{
    open_review(GTK_WINDOW(gtk_widget_get_toplevel(GTK_WIDGET(button))), node, NULL, NULL, NULL, NULL, NULL, NULL, FALSE);
}

GtkWidget *scruple_gui_vault_cosign_button(const ScrupleDevnet *node)
{
    GtkWidget *button = gtk_button_new_with_mnemonic("Review _vault spend");
    gtk_widget_set_name(button, "vault-cosign-open");
    g_signal_connect(button, "clicked", G_CALLBACK(open_dialog), (gpointer)node);
    return button;
}
