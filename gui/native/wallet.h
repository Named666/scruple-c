#ifndef SCRUPLE_GUI_WALLET_H
#define SCRUPLE_GUI_WALLET_H
#include "wallet_append.h"
#include "wallet_entropy.h"
#include "wallet_rescan.h"
#include "wallet_balance.h"
#include "wallet_preview.h"
#include "wallet_send_devnet.h"
#include "wallet_pending_status.h"
#include "wallet_receive.h"
#include "wallet_history.h"
#include "wallet_reservations.h"

/* Private native UI entry points; none are registered with CrossWeb IPC. */
XslWalletCreateResult scruple_gui_wallet_create(const char *, const char *,
    char [static XSL_BIP39_PHRASE_MAX], XslWalletReceive *);
XslWalletViewResult scruple_gui_wallet_open(const char *, const char *,
    XslWalletReceive *, int *);
/* Native-only recovery phrase. Caller must wipe output after use. Returns
 * NO_KEY for wallets without stored mnemonic entropy. No writes or RPC. */
XslWalletViewResult scruple_gui_wallet_backup(const char *, const char *,
    char [static XSL_BIP39_PHRASE_MAX]);
typedef enum {
    SCRUPLE_BACKUP_MNEMONIC, SCRUPLE_BACKUP_LEGACY_HD, SCRUPLE_BACKUP_LEGACY
} ScrupleWalletBackupKind;
enum { SCRUPLE_BACKUP_SEED_HEX = 129 };
typedef struct {
    ScrupleWalletBackupKind kind;
    char mnemonic[XSL_BIP39_PHRASE_MAX];
    char seed_hex[SCRUPLE_BACKUP_SEED_HEX]; /* Filled only for a legacy HD wallet. */
} ScrupleWalletBackup;

/* Read and authenticate a private wallet without RPC. On failure, leave the
 * entire output cleared. Caller keeps this result native and wipes it. */
XslWalletViewResult scruple_gui_wallet_backup_read(const char *, const char *, ScrupleWalletBackup *);
XslWalletAppendResult scruple_gui_wallet_receive(const char *, const char *,
    XslWalletReceive *);
/* A restored wallet remains saved even if the separately reported scan fails. */
XslWalletCreateResult scruple_gui_wallet_recover(const char *, const char *, const char *);
XslRescanResult scruple_gui_wallet_rescan(const char *, const char *, const XslRpcClient *,
    XslRescanSummary *);
XslRescanResult scruple_gui_wallet_rescan_leased(const char *, const char *,
    const XslRpcClient *, XslRescanSummary *, const XslWalletLock *);
XslWalletBalanceResult scruple_gui_wallet_balance(const char *, const char *, const XslRpcClient *,
    XslWalletBalance *);
/* Sender-side estimate only; NULL amount explicitly means Send Max. */
typedef struct {
    XslWalletQuote quote;
    XslWalletQuoteStatus selection;
    uint64_t height;
    XslNetwork network;
} ScruplePaymentPreview;
XslPreviewStatus scruple_gui_wallet_payment_preview(const char *, const char *, const XslRpcClient *,
    const char *recipient, const char *amount_xsl, uint64_t rate, ScruplePaymentPreview *);
XslPreviewStatus scruple_gui_wallet_selected_preview(const char *, const char *, const XslRpcClient *,
    const char *, const char *, uint64_t rate, const XslReviewedCoins *, ScruplePaymentPreview *);
XslDevnetSendStatus scruple_gui_wallet_review(const char *path, const char *password,
    const XslRpcClient *, const char *recipient, const char *amount_xsl, uint64_t rate,
    XslDevnetReview **, XslDevnetReviewInfo *);
XslDevnetSendStatus scruple_gui_wallet_confirm(XslDevnetReview *, const char *password,
    XslDevnetSendReceipt *);
XslPendingStatus scruple_gui_wallet_observe(const char *path, const char *password,
    const XslRpcClient *, const char *txid, XslPendingObservation *);
ScrupleReceiveStatus scruple_gui_wallet_next_receive(const char *path, const char *password,
    const XslRpcClient *, XslNetwork, ScrupleNextReceive *);
ScrupleHistoryStatus scruple_gui_wallet_history(const char *path, const char *password,
    const XslRpcClient *, XslNetwork, ScrupleWalletHistory *);
ScrupleHistoryStatus scruple_gui_wallet_history_page(const char *path, const char *password,
    const XslRpcClient *, XslNetwork, ScrupleHistoryCursor, ScrupleWalletHistory *);
ScrupleReservationStatus scruple_gui_wallet_reservations(const char *path, const char *password,
    ScrupleReservations *);
XslWalletCreateResult scruple_gui_wallet_create_leased(const char *, const char *,
    char [static XSL_BIP39_PHRASE_MAX], XslWalletReceive *, const XslWalletLock *);
XslWalletCreateResult scruple_gui_wallet_recover_leased(const char *, const char *,
    const char *, const XslWalletLock *);
XslWalletAppendResult scruple_gui_wallet_receive_leased(const char *, const char *,
    XslWalletReceive *, const XslWalletLock *);
XslDevnetSendStatus scruple_gui_wallet_selected_review(const char *, const char *, const XslRpcClient *,
    const char *, const char *, uint64_t rate, const XslReviewedCoins *, XslDevnetReview **, XslDevnetReviewInfo *);
XslDevnetSendStatus scruple_gui_wallet_sweep_review(const char *, const char *, const XslRpcClient *,
    const char *, uint64_t rate, const XslReviewedCoins *, XslDevnetReview **, XslDevnetReviewInfo *);
XslDevnetSendStatus scruple_gui_wallet_confirm_leased(XslDevnetReview *, const char *,
    XslDevnetSendReceipt *, const XslWalletLock *);
/* Derived entropy remains caller-owned and must be wiped by the caller. */
XslWalletCreateResult scruple_gui_wallet_create_byoe_leased(const char *, const char *,
    const uint8_t [static XSL_WALLET_ENTROPY_BYTES], char [static XSL_BIP39_PHRASE_MAX],
    XslWalletReceive *, const XslWalletLock *);
XslWalletBalanceResult scruple_gui_wallet_coins(const char *, const char *,
    const XslRpcClient *, XslWalletCoinPage *);
#endif
