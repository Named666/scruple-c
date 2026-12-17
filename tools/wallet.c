#define _POSIX_C_SOURCE 200809L
#include "wallet_view.h"
#include "wallet_balance.h"
#include "wallet_pending_status.h"
#include "wallet_preview.h"
#include "wallet_crypto.h"
#ifdef XSL_WALLET_ENABLE_WRITE
#include "wallet_create.h"
#include "wallet_append.h"
#include "wallet_rescan.h"
#include "wallet_send_devnet.h"
#include "wallet_document.h"
#include "wallet_scan.h"
#include "wallet_entropy.h"
#include <openssl/rand.h>
#include <sys/stat.h>
#include <errno.h>
#endif

#include <inttypes.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

typedef struct { const char *path, *explicit; char line[4096]; } Passphrase;

static const char *configured_passphrase(const char *explicit)
{
    if (explicit) return explicit;
    const char *env = getenv("SCRUPLE_PASSPHRASE");
    return env && *env ? env : NULL;
}

/* Preserve terminal echo on normal exits and common prompt interruptions.
 * tcsetattr and _exit are async-signal-safe. SIGKILL cannot be handled. */
static struct termios original_tty;
static volatile sig_atomic_t echo_disabled;
static const int prompt_signals[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP};
enum { PROMPT_SIGNALS = sizeof prompt_signals / sizeof prompt_signals[0] };

static void abort_prompt(int signal_number)
{
    if (echo_disabled) (void)tcsetattr(STDIN_FILENO, TCSANOW, &original_tty);
    _exit(128 + signal_number);
}

typedef struct {
    struct sigaction old[PROMPT_SIGNALS];
    sigset_t blocked;
} PromptGuard;

static int hide_echo(PromptGuard *guard)
{
    if (tcgetattr(STDIN_FILENO, &original_tty)) return 0;
    sigemptyset(&guard->blocked);
    for (size_t i = 0; i < PROMPT_SIGNALS; ++i) sigaddset(&guard->blocked, prompt_signals[i]);
    sigset_t previous;
    if (sigprocmask(SIG_BLOCK, &guard->blocked, &previous)) return 0;
    struct sigaction action = {.sa_handler = abort_prompt, .sa_mask = guard->blocked};
    size_t installed = 0;
    while (installed < PROMPT_SIGNALS &&
           !sigaction(prompt_signals[installed], &action, &guard->old[installed])) ++installed;
    struct termios hidden = original_tty;
    hidden.c_lflag &= (tcflag_t)~ECHONL;
    hidden.c_lflag &= (tcflag_t)~ECHO;
    if (installed == PROMPT_SIGNALS && !tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden)) {
        echo_disabled = 1;
        (void)sigprocmask(SIG_SETMASK, &previous, NULL);
        return 1;
    }
    while (installed) {
        --installed;
        (void)sigaction(prompt_signals[installed], &guard->old[installed], NULL);
    }
    (void)sigprocmask(SIG_SETMASK, &previous, NULL);
    return 0;
}

static int restore_echo(const PromptGuard *guard)
{
    sigset_t previous;
    int blocked = sigprocmask(SIG_BLOCK, &guard->blocked, &previous) == 0;
    int ok = tcsetattr(STDIN_FILENO, TCSANOW, &original_tty) == 0;
    echo_disabled = 0;
    for (size_t i = 0; i < PROMPT_SIGNALS; ++i)
        (void)sigaction(prompt_signals[i], &guard->old[i], NULL);
    if (blocked) (void)sigprocmask(SIG_SETMASK, &previous, NULL);
    return ok;
}

static int secret_line(const char *prompt, const char *path, char *out, size_t capacity)
{
    PromptGuard guard;
    int tty = isatty(STDIN_FILENO);
    if (tty && !hide_echo(&guard)) return 0;
    if (path) fprintf(stderr, "%s%s: ", prompt, path);
    else fputs(prompt, stderr);
    fflush(stderr);
    size_t len = 0;
    int c, valid = 1;
    while ((c = fgetc(stdin)) != EOF && c != '\n') {
        if (!c || len == capacity - 1) { valid = 0; break; }
        out[len++] = (char)c;
    }
    if (tty) {
        if (!restore_echo(&guard)) valid = 0;
        fputc('\n', stderr);
    }
    if (!valid || ferror(stdin) || (c == EOF && !len)) return 0;
    while (len && out[len - 1] == '\r') --len;
    out[len] = 0;
    return 1;
}

static const char *read_passphrase(void *context)
{
    Passphrase *p = context;
    const char *pass = configured_passphrase(p->explicit);
    if (pass) return pass;
    return secret_line("Passphrase for ", p->path, p->line, sizeof p->line) ? p->line : NULL;
}

static int get_index(const char *text, uint32_t *index)
{
    uint32_t x = 0;
    if (!*text) return 0;
    for (; *text; ++text) {
        if (*text < '0' || *text > '9') return 0;
        unsigned d = (unsigned)(*text - '0');
        if (x > (UINT32_MAX - d) / 10) return 0;
        x = x * 10 + d;
    }
    *index = x;
    return 1;
}

#ifdef XSL_WALLET_ENABLE_WRITE
typedef enum { OS_ENTROPY, HEX_ENTROPY, DICE_ENTROPY, COINS_ENTROPY, TEXT_ENTROPY } Entropy;

static int generated_entropy(Entropy mode, const char *text, int mix,
                             uint8_t out[static 32], char note[static 128])
{
    size_t n;
    double bits;
    const char *how = mix ? "mixed with 32 B OS RNG" : "pure BYOE";
    switch (mode) {
    case OS_ENTROPY: return RAND_priv_bytes(out, 32) == 1;
    case HEX_ENTROPY:
        snprintf(note, 128, "hex (%s)", mix ? how : "pure 256-bit hex");
        return xsl_wallet_entropy_hex(text, mix, out) == XSL_WALLET_ENTROPY_OK;
    case DICE_ENTROPY:
        if (!xsl_wallet_estimate_dice(text, &n, &bits)) return 0;
        snprintf(note, 128, "dice (%zu rolls, %.1f bits, %s)", n, bits, how);
        return xsl_wallet_entropy_dice(text, mix, out) == XSL_WALLET_ENTROPY_OK;
    case COINS_ENTROPY:
        if (!xsl_wallet_estimate_coins(text, &n, &bits)) return 0;
        snprintf(note, 128, "coins (%zu flips, %.1f bits, %s)", n, bits, how);
        return xsl_wallet_entropy_coins(text, mix, out) == XSL_WALLET_ENTROPY_OK;
    case TEXT_ENTROPY:
        snprintf(note, 128, "text (%zu bytes, %s)", strlen(text), how);
        return xsl_wallet_entropy_text(text, mix, out) == XSL_WALLET_ENTROPY_OK;
    }
    return 0;
}

/* Backup display is only for 'new', after the file has been published. */
static void print_backup(const char *phrase)
{
    puts("========================================================================");
    puts("  WRITE DOWN THIS 24-WORD RECOVERY PHRASE AND STORE IT OFFLINE!");
    puts("  It recovers EVERY receiving and change address in this HD wallet.");
    puts("========================================================================");
    const char *word = phrase;
    for (unsigned i = 0; i < 24; ++i) {
        size_t len = strcspn(word, " ");
        if (!(i % 6)) fputs("  ", stdout);
        printf("%2u. %-12.*s%s", i + 1, (int)len, word, i % 6 == 5 ? "\n" : " ");
        word += len + (word[len] == ' ');
    }
    puts("------------------------------------------------------------------------");
    printf("  Mnemonic: %s\n", phrase);
    puts("========================================================================");
}

static int append_receive(const char *path, const char *explicit)
{
    XslWalletReceive next;
    Passphrase pass = {.path = path, .explicit = explicit};
    XslWalletAppendResult result = xsl_wallet_append_receive(path, read_passphrase, &pass, &next);
    xsl_wallet_crypto_wipe(pass.line, sizeof pass.line);
    switch (result) {
    case XSL_WALLET_APPEND_OK:
        printf("Derived new SQIsign Level 1 address in %s:\n  [%" PRIu32 "] %s\n",
               path, next.index, next.address);
        return fflush(stdout) ? 1 : 0;
    case XSL_WALLET_APPEND_BUSY: fputs("error: wallet lock is busy\n", stderr); break;
    case XSL_WALLET_APPEND_AUTH: fputs("error: wallet decryption failed\n", stderr); break;
    case XSL_WALLET_APPEND_INVALID: fputs("error: invalid wallet or address index overflow\n", stderr); break;
    case XSL_WALLET_APPEND_IO: fputs("error: cannot update wallet safely\n", stderr); break;
    }
    return 1;
}

static int mutate(int argc, char **argv, int recovery)
{
    const char *path = "./wallet.json", *explicit = NULL, *input = NULL, *source = NULL;
    uint32_t gap = recovery ? XSL_WALLET_DEFAULT_GAP : 1;
    Entropy mode = OS_ENTROPY;
    unsigned seen = 0;
    for (int i = 2; i < argc;) {
        const char *opt = argv[i++];
        unsigned field;
        if (!strcmp(opt, "--encrypt")) field = 1;
        else if (!recovery && !strcmp(opt, "--no-mix-os-rng")) field = 2;
        else {
            if (i == argc) goto usage;
            const char *v = argv[i++];
            if (!strcmp(opt, "--wallet")) { field = 4; path = v; }
            else if (!strcmp(opt, "--passphrase")) { field = 8; explicit = v; }
            else if (recovery && !strcmp(opt, "--mnemonic")) { field = 16; input = v; }
            else if (recovery && !strcmp(opt, "--gap-limit") && get_index(v, &gap)) field = 32;
            else if (!recovery) {
                field = 64;
                source = v;
                if (!strcmp(opt, "--entropy-hex")) mode = HEX_ENTROPY;
                else if (!strcmp(opt, "--entropy-dice")) mode = DICE_ENTROPY;
                else if (!strcmp(opt, "--entropy-coins")) mode = COINS_ENTROPY;
                else if (!strcmp(opt, "--entropy-text")) mode = TEXT_ENTROPY;
                else goto usage;
            } else goto usage;
        }
        if (seen & field) goto usage;
        seen |= field;
    }
    if (!*path || ((seen & 2) && mode == OS_ENTROPY) || gap > XSL_WALLET_MAX_INITIAL_KEYS) goto usage;

    struct stat st;
    if (!lstat(path, &st)) {
        if (!recovery && !(seen & (1 | 2 | 64)) && S_ISREG(st.st_mode))
            return append_receive(path, explicit);
        fputs("error: wallet file already exists; refusing to overwrite it\n", stderr);
        return 1;
    }
    if (errno != ENOENT) {
        fputs("error: cannot inspect wallet destination\n", stderr);
        return 1;
    }
    char first[4096] = {0}, confirm[4096] = {0}, note[128] = {0};
    char phrase[XSL_BIP39_PHRASE_MAX] = {0}, address[XSL_ADDRESS_TEXT_MAX] = {0};
    uint8_t entropy[32] = {0};
    size_t entropy_len = sizeof entropy;
    int rc = 1;
    const char *pass = configured_passphrase(explicit), *error = NULL;
    if (recovery) {
        if (!input && secret_line("Enter recovery phrase: ", NULL, phrase, sizeof phrase)) input = phrase;
        if (!input || !xsl_bip39_mnemonic_to_entropy_n(input, entropy, &entropy_len))
            error = "invalid BIP-39 recovery phrase";
    } else if (!generated_entropy(mode, source, !(seen & 2), entropy, note)) {
        error = "could not obtain valid wallet entropy";
    }
    if (error) goto done;
    if (pass && !*pass) { error = "passphrase cannot be empty"; goto done; }
    if (!pass && (seen & 1)) {
        if (!secret_line("New wallet passphrase: ", NULL, first, sizeof first) || !*first ||
            !secret_line("Confirm passphrase: ", NULL, confirm, sizeof confirm) ||
            strcmp(first, confirm)) {
            error = "passphrases are empty, unreadable or different";
            goto done;
        }
        pass = first;
    }
    /* Missing wallet/lock parents are private. This is a single-purpose CLI. */
    (void)umask(S_IRWXG | S_IRWXO);
    XslWalletCreateResult result = xsl_wallet_create(path, entropy, entropy_len, gap, pass, phrase, address);
    if (result != XSL_WALLET_CREATE_OK) {
        if (result == XSL_WALLET_CREATE_EXISTS) error = "wallet file already exists; refusing to overwrite it";
        else if (result == XSL_WALLET_CREATE_BUSY) error = "wallet lock is busy";
        else if (result == XSL_WALLET_CREATE_CRYPTO) error = "wallet key derivation or encryption failed";
        else error = "cannot save wallet safely";
        goto done;
    }
    const char *format = pass ? "encrypted (Argon2id + ChaCha20-Poly1305)" : "unencrypted";
    if (recovery) {
        printf("Recovered SQIsign HD wallet to %s (%s, %" PRIu32 " initial addresses derived).\n",
               path, format, gap);
        if (gap) printf("  [0] %s\n", address);
        printf("Next: run `scruple-c-wallet rescan --wallet %s` against a synced node to discover all UTXOs.\n",
               path);
    } else {
        printf("Created new SQIsign Level 1 HD wallet in %s (%s):\n", path, format);
        if (*note) printf("  entropy: %s\n", note);
        print_backup(phrase);
        printf("  [0] %s\n", address);
    }
    rc = fflush(stdout) != 0;
done:
    xsl_wallet_crypto_wipe(first, sizeof first);
    xsl_wallet_crypto_wipe(confirm, sizeof confirm);
    xsl_wallet_crypto_wipe(phrase, sizeof phrase);
    xsl_wallet_crypto_wipe(entropy, sizeof entropy);
    if (error) fprintf(stderr, "error: %s\n", error);
    return rc;
usage:
    fputs("usage: scruple-c-wallet new [--wallet FILE] [--encrypt] [entropy options]\n"
          "       scruple-c-wallet recover [--wallet FILE] [--encrypt] [--gap-limit N]\n"
          "Recovery reads the phrase from stdin by default. Never share it.\n", stderr);
    return 2;
}
#endif

static void print_balance_row(const char *label, uint64_t grains)
{
    printf("%s℈%" PRIu64 ".%08" PRIu64 " XSL (%" PRIu64 " grains",
           label, grains / 100000000, grains % 100000000, grains);
}

static int query_wallet(int argc, char **argv, int rescan)
{
    Passphrase pass = {.path = "./wallet.json"};
    const char *rpc = NULL, *cookie = NULL, *data_dir = "./data";
    int testnet = 0;
#ifdef XSL_WALLET_ENABLE_WRITE
    uint32_t gap = XSL_WALLET_DEFAULT_GAP;
#endif
    unsigned seen = 0;
    for (int i = 2; i < argc;) {
        const char *opt = argv[i++];
        if (i == argc || !argv[i][0]) goto usage;
        const char *v = argv[i++];
        unsigned flag;
        if (!strcmp(opt, "--wallet")) { flag = 1; pass.path = v; }
        else if (!strcmp(opt, "--passphrase")) { flag = 2; pass.explicit = v; }
        else if (!strcmp(opt, "--rpc")) { flag = 4; rpc = v; }
        else if (!strcmp(opt, "--cookie") || !strcmp(opt, "--rpc-cookie")) { flag = 8; cookie = v; }
        else if (!strcmp(opt, "--data-dir")) { flag = 16; data_dir = v; }
#ifdef XSL_WALLET_ENABLE_WRITE
        else if (rescan && !strcmp(opt, "--gap-limit") && get_index(v, &gap)) flag = 64;
#endif
        else if (!strcmp(opt, "--network")) {
            flag = 32;
            testnet = !strcmp(v, "testnet");
            if (!testnet && strcmp(v, "mainnet") && strcmp(v, "devnet")) goto usage;
        } else goto usage;
        if (seen & flag) goto usage;
        seen |= flag;
    }
    if (!rpc) rpc = testnet ? "127.0.0.1:28332" : "127.0.0.1:18332";
    char *auto_cookie = NULL;
    if (!cookie) {
        size_t n = strlen(data_dir);
        if (n > SIZE_MAX - sizeof "/.cookie" || !(auto_cookie = malloc(n + sizeof "/.cookie"))) {
            fputs("error: cannot build RPC cookie path\n", stderr);
            return 1;
        }
        memcpy(auto_cookie, data_dir, n);
        memcpy(auto_cookie + n, "/.cookie", sizeof "/.cookie");
        cookie = auto_cookie;
    }
    const XslRpcClient client = {rpc, cookie, 10000};
#ifdef XSL_WALLET_ENABLE_WRITE
    if (rescan) {
        XslRescanSummary summary;
        XslRescanResult result = xsl_wallet_rescan(pass.path, read_passphrase, &pass, &client, gap, &summary);
        free(auto_cookie);
        xsl_wallet_crypto_wipe(pass.line, sizeof pass.line);
        switch (result) {
        case XSL_RESCAN_OK:
            printf("Rescan complete for %s:\n", pass.path);
            printf("  total_addresses:    %zu\n", summary.addresses);
            printf("  newly_derived:      %zu\n", summary.derived);
            printf("  matched_utxos:      %zu\n", summary.utxos);
            print_balance_row("  total_balance:      ", summary.balance);
            puts(")");
            if (summary.highest_used >= 0) printf("  highest_used_index: %d\n", summary.highest_used);
            return fflush(stdout) ? 1 : 0;
        case XSL_RESCAN_INVALID: fputs("error: invalid wallet, RPC response, or HD scan range\n", stderr); break;
        case XSL_RESCAN_BUSY: fputs("error: wallet lock is busy\n", stderr); break;
        case XSL_RESCAN_IO: fputs("error: cannot read or update wallet safely\n", stderr); break;
        case XSL_RESCAN_AUTH: fputs("error: wallet decryption failed\n", stderr); break;
        case XSL_RESCAN_RPC: fprintf(stderr, "error: %s\n", xsl_rpc_call_error(summary.rpc_error)); break;
        case XSL_RESCAN_LIMIT: fputs("error: rescan resource limit exceeded\n", stderr); break;
        }
        return 1;
    }
#else
    (void)rescan;
#endif
    XslWalletBalance b;
    XslWalletBalanceResult result = xsl_wallet_balance(pass.path, read_passphrase, &pass, &client, &b);
    free(auto_cookie);
    xsl_wallet_crypto_wipe(pass.line, sizeof pass.line);
    switch (result) {
    case XSL_WALLET_BALANCE_OK:
        print_balance_row("spendable: ", b.spendable);
        printf(", %zu UTXOs)\n", b.spendable_count);
        if (b.immature) { print_balance_row("immature:  ", b.immature); puts(")"); }
        if (b.frozen) { print_balance_row("frozen:    ", b.frozen); puts(")"); }
        if (b.pending) {
            print_balance_row("pending:   ", b.pending);
            puts(" locked in unconfirmed outgoing tx)");
        }
        return fflush(stdout) ? 1 : 0;
    case XSL_WALLET_BALANCE_EMPTY:
        puts("Wallet has no addresses yet.");
        return fflush(stdout) ? 1 : 0;
    case XSL_WALLET_BALANCE_LOAD:
        if (b.wallet_error == XSL_WALLET_VIEW_AUTH) fputs("error: wallet decryption failed\n", stderr);
        else if (b.wallet_error == XSL_WALLET_VIEW_INVALID)
            fputs("error: invalid or unsupported wallet file\n", stderr);
        else fputs("error: cannot read wallet file\n", stderr);
        break;
    case XSL_WALLET_BALANCE_INVALID: fputs("error: invalid or unsupported wallet file\n", stderr); break;
    case XSL_WALLET_BALANCE_RPC: fprintf(stderr, "error: %s\n", xsl_rpc_call_error(b.rpc_error)); break;
    case XSL_WALLET_BALANCE_RESPONSE: fputs("error: invalid UTXO response\n", stderr); break;
    case XSL_WALLET_BALANCE_RESOURCES: fputs("error: balance resource limit exceeded\n", stderr); break;
    case XSL_WALLET_BALANCE_STALE: fputs("error: active tip changed; refresh balance\n", stderr); break;
    }
    return 1;
usage:
    fprintf(stderr, "usage: scruple-c-wallet %s [--wallet FILE] [--rpc LOOPBACK:PORT]\n"
                    "       [--network NETWORK] [--data-dir DIR] [--cookie FILE]%s\n",
            rescan ? "rescan" : "balance", rescan ? " [--gap-limit N]" : "");
    return 2;
}

static int natural(const char *text, size_t n, uint64_t *out)
{
    uint64_t v = 0;
    if (!n) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned d = (unsigned char)text[i] - '0';
        if (d > 9 || v > (UINT64_MAX - d) / 10) return 0;
        v = v * 10 + d;
    }
    *out = v;
    return 1;
}

#ifdef XSL_WALLET_ENABLE_WRITE
static int outpoint(const char *s, XslOutPoint *out)
{
    const char *a = strchr(s, ':');
    const char *b = a ? strchr(a + 1, ':') : NULL;
    uint64_t h, t, o;
    if (!a || !b || !natural(s, (size_t)(a - s), &h) ||
        !natural(a + 1, (size_t)(b - a - 1), &t) || !natural(b + 1, strlen(b + 1), &o) ||
        t > UINT32_MAX || o > UINT32_MAX) return 0;
    *out = (XslOutPoint){h, (uint32_t)t, (uint32_t)o};
    return 1;
}

static int send_devnet(int argc, char **argv)
{
    Passphrase pass = {.path = "./wallet.json"};
    XslRpcClient client = {NULL, NULL, 10000};
    XslDevnetSpend order = {0};
    unsigned fields = 0;
    for (int i = 2; i < argc;) {
        const char *opt = argv[i++];
        if (i == argc || !argv[i][0]) goto usage;
        const char *value = argv[i++];
        unsigned field;
        if (!strcmp(opt, "--wallet")) { field = 1; pass.path = value; }
        else if (!strcmp(opt, "--rpc")) { field = 2; client.loopback = value; }
        else if (!strcmp(opt, "--cookie")) { field = 4; client.cookie_path = value; }
        else if (!strcmp(opt, "--coin") && outpoint(value, &order.point)) field = 8;
        else if (!strcmp(opt, "--coin-txid") && strlen(value) == 64 &&
                 xsl_wallet_unhex(value, 64, order.creating_txid)) field = 16;
        else if (!strcmp(opt, "--from")) { field = 32; order.from = value; }
        else if (!strcmp(opt, "--to")) { field = 64; order.to = value; }
        else if (!strcmp(opt, "--amount-grains") && natural(value, strlen(value), &order.amount)) field = 128;
        else if (!strcmp(opt, "--fee-grains") && natural(value, strlen(value), &order.fee)) field = 256;
        else goto usage;
        if (fields & field) goto usage;
        fields |= field;
    }
    if ((fields & 510) != 510) goto usage;
    XslDevnetSendReceipt receipt;
    XslDevnetSendStatus status = xsl_wallet_send_devnet(pass.path, read_passphrase, &pass,
                                                      &client, &order, &receipt);
    xsl_wallet_crypto_wipe(pass.line, sizeof pass.line);
    switch (status) {
    case XSL_DEVNET_SEND_OK:
        printf("Broadcast devnet transaction: %s (amount=%" PRIu64 " grains, fee=%" PRIu64 " grains)\n",
               receipt.txid, order.amount, order.fee);
        return fflush(stdout) ? 1 : 0;
    case XSL_DEVNET_SEND_INVALID: fputs("error: invalid amount, fee, coin or devnet address\n", stderr); break;
    case XSL_DEVNET_SEND_AUTH: fputs("error: wallet decryption failed\n", stderr); break;
    case XSL_DEVNET_SEND_BUSY: fputs("error: wallet lock is busy\n", stderr); break;
    case XSL_DEVNET_SEND_WALLET: fputs("error: unable to safely read or reserve the wallet\n", stderr); break;
    case XSL_DEVNET_SEND_OWNER: fputs("error: no unique matching signing key in the wallet\n", stderr); break;
    case XSL_DEVNET_SEND_RPC: fprintf(stderr, "error: %s\n", xsl_rpc_call_error(receipt.rpc)); break;
    case XSL_DEVNET_SEND_CHAIN: fputs("error: not devnet, invalid tip, or chain changed during preparation\n", stderr); break;
    case XSL_DEVNET_SEND_COIN: fputs("error: no matching mature coin with that txid and exact amount plus fee\n", stderr); break;
    case XSL_DEVNET_SEND_SIGN: fputs("error: transaction signing or policy check failed\n", stderr); break;
    case XSL_DEVNET_SEND_CHANGE:
    case XSL_DEVNET_SEND_REVIEW_CHANGED:
    case XSL_DEVNET_SEND_FEE_LIMIT: fputs("error: invalid payment plan\n", stderr); break;
    case XSL_DEVNET_SEND_FROZEN: fputs("error: coin is frozen\n", stderr); break;
    case XSL_DEVNET_SEND_RESERVED: fputs("error: coin is already reserved\n", stderr); break;
    case XSL_DEVNET_SEND_SYNC:
        fprintf(stderr, "error: wallet sync not confirmed; did not submit %s\n", receipt.txid);
        break;
    case XSL_DEVNET_SEND_RETAINED:
        fprintf(stderr, "error: %s; reservation retained for %s\n",
                xsl_rpc_call_error(receipt.rpc), receipt.txid);
        break;
    }
    return 1;
usage:
    fputs("usage: scruple-c-wallet send-devnet [--wallet FILE] --rpc LOOPBACK:PORT --cookie FILE\n"
          "       --coin HEIGHT:TX:OUT --coin-txid HASH --from DEVNET_ADDRESS --to DEVNET_ADDRESS\n"
          "       --amount-grains N --fee-grains N\n", stderr);
    return 2;
}
static int pay_devnet(int argc, char **argv)
{
    Passphrase pass = {.path = "./wallet.json"};
    XslRpcClient rpc = {NULL, NULL, 10000};
    XslDevnetPayment order = {.rate = 1};
    unsigned seen = 0;
    for (int i = 2; i < argc;) {
        const char *opt = argv[i++];
        if (i == argc || !argv[i][0]) goto usage;
        const char *value = argv[i++];
        unsigned field;
        if (!strcmp(opt, "--wallet")) { field = 1; pass.path = value; }
        else if (!strcmp(opt, "--rpc")) { field = 2; rpc.loopback = value; }
        else if (!strcmp(opt, "--cookie")) { field = 4; rpc.cookie_path = value; }
        else if (!strcmp(opt, "--to")) { field = 8; order.to = value; }
        else if (!strcmp(opt, "--amount-grains") && natural(value, strlen(value), &order.amount)) field = 16;
        else if (!strcmp(opt, "--max-fee-grains") && natural(value, strlen(value), &order.fee_limit)) field = 32;
        else if (!strcmp(opt, "--fee-rate") && natural(value, strlen(value), &order.rate)) field = 64;
        else goto usage;
        if (seen & field) goto usage;
        seen |= field;
    }
    if ((seen & 62) != 62) goto usage;
    XslDevnetSendReceipt receipt;
    XslWalletQuote quote;
    XslDevnetSendStatus status = xsl_wallet_pay_devnet(pass.path, read_passphrase, &pass,
                                                      &rpc, &order, &receipt, &quote);
    xsl_wallet_crypto_wipe(pass.line, sizeof pass.line);
    switch (status) {
    case XSL_DEVNET_SEND_OK:
        printf("Broadcast devnet transaction: %s (amount=%" PRIu64 " grains, fee=%" PRIu64
               " grains, change=%" PRIu64 " grains, inputs=%zu)\n",
               receipt.txid, quote.send, quote.fee, quote.change, quote.inputs);
        return fflush(stdout) ? 1 : 0;
    case XSL_DEVNET_SEND_INVALID: fputs("error: invalid amount, fee limit, fee rate or devnet address\n", stderr); break;
    case XSL_DEVNET_SEND_AUTH: fputs("error: wallet decryption failed\n", stderr); break;
    case XSL_DEVNET_SEND_BUSY: fputs("error: wallet lock is busy\n", stderr); break;
    case XSL_DEVNET_SEND_WALLET: fputs("error: unable to safely read or reserve the wallet\n", stderr); break;
    case XSL_DEVNET_SEND_OWNER: fputs("error: no unique matching signing key in the wallet\n", stderr); break;
    case XSL_DEVNET_SEND_RPC: fprintf(stderr, "error: %s\n", xsl_rpc_call_error(receipt.rpc)); break;
    case XSL_DEVNET_SEND_CHAIN: fputs("error: not devnet, invalid tip, or chain changed during preparation\n", stderr); break;
    case XSL_DEVNET_SEND_COIN: fputs("error: no valid selection of mature, unlocked coins for this amount and fee\n", stderr); break;
    case XSL_DEVNET_SEND_SIGN: fputs("error: transaction signing or policy check failed\n", stderr); break;
    case XSL_DEVNET_SEND_FROZEN:
    case XSL_DEVNET_SEND_RESERVED: fputs("error: selected coin is frozen or reserved\n", stderr); break;
    case XSL_DEVNET_SEND_CHANGE: fputs("error: unable to safely allocate change\n", stderr); break;
    case XSL_DEVNET_SEND_REVIEW_CHANGED:
    case XSL_DEVNET_SEND_FEE_LIMIT:
        fprintf(stderr, "error: quoted fee (%" PRIu64 " grains) exceeds the maximum fee\n", quote.fee);
        break;
    case XSL_DEVNET_SEND_SYNC:
        fprintf(stderr, "error: wallet sync not confirmed; did not submit %s\n", receipt.txid);
        break;
    case XSL_DEVNET_SEND_RETAINED:
        fprintf(stderr, "error: %s; reservation retained for %s\n",
                xsl_rpc_call_error(receipt.rpc), receipt.txid);
        break;
    }
    return 1;
usage:
    fputs("usage: scruple-c-wallet pay-devnet [--wallet FILE] --rpc LOOPBACK:PORT --cookie FILE\n"
          "       --to DEVNET_ADDRESS --amount-grains N --max-fee-grains N [--fee-rate N]\n", stderr);
    return 2;
}

#endif

static void print_hash(const XslHash b)
{
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) printf("%02x", (unsigned)b[i]);
}

static int preview(int argc, char **argv)
{
    Passphrase pass = {.path = "./wallet.json"};
    XslRpcClient rpc = {NULL, NULL, 10000};
    XslNetwork network = XSL_DEVNET;
    const char *to = NULL;
    uint64_t send = 0, rate = 1, floor = 0;
    enum { FILE_FLAG = 1, RPC_FLAG = 2, COOKIE_FLAG = 4, NETWORK_FLAG = 8,
           TO_FLAG = 16, SEND_FLAG = 32, MAX_FLAG = 64, RATE_FLAG = 128, FLOOR_FLAG = 256 };
    unsigned seen = 0;
    for (int i = 2; i < argc;) {
        const char *opt = argv[i++];
        if (!strcmp(opt, "--send-max")) {
            if (seen & MAX_FLAG) goto usage;
            seen |= MAX_FLAG;
            continue;
        }
        if (i == argc || !argv[i][0]) goto usage;
        const char *value = argv[i++];
        unsigned flag;
        if (!strcmp(opt, "--wallet")) { flag = FILE_FLAG; pass.path = value; }
        else if (!strcmp(opt, "--rpc")) { flag = RPC_FLAG; rpc.loopback = value; }
        else if (!strcmp(opt, "--cookie")) { flag = COOKIE_FLAG; rpc.cookie_path = value; }
        else if (!strcmp(opt, "--network")) {
            flag = NETWORK_FLAG;
            if (!strcmp(value, "mainnet")) network = XSL_MAINNET;
            else if (!strcmp(value, "testnet")) network = XSL_TESTNET;
            else if (!strcmp(value, "devnet")) network = XSL_DEVNET;
            else goto usage;
        } else if (!strcmp(opt, "--to")) { flag = TO_FLAG; to = value; }
        else if (!strcmp(opt, "--amount-grains") && natural(value, strlen(value), &send))
            flag = SEND_FLAG;
        else if (!strcmp(opt, "--fee-rate") && natural(value, strlen(value), &rate))
            flag = RATE_FLAG;
        else if (!strcmp(opt, "--fee-floor-grains") && natural(value, strlen(value), &floor))
            flag = FLOOR_FLAG;
        else goto usage;
        if (seen & flag) goto usage;
        seen |= flag;
    }
    const unsigned required = RPC_FLAG | COOKIE_FLAG | NETWORK_FLAG | TO_FLAG;
    if ((seen & required) != required || !(seen & (SEND_FLAG | MAX_FLAG)) ||
        (seen & (SEND_FLAG | MAX_FLAG)) == (SEND_FLAG | MAX_FLAG)) goto usage;

    XslWalletPreview estimate;
    XslPreviewStatus result = xsl_wallet_preview(pass.path, read_passphrase, &pass, &rpc, network, to,
                                                 seen & SEND_FLAG ? &send : NULL, rate, floor, &estimate);
    xsl_wallet_crypto_wipe(pass.line, sizeof pass.line);
    switch (result) {
    case XSL_PREVIEW_OK: {
        XslWalletQuote q = estimate.quote;
        printf("{\"tip_height\":%" PRIu64 ",\"tip_hash\":\"", estimate.height);
        print_hash(estimate.tip);
        printf("\",\"bytes\":%zu,\"fee_grains\":%" PRIu64 ",\"send_grains\":%" PRIu64
               ",\"change_grains\":%" PRIu64 ",\"absorbed_grains\":%" PRIu64 ",\"outputs\":%zu,\"inputs\":[",
               q.bytes, q.fee, q.send, q.change, q.absorbed, q.outputs);
        for (size_t i = 0; i < q.inputs; ++i) {
            XslUtxo *coin = &estimate.selected[i];
            printf("%s{\"outpoint\":\"%" PRIu64 ":%" PRIu32 ":%" PRIu32 "\",\"creating_txid\":\"",
                   i ? "," : "", coin->point.height, coin->point.tx_index, coin->point.out_index);
            print_hash(coin->output.creating_txid);
            printf("\",\"amount_grains\":%" PRIu64 "}", coin->output.amount);
        }
        puts("]}");
        return fflush(stdout) ? 1 : 0;
    }
    case XSL_PREVIEW_INVALID: fputs("error: expected a Bech32m recipient on the requested network\n", stderr); break;
    case XSL_PREVIEW_WALLET:
        fputs(estimate.wallet == XSL_WALLET_VIEW_AUTH ? "error: wallet decryption failed\n" :
              "error: cannot read or validate wallet keys and reservations\n", stderr);
        break;
    case XSL_PREVIEW_RPC: fprintf(stderr, "error: %s\n", xsl_rpc_call_error(estimate.rpc)); break;
    case XSL_PREVIEW_CHAIN: fputs("error: RPC network or active tip changed or did not match\n", stderr); break;
    case XSL_PREVIEW_RESPONSE: fputs("error: invalid RPC tip or UTXO response\n", stderr); break;
    case XSL_PREVIEW_LIMIT: fputs("error: preview resource limit exceeded\n", stderr); break;
    case XSL_PREVIEW_QUOTE:
        if (estimate.selection == XSL_WALLET_QUOTE_INSUFFICIENT)
            fputs("error: insufficient mature, unlocked funds at that fee\n", stderr);
        else if (estimate.selection == XSL_WALLET_QUOTE_SIZE)
            fputs("error: selection exceeds a transaction size or input limit\n", stderr);
        else fputs("error: invalid amount, fee arithmetic, or quote resource limit\n", stderr);
        break;
    }
    return 1;
usage:
    fputs("usage: scruple-c-wallet preview [--wallet FILE] --network NETWORK \n"
          "       --rpc LOOPBACK:PORT --cookie FILE --to BECH32M \n"
          "       (--amount-grains N | --send-max) [--fee-rate N] [--fee-floor-grains N]\n", stderr);
    return 2;
}

static int pending_status(int argc, char **argv)
{
    Passphrase pass = {.path = "./wallet.json"};
    XslRpcClient client = {NULL, NULL, 10000};
    const char *id = NULL;
    XslNetwork network = XSL_DEVNET;
    unsigned fields = 0;
    for (int i = 2; i < argc;) {
        const char *opt = argv[i++];
        if (i == argc || !argv[i][0]) goto usage;
        const char *value = argv[i++];
        unsigned field;
        if (!strcmp(opt, "--wallet")) { field = 1; pass.path = value; }
        else if (!strcmp(opt, "--rpc")) { field = 2; client.loopback = value; }
        else if (!strcmp(opt, "--cookie")) { field = 4; client.cookie_path = value; }
        else if (!strcmp(opt, "--txid") && xsl_rpc_client_hash(value)) { field = 8; id = value; }
        else if (!strcmp(opt, "--network")) {
            field = 16;
            if (!strcmp(value, "mainnet")) network = XSL_MAINNET;
            else if (!strcmp(value, "testnet")) network = XSL_TESTNET;
            else if (!strcmp(value, "devnet")) network = XSL_DEVNET;
            else goto usage;
        } else goto usage;
        if (fields & field) goto usage;
        fields |= field;
    }
    if ((fields & 30) != 30) goto usage;
    XslPendingObservation obs;
    XslPendingStatus result = xsl_wallet_pending_status(pass.path, id, network, read_passphrase,
                                                        &pass, &client, &obs);
    xsl_wallet_crypto_wipe(pass.line, sizeof pass.line);
    switch (result) {
    case XSL_PENDING_STATUS_MEMPOOL:
        printf("%s: exact signed transaction is in the mempool.\n", id);
        return fflush(stdout) ? 1 : 0;
    case XSL_PENDING_STATUS_CONFIRMED:
        printf("%s: exact signed transaction confirmed at height %" PRIu64 " (%s).\n",
               id, obs.height, obs.block_hash);
        return fflush(stdout) ? 1 : 0;
    case XSL_PENDING_STATUS_UNKNOWN:
        printf("%s: unknown; the node could not prove its current status. Reservation unchanged.\n", id);
        return fflush(stdout) ? 1 : 0;
    case XSL_PENDING_STATUS_MISMATCH:
        fprintf(stderr, "error: node returned different signed bytes for %s; reservation unchanged\n", id);
        break;
    case XSL_PENDING_STATUS_LOCAL_MISSING: fputs("error: no saved pending transaction with that ID\n", stderr); break;
    case XSL_PENDING_STATUS_BAD_WALLET:
        fputs(obs.wallet == XSL_WALLET_VIEW_AUTH ? "error: wallet decryption failed\n" :
              "error: cannot read or validate the saved wallet transaction\n", stderr);
        break;
    case XSL_PENDING_STATUS_BAD_REQUEST: fputs("error: invalid request\n", stderr); break;
    case XSL_PENDING_STATUS_WRONG_NETWORK: fputs("error: RPC node is not on the requested network\n", stderr); break;
    case XSL_PENDING_STATUS_RPC: fprintf(stderr, "error: %s\n", xsl_rpc_call_error(obs.rpc)); break;
    case XSL_PENDING_STATUS_STALE: fputs("error: active tip changed; reservation unchanged\n", stderr); break;
    }
    return 1;
usage:
    fputs("usage: scruple-c-wallet pending-status [--wallet FILE] --network NETWORK\n"
          "       --rpc LOOPBACK:PORT --cookie FILE --txid HASH\n", stderr);
    return 2;
}

int main(int argc, char **argv)
{
    Passphrase pass = {.path = "./wallet.json"};
    uint32_t idx = 0;
    int list, network = -1;
    if (argc < 2) goto usage;
    if (!strcmp(argv[1], "preview")) return preview(argc, argv);
    if (!strcmp(argv[1], "pending-status")) return pending_status(argc, argv);
    if (!strcmp(argv[1], "balance")) return query_wallet(argc, argv, 0);
#ifdef XSL_WALLET_ENABLE_WRITE
    if (!strcmp(argv[1], "new")) return mutate(argc, argv, 0);
    if (!strcmp(argv[1], "recover")) return mutate(argc, argv, 1);
    if (!strcmp(argv[1], "pay-devnet")) return pay_devnet(argc, argv);
    if (!strcmp(argv[1], "send-devnet")) return send_devnet(argc, argv);
    if (!strcmp(argv[1], "rescan")) return query_wallet(argc, argv, 1);
#endif
    if (!strcmp(argv[1], "list")) list = 1;
    else if (!strcmp(argv[1], "pubkey")) list = 0;
    else goto usage;
    unsigned seen = 0;
    for (int i = 2; i < argc;) {
        const char *opt = argv[i++];
        if (i == argc) goto usage;
        const char *value = argv[i++];
        unsigned flag;
        if (!strcmp(opt, "--wallet")) { flag = 1; pass.path = value; }
        else if (!strcmp(opt, "--passphrase")) { flag = 2; pass.explicit = value; }
        else if (!strcmp(opt, "--index") && !list && get_index(value, &idx)) flag = 4;
        else if (!strcmp(opt, "--network") && list) {
            flag = 8;
            if (!strcmp(value, "mainnet")) network = XSL_MAINNET;
            else if (!strcmp(value, "testnet")) network = XSL_TESTNET;
            else if (!strcmp(value, "devnet")) network = XSL_DEVNET;
            else goto usage;
        } else goto usage;
        if (seen & flag) goto usage;
        seen |= flag;
    }
    size_t count;
    XslWalletViewResult result = xsl_wallet_view(pass.path, list, idx, network, read_passphrase,
                                                &pass, stdout, &count);
    xsl_wallet_crypto_wipe(pass.line, sizeof pass.line);
    switch (result) {
    case XSL_WALLET_VIEW_OK: return fflush(stdout) ? 1 : 0;
    case XSL_WALLET_VIEW_MISSING:
        if (list) {
            printf("Wallet file %s does not exist yet.\n", pass.path);
            return 0;
        }
        fprintf(stderr, "error: wallet file %s does not exist\n", pass.path);
        break;
    case XSL_WALLET_VIEW_IO: fputs("error: could not read wallet or write output\n", stderr); break;
    case XSL_WALLET_VIEW_INVALID: fputs("error: invalid or unsupported wallet file\n", stderr); break;
    case XSL_WALLET_VIEW_AUTH: fputs("error: wallet decryption failed\n", stderr); break;
    case XSL_WALLET_VIEW_NO_KEY:
        fprintf(stderr, "error: wallet %s has no key at index %" PRIu32 " (has %zu key(s))\n",
                pass.path, idx, count);
        break;
    }
    return 1;
usage:
    fputs("usage: scruple-c-wallet list [--wallet FILE] [--network NETWORK]\n"
          "       scruple-c-wallet pubkey [--wallet FILE] [--index N]\n"
          "       scruple-c-wallet balance [--wallet FILE] [--rpc LOOPBACK:PORT]\n"
          "       scruple-c-wallet preview [payment preview options]\n"
#ifdef XSL_WALLET_ENABLE_WRITE
          "       scruple-c-wallet pay-devnet [devnet payment options]\n"
#endif
          "Encrypted wallets use SCRUPLE_PASSPHRASE or an echo-free terminal prompt.\n",
          stderr);
    return 2;
}
