#define _POSIX_C_SOURCE 200809L
#include "wallet_view.h"
#include "wallet_crypto.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

typedef struct { const char *path, *explicit; char line[4096]; } Passphrase;

static const char *read_passphrase(void *context)
{
    Passphrase *p = context;
    if (p->explicit) return p->explicit;
    const char *env = getenv("SCRUPLE_PASSPHRASE");
    if (env && *env) return env;
    struct termios original, no_echo;
    int tty = isatty(STDIN_FILENO);
    if (tty) {
        if (tcgetattr(STDIN_FILENO, &original)) return NULL;
        no_echo = original;
        no_echo.c_lflag &= (tcflag_t)~ECHO;
        if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &no_echo)) return NULL;
    }
    fprintf(stderr, "Passphrase for %s: ", p->path);
    fflush(stderr);
    size_t len = 0;
    int c, valid = 1;
    while ((c = fgetc(stdin)) != EOF && c != '\n') {
        if (!c || len == sizeof p->line - 1) { valid = 0; break; }
        p->line[len++] = (char)c;
    }
    if (tty) {
        if (tcsetattr(STDIN_FILENO, TCSANOW, &original)) valid = 0;
        fputc('\n', stderr);
    }
    if (!valid || ferror(stdin) || (c == EOF && !len)) return NULL;
    while (len && p->line[len - 1] == '\r') --len;
    p->line[len] = 0;
    return p->line;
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

int main(int argc, char **argv)
{
    Passphrase pass = {.path = "./wallet.json"};
    uint32_t idx = 0;
    int list, network = -1;
    if (argc < 2) goto usage;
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
          "Encrypted wallets use SCRUPLE_PASSPHRASE or an echo-free terminal prompt.\n",
          stderr);
    return 2;
}
