#include "wallet_entropy.h"
#include <stdio.h>
#include <string.h>

static void hex(const uint8_t b[32])
{
    static const char h[] = "0123456789abcdef";
    for (size_t i=0;i<32;++i) printf("%c%c",h[b[i]>>4],h[b[i]&15]);
}
int main(void)
{
    char line[8192];
    while (fgets(line,sizeof line,stdin)) {
        size_t n=strlen(line);
        while(n&&(line[n-1]=='\n'||line[n-1]=='\r')) line[--n]='\0';
        if(n<2||line[1]!=' ') return 2;
        uint8_t out[32];
        XslWalletEntropyStatus st;
        switch(line[0]) {
        case 'D': st=xsl_wallet_entropy_dice(line+2,0,out); break;
        case 'C': st=xsl_wallet_entropy_coins(line+2,0,out); break;
        case 'H': st=xsl_wallet_entropy_hex(line+2,0,out); break;
        case 'T': st=xsl_wallet_entropy_text(line+2,0,out); break;
        case 'd': st=xsl_wallet_entropy_dice(line+2,1,out); break;
        case 'c': st=xsl_wallet_entropy_coins(line+2,1,out); break;
        case 'h': st=xsl_wallet_entropy_hex(line+2,1,out); break;
        case 't': st=xsl_wallet_entropy_text(line+2,1,out); break;
        default: return 2;
        }
        if(st==XSL_WALLET_ENTROPY_OK) { hex(out); putchar('\n'); }
        else if(st==XSL_WALLET_ENTROPY_TOO_SHORT) puts("short");
        else if(st==XSL_WALLET_ENTROPY_RANDOM_FAILURE) puts("rng");
        else puts("invalid");
    }
    return ferror(stdin)?1:0;
}
