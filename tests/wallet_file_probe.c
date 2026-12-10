#define _POSIX_C_SOURCE 200809L
#include "wallet_file.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
    char root[] = "/tmp/scruple-wallet-file-XXXXXX";
    if (!mkdtemp(root)) return 1;
    char path[256];
    if (snprintf(path,sizeof path,"%s/a/b/wallet.json",root)<0) return 2;
    static const char first[] = "{\"version\":1}";
    static const char second[] = "{\"version\":2}";
    if (xsl_wallet_file_write_atomic_0600(path,first,sizeof first-1)!=XSL_WALLET_FILE_OK) return 3;
    struct stat st;
    if (stat(path,&st)!=0 || (st.st_mode&0777)!=0600) return 4;
    if (xsl_wallet_file_write_atomic_0600(path,second,sizeof second-1)!=XSL_WALLET_FILE_OK) return 5;
    FILE *f=fopen(path,"rb");
    if (!f) return 6;
    char got[32]={0};
    size_t n=fread(got,1,sizeof got,f);
    fclose(f);
    if (n!=sizeof second-1 || memcmp(got,second,n)!=0) return 7;
    char dir[256];
    (void)snprintf(dir,sizeof dir,"%s/a/b",root); rmdir(dir);
    (void)snprintf(dir,sizeof dir,"%s/a",root); rmdir(dir);
    unlink(path); /* path already removed by directory cleanup only if empty; remove first below */
    (void)snprintf(dir,sizeof dir,"%s/a/b",root); rmdir(dir);
    (void)snprintf(dir,sizeof dir,"%s/a",root); rmdir(dir);
    unlink(path);
    rmdir(root);
    puts("wallet file: atomic replacement, 0600 mode, and parent creation passed");
    return 0;
}
