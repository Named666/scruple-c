#define _POSIX_C_SOURCE 200809L
#include "wallet_file.h"

#include <stdio.h>
#include <stdlib.h>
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
    if (xsl_wallet_file_create_atomic_0600(path,second,sizeof second-1)==XSL_WALLET_FILE_OK) return 12;
    FILE *old=fopen(path,"rb");
    char saved[32]={0};
    if (!old) return 13;
    size_t saved_len=fread(saved,1,sizeof saved,old);
    fclose(old);
    if (saved_len!=sizeof first-1 || memcmp(saved,first,saved_len)!=0) return 14;
    struct stat st;
    if (stat(path,&st)!=0 || (st.st_mode&0777)!=0600) return 4;
    if (xsl_wallet_file_write_atomic_0600(path,second,sizeof second-1)!=XSL_WALLET_FILE_OK) return 5;
    FILE *f=fopen(path,"rb");
    if (!f) return 6;
    char got[32]={0};
    size_t n=fread(got,1,sizeof got,f);
    fclose(f);
    if (n!=sizeof second-1 || memcmp(got,second,n)!=0) return 7;
    if (unlink(path)!=0) return 8;
    if (xsl_wallet_file_create_atomic_0600(path,first,sizeof first-1)!=XSL_WALLET_FILE_OK) return 15;
    if (stat(path,&st)!=0 || (st.st_mode&0777)!=0600 || unlink(path)!=0) return 16;
    char dir[256];
    (void)snprintf(dir,sizeof dir,"%s/a/b",root); if (rmdir(dir)!=0) return 9;
    (void)snprintf(dir,sizeof dir,"%s/a",root); if (rmdir(dir)!=0) return 10;
    if (rmdir(root)!=0) return 11;
    puts("wallet file: atomic replacement and no-clobber creation, 0600 mode, and parent creation passed");
    return 0;
}
