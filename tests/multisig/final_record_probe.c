#define _POSIX_C_SOURCE 200809L
#include "multisig_backup_json.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"final record:%d: %s\n",__LINE__,#v); exit(1); } } while (0)

static int stop(void *data) { return data != NULL; }

int main(void)
{
    char *line = NULL, *qr = NULL, *expected = NULL;
    size_t line_cap = 0, qr_cap = 0, expected_cap = 0;
    unsigned count = 0;
    while (getline(&line, &line_cap, stdin) > 0) {
        uint64_t created;
        CHECK(sscanf(line,"%" SCNu64,&created) == 1);
        ssize_t n = getline(&qr, &qr_cap, stdin), e = getline(&expected,&expected_cap,stdin);
        CHECK(n > 1 && e > 1 && qr[n-1] == '\n' && expected[e-1] == '\n');
        XslMultisigFinal *final;
        CHECK(xsl_multisig_final_decode(qr,(size_t)n-1,&final));
        uint8_t session[8], key[XSL_SQISIGN_KEY_BYTES];
        memset(session,6,sizeof session);
        memcpy(key,final->pools[0].active,sizeof key);
        char sentinel;
        XslBackupRecord *record = (void *)&sentinel;
        CHECK(xsl_multisig_backup_record_from_final(final,(XslNetwork)((final->network+1)%3),
            session,key,created,NULL,NULL,&record) == XSL_BACKUP_INVALID && record == (void *)&sentinel);
        session[0] ^= 1;
        CHECK(xsl_multisig_backup_record_from_final(final,final->network,session,key,created,NULL,NULL,&record) ==
            XSL_BACKUP_INVALID && record == (void *)&sentinel);
        session[0] ^= 1;
        CHECK(xsl_multisig_backup_record_from_final(final,final->network,session,key,created,stop,&sentinel,&record) ==
            XSL_BACKUP_CANCELLED && record == (void *)&sentinel);
        key[0] ^= 1;
        CHECK(xsl_multisig_backup_record_from_final(final,final->network,session,key,created,NULL,NULL,&record) ==
            XSL_BACKUP_INVALID && record == (void *)&sentinel);
        key[0] ^= 1;
        if (final->pools[0].reserve_count == 1) {
            const uint8_t *prior = final->pools[0].reserve;
            uint8_t broken[XSL_SQISIGN_KEY_BYTES];
            memset(broken,255,sizeof broken);
            final->pools[0].reserve = broken;
            CHECK(xsl_multisig_backup_record_from_final(final,final->network,session,key,created,NULL,NULL,&record) ==
                XSL_BACKUP_CURVE && record == (void *)&sentinel);
            final->pools[0].reserve = prior;
        }
        CHECK(xsl_multisig_backup_record_from_final(final,final->network,session,key,created,NULL,NULL,&record) ==
            XSL_BACKUP_OK);
        size_t bytes;
        const unsigned char *json = xsl_multisig_backup_record_json(record,&bytes);
        CHECK(bytes == (size_t)e-1 && !memcmp(json,expected,bytes));
        unsigned char *backup;
        size_t backup_size;
        CHECK(xsl_multisig_backup_export(json,bytes,final->network,NULL,NULL,&backup,&backup_size) == XSL_BACKUP_OK);
        XslBackupRecord *parsed;
        CHECK(xsl_multisig_backup_record_prepare(backup,backup_size,final->network,NULL,NULL,&parsed) == XSL_BACKUP_OK);
        size_t parsed_size;
        const unsigned char *parsed_json = xsl_multisig_backup_record_json(parsed,&parsed_size);
        CHECK(parsed_size == bytes && !memcmp(parsed_json,json,bytes));
        xsl_multisig_backup_record_free(parsed);
        free(backup);
        xsl_multisig_backup_record_free(record);
        xsl_multisig_final_free(final);
        ++count;
    }
    CHECK(count == 12);
    free(line);
    free(qr);
    free(expected);
    printf("Typed final-vault persistence record: %u exact Rust JSON records and backup round-trips.\n",count);
    return 0;
}
