#include "cosign_fee.h"
#include <inttypes.h>
#include <stdio.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"cosign fee:%d: %s\n",__LINE__,#v); return 1; } } while (0)

int main(void)
{
    uint64_t total, external, fee;
    int expected, got;
    unsigned checked = 0;
    while ((got = scanf("%" SCNu64 " %" SCNu64 " %" SCNu64 " %d",&total,&external,&fee,&expected)) == 4) {
        CHECK(fee <= UINT64_MAX-total);
        const XslCosignMeasure m = {total+fee,total,fee,300};
        CHECK(xsl_cosign_fee_flags(&m,external) == expected);
        ++checked;
    }
    CHECK(got == EOF && checked == 12);
    const XslCosignMeasure large = {UINT64_MAX,UINT64_MAX/2,UINT64_MAX-UINT64_MAX/2,100};
    CHECK(xsl_cosign_fee_flags(&large,0) == 3);
    CHECK(xsl_cosign_fee_flags(&large,UINT64_MAX) == -1);
    CHECK(xsl_cosign_fee_flags(&(XslCosignMeasure){99,50,48,1},0) == -1);
    CHECK(xsl_cosign_fee_flags(&(XslCosignMeasure){100,50,50,0},0) == -1);
    puts("Matched 12 Rust fee-warning boundaries, including vault change and no-external-output fallback.");
    return 0;
}
