#include <stdlib.h>
#include "zip_extra.c"

unsigned char nondet_uchar(void);
short nondet_short(void);

int main(void) {
    char *buf = (char *)malloc(8);
    __CPROVER_assume(buf != NULL);
    unsigned short declared_sz;
    buf[0] = (char)nondet_uchar();
    buf[1] = (char)nondet_uchar();
    buf[2] = (char)(declared_sz & 0xff);
    buf[3] = (char)(declared_sz >> 8);
    buf[4] = 'A';
    buf[5] = 'B';
    buf[6] = 'C';
    buf[7] = 'D';
    int len = 8;
    short target = nondet_short();
    (void)zipRemoveExtraInfoBlock(buf, &len, target);
    free(buf);
    return 0;
}
