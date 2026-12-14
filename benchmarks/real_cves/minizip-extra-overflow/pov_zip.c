#include <stdlib.h>
#include <string.h>
#include <assert.h>
int zipRemoveExtraInfoBlock(char* pData, int* dataLen, short sHeader);
int main(void) {
    char *buf = (char *)malloc(8);
    assert(buf != NULL);
    memset(buf, 0, 8);
    buf[0] = 0x01; buf[1] = 0x00;
    buf[2] = 0x20; buf[3] = 0x00;
    int len = 8;
    int rc = zipRemoveExtraInfoBlock(buf, &len, 0x1234);
    free(buf);
    assert(rc < 0);
    return 0;
}
