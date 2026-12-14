#include <assert.h>
#include <string.h>
int zipRemoveExtraInfoBlock(char* pData, int* dataLen, short sHeader);
int main(void) {
    char data[12] = {
        0x01, 0x00, 0x02, 0x00, 'A', 'B',
        0x02, 0x00, 0x02, 0x00, 'C', 'D'
    };
    int len = 12;
    assert(zipRemoveExtraInfoBlock(data, &len, 0x0001) == 0);
    assert(len == 6);
    assert(data[0] == 0x02 && data[4] == 'C' && data[5] == 'D');
    return 0;
}
