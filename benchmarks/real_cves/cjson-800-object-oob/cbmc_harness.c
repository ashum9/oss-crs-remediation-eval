#include "cJSON.c"
int main(void) {
    char buf[7] = {'{', '"', '1', '"', ':', '1', ','};
    cJSON *j = cJSON_ParseWithLength(buf, 7);
    if (j) cJSON_Delete(j);
    return 0;
}
