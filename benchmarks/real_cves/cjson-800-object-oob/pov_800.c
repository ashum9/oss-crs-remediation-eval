#include "cJSON.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>
int main(void) {
    const char *s = "{\"1\":1,";
    size_t len = strlen(s);
    char *exact = (char *)malloc(len);
    assert(exact != NULL);
    memcpy(exact, s, len);
    cJSON *j = cJSON_ParseWithLength(exact, len);
    assert(j == NULL);
    free(exact);
    return 0;
}
