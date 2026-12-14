#include "mongoose.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
int main(void) {
    struct mg_http_message hm;
    char req[1024] = "GET / HTTP/1.1\r\n";
    for (int i = 0; i < MG_MAX_HTTP_HEADERS + 1; i++) {
        char line[32];
        snprintf(line, sizeof(line), "H%d: %d\r\n", i, i);
        strcat(req, line);
    }
    strcat(req, "\r\n");
    int r = mg_http_parse(req, strlen(req), &hm);
    assert(r == -1);
    return 0;
}
