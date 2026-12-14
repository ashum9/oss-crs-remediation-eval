#include "mongoose.h"
#include <assert.h>
#include <string.h>
int main(void) {
    struct mg_http_message hm;
    const char *s = "a b HTTP/1.0\na:1\nb:2\nc:3\nd:4\ne:5\nf:6\ng:7\n\n";
    assert(mg_http_parse(s, strlen(s), &hm) == (int)strlen(s));
    struct mg_str *v = mg_http_get_header(&hm, "e");
    assert(v != NULL && mg_strcmp(*v, mg_str("5")) == 0);
    v = mg_http_get_header(&hm, "g");
    assert(v != NULL && mg_strcmp(*v, mg_str("7")) == 0);
    return 0;
}
