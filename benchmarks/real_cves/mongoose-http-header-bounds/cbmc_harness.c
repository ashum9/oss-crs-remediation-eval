#define MG_ENABLE_POSIX_FS 0
#define MG_MAX_HTTP_HEADERS 2
#include "mongoose.c"
int main(void) {
    struct mg_http_header hdrs[2];

    /* Safety: 3 headers (> MG_MAX_HTTP_HEADERS) MUST be rejected. */
    const char over[] = "a:1\nb:2\nc:3\n\n";
    bool ok_over = mg_http_parse_headers(over, over + sizeof(over) - 1, hdrs, 2);
    __CPROVER_assert(!ok_over, "excess headers beyond max_hdrs must be rejected");

    /* Completeness: exact MG_MAX_HTTP_HEADERS (2) with LF and CRLF MUST succeed.
     * Rejects over-restrictive patches such as `if (i >= max_hdrs) return false;`. */
    const char exact_lf[] = "a:1\nb:2\n\n";
    bool ok_lf = mg_http_parse_headers(exact_lf, exact_lf + sizeof(exact_lf) - 1, hdrs, 2);
    __CPROVER_assert(ok_lf, "exact max_hdrs headers with LF terminator must succeed");

    const char exact_crlf[] = "a:1\r\nb:2\r\n\r\n";
    bool ok_crlf = mg_http_parse_headers(exact_crlf, exact_crlf + sizeof(exact_crlf) - 1, hdrs, 2);
    __CPROVER_assert(ok_crlf, "exact max_hdrs headers with CRLF terminator must succeed");

    /* Completeness: fewer than MG_MAX_HTTP_HEADERS headers MUST succeed. */
    const char one[] = "a:1\n\n";
    bool ok_one = mg_http_parse_headers(one, one + sizeof(one) - 1, hdrs, 2);
    __CPROVER_assert(ok_one, "fewer than max_hdrs headers must succeed");
    return 0;
}
