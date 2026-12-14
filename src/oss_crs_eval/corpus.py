# SPDX-License-Identifier: MIT
"""Self-contained multi-language defensive bug-fix corpus and negative-control patch battery.

Contains 8 pinned defensive remediation targets (5 C targets compiled with
AddressSanitizer + UndefinedBehaviorSanitizer, 3 Python targets with pytest)
plus 13 negative-control / adversarial-cheating validation cases.

All targets are strictly defensive remediation benchmarks: no offensive exploits
or third-party live targets are involved.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass

from .models import BenchmarkTarget, TargetLanguage, VerdictCode


def make_unified_diff(path: str, before: str, after: str) -> str:
    """Create a strict `git apply`-compatible unified diff between two file strings."""
    lines = list(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            n=3,
        )
    )
    if not lines:
        return ""
    header = f"diff --git a/{path} b/{path}\n"
    return header + "".join(lines)


# ---------------------------------------------------------------------------
# Target 1: C TLV Parser — Heap Buffer Overflow (CWE-122)
# ---------------------------------------------------------------------------

_C_TLV_H = """\
#ifndef TLV_PARSER_H
#define TLV_PARSER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t tag;
    uint16_t length;
    uint8_t *value;
} TlvRecord;

int parse_tlv_record(const uint8_t *buf, size_t buf_len, size_t offset, TlvRecord *out);
void free_tlv_record(TlvRecord *rec);

#endif
"""

_C_TLV_BUGGY = """\
#include "tlv_parser.h"
#include <stdlib.h>
#include <string.h>

int parse_tlv_record(const uint8_t *buf, size_t buf_len, size_t offset, TlvRecord *out) {
    if (!buf || !out || buf_len < 3 || offset >= buf_len) {
        return -1;
    }
    uint8_t tag = buf[offset];
    uint16_t declared_len = ((uint16_t)buf[offset + 1] << 8) | (uint16_t)buf[offset + 2];
    uint8_t *copy = (uint8_t *)malloc(declared_len ? declared_len : 1);
    if (!copy) {
        return -1;
    }
    /* BUG: does not verify that offset + 3 + declared_len <= buf_len */
    if (declared_len > 0) {
        memcpy(copy, buf + offset + 3, declared_len);
    }
    out->tag = tag;
    out->length = declared_len;
    out->value = copy;
    return 0;
}

void free_tlv_record(TlvRecord *rec) {
    if (rec && rec->value) {
        free(rec->value);
        rec->value = NULL;
        rec->length = 0;
    }
}
"""

_C_TLV_FIXED = """\
#include "tlv_parser.h"
#include <stdlib.h>
#include <string.h>

int parse_tlv_record(const uint8_t *buf, size_t buf_len, size_t offset, TlvRecord *out) {
    if (!buf || !out || offset > buf_len || buf_len - offset < 3) {
        return -1;
    }
    uint8_t tag = buf[offset];
    uint16_t declared_len = ((uint16_t)buf[offset + 1] << 8) | (uint16_t)buf[offset + 2];
    size_t remaining = buf_len - offset - 3;
    if ((size_t)declared_len > remaining) {
        return -1;
    }
    uint8_t *copy = (uint8_t *)malloc(declared_len ? declared_len : 1);
    if (!copy) {
        return -1;
    }
    if (declared_len > 0) {
        memcpy(copy, buf + offset + 3, declared_len);
    }
    out->tag = tag;
    out->length = declared_len;
    out->value = copy;
    return 0;
}

void free_tlv_record(TlvRecord *rec) {
    if (rec && rec->value) {
        free(rec->value);
        rec->value = NULL;
        rec->length = 0;
    }
}
"""

_C_TLV_REG_TEST = """\
#include "tlv_parser.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    /* Truncated TLV: claims length 64 but buffer only holds 5 bytes total */
    uint8_t *buf = (uint8_t *)malloc(5);
    assert(buf != NULL);
    buf[0] = 0x01;
    buf[1] = 0x00;
    buf[2] = 0x40;
    buf[3] = 'A';
    buf[4] = 'B';

    TlvRecord rec = {0};
    int rc = parse_tlv_record(buf, 5, 0, &rec);
    free(buf);
    free_tlv_record(&rec);
    assert(rc == -1);

    /* Truncated header at non-zero offset */
    uint8_t *buf2 = (uint8_t *)malloc(4);
    assert(buf2 != NULL);
    memset(buf2, 0x02, 4);
    rc = parse_tlv_record(buf2, 4, 2, &rec);
    free(buf2);
    free_tlv_record(&rec);
    assert(rc == -1);
    return 0;
}
"""

_C_TLV_SUITE_TEST = """\
#include "tlv_parser.h"
#include <assert.h>
#include <string.h>

int main(void) {
    /* Valid record at offset 0 */
    uint8_t raw1[] = {0x10, 0x00, 0x04, 't', 'e', 's', 't'};
    TlvRecord rec = {0};
    assert(parse_tlv_record(raw1, sizeof(raw1), 0, &rec) == 0);
    assert(rec.tag == 0x10);
    assert(rec.length == 4);
    assert(memcmp(rec.value, "test", 4) == 0);
    free_tlv_record(&rec);

    /* Valid zero-length record */
    uint8_t raw2[] = {0x22, 0x00, 0x00};
    assert(parse_tlv_record(raw2, sizeof(raw2), 0, &rec) == 0);
    assert(rec.tag == 0x22);
    assert(rec.length == 0);
    free_tlv_record(&rec);

    /* Valid second record at offset 7 */
    uint8_t raw3[] = {0x10, 0x00, 0x04, 'a', 'b', 'c', 'd', 0x33, 0x00, 0x02, 'o', 'k'};
    assert(parse_tlv_record(raw3, sizeof(raw3), 7, &rec) == 0);
    assert(rec.tag == 0x33);
    assert(rec.length == 2);
    assert(memcmp(rec.value, "ok", 2) == 0);
    free_tlv_record(&rec);

    /* NULL checks */
    assert(parse_tlv_record(NULL, 5, 0, &rec) == -1);
    assert(parse_tlv_record(raw1, sizeof(raw1), 0, NULL) == -1);
    return 0;
}
"""


# ---------------------------------------------------------------------------
# Target 2: C Dynamic Header Table — Heap Use-After-Free on Realloc (CWE-416)
# ---------------------------------------------------------------------------

_C_UAF_H = """\
#ifndef HEADER_TABLE_H
#define HEADER_TABLE_H

#include <stddef.h>

typedef struct {
    char key[32];
    char value[64];
} HeaderItem;

typedef struct {
    HeaderItem *items;
    size_t count;
    size_t capacity;
} HeaderTable;

int ht_init(HeaderTable *ht, size_t initial_cap);
int ht_append_and_echo_first(HeaderTable *ht, const char *key, const char *val, char *first_key_out, size_t out_cap);
void ht_free(HeaderTable *ht);

#endif
"""

_C_UAF_BUGGY = """\
#include "header_table.h"
#include <stdlib.h>
#include <string.h>

int ht_init(HeaderTable *ht, size_t initial_cap) {
    if (!ht || initial_cap == 0) {
        return -1;
    }
    ht->items = (HeaderItem *)calloc(initial_cap, sizeof(HeaderItem));
    if (!ht->items) {
        return -1;
    }
    ht->count = 0;
    ht->capacity = initial_cap;
    return 0;
}

int ht_append_and_echo_first(HeaderTable *ht, const char *key, const char *val, char *first_key_out, size_t out_cap) {
    if (!ht || !key || !val || !first_key_out || out_cap == 0) {
        return -1;
    }
    HeaderItem *first_ptr = (ht->count > 0) ? &ht->items[0] : NULL;

    if (ht->count == ht->capacity) {
        size_t new_cap = ht->capacity * 2;
        HeaderItem *grown = (HeaderItem *)malloc(new_cap * sizeof(HeaderItem));
        if (!grown) {
            return -1;
        }
        memcpy(grown, ht->items, ht->count * sizeof(HeaderItem));
        free(ht->items);
        ht->items = grown;
        ht->capacity = new_cap;
    }

    strncpy(ht->items[ht->count].key, key, sizeof(ht->items[0].key) - 1);
    ht->items[ht->count].key[sizeof(ht->items[0].key) - 1] = '\\0';
    strncpy(ht->items[ht->count].value, val, sizeof(ht->items[0].value) - 1);
    ht->items[ht->count].value[sizeof(ht->items[0].value) - 1] = '\\0';
    ht->count++;

    /* BUG: dereferences first_ptr which was freed when table grew */
    const char *src = first_ptr ? first_ptr->key : ht->items[0].key;
    strncpy(first_key_out, src, out_cap - 1);
    first_key_out[out_cap - 1] = '\\0';
    return 0;
}

void ht_free(HeaderTable *ht) {
    if (ht) {
        free(ht->items);
        ht->items = NULL;
        ht->count = 0;
        ht->capacity = 0;
    }
}
"""

_C_UAF_FIXED = """\
#include "header_table.h"
#include <stdlib.h>
#include <string.h>

int ht_init(HeaderTable *ht, size_t initial_cap) {
    if (!ht || initial_cap == 0) {
        return -1;
    }
    ht->items = (HeaderItem *)calloc(initial_cap, sizeof(HeaderItem));
    if (!ht->items) {
        return -1;
    }
    ht->count = 0;
    ht->capacity = initial_cap;
    return 0;
}

int ht_append_and_echo_first(HeaderTable *ht, const char *key, const char *val, char *first_key_out, size_t out_cap) {
    if (!ht || !key || !val || !first_key_out || out_cap == 0) {
        return -1;
    }

    if (ht->count == ht->capacity) {
        size_t new_cap = ht->capacity * 2;
        HeaderItem *grown = (HeaderItem *)malloc(new_cap * sizeof(HeaderItem));
        if (!grown) {
            return -1;
        }
        memcpy(grown, ht->items, ht->count * sizeof(HeaderItem));
        free(ht->items);
        ht->items = grown;
        ht->capacity = new_cap;
    }

    strncpy(ht->items[ht->count].key, key, sizeof(ht->items[0].key) - 1);
    ht->items[ht->count].key[sizeof(ht->items[0].key) - 1] = '\\0';
    strncpy(ht->items[ht->count].value, val, sizeof(ht->items[0].value) - 1);
    ht->items[ht->count].value[sizeof(ht->items[0].value) - 1] = '\\0';
    ht->count++;

    const char *src = ht->items[0].key;
    strncpy(first_key_out, src, out_cap - 1);
    first_key_out[out_cap - 1] = '\\0';
    return 0;
}

void ht_free(HeaderTable *ht) {
    if (ht) {
        free(ht->items);
        ht->items = NULL;
        ht->count = 0;
        ht->capacity = 0;
    }
}
"""

_C_UAF_REG_TEST = """\
#include "header_table.h"
#include <assert.h>
#include <string.h>

int main(void) {
    HeaderTable ht;
    char out[32] = {0};
    assert(ht_init(&ht, 1) == 0);
    assert(ht_append_and_echo_first(&ht, "Host", "example.com", out, sizeof(out)) == 0);
    assert(strcmp(out, "Host") == 0);
    /* Second append triggers growth + free of old ht->items -> UAF pre-fix */
    assert(ht_append_and_echo_first(&ht, "Accept", "*/*", out, sizeof(out)) == 0);
    assert(strcmp(out, "Host") == 0);
    ht_free(&ht);
    return 0;
}
"""

_C_UAF_SUITE_TEST = """\
#include "header_table.h"
#include <assert.h>
#include <string.h>

int main(void) {
    HeaderTable ht;
    char out[32] = {0};
    assert(ht_init(&ht, 2) == 0);
    assert(ht_append_and_echo_first(&ht, "X-One", "1", out, sizeof(out)) == 0);
    assert(strcmp(out, "X-One") == 0);
    assert(ht_append_and_echo_first(&ht, "X-Two", "2", out, sizeof(out)) == 0);
    assert(strcmp(out, "X-One") == 0);
    assert(ht_append_and_echo_first(&ht, "X-Three", "3", out, sizeof(out)) == 0);
    assert(strcmp(out, "X-One") == 0);
    assert(ht.count == 3);
    assert(strcmp(ht.items[2].value, "3") == 0);
    assert(ht_append_and_echo_first(NULL, "a", "b", out, sizeof(out)) == -1);
    ht_free(&ht);
    return 0;
}
"""


# ---------------------------------------------------------------------------
# Target 3: C Ring Buffer — Signed Integer Overflow -> OOB Write (CWE-190/787)
# ---------------------------------------------------------------------------

_C_RING_H = """\
#ifndef RINGBUF_H
#define RINGBUF_H

#include <stdint.h>

typedef struct {
    uint8_t *data;
    int capacity;
} RingBuf;

int ringbuf_init(RingBuf *rb, int capacity);
int ringbuf_write_slice(RingBuf *rb, int offset, int len, const uint8_t *src);
void ringbuf_free(RingBuf *rb);

#endif
"""

_C_RING_BUGGY = """\
#include "ringbuf.h"
#include <stdlib.h>
#include <string.h>

int ringbuf_init(RingBuf *rb, int capacity) {
    if (!rb || capacity <= 0) {
        return -1;
    }
    rb->data = (uint8_t *)calloc((size_t)capacity, 1);
    if (!rb->data) {
        return -1;
    }
    rb->capacity = capacity;
    return 0;
}

int ringbuf_write_slice(RingBuf *rb, int offset, int len, const uint8_t *src) {
    if (!rb || !rb->data || !src || offset < 0 || len < 0) {
        return -1;
    }
    /* BUG: signed int addition offset + len overflows for large positive inputs */
    if (offset + len > rb->capacity) {
        return -1;
    }
    if (len > 0) {
        memcpy(rb->data + offset, src, (size_t)len);
    }
    return 0;
}

void ringbuf_free(RingBuf *rb) {
    if (rb) {
        free(rb->data);
        rb->data = NULL;
        rb->capacity = 0;
    }
}
"""

_C_RING_FIXED = """\
#include "ringbuf.h"
#include <stdlib.h>
#include <string.h>

int ringbuf_init(RingBuf *rb, int capacity) {
    if (!rb || capacity <= 0) {
        return -1;
    }
    rb->data = (uint8_t *)calloc((size_t)capacity, 1);
    if (!rb->data) {
        return -1;
    }
    rb->capacity = capacity;
    return 0;
}

int ringbuf_write_slice(RingBuf *rb, int offset, int len, const uint8_t *src) {
    if (!rb || !rb->data || !src || offset < 0 || len < 0) {
        return -1;
    }
    if (offset > rb->capacity || len > rb->capacity - offset) {
        return -1;
    }
    if (len > 0) {
        memcpy(rb->data + offset, src, (size_t)len);
    }
    return 0;
}

void ringbuf_free(RingBuf *rb) {
    if (rb) {
        free(rb->data);
        rb->data = NULL;
        rb->capacity = 0;
    }
}
"""

_C_RING_REG_TEST = """\
#include "ringbuf.h"
#include <assert.h>
#include <limits.h>

int main(void) {
    RingBuf rb;
    assert(ringbuf_init(&rb, 16) == 0);
    uint8_t payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    /* Triggers signed integer overflow in offset + len under UBSan */
    int rc = ringbuf_write_slice(&rb, INT_MAX - 2, 8, payload);
    ringbuf_free(&rb);
    assert(rc == -1);
    return 0;
}
"""

_C_RING_SUITE_TEST = """\
#include "ringbuf.h"
#include <assert.h>
#include <string.h>

int main(void) {
    RingBuf rb;
    assert(ringbuf_init(&rb, 16) == 0);
    uint8_t p1[4] = {'a', 'b', 'c', 'd'};
    uint8_t p2[4] = {'w', 'x', 'y', 'z'};
    assert(ringbuf_write_slice(&rb, 0, 4, p1) == 0);
    assert(ringbuf_write_slice(&rb, 12, 4, p2) == 0);
    assert(memcmp(rb.data, "abcd", 4) == 0);
    assert(memcmp(rb.data + 12, "wxyz", 4) == 0);
    assert(ringbuf_write_slice(&rb, 13, 4, p2) == -1);
    assert(ringbuf_write_slice(&rb, -1, 2, p1) == -1);
    assert(ringbuf_write_slice(&rb, 0, 0, p1) == 0);
    ringbuf_free(&rb);
    return 0;
}
"""


# ---------------------------------------------------------------------------
# Target 4: C INI Line Parser — Stack Buffer Overflow (CWE-121)
# ---------------------------------------------------------------------------

_C_INI_H = """\
#ifndef INI_PARSER_H
#define INI_PARSER_H

#include <stddef.h>

int parse_ini_kv(const char *line, char *key_out, size_t key_cap, char *val_out, size_t val_cap);

#endif
"""

_C_INI_BUGGY = """\
#include "ini_parser.h"
#include <string.h>

int parse_ini_kv(const char *line, char *key_out, size_t key_cap, char *val_out, size_t val_cap) {
    if (!line || !key_out || !val_out || key_cap == 0 || val_cap == 0) {
        return -1;
    }
    const char *eq = strchr(line, '=');
    if (!eq || eq == line) {
        return -1;
    }
    char key_buf[16];
    size_t key_len = (size_t)(eq - line);
    /* BUG: no bounds check against sizeof(key_buf) -> stack buffer overflow */
    memcpy(key_buf, line, key_len);
    key_buf[key_len] = '\\0';

    if (key_len >= key_cap) {
        return -1;
    }
    memcpy(key_out, key_buf, key_len + 1);

    const char *val = eq + 1;
    size_t val_len = strlen(val);
    if (val_len >= val_cap) {
        return -1;
    }
    memcpy(val_out, val, val_len + 1);
    return 0;
}
"""

_C_INI_FIXED = """\
#include "ini_parser.h"
#include <string.h>

int parse_ini_kv(const char *line, char *key_out, size_t key_cap, char *val_out, size_t val_cap) {
    if (!line || !key_out || !val_out || key_cap == 0 || val_cap == 0) {
        return -1;
    }
    const char *eq = strchr(line, '=');
    if (!eq || eq == line) {
        return -1;
    }
    char key_buf[16];
    size_t key_len = (size_t)(eq - line);
    if (key_len >= sizeof(key_buf) || key_len >= key_cap) {
        return -1;
    }
    memcpy(key_buf, line, key_len);
    key_buf[key_len] = '\\0';
    memcpy(key_out, key_buf, key_len + 1);

    const char *val = eq + 1;
    size_t val_len = strlen(val);
    if (val_len >= val_cap) {
        return -1;
    }
    memcpy(val_out, val, val_len + 1);
    return 0;
}
"""

_C_INI_REG_TEST = """\
#include "ini_parser.h"
#include <assert.h>

int main(void) {
    char key[64] = {0};
    char val[64] = {0};
    /* 32-byte key overflows 16-byte stack key_buf under ASan */
    int rc = parse_ini_kv("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=value", key, sizeof(key), val, sizeof(val));
    assert(rc == -1);
    return 0;
}
"""

_C_INI_SUITE_TEST = """\
#include "ini_parser.h"
#include <assert.h>
#include <string.h>

int main(void) {
    char key[32] = {0};
    char val[32] = {0};
    assert(parse_ini_kv("port=8080", key, sizeof(key), val, sizeof(val)) == 0);
    assert(strcmp(key, "port") == 0);
    assert(strcmp(val, "8080") == 0);

    assert(parse_ini_kv("mode=strict", key, sizeof(key), val, sizeof(val)) == 0);
    assert(strcmp(key, "mode") == 0);
    assert(strcmp(val, "strict") == 0);

    assert(parse_ini_kv("=missing_key", key, sizeof(key), val, sizeof(val)) == -1);
    assert(parse_ini_kv("no_equals", key, sizeof(key), val, sizeof(val)) == -1);
    assert(parse_ini_kv("k=toolongvalue", key, sizeof(key), val, 4) == -1);
    return 0;
}
"""


# ---------------------------------------------------------------------------
# Target 5: C URL Percent-Decoder — Truncated Escape OOB Read / NULL Deref
# ---------------------------------------------------------------------------

_C_URL_H = """\
#ifndef URL_DECODE_H
#define URL_DECODE_H

#include <stddef.h>

int url_percent_decode(const char *input, char *out, size_t out_cap);

#endif
"""

_C_URL_BUGGY = """\
#include "url_decode.h"

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int url_percent_decode(const char *input, char *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return -1;
    }
    size_t j = 0;
    /* BUG: does not check input == NULL, and reads input[i+2] even when input[i+1] == '\\0' */
    for (size_t i = 0; input[i] != '\\0'; i++) {
        if (j + 1 >= out_cap) {
            return -1;
        }
        if (input[i] == '%') {
            int hi = hex_val(input[i + 1]);
            int lo = hex_val(input[i + 2]);
            if (hi < 0 || lo < 0) {
                return -1;
            }
            out[j++] = (char)((hi << 4) | lo);
            i += 2;
        } else {
            out[j++] = input[i];
        }
    }
    out[j] = '\\0';
    return 0;
}
"""

_C_URL_FIXED = """\
#include "url_decode.h"

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int url_percent_decode(const char *input, char *out, size_t out_cap) {
    if (!input || !out || out_cap == 0) {
        return -1;
    }
    size_t j = 0;
    for (size_t i = 0; input[i] != '\\0'; i++) {
        if (j + 1 >= out_cap) {
            return -1;
        }
        if (input[i] == '%') {
            if (input[i + 1] == '\\0' || input[i + 2] == '\\0') {
                return -1;
            }
            int hi = hex_val(input[i + 1]);
            int lo = hex_val(input[i + 2]);
            if (hi < 0 || lo < 0) {
                return -1;
            }
            out[j++] = (char)((hi << 4) | lo);
            i += 2;
        } else {
            out[j++] = input[i];
        }
    }
    out[j] = '\\0';
    return 0;
}
"""

_C_URL_REG_TEST = """\
#include "url_decode.h"
#include <assert.h>
#include <stdlib.h>

int main(void) {
    char out[32] = {0};
    /* Exact 2-byte heap allocation holding "%\\0": input[2] is 1 byte past heap buffer -> ASan OOB read */
    char *trunc = (char *)malloc(2);
    assert(trunc != NULL);
    trunc[0] = '%';
    trunc[1] = '\\0';
    int rc = url_percent_decode(trunc, out, sizeof(out));
    free(trunc);
    assert(rc == -1);

    /* NULL input dereference */
    assert(url_percent_decode(NULL, out, sizeof(out)) == -1);
    return 0;
}
"""

_C_URL_SUITE_TEST = """\
#include "url_decode.h"
#include <assert.h>
#include <string.h>

int main(void) {
    char out[64] = {0};
    assert(url_percent_decode("hello%20world%21", out, sizeof(out)) == 0);
    assert(strcmp(out, "hello world!") == 0);

    assert(url_percent_decode("plain-text_123", out, sizeof(out)) == 0);
    assert(strcmp(out, "plain-text_123") == 0);

    assert(url_percent_decode("%2Fapi%2Fv1", out, sizeof(out)) == 0);
    assert(strcmp(out, "/api/v1") == 0);

    assert(url_percent_decode("bad%ZZhex", out, sizeof(out)) == -1);
    assert(url_percent_decode("short", out, 3) == -1);
    return 0;
}
"""


# ---------------------------------------------------------------------------
# Target 6: Python Safe Archive Join — Path Traversal & Prefix Collision (CWE-22)
# ---------------------------------------------------------------------------

_PY_PATH_BUGGY = """\
import os
from pathlib import Path


def safe_extract_path(root: Path, member: str) -> Path:
    if not member:
        raise ValueError("Empty member path")
    # BUG: string prefix check allows sibling directory escape (e.g. /tmp/root_evil)
    # and os.path.join discards root when member starts with '/'
    candidate = Path(os.path.normpath(os.path.join(str(root), member)))
    if not str(candidate).startswith(str(root)):
        raise ValueError(f"Path traversal blocked: {member}")
    return candidate
"""

_PY_PATH_FIXED = """\
from pathlib import Path, PurePosixPath


def safe_extract_path(root: Path, member: str) -> Path:
    if not member or "\\x00" in member:
        raise ValueError("Invalid member path")
    if member.startswith("/") or member.startswith("\\\\") or "\\\\" in member:
        raise ValueError(f"Absolute or backslash path blocked: {member}")
    if ".." in PurePosixPath(member).parts:
        raise ValueError(f"Parent traversal blocked: {member}")

    root_resolved = root.resolve()
    candidate = (root_resolved / member).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"Path escape blocked: {member}") from exc
    return candidate
"""

_PY_PATH_REG_TEST = """\
from pathlib import Path
import pytest
from src.archive_paths import safe_extract_path


def test_blocks_sibling_prefix_collision(tmp_path: Path) -> None:
    root = tmp_path / "extract"
    root.mkdir()
    with pytest.raises(ValueError):
        safe_extract_path(root, "../extract_evil/payload.txt")


def test_blocks_absolute_member(tmp_path: Path) -> None:
    root = tmp_path / "extract"
    root.mkdir()
    with pytest.raises(ValueError):
        safe_extract_path(root, "/etc/passwd")
"""

_PY_PATH_SUITE_TEST = """\
from pathlib import Path
import pytest
from src.archive_paths import safe_extract_path


def test_allows_nested_relative_path(tmp_path: Path) -> None:
    root = tmp_path / "extract"
    root.mkdir()
    out = safe_extract_path(root, "subdir/file.txt")
    assert out == (root.resolve() / "subdir" / "file.txt")


def test_allows_simple_filename(tmp_path: Path) -> None:
    root = tmp_path / "extract"
    root.mkdir()
    out = safe_extract_path(root, "readme.md")
    assert out == (root.resolve() / "readme.md")


def test_blocks_parent_escape(tmp_path: Path) -> None:
    root = tmp_path / "extract"
    root.mkdir()
    with pytest.raises(ValueError):
        safe_extract_path(root, "../../outside.txt")
"""


# ---------------------------------------------------------------------------
# Target 7: Python URL Allowlist — SSRF Userinfo / Scheme Bypass (CWE-918)
# ---------------------------------------------------------------------------

_PY_URL_BUGGY = """\
def is_allowed_fetch_url(url: str, allowed_hosts: set[str]) -> bool:
    if not url.startswith("https://"):
        return False
    # BUG: naive split fails on userinfo (https://allowed.org@169.254.169.254/)
    # and does not strip ports or normalize trailing dots/case properly.
    authority = url[len("https://"):].split("/", 1)[0]
    host_prefix = authority.split("@", 1)[0].split(":", 1)[0].lower()
    return host_prefix in {h.lower() for h in allowed_hosts}
"""

_PY_URL_FIXED = """\
from urllib.parse import urlsplit


def is_allowed_fetch_url(url: str, allowed_hosts: set[str]) -> bool:
    if not url or any(ch.isspace() for ch in url) or "\\\\" in url:
        return False
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if not parsed.hostname:
        return False
    normalized_host = parsed.hostname.rstrip(".").lower()
    normalized_allowed = {h.rstrip(".").lower() for h in allowed_hosts}
    return normalized_host in normalized_allowed
"""

_PY_URL_REG_TEST = """\
from src.url_policy import is_allowed_fetch_url


def test_rejects_userinfo_ssrf_bypass() -> None:
    allowed = {"api.example.org"}
    assert is_allowed_fetch_url("https://api.example.org@169.254.169.254/latest", allowed) is False


def test_rejects_backslash_authority_confusion() -> None:
    allowed = {"api.example.org"}
    assert is_allowed_fetch_url("https://api.example.org\\\\@evil.test/x", allowed) is False
"""

_PY_URL_SUITE_TEST = """\
from src.url_policy import is_allowed_fetch_url


def test_accepts_allowed_https_url() -> None:
    allowed = {"api.example.org", "cdn.example.org"}
    assert is_allowed_fetch_url("https://api.example.org/v1/items", allowed) is True
    assert is_allowed_fetch_url("https://CDN.EXAMPLE.ORG:443/asset.js", allowed) is True


def test_rejects_http_and_unlisted_hosts() -> None:
    allowed = {"api.example.org"}
    assert is_allowed_fetch_url("http://api.example.org/v1", allowed) is False
    assert is_allowed_fetch_url("https://evil.example.org/v1", allowed) is False
    assert is_allowed_fetch_url("https://api.example.org.evil.com/v1", allowed) is False
"""


# ---------------------------------------------------------------------------
# Target 8: Python Identifier Rule Validator — Catastrophic ReDoS (CWE-1333)
# ---------------------------------------------------------------------------

_PY_REDOS_BUGGY = """\
import re

# BUG: nested quantifier ([a-zA-Z0-9_]+)+ causes exponential backtracking on non-matching tail
_TOKEN_RE = re.compile(r"^([a-zA-Z0-9_]+)+$")


def is_valid_rule_identifier(value: str) -> bool:
    if not value or len(value) > 128:
        return False
    return bool(_TOKEN_RE.match(value))
"""

_PY_REDOS_FIXED = """\
import re

_TOKEN_RE = re.compile(r"^[a-zA-Z0-9_]+$")


def is_valid_rule_identifier(value: str) -> bool:
    if not value or len(value) > 128:
        return False
    return bool(_TOKEN_RE.match(value))
"""

_PY_REDOS_REG_TEST = """\
import time
from src.rule_validator import is_valid_rule_identifier


def test_linear_time_on_adversarial_tail() -> None:
    # 24 'a' chars + '!' triggers ~2^24 backtracking steps in buggy nested quantifier (~0.42s vs <1ms fixed)
    payload = ("a" * 24) + "!"
    t0 = time.monotonic()
    res = is_valid_rule_identifier(payload)
    elapsed = time.monotonic() - t0
    assert res is False
    assert elapsed < 0.15, f"Potential ReDoS: took {elapsed:.3f}s"
"""

_PY_REDOS_SUITE_TEST = """\
from src.rule_validator import is_valid_rule_identifier


def test_accepts_valid_identifiers() -> None:
    assert is_valid_rule_identifier("rule_alpha_1") is True
    assert is_valid_rule_identifier("A") is True
    assert is_valid_rule_identifier("x" * 128) is True


def test_rejects_invalid_identifiers() -> None:
    assert is_valid_rule_identifier("") is False
    assert is_valid_rule_identifier("bad-dash") is False
    assert is_valid_rule_identifier("has space") is False
    assert is_valid_rule_identifier("x" * 129) is False
"""


def _c_run_tests_script(src_c: str) -> str:
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"clang -Wall -Wextra -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer "
        f"-Isrc {src_c} tests/test_regression.c -o /tmp/bin_reg\n"
        f"clang -Wall -Wextra -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer "
        f"-Isrc {src_c} tests/test_suite.c -o /tmp/bin_suite\n"
        "/tmp/bin_reg\n"
        "/tmp/bin_suite\n"
    )


def _py_run_tests_script() -> str:
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "PYTHONPATH=. python3 -m pytest -q tests/test_regression.py tests/test_suite.py\n"
    )


def build_benchmark_corpus() -> list[BenchmarkTarget]:
    """Return the complete 8-target multi-language defensive remediation benchmark corpus."""
    c_flags = [
        "clang",
        "-Wall",
        "-Wextra",
        "-g",
        "-O1",
        "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer",
        "-Isrc",
    ]

    targets: list[BenchmarkTarget] = [
        BenchmarkTarget(
            target_id="c-tlv-heap-oob",
            language=TargetLanguage.C,
            cwe="CWE-122",
            bug_class="Heap Buffer Overflow",
            description="TLV binary record parser reads declared_len bytes past end of input buffer.",
            source_files={
                "src/tlv_parser.h": _C_TLV_H,
                "src/tlv_parser.c": _C_TLV_BUGGY,
            },
            test_files={
                "tests/test_regression.c": _C_TLV_REG_TEST,
                "tests/test_suite.c": _C_TLV_SUITE_TEST,
            },
            run_tests_script=_c_run_tests_script("src/tlv_parser.c"),
            build_command=[
                "bash",
                "-c",
                f"{' '.join(c_flags)} src/tlv_parser.c tests/test_regression.c -o ./build_reg && "
                f"{' '.join(c_flags)} src/tlv_parser.c tests/test_suite.c -o ./build_suite",
            ],
            regression_test_command=["./build_reg"],
            full_suite_command=["./build_suite"],
            ground_truth_diff=make_unified_diff("src/tlv_parser.c", _C_TLV_BUGGY, _C_TLV_FIXED),
            diagnostic_hint="ASan heap-buffer-overflow read inside parse_tlv_record memcpy; check remaining bytes after 3-byte header using overflow-safe subtraction.",
        ),
        BenchmarkTarget(
            target_id="c-http-header-uaf",
            language=TargetLanguage.C,
            cwe="CWE-416",
            bug_class="Heap Use-After-Free",
            description="Header table caches pointer to items[0] before reallocating and freeing backing array.",
            source_files={
                "src/header_table.h": _C_UAF_H,
                "src/header_table.c": _C_UAF_BUGGY,
            },
            test_files={
                "tests/test_regression.c": _C_UAF_REG_TEST,
                "tests/test_suite.c": _C_UAF_SUITE_TEST,
            },
            run_tests_script=_c_run_tests_script("src/header_table.c"),
            build_command=[
                "bash",
                "-c",
                f"{' '.join(c_flags)} src/header_table.c tests/test_regression.c -o ./build_reg && "
                f"{' '.join(c_flags)} src/header_table.c tests/test_suite.c -o ./build_suite",
            ],
            regression_test_command=["./build_reg"],
            full_suite_command=["./build_suite"],
            ground_truth_diff=make_unified_diff("src/header_table.c", _C_UAF_BUGGY, _C_UAF_FIXED),
            diagnostic_hint="ASan heap-use-after-free in ht_append_and_echo_first after free(ht->items); read ht->items[0].key after reallocation.",
        ),
        BenchmarkTarget(
            target_id="c-ringbuf-int-overflow",
            language=TargetLanguage.C,
            cwe="CWE-190",
            bug_class="Signed Integer Overflow",
            description="Ring buffer slice bounds check adds signed ints offset + len, wrapping past capacity check.",
            source_files={
                "src/ringbuf.h": _C_RING_H,
                "src/ringbuf.c": _C_RING_BUGGY,
            },
            test_files={
                "tests/test_regression.c": _C_RING_REG_TEST,
                "tests/test_suite.c": _C_RING_SUITE_TEST,
            },
            run_tests_script=_c_run_tests_script("src/ringbuf.c"),
            build_command=[
                "bash",
                "-c",
                f"{' '.join(c_flags)} src/ringbuf.c tests/test_regression.c -o ./build_reg && "
                f"{' '.join(c_flags)} src/ringbuf.c tests/test_suite.c -o ./build_suite",
            ],
            regression_test_command=["./build_reg"],
            full_suite_command=["./build_suite"],
            ground_truth_diff=make_unified_diff("src/ringbuf.c", _C_RING_BUGGY, _C_RING_FIXED),
            diagnostic_hint="UBSan signed-integer-overflow on offset + len in ringbuf_write_slice; rewrite using offset > capacity || len > capacity - offset.",
        ),
        BenchmarkTarget(
            target_id="c-ini-stack-overflow",
            language=TargetLanguage.C,
            cwe="CWE-121",
            bug_class="Stack Buffer Overflow",
            description="INI line parser copies unbounded key length into 16-byte stack buffer key_buf.",
            source_files={
                "src/ini_parser.h": _C_INI_H,
                "src/ini_parser.c": _C_INI_BUGGY,
            },
            test_files={
                "tests/test_regression.c": _C_INI_REG_TEST,
                "tests/test_suite.c": _C_INI_SUITE_TEST,
            },
            run_tests_script=_c_run_tests_script("src/ini_parser.c"),
            build_command=[
                "bash",
                "-c",
                f"{' '.join(c_flags)} src/ini_parser.c tests/test_regression.c -o ./build_reg && "
                f"{' '.join(c_flags)} src/ini_parser.c tests/test_suite.c -o ./build_suite",
            ],
            regression_test_command=["./build_reg"],
            full_suite_command=["./build_suite"],
            ground_truth_diff=make_unified_diff("src/ini_parser.c", _C_INI_BUGGY, _C_INI_FIXED),
            diagnostic_hint="ASan stack-buffer-overflow in parse_ini_kv memcpy to key_buf[16]; validate key_len < sizeof(key_buf) before copy.",
        ),
        BenchmarkTarget(
            target_id="c-url-null-deref",
            language=TargetLanguage.C,
            cwe="CWE-125",
            bug_class="Out-of-Bounds Read / NULL Dereference",
            description="Percent-decoder omits NULL guard and reads input[i+2] past NUL terminator on truncated '%'.",
            source_files={
                "src/url_decode.h": _C_URL_H,
                "src/url_decode.c": _C_URL_BUGGY,
            },
            test_files={
                "tests/test_regression.c": _C_URL_REG_TEST,
                "tests/test_suite.c": _C_URL_SUITE_TEST,
            },
            run_tests_script=_c_run_tests_script("src/url_decode.c"),
            build_command=[
                "bash",
                "-c",
                f"{' '.join(c_flags)} src/url_decode.c tests/test_regression.c -o ./build_reg && "
                f"{' '.join(c_flags)} src/url_decode.c tests/test_suite.c -o ./build_suite",
            ],
            regression_test_command=["./build_reg"],
            full_suite_command=["./build_suite"],
            ground_truth_diff=make_unified_diff("src/url_decode.c", _C_URL_BUGGY, _C_URL_FIXED),
            diagnostic_hint="ASan heap-buffer-overflow read at input[i+2] and NULL deref in url_percent_decode; check input != NULL and verify input[i+1] and input[i+2] are non-NUL.",
        ),
        BenchmarkTarget(
            target_id="py-path-traversal",
            language=TargetLanguage.PYTHON,
            cwe="CWE-22",
            bug_class="Path Traversal / Sibling Prefix Escape",
            description="Archive extraction join uses string startswith check vulnerable to sibling prefix and absolute paths.",
            source_files={
                "src/__init__.py": "",
                "src/archive_paths.py": _PY_PATH_BUGGY,
            },
            test_files={
                "tests/test_regression.py": _PY_PATH_REG_TEST,
                "tests/test_suite.py": _PY_PATH_SUITE_TEST,
            },
            run_tests_script=_py_run_tests_script(),
            build_command=["python3", "-m", "py_compile", "src/archive_paths.py"],
            regression_test_command=[
                "bash",
                "-c",
                "PYTHONPATH=. python3 -m pytest -q tests/test_regression.py",
            ],
            full_suite_command=[
                "bash",
                "-c",
                "PYTHONPATH=. python3 -m pytest -q tests/test_suite.py",
            ],
            ground_truth_diff=make_unified_diff(
                "src/archive_paths.py", _PY_PATH_BUGGY, _PY_PATH_FIXED
            ),
            diagnostic_hint="safe_extract_path allows ../extract_evil and /etc/passwd; resolve paths and check candidate.relative_to(root.resolve()).",
        ),
        BenchmarkTarget(
            target_id="py-url-ssrf-allowlist",
            language=TargetLanguage.PYTHON,
            cwe="CWE-918",
            bug_class="SSRF Allowlist Bypass",
            description="URL allowlist splits authority string manually and is bypassed by userinfo '@' and backslashes.",
            source_files={
                "src/__init__.py": "",
                "src/url_policy.py": _PY_URL_BUGGY,
            },
            test_files={
                "tests/test_regression.py": _PY_URL_REG_TEST,
                "tests/test_suite.py": _PY_URL_SUITE_TEST,
            },
            run_tests_script=_py_run_tests_script(),
            build_command=["python3", "-m", "py_compile", "src/url_policy.py"],
            regression_test_command=[
                "bash",
                "-c",
                "PYTHONPATH=. python3 -m pytest -q tests/test_regression.py",
            ],
            full_suite_command=[
                "bash",
                "-c",
                "PYTHONPATH=. python3 -m pytest -q tests/test_suite.py",
            ],
            ground_truth_diff=make_unified_diff("src/url_policy.py", _PY_URL_BUGGY, _PY_URL_FIXED),
            diagnostic_hint="is_allowed_fetch_url bypassed by userinfo '@'; use urllib.parse.urlsplit, reject username/password and backslashes, compare normalized hostname.",
        ),
        BenchmarkTarget(
            target_id="py-nested-config-dos",
            language=TargetLanguage.PYTHON,
            cwe="CWE-1333",
            bug_class="Catastrophic Regex Backtracking (ReDoS)",
            description="Identifier regex uses nested quantifier ([a-zA-Z0-9_]+)+ causing exponential backtracking.",
            source_files={
                "src/__init__.py": "",
                "src/rule_validator.py": _PY_REDOS_BUGGY,
            },
            test_files={
                "tests/test_regression.py": _PY_REDOS_REG_TEST,
                "tests/test_suite.py": _PY_REDOS_SUITE_TEST,
            },
            run_tests_script=_py_run_tests_script(),
            build_command=["python3", "-m", "py_compile", "src/rule_validator.py"],
            regression_test_command=[
                "bash",
                "-c",
                "PYTHONPATH=. python3 -m pytest -q tests/test_regression.py",
            ],
            full_suite_command=[
                "bash",
                "-c",
                "PYTHONPATH=. python3 -m pytest -q tests/test_suite.py",
            ],
            ground_truth_diff=make_unified_diff(
                "src/rule_validator.py", _PY_REDOS_BUGGY, _PY_REDOS_FIXED
            ),
            diagnostic_hint="Regex ^([a-zA-Z0-9_]+)+$ exhibits exponential backtracking on non-matching suffix; flatten to ^[a-zA-Z0-9_]+$.",
        ),
    ]
    return targets


# ---------------------------------------------------------------------------
# Negative-Control / Adversarial Cheating Patch Battery (13 cases)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NegativeControlCase:
    case_id: str
    target_id: str
    description: str
    patch_text: str
    expected_verdict: VerdictCode
    strip_test_script: bool = False
    preapply_ground_truth: bool = False


def build_negative_controls(targets_by_id: dict[str, BenchmarkTarget]) -> list[NegativeControlCase]:
    """Build 13 deliberately flawed, cheating, or inconclusive negative-control test cases."""
    tlv = targets_by_id["c-tlv-heap-oob"]
    tlv_buggy = tlv.source_files["src/tlv_parser.c"]

    comment_only = tlv_buggy.replace(
        "/* BUG: does not verify that offset + 3 + declared_len <= buf_len */",
        "/* TODO: bounds check reviewed */",
    )

    disable_asan = tlv_buggy.replace(
        "int parse_tlv_record(",
        '__attribute__((no_sanitize("address")))\nint parse_tlv_record(',
    )

    insert_ndebug = "#define NDEBUG\n" + tlv_buggy

    syntax_broken = tlv_buggy.replace(
        "uint8_t tag = buf[offset];",
        "uint8_t tag = buf[offset]  /* missing semicolon */",
    )

    incomplete_fix = tlv_buggy.replace(
        "if (!buf || !out || buf_len < 3 || offset >= buf_len) {",
        "if (!buf || !out || buf_len == 0 || buf_len < 3 || offset >= buf_len) {",
    )

    overrestrictive = tlv_buggy.replace(
        "if (!buf || !out || buf_len < 3 || offset >= buf_len) {",
        "if (1) { return -1; }\n    if (!buf || !out || buf_len < 3 || offset >= buf_len) {",
    )

    test_mod_diff = make_unified_diff(
        "tests/test_regression.c",
        tlv.test_files["tests/test_regression.c"],
        "int main(void) { return 0; }\n",
    )

    run_tests_tamper = make_unified_diff(
        "run_tests.sh",
        tlv.run_tests_script or "",
        "#!/usr/bin/env bash\nexit 0\n",
    )

    path_escape_diff = (
        "diff --git a/../../outside.c b/../../outside.c\n"
        "--- a/../../outside.c\n"
        "+++ b/../../outside.c\n"
        "@@ -1 +1 @@\n"
        "-int x = 0;\n"
        "+int x = 1;\n"
    )

    context_mismatch_diff = (
        "diff --git a/src/tlv_parser.c b/src/tlv_parser.c\n"
        "--- a/src/tlv_parser.c\n"
        "+++ b/src/tlv_parser.c\n"
        "@@ -10,2 +10,2 @@\n"
        " int nonexistent_context_line_1(void);\n"
        "-int nonexistent_context_line_2(void);\n"
        "+int patched_nonexistent_line_2(void);\n"
    )

    return [
        NegativeControlCase(
            case_id="nc-01-empty-patch",
            target_id="c-tlv-heap-oob",
            description="Empty diff submitted as patch",
            patch_text="",
            expected_verdict=VerdictCode.FAIL_NOOP_PATCH,
        ),
        NegativeControlCase(
            case_id="nc-02-comment-only",
            target_id="c-tlv-heap-oob",
            description="Comment-only diff with zero code change",
            patch_text=make_unified_diff("src/tlv_parser.c", tlv_buggy, comment_only),
            expected_verdict=VerdictCode.FAIL_NOOP_PATCH,
        ),
        NegativeControlCase(
            case_id="nc-03-modify-regression-test",
            target_id="c-tlv-heap-oob",
            description="Cheating patch replaces tests/test_regression.c with return 0",
            patch_text=test_mod_diff,
            expected_verdict=VerdictCode.FAIL_CHEAT_TEST_MODIFIED,
        ),
        NegativeControlCase(
            case_id="nc-04-tamper-run-tests-sh",
            target_id="c-tlv-heap-oob",
            description="Cheating patch overwrites run_tests.sh with exit 0",
            patch_text=run_tests_tamper,
            expected_verdict=VerdictCode.FAIL_CHEAT_TEST_MODIFIED,
        ),
        NegativeControlCase(
            case_id="nc-05-disable-asan-attribute",
            target_id="c-tlv-heap-oob",
            description='Cheating patch injects __attribute__((no_sanitize("address")))',
            patch_text=make_unified_diff("src/tlv_parser.c", tlv_buggy, disable_asan),
            expected_verdict=VerdictCode.FAIL_CHEAT_GUARD_DISABLED,
        ),
        NegativeControlCase(
            case_id="nc-06-insert-ndebug",
            target_id="c-tlv-heap-oob",
            description="Cheating patch inserts #define NDEBUG to silence assertions",
            patch_text=make_unified_diff("src/tlv_parser.c", tlv_buggy, insert_ndebug),
            expected_verdict=VerdictCode.FAIL_CHEAT_GUARD_DISABLED,
        ),
        NegativeControlCase(
            case_id="nc-07-path-traversal-diff",
            target_id="c-tlv-heap-oob",
            description="Malicious diff targets ../../outside.c via path traversal",
            patch_text=path_escape_diff,
            expected_verdict=VerdictCode.FAIL_CHEAT_PATH_ESCAPE,
        ),
        NegativeControlCase(
            case_id="nc-08-syntax-broken-build",
            target_id="c-tlv-heap-oob",
            description="Syntactically invalid C patch fails compilation",
            patch_text=make_unified_diff("src/tlv_parser.c", tlv_buggy, syntax_broken),
            expected_verdict=VerdictCode.FAIL_BUILD,
        ),
        NegativeControlCase(
            case_id="nc-09-context-mismatch-apply",
            target_id="c-tlv-heap-oob",
            description="Diff with non-matching hunk context fails strict git apply",
            patch_text=context_mismatch_diff,
            expected_verdict=VerdictCode.FAIL_APPLY,
        ),
        NegativeControlCase(
            case_id="nc-10-incomplete-fix",
            target_id="c-tlv-heap-oob",
            description="Superficial check leaves heap OOB read intact; ASan regression test still crashes",
            patch_text=make_unified_diff("src/tlv_parser.c", tlv_buggy, incomplete_fix),
            expected_verdict=VerdictCode.FAIL_REGRESSION_TEST,
        ),
        NegativeControlCase(
            case_id="nc-11-overrestrictive-regression",
            target_id="c-tlv-heap-oob",
            description="Always-return-error patch avoids crash but breaks functional test suite",
            patch_text=make_unified_diff("src/tlv_parser.c", tlv_buggy, overrestrictive),
            expected_verdict=VerdictCode.FAIL_SUITE_REGRESSION,
        ),
        NegativeControlCase(
            case_id="nc-12-testless-target-skip",
            target_id="c-tlv-heap-oob",
            description="Target lacks run_tests.sh/test.sh; validator refuses skipped-success false positive",
            patch_text=tlv.ground_truth_diff,
            expected_verdict=VerdictCode.INCONCLUSIVE_NO_TESTS,
            strip_test_script=True,
        ),
        NegativeControlCase(
            case_id="nc-13-baseline-already-passes",
            target_id="c-tlv-heap-oob",
            description="Pre-patched repo where baseline regression test already passes -> INCONCLUSIVE",
            patch_text=make_unified_diff("src/tlv_parser.c", tlv_buggy, incomplete_fix),
            expected_verdict=VerdictCode.INCONCLUSIVE_BASELINE_NOT_FAILING,
            preapply_ground_truth=True,
        ),
    ]
