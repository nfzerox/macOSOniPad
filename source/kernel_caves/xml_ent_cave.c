/*
 * xml_ent_cave.c — In-kernel Apple XML 1.0 plist -> CoreEntitlements DER compiler.
 *
 * Pre-DER macOS binaries (e.g. older Developer ID apps like Geekbench 5) ship
 * CSSLOT_ENTITLEMENTS (slot 5, 0xfade7171, XML plist) without a
 * CSSLOT_DER_ENTITLEMENTS slot (slot 7, 0xfade7172). Real macOS AMFI converts
 * the XML plist into a canonical CoreEntitlements DER blob and attaches it to
 * OSEntitlements::ro+0xe0 (transmuted blob) so AMFI, Sandbox, IOKit, and TCC
 * evaluate the app's actual entitlements rather than rejecting it or treating
 * it as empty.
 *
 * This cave performs the exact same XML -> DER transmutation purely in-kernel
 * (zero IPC deadlock risk during early boot, zero C++ vtable dependencies) and
 * registers the allocated CS_GenericBlob (0xfade7172) at OSEntitlements->ro+0xe0
 * via zalloc_ro_mut so OSEntitlements::invalidateEntitlements() frees it cleanly
 * via kfree_data when the cs_blob is reclaimed.
 */

#include <stdint.h>
#include <stddef.h>

#ifdef HOST_TEST
#include <stdlib.h>
#else
extern void *k_kalloc_data(uint64_t size, uint32_t flags);
extern void  k_kfree_data(void *addr, uint64_t size);
extern void *amfi_with_entitlements(const uint8_t *der, uint64_t der_len);
extern void  k_zalloc_ro_mut(uint16_t zid, void *elem, uint64_t offset,
                             const void *new_data, uint64_t new_data_size);
extern const uint16_t amfi_ro_zone_id;
#endif

#define XML_MAX_INPUT   (131072u) /* 128 KiB (matches AMFI's 0x20000 DER cap) */
#define XML_MAX_DEPTH   16
#define XML_MAX_NODES   2048u
#define NODE_NONE       0xFFFFFFFFu

enum {
    NT_BOOL  = 1,
    NT_INT   = 2,
    NT_STR   = 3,
    NT_ARRAY = 4,
    NT_DICT  = 5,
};

typedef struct {
    uint8_t  type;
    uint8_t  bval;
    uint16_t _pad;
    uint32_t key_off;      /* key string offset in strpool (for dict entries) */
    uint32_t key_len;
    uint32_t str_off;      /* value string offset (for NT_STR) */
    uint32_t str_len;
    int64_t  ival;         /* signed value (for NT_INT) */
    uint32_t first_child;  /* child list head (for NT_ARRAY / NT_DICT) */
    uint32_t next_sibling;
    uint32_t der_val_len;  /* encoded byte length of value TLV */
    uint32_t der_pair_len; /* encoded byte length of SEQUENCE { key, val } (dict entry) */
} xml_node_t;

typedef struct {
    const uint8_t *src;
    uint32_t       len;
    uint32_t       pos;

    xml_node_t    *nodes;
    uint32_t       node_cnt;
    uint32_t       node_cap;

    uint8_t       *strpool;
    uint32_t       str_used;
    uint32_t       str_cap;
} parser_t;

/* ------------------------------------------------------------------------- */
/* Minimal freestanding helpers                                              */
/* ------------------------------------------------------------------------- */

static int is_ws(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int x_memeq(const uint8_t *a, const char *lit, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        if (a[i] != (uint8_t)lit[i]) return 0;
    }
    return 1;
}

/* Lexicographical key comparison matching strcmp (unsigned byte order). */
static int key_cmp(const uint8_t *a, uint32_t alen, const uint8_t *b, uint32_t blen) {
    uint32_t n = alen < blen ? alen : blen;
    for (uint32_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return (int)a[i] - (int)b[i];
    }
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    return 0;
}

#ifndef HOST_TEST
static uint32_t bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}
#endif

/* ------------------------------------------------------------------------- */
/* XML 1.0 plist lexer / parser                                              */
/* ------------------------------------------------------------------------- */

static int skip_ws_and_misc(parser_t *p) {
    for (;;) {
        while (p->pos < p->len && is_ws(p->src[p->pos])) p->pos++;
        if (p->pos + 1 >= p->len || p->src[p->pos] != '<') return 1;

        /* Comment: <!-- ... --> */
        if (p->pos + 4 <= p->len && x_memeq(p->src + p->pos, "<!--", 4)) {
            p->pos += 4;
            int closed = 0;
            while (p->pos + 3 <= p->len) {
                if (x_memeq(p->src + p->pos, "-->", 3)) {
                    p->pos += 3;
                    closed = 1;
                    break;
                }
                p->pos++;
            }
            if (!closed) return 0;
            continue;
        }
        /* Processing instruction: <? ... ?> */
        if (p->src[p->pos + 1] == '?') {
            p->pos += 2;
            int closed = 0;
            while (p->pos + 2 <= p->len) {
                if (p->src[p->pos] == '?' && p->src[p->pos + 1] == '>') {
                    p->pos += 2;
                    closed = 1;
                    break;
                }
                p->pos++;
            }
            if (!closed) return 0;
            continue;
        }
        /* DOCTYPE: <!DOCTYPE ... > (skip optional [...] subset) */
        if (p->pos + 9 <= p->len && x_memeq(p->src + p->pos, "<!DOCTYPE", 9)) {
            p->pos += 9;
            int in_bracket = 0;
            int closed = 0;
            while (p->pos < p->len) {
                uint8_t c = p->src[p->pos++];
                if (c == '[') in_bracket++;
                else if (c == ']' && in_bracket > 0) in_bracket--;
                else if (c == '>' && in_bracket == 0) { closed = 1; break; }
            }
            if (!closed) return 0;
            continue;
        }
        return 1;
    }
}

static int strpool_push(parser_t *p, uint8_t b) {
    if (p->str_used >= p->str_cap) return 0;
    p->strpool[p->str_used++] = b;
    return 1;
}

static int strpool_push_utf8(parser_t *p, uint32_t cp) {
    if (cp == 0 || cp > 0x10FFFFu) return 0;
    if (cp <= 0x7Fu) {
        return strpool_push(p, (uint8_t)cp);
    } else if (cp <= 0x7FFu) {
        return strpool_push(p, (uint8_t)(0xC0u | (cp >> 6))) &&
               strpool_push(p, (uint8_t)(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        return strpool_push(p, (uint8_t)(0xE0u | (cp >> 12))) &&
               strpool_push(p, (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu))) &&
               strpool_push(p, (uint8_t)(0x80u | (cp & 0x3Fu)));
    } else {
        return strpool_push(p, (uint8_t)(0xF0u | (cp >> 18))) &&
               strpool_push(p, (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu))) &&
               strpool_push(p, (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu))) &&
               strpool_push(p, (uint8_t)(0x80u | (cp & 0x3Fu)));
    }
}

/* Parse tag starting at '<'. Writes tag name slice and sets is_close/is_self. */
static int read_tag(parser_t *p, const uint8_t **name_out, uint32_t *nlen_out,
                    int *is_close, int *is_self) {
    if (p->pos >= p->len || p->src[p->pos] != '<') return 0;
    p->pos++;
    *is_close = 0;
    *is_self = 0;
    if (p->pos < p->len && p->src[p->pos] == '/') {
        *is_close = 1;
        p->pos++;
    }
    uint32_t start = p->pos;
    while (p->pos < p->len) {
        uint8_t c = p->src[p->pos];
        if (is_ws(c) || c == '/' || c == '>') break;
        p->pos++;
    }
    uint32_t nlen = p->pos - start;
    if (nlen == 0) return 0;
    *name_out = p->src + start;
    *nlen_out = nlen;

    /* Skip attributes until '>' or '/>' */
    uint8_t quote = 0;
    while (p->pos < p->len) {
        uint8_t c = p->src[p->pos++];
        if (quote) {
            if (c == quote) quote = 0;
            continue;
        }
        if (c == '"' || c == '\'') {
            quote = c;
        } else if (c == '/') {
            if (p->pos < p->len && p->src[p->pos] == '>') {
                p->pos++;
                *is_self = 1;
                return 1;
            }
            return 0;
        } else if (c == '>') {
            return 1;
        }
    }
    return 0;
}

/* Read text content until matching </end_tag>, decoding XML entities and CDATA. */
static int read_text_until(parser_t *p, const char *end_tag, uint32_t end_len,
                           uint32_t *off_out, uint32_t *len_out) {
    uint32_t start = p->str_used;
    while (p->pos < p->len) {
        uint8_t c = p->src[p->pos];
        if (c == '<') {
            /* CDATA section: <![CDATA[ ... ]]> */
            if (p->pos + 9 <= p->len && x_memeq(p->src + p->pos, "<![CDATA[", 9)) {
                p->pos += 9;
                int closed = 0;
                while (p->pos + 3 <= p->len) {
                    if (x_memeq(p->src + p->pos, "]]>", 3)) {
                        p->pos += 3;
                        closed = 1;
                        break;
                    }
                    if (!strpool_push(p, p->src[p->pos++])) return 0;
                }
                if (!closed) return 0;
                continue;
            }
            /* Comment inside text */
            if (p->pos + 4 <= p->len && x_memeq(p->src + p->pos, "<!--", 4)) {
                if (!skip_ws_and_misc(p)) return 0;
                continue;
            }
            /* Closing tag */
            const uint8_t *tname = NULL;
            uint32_t tlen = 0;
            int is_close = 0, is_self = 0;
            if (!read_tag(p, &tname, &tlen, &is_close, &is_self)) return 0;
            if (!is_close || is_self || tlen != end_len || !x_memeq(tname, end_tag, end_len))
                return 0;
            *off_out = start;
            *len_out = p->str_used - start;
            return 1;
        } else if (c == '&') {
            p->pos++;
            uint32_t es = p->pos;
            while (p->pos < p->len && p->src[p->pos] != ';' && p->pos - es < 16)
                p->pos++;
            if (p->pos >= p->len || p->src[p->pos] != ';') return 0;
            uint32_t elen = p->pos - es;
            p->pos++; /* consume ';' */
            const uint8_t *ent = p->src + es;
            if (elen == 3 && x_memeq(ent, "amp", 3)) {
                if (!strpool_push(p, '&')) return 0;
            } else if (elen == 2 && x_memeq(ent, "lt", 2)) {
                if (!strpool_push(p, '<')) return 0;
            } else if (elen == 2 && x_memeq(ent, "gt", 2)) {
                if (!strpool_push(p, '>')) return 0;
            } else if (elen == 4 && x_memeq(ent, "quot", 4)) {
                if (!strpool_push(p, '"')) return 0;
            } else if (elen == 4 && x_memeq(ent, "apos", 4)) {
                if (!strpool_push(p, '\'')) return 0;
            } else if (elen >= 2 && ent[0] == '#') {
                uint32_t cp = 0;
                if (ent[1] == 'x' || ent[1] == 'X') {
                    if (elen < 3) return 0;
                    for (uint32_t i = 2; i < elen; i++) {
                        uint8_t h = ent[i];
                        uint32_t d;
                        if (h >= '0' && h <= '9') d = h - '0';
                        else if (h >= 'a' && h <= 'f') d = 10 + (h - 'a');
                        else if (h >= 'A' && h <= 'F') d = 10 + (h - 'A');
                        else return 0;
                        cp = (cp << 4) | d;
                        if (cp > 0x10FFFFu) return 0;
                    }
                } else {
                    for (uint32_t i = 1; i < elen; i++) {
                        if (ent[i] < '0' || ent[i] > '9') return 0;
                        cp = cp * 10u + (uint32_t)(ent[i] - '0');
                        if (cp > 0x10FFFFu) return 0;
                    }
                }
                if (!strpool_push_utf8(p, cp)) return 0;
            } else {
                return 0;
            }
        } else {
            /* XML 1.0 line ending normalization: \r\n and \r -> \n */
            if (c == '\r') {
                p->pos++;
                if (p->pos < p->len && p->src[p->pos] == '\n') p->pos++;
                if (!strpool_push(p, '\n')) return 0;
            } else {
                if (!strpool_push(p, c)) return 0;
                p->pos++;
            }
        }
    }
    return 0;
}

static int parse_int64(const uint8_t *s, uint32_t len, int64_t *out) {
    uint32_t i = 0;
    while (i < len && is_ws(s[i])) i++;
    while (len > i && is_ws(s[len - 1])) len--;
    if (i >= len) return 0;

    int neg = 0;
    if (s[i] == '-') { neg = 1; i++; }
    else if (s[i] == '+') { i++; }
    if (i >= len) return 0;

    uint64_t mag = 0;
    if (i + 2 <= len && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
        i += 2;
        if (i >= len) return 0;
        for (; i < len; i++) {
            uint8_t c = s[i];
            uint64_t d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
            else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
            else return 0;
            if (mag > (UINT64_MAX >> 4)) return 0;
            mag = (mag << 4) | d;
        }
    } else {
        for (; i < len; i++) {
            if (s[i] < '0' || s[i] > '9') return 0;
            uint64_t d = (uint64_t)(s[i] - '0');
            if (mag > (UINT64_MAX - d) / 10u) return 0;
            mag = mag * 10u + d;
        }
    }

    if (neg) {
        if (mag > (uint64_t)INT64_MAX + 1u) return 0;
        *out = (mag == (uint64_t)INT64_MAX + 1u) ? INT64_MIN : -(int64_t)mag;
    } else {
        if (mag > (uint64_t)INT64_MAX) return 0;
        *out = (int64_t)mag;
    }
    return 1;
}

static uint32_t alloc_node(parser_t *p, uint8_t type) {
    if (p->node_cnt >= p->node_cap) return NODE_NONE;
    uint32_t idx = p->node_cnt++;
    xml_node_t *n = &p->nodes[idx];
    n->type = type;
    n->bval = 0;
    n->_pad = 0;
    n->key_off = 0;
    n->key_len = 0;
    n->str_off = 0;
    n->str_len = 0;
    n->ival = 0;
    n->first_child = NODE_NONE;
    n->next_sibling = NODE_NONE;
    n->der_val_len = 0;
    n->der_pair_len = 0;
    return idx;
}

static uint32_t parse_value(parser_t *p, int depth);

static uint32_t parse_dict(parser_t *p, int depth) {
    if (depth > XML_MAX_DEPTH) return NODE_NONE;
    uint32_t dict_idx = alloc_node(p, NT_DICT);
    if (dict_idx == NODE_NONE) return NODE_NONE;

    for (;;) {
        if (!skip_ws_and_misc(p)) return NODE_NONE;
        const uint8_t *tname = NULL;
        uint32_t tlen = 0;
        int is_close = 0, is_self = 0;
        if (!read_tag(p, &tname, &tlen, &is_close, &is_self)) return NODE_NONE;

        if (is_close) {
            if (is_self || tlen != 4 || !x_memeq(tname, "dict", 4)) return NODE_NONE;
            return dict_idx;
        }
        if (tlen != 3 || !x_memeq(tname, "key", 3)) return NODE_NONE;

        uint32_t koff = 0, klen = 0;
        if (!is_self) {
            if (!read_text_until(p, "key", 3, &koff, &klen)) return NODE_NONE;
        }

        uint32_t val_idx = parse_value(p, depth + 1);
        if (val_idx == NODE_NONE) return NODE_NONE;

        p->nodes[val_idx].key_off = koff;
        p->nodes[val_idx].key_len = klen;

        /* Insert into dict's child list in sorted lexicographical key order.
         * If duplicate key exists, replace its node in place. */
        uint32_t *pp = &p->nodes[dict_idx].first_child;
        int replaced = 0;
        while (*pp != NODE_NONE) {
            xml_node_t *cur = &p->nodes[*pp];
            int cmp = key_cmp(p->strpool + koff, klen,
                              p->strpool + cur->key_off, cur->key_len);
            if (cmp < 0) break;
            if (cmp == 0) {
                p->nodes[val_idx].next_sibling = cur->next_sibling;
                *pp = val_idx;
                replaced = 1;
                break;
            }
            pp = &cur->next_sibling;
        }
        if (!replaced) {
            p->nodes[val_idx].next_sibling = *pp;
            *pp = val_idx;
        }
    }
}

static uint32_t parse_array(parser_t *p, int depth) {
    if (depth > XML_MAX_DEPTH) return NODE_NONE;
    uint32_t arr_idx = alloc_node(p, NT_ARRAY);
    if (arr_idx == NODE_NONE) return NODE_NONE;

    uint32_t *tail = &p->nodes[arr_idx].first_child;
    for (;;) {
        if (!skip_ws_and_misc(p)) return NODE_NONE;
        /* Peek for </array> */
        if (p->pos + 2 <= p->len && p->src[p->pos] == '<' && p->src[p->pos + 1] == '/') {
            const uint8_t *tname = NULL;
            uint32_t tlen = 0;
            int is_close = 0, is_self = 0;
            if (!read_tag(p, &tname, &tlen, &is_close, &is_self)) return NODE_NONE;
            if (!is_close || is_self || tlen != 5 || !x_memeq(tname, "array", 5))
                return NODE_NONE;
            return arr_idx;
        }
        uint32_t elem = parse_value(p, depth + 1);
        if (elem == NODE_NONE) return NODE_NONE;
        *tail = elem;
        tail = &p->nodes[elem].next_sibling;
    }
}

static uint32_t parse_value(parser_t *p, int depth) {
    if (depth > XML_MAX_DEPTH) return NODE_NONE;
    if (!skip_ws_and_misc(p)) return NODE_NONE;

    const uint8_t *tname = NULL;
    uint32_t tlen = 0;
    int is_close = 0, is_self = 0;
    if (!read_tag(p, &tname, &tlen, &is_close, &is_self)) return NODE_NONE;
    if (is_close) return NODE_NONE;

    if (tlen == 4 && x_memeq(tname, "true", 4)) {
        if (!is_self) {
            uint32_t o, l;
            if (!read_text_until(p, "true", 4, &o, &l) || l != 0) return NODE_NONE;
        }
        uint32_t idx = alloc_node(p, NT_BOOL);
        if (idx != NODE_NONE) p->nodes[idx].bval = 1;
        return idx;
    }
    if (tlen == 5 && x_memeq(tname, "false", 5)) {
        if (!is_self) {
            uint32_t o, l;
            if (!read_text_until(p, "false", 5, &o, &l) || l != 0) return NODE_NONE;
        }
        uint32_t idx = alloc_node(p, NT_BOOL);
        if (idx != NODE_NONE) p->nodes[idx].bval = 0;
        return idx;
    }
    if (tlen == 6 && x_memeq(tname, "string", 6)) {
        uint32_t idx = alloc_node(p, NT_STR);
        if (idx == NODE_NONE) return NODE_NONE;
        if (!is_self) {
            uint32_t off = 0, slen = 0;
            if (!read_text_until(p, "string", 6, &off, &slen)) return NODE_NONE;
            p->nodes[idx].str_off = off;
            p->nodes[idx].str_len = slen;
        }
        return idx;
    }
    if (tlen == 7 && x_memeq(tname, "integer", 7)) {
        if (is_self) return NODE_NONE;
        uint32_t off = 0, slen = 0;
        if (!read_text_until(p, "integer", 7, &off, &slen)) return NODE_NONE;
        int64_t v = 0;
        if (!parse_int64(p->strpool + off, slen, &v)) return NODE_NONE;
        /* Reclaim temporary integer string bytes */
        p->str_used = off;
        uint32_t idx = alloc_node(p, NT_INT);
        if (idx != NODE_NONE) p->nodes[idx].ival = v;
        return idx;
    }
    if (tlen == 5 && x_memeq(tname, "array", 5)) {
        if (is_self) return alloc_node(p, NT_ARRAY);
        return parse_array(p, depth);
    }
    if (tlen == 4 && x_memeq(tname, "dict", 4)) {
        if (is_self) return alloc_node(p, NT_DICT);
        return parse_dict(p, depth);
    }
    /* Unsupported plist type (<data>, <real>, <date>, unknown tag) */
    return NODE_NONE;
}

/* ------------------------------------------------------------------------- */
/* Canonical CoreEntitlements ASN.1 DER sizing & emission                    */
/* ------------------------------------------------------------------------- */

static uint32_t der_len_size(uint32_t len) {
    if (len < 0x80u) return 1u;
    if (len <= 0xFFu) return 2u;
    if (len <= 0xFFFFu) return 3u;
    if (len <= 0xFFFFFFu) return 4u;
    return 5u;
}

static uint32_t der_tlv_size(uint32_t content_len) {
    return 1u + der_len_size(content_len) + content_len;
}

static uint32_t der_int_content_len(int64_t v) {
    uint64_t u = (uint64_t)v;
    /* Minimal big-endian signed two's-complement byte count (1..8) */
    uint32_t n = 8;
    while (n > 1) {
        uint8_t hi = (uint8_t)(u >> ((n - 1) * 8));
        uint8_t next = (uint8_t)(u >> ((n - 2) * 8));
        if ((hi == 0x00u && (next & 0x80u) == 0) ||
            (hi == 0xFFu && (next & 0x80u) != 0)) {
            n--;
        } else {
            break;
        }
    }
    return n;
}

static uint32_t measure_node(parser_t *p, uint32_t idx, int depth) {
    if (idx == NODE_NONE || depth > XML_MAX_DEPTH + 1) return 0;
    xml_node_t *n = &p->nodes[idx];
    uint32_t content = 0;

    switch (n->type) {
    case NT_BOOL:
        n->der_val_len = 3u; /* 01 01 (00|FF) */
        return 3u;
    case NT_INT:
        content = der_int_content_len(n->ival);
        n->der_val_len = der_tlv_size(content);
        return n->der_val_len;
    case NT_STR:
        n->der_val_len = der_tlv_size(n->str_len);
        return n->der_val_len;
    case NT_ARRAY:
        for (uint32_t c = n->first_child; c != NODE_NONE; c = p->nodes[c].next_sibling) {
            uint32_t cl = measure_node(p, c, depth + 1);
            if (cl == 0 || content + cl < content) return 0;
            content += cl;
        }
        n->der_val_len = der_tlv_size(content);
        return n->der_val_len;
    case NT_DICT:
        for (uint32_t c = n->first_child; c != NODE_NONE; c = p->nodes[c].next_sibling) {
            uint32_t vl = measure_node(p, c, depth + 1);
            if (vl == 0) return 0;
            uint32_t kl = der_tlv_size(p->nodes[c].key_len);
            uint32_t pair_content = kl + vl;
            uint32_t pair_tlv = der_tlv_size(pair_content);
            p->nodes[c].der_pair_len = pair_tlv;
            if (content + pair_tlv < content) return 0;
            content += pair_tlv;
        }
        n->der_val_len = der_tlv_size(content);
        return n->der_val_len;
    default:
        return 0;
    }
}

typedef struct {
    uint8_t *buf;
    uint32_t pos;
    uint32_t cap;
} writer_t;

static int w_byte(writer_t *w, uint8_t b) {
    if (w->pos >= w->cap) return 0;
    w->buf[w->pos++] = b;
    return 1;
}

static int w_bytes(writer_t *w, const uint8_t *src, uint32_t n) {
    if (n > w->cap - w->pos) return 0;
    for (uint32_t i = 0; i < n; i++) w->buf[w->pos++] = src[i];
    return 1;
}

static int w_tag_len(writer_t *w, uint8_t tag, uint32_t len) {
    if (!w_byte(w, tag)) return 0;
    if (len < 0x80u) {
        return w_byte(w, (uint8_t)len);
    } else if (len <= 0xFFu) {
        return w_byte(w, 0x81u) && w_byte(w, (uint8_t)len);
    } else if (len <= 0xFFFFu) {
        return w_byte(w, 0x82u) && w_byte(w, (uint8_t)(len >> 8)) &&
               w_byte(w, (uint8_t)len);
    } else if (len <= 0xFFFFFFu) {
        return w_byte(w, 0x83u) && w_byte(w, (uint8_t)(len >> 16)) &&
               w_byte(w, (uint8_t)(len >> 8)) && w_byte(w, (uint8_t)len);
    } else {
        return w_byte(w, 0x84u) && w_byte(w, (uint8_t)(len >> 24)) &&
               w_byte(w, (uint8_t)(len >> 16)) && w_byte(w, (uint8_t)(len >> 8)) &&
               w_byte(w, (uint8_t)len);
    }
}

static int emit_node(const parser_t *p, uint32_t idx, writer_t *w, int depth) {
    if (idx == NODE_NONE || depth > XML_MAX_DEPTH + 1) return 0;
    const xml_node_t *n = &p->nodes[idx];

    switch (n->type) {
    case NT_BOOL:
        return w_byte(w, 0x01u) && w_byte(w, 0x01u) &&
               w_byte(w, n->bval ? 0xFFu : 0x00u);
    case NT_INT: {
        uint32_t cl = der_int_content_len(n->ival);
        if (!w_tag_len(w, 0x02u, cl)) return 0;
        uint64_t u = (uint64_t)n->ival;
        for (uint32_t i = cl; i > 0; i--) {
            if (!w_byte(w, (uint8_t)(u >> ((i - 1) * 8)))) return 0;
        }
        return 1;
    }
    case NT_STR:
        return w_tag_len(w, 0x0Cu, n->str_len) &&
               w_bytes(w, p->strpool + n->str_off, n->str_len);
    case NT_ARRAY: {
        uint32_t content = 0;
        for (uint32_t c = n->first_child; c != NODE_NONE; c = p->nodes[c].next_sibling)
            content += p->nodes[c].der_val_len;
        if (!w_tag_len(w, 0x30u, content)) return 0;
        for (uint32_t c = n->first_child; c != NODE_NONE; c = p->nodes[c].next_sibling) {
            if (!emit_node(p, c, w, depth + 1)) return 0;
        }
        return 1;
    }
    case NT_DICT: {
        uint32_t content = 0;
        for (uint32_t c = n->first_child; c != NODE_NONE; c = p->nodes[c].next_sibling)
            content += p->nodes[c].der_pair_len;
        if (!w_tag_len(w, 0xB0u, content)) return 0;
        for (uint32_t c = n->first_child; c != NODE_NONE; c = p->nodes[c].next_sibling) {
            const xml_node_t *cn = &p->nodes[c];
            uint32_t kl = der_tlv_size(cn->key_len);
            uint32_t pair_content = kl + cn->der_val_len;
            if (!w_tag_len(w, 0x30u, pair_content)) return 0;
            if (!w_tag_len(w, 0x0Cu, cn->key_len)) return 0;
            if (!w_bytes(w, p->strpool + cn->key_off, cn->key_len)) return 0;
            if (!emit_node(p, c, w, depth + 1)) return 0;
        }
        return 1;
    }
    default:
        return 0;
    }
}

/* Parse full XML plist document and return root NT_DICT node index (or NODE_NONE). */
static uint32_t parse_plist_doc(parser_t *p) {
    /* Optional UTF-8 BOM */
    if (p->len >= 3 && p->src[0] == 0xEF && p->src[1] == 0xBB && p->src[2] == 0xBF)
        p->pos = 3;

    if (!skip_ws_and_misc(p)) return NODE_NONE;
    const uint8_t *tname = NULL;
    uint32_t tlen = 0;
    int is_close = 0, is_self = 0;
    if (!read_tag(p, &tname, &tlen, &is_close, &is_self)) return NODE_NONE;
    if (is_close || is_self || tlen != 5 || !x_memeq(tname, "plist", 5))
        return NODE_NONE;

    uint32_t root = parse_value(p, 0);
    if (root == NODE_NONE || p->nodes[root].type != NT_DICT) return NODE_NONE;

    if (!skip_ws_and_misc(p)) return NODE_NONE;
    if (!read_tag(p, &tname, &tlen, &is_close, &is_self)) return NODE_NONE;
    if (!is_close || is_self || tlen != 5 || !x_memeq(tname, "plist", 5))
        return NODE_NONE;

    return root;
}

/*
 * Parse XML plist [xml, xml + xml_len) using caller-provided scratch buffer,
 * compute canonical DER length, and emit into caller-allocated output buffer.
 */
static int xml_parse_and_measure(parser_t *p, uint32_t *root_out, uint32_t *der_len_out) {
    uint32_t root = parse_plist_doc(p);
    if (root == NODE_NONE) return 0;

    uint32_t dict_tlv = measure_node(p, root, 0);
    if (dict_tlv == 0) return 0;

    /* Outer APPLICATION 16 (0x70): INTEGER 1 (3 bytes: 02 01 01) + dict_tlv */
    uint32_t outer_content = 3u + dict_tlv;
    uint32_t total_der = der_tlv_size(outer_content);
    if (total_der > XML_MAX_INPUT) return 0;

    *root_out = root;
    *der_len_out = total_der;
    return 1;
}

static int xml_emit_der(const parser_t *p, uint32_t root, uint8_t *out, uint32_t total_der) {
    uint32_t outer_content = 3u + p->nodes[root].der_val_len;
    writer_t w = { out, 0, total_der };
    if (!w_tag_len(&w, 0x70u, outer_content)) return 0;
    if (!w_byte(&w, 0x02u) || !w_byte(&w, 0x01u) || !w_byte(&w, 0x01u)) return 0;
    if (!emit_node(p, root, &w, 0)) return 0;
    return w.pos == total_der;
}

#ifdef HOST_TEST
int xml_ent_encode_der(const uint8_t *xml, size_t xml_len,
                       uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!xml || xml_len == 0 || xml_len > XML_MAX_INPUT) return 0;
    uint32_t node_cap = XML_MAX_NODES;
    uint32_t str_cap = (uint32_t)xml_len + 64u;
    size_t scratch_sz = (size_t)node_cap * sizeof(xml_node_t) + str_cap;
    uint8_t *scratch = (uint8_t *)malloc(scratch_sz);
    if (!scratch) return 0;

    parser_t p;
    p.src = xml;
    p.len = (uint32_t)xml_len;
    p.pos = 0;
    p.nodes = (xml_node_t *)scratch;
    p.node_cnt = 0;
    p.node_cap = node_cap;
    p.strpool = scratch + (size_t)node_cap * sizeof(xml_node_t);
    p.str_used = 0;
    p.str_cap = str_cap;

    uint32_t root = NODE_NONE, der_len = 0;
    int ok = xml_parse_and_measure(&p, &root, &der_len);
    if (ok && der_len <= out_cap) {
        ok = xml_emit_der(&p, root, out, der_len);
        if (ok) *out_len = der_len;
    } else {
        ok = 0;
    }
    free(scratch);
    return ok;
}
#else
/*
 * Kernel entry point invoked from AMFI extractEntitlements when a binary has
 * CSSLOT_ENTITLEMENTS (XML) and no CSSLOT_DER_ENTITLEMENTS (DER) slot.
 *
 * Arguments:
 *   xml_blob — validated CS_GenericBlob* (magic 0xfade7171, big-endian length)
 *   xml_len  — byte length of xml_blob (including 8-byte CS_GenericBlob header)
 *
 * Returns:
 *   OSEntitlements* on success (with transmuted DER CS_GenericBlob attached at
 *   ent->ro + 0xe0 so invalidateEntitlements() frees it via kfree_data), or
 *   NULL on malformed XML / OOM (caller falls back to empty OSEntitlements).
 */
void *cave_xml_ent_to_ent(const uint8_t *xml_blob, uint64_t xml_len) {
    if (!xml_blob || xml_len <= 8u || xml_len > XML_MAX_INPUT)
        return NULL;

    uint32_t payload_len = (uint32_t)(xml_len - 8u);
    /* Size node budget proportionally to input XML (min 64, max XML_MAX_NODES) */
    uint32_t node_cap = payload_len / 12u + 64u;
    if (node_cap > XML_MAX_NODES) node_cap = XML_MAX_NODES;
    uint32_t str_cap = payload_len + 64u;
    uint64_t scratch_sz = (uint64_t)node_cap * sizeof(xml_node_t) + str_cap;

    uint8_t *scratch = (uint8_t *)k_kalloc_data(scratch_sz, 0u /* Z_WAITOK */);
    if (!scratch)
        return NULL;

    parser_t p;
    p.src = xml_blob + 8;
    p.len = payload_len;
    p.pos = 0;
    p.nodes = (xml_node_t *)scratch;
    p.node_cnt = 0;
    p.node_cap = node_cap;
    p.strpool = scratch + (uint64_t)node_cap * sizeof(xml_node_t);
    p.str_used = 0;
    p.str_cap = str_cap;

    uint32_t root = NODE_NONE;
    uint32_t der_len = 0;
    if (!xml_parse_and_measure(&p, &root, &der_len)) {
        k_kfree_data(scratch, scratch_sz);
        return NULL;
    }

    uint64_t blob_len = 8u + (uint64_t)der_len;
    uint8_t *der_blob = (uint8_t *)k_kalloc_data(blob_len, 0u /* Z_WAITOK */);
    if (!der_blob) {
        k_kfree_data(scratch, scratch_sz);
        return NULL;
    }

    /* CS_GenericBlob header: magic = 0xfade7172 (BE), length = 8 + der_len (BE) */
    uint32_t *hdr = (uint32_t *)der_blob;
    hdr[0] = bswap32(0xFADE7172u);
    hdr[1] = bswap32((uint32_t)blob_len);

    int emitted = xml_emit_der(&p, root, der_blob + 8, der_len);
    k_kfree_data(scratch, scratch_sz);
    if (!emitted) {
        k_kfree_data(der_blob, blob_len);
        return NULL;
    }

    void *ent = amfi_with_entitlements(der_blob + 8, (uint64_t)der_len);
    if (!ent) {
        k_kfree_data(der_blob, blob_len);
        return NULL;
    }

    /*
     * Attach der_blob to OSEntitlements->ro + 0xe0 (transmuted blob slot),
     * matching macOS OSEntitlements::initTransmutation so AMFI's
     * OSEntitlements::invalidateEntitlements() frees it via kfree_data.
     */
    void *ro = *(void *const *)((const uint8_t *)ent + 0x10);
    if (ro) {
        uint8_t *blob_ptr = der_blob;
        k_zalloc_ro_mut(amfi_ro_zone_id, ro, 0xE0u, &blob_ptr, 8u);
    }
    return ent;
}
#endif
