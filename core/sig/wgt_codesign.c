/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_codesign.c - Apple code signatures in Mach-O images: the SuperBlob,
 * CodeDirectories, page and component hashes, the CMS signature over the
 * CodeDirectory, and Apple's hash-agility attributes.
 *
 * References: xnu osfmk/kern/cs_blobs.h (blob layouts and constants) and
 * Security's libsecurity_codesigning (codedirectory.cpp checkIntegrity,
 * StaticCode.cpp loadCodeDirectories, validateDirectory, and
 * verifySignature), which this follows.
 */
#include "wgt/wgt_codesign.h"
#include "wgt/wgt_checked.h"
#include "wgt/wgt_der.h"
#include "wgt/wgt_macho.h"
#include "wgt/wgt_x509.h"
#include "wgt_sig_int.h"

#define READ_CHUNK (64u * 1024u)

#define CSMAGIC_EMBEDDED_SIGNATURE 0xFADE0CC0u
#define CSMAGIC_CODEDIRECTORY      0xFADE0C02u
#define CSMAGIC_BLOBWRAPPER        0xFADE0B01u

#define CSSLOT_CODEDIRECTORY   0x0000u
#define CSSLOT_ALTERNATE       0x1000u /* first alternate CodeDirectory */
#define CSSLOT_ALTERNATE_LIMIT 0x1005u
#define CSSLOT_SIGNATURESLOT   0x10000u

#define SLOT_INFO      1u
#define SLOT_RESOURCES 3u
#define SLOT_TOP_DIR   4u
#define SLOT_MAX       11u /* special slots macOS knows of */

#define CD_EARLIEST 0x20001u
#define CD_LIMIT    0x2F000u /* compatibilityLimit */
#define CD_SCATTER  0x20100u
#define CD_TEAM     0x20200u
#define CD_LIMIT64  0x20300u
#define CD_EXECSEG  0x20400u
#define CD_RUNTIME  0x20500u
#define CD_LINKAGE  0x20600u

#define CDHASH_LEN 20u /* CS_CDHASH_LEN */

static const uint8_t oid_kp_code_signing[] = { /* 1.3.6.1.5.5.7.3.3 */
    0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
static const uint8_t oid_cdhashes_plist[] = { /* 1.2.840.113635.100.9.1 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x09, 0x01 };
static const uint8_t oid_cdhashes_v2[] = { /* 1.2.840.113635.100.9.2 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x09, 0x02 };
static const uint8_t oid_sha1[] = { 0x2B, 0x0E, 0x03, 0x02, 0x1A };
static const uint8_t oid_sha256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
static const uint8_t oid_sha384[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };

/* One CodeDirectory, as views into the signature. */
typedef struct cd_view {
    wgt_span blob;      /* the whole blob */
    uint32_t slot;
    uint32_t version;
    uint32_t flags;
    uint32_t hash_off;
    uint32_t ident_off;
    uint32_t team_off;  /* 0 when there is none */
    uint32_t n_special;
    uint32_t n_code;
    uint64_t limit;     /* codeLimit, or codeLimit64 when set */
    uint8_t hash_size;
    uint8_t hash_type;
    uint8_t platform;
    uint8_t page_shift;
    uint32_t runtime;
    uint64_t exec_flags;
    wgt_hash_alg alg;   /* WGT_HASH_NONE: a hash type this does not know */
    size_t digest_len;
    uint8_t digest[WGT_HASH_MAX_SIZE]; /* hash of the whole blob */
} cd_view;

/* Working state, taken from the allocator. */
typedef struct cs_work {
    cd_view cds[WGT_CS_MAX_CDS];
    uint32_t ncd;
    wgt_span comps[SLOT_MAX + 1]; /* components by special slot number */
    wgt_span cms;                 /* the CMS blob's DER, empty when absent or empty */
    bool have_cms;
    uint8_t md[WGT_HASH_MAX_SIZE];
    uint8_t decoded[WGT_HASH_MAX_SIZE];
    wgt_x509 signer;
} cs_work;

#define CHECK(expr)                                                            \
    do {                                                                       \
        wgt_status check_st_ = (expr);                                         \
        if (WGT_FAILED(check_st_))                                             \
            return check_st_;                                                  \
    } while (0)

wgt_hash_alg wgt_codesign_hash_alg(uint32_t type)
{
    switch (type) {
    case WGT_CS_HASH_SHA1:             return WGT_HASH_SHA1;
    case WGT_CS_HASH_SHA256:           return WGT_HASH_SHA256;
    case WGT_CS_HASH_SHA256_TRUNCATED: return WGT_HASH_SHA256;
    case WGT_CS_HASH_SHA384:           return WGT_HASH_SHA384;
    default:                           return WGT_HASH_NONE;
    }
}

/* The slot size each hash type uses. */
static size_t type_size(uint32_t type)
{
    return type == WGT_CS_HASH_SHA256_TRUNCATED ? 20u : wgt_hash_size(wgt_codesign_hash_alg(type));
}

static bool all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (p[i] != 0)
            return false;
    return true;
}

/* ---- SuperBlob and CodeDirectories ------------------------------------- */

/* The blob at off of the SuperBlob sb: a magic and a length that covers it. */
static wgt_status blob_at(wgt_span sb, uint32_t off, wgt_span *blob)
{
    uint32_t len;

    if (!wgt_rd_be32(sb, (size_t)off + 4u, &len) || len < 8u || !wgt_span_sub(sb, off, len, blob))
        return WGT_E_MALFORMED;
    return WGT_OK;
}

/* Indexes the SuperBlob's blobs by slot. */
static wgt_status parse_superblob(wgt_span sig, cs_work *w, wgt_codesign *out, wgt_span *cd0,
                                  wgt_span *alts)
{
    uint32_t magic, length, count, i, type, off, bm = 0;
    wgt_span sb, blob;

    if (!wgt_rd_be32(sig, 0, &magic) || !wgt_rd_be32(sig, 4, &length) ||
        !wgt_rd_be32(sig, 8, &count))
        return WGT_E_MALFORMED;
    if (magic != CSMAGIC_EMBEDDED_SIGNATURE || length < 12u || length > sig.len ||
        count > (length - 12u) / 8u)
        return WGT_E_MALFORMED;
    sb = wgt_span_make(sig.p, length);
    out->blobs = count;
    for (i = 0; i < count; i++) {
        if (!wgt_rd_be32(sb, 12u + 8u * i, &type) || !wgt_rd_be32(sb, 16u + 8u * i, &off))
            return WGT_E_MALFORMED;
        CHECK(blob_at(sb, off, &blob));
        (void)wgt_rd_be32(blob, 0, &bm);
        if (type == CSSLOT_CODEDIRECTORY) {
            if (cd0->len != 0)
                return WGT_E_MALFORMED;
            *cd0 = blob;
        } else if (type >= CSSLOT_ALTERNATE && type < CSSLOT_ALTERNATE_LIMIT) {
            if (alts[type - CSSLOT_ALTERNATE].len != 0)
                return WGT_E_MALFORMED;
            alts[type - CSSLOT_ALTERNATE] = blob;
        } else if (type == CSSLOT_SIGNATURESLOT) {
            if (w->have_cms || bm != CSMAGIC_BLOBWRAPPER)
                return WGT_E_MALFORMED;
            w->have_cms = true;
            w->cms = wgt_span_make(blob.p + 8, blob.len - 8u);
        } else if (type >= 1u && type <= SLOT_MAX) {
            if (w->comps[type].len != 0)
                return WGT_E_MALFORMED;
            w->comps[type] = blob;
        }
    }
    return WGT_OK;
}

/* The CodeDirectory header size for a version. */
static uint32_t cd_header(uint32_t v)
{
    return v >= CD_LINKAGE ? 108u
           : v >= CD_RUNTIME ? 96u
           : v >= CD_EXECSEG ? 88u
           : v >= CD_LIMIT64 ? 64u
           : v >= CD_TEAM    ? 52u
           : v >= CD_SCATTER ? 48u
                             : 44u;
}

/* True when a NUL-terminated string starts at off inside blob. */
static bool string_at(wgt_span blob, uint32_t off)
{
    size_t i;

    for (i = off; i < blob.len; i++)
        if (blob.p[i] == 0)
            return true;
    return false;
}

/* Reads and checks a CodeDirectory as checkIntegrity does. */
static wgt_status parse_cd(wgt_span blob, uint32_t slot, cd_view *c)
{
    uint64_t lim64 = 0, sp, end;
    uint32_t magic, lim32, scatter = 0;

    wgt_memset(c, 0, sizeof *c);
    c->blob = blob;
    c->slot = slot;
    (void)wgt_rd_be32(blob, 0, &magic);
    if (magic != CSMAGIC_CODEDIRECTORY || blob.len < 44u)
        return WGT_E_MALFORMED;
    (void)wgt_rd_be32(blob, 8, &c->version);
    (void)wgt_rd_be32(blob, 12, &c->flags);
    (void)wgt_rd_be32(blob, 16, &c->hash_off);
    (void)wgt_rd_be32(blob, 20, &c->ident_off);
    (void)wgt_rd_be32(blob, 24, &c->n_special);
    (void)wgt_rd_be32(blob, 28, &c->n_code);
    (void)wgt_rd_be32(blob, 32, &lim32);
    (void)wgt_rd_u8(blob, 36, &c->hash_size);
    (void)wgt_rd_u8(blob, 37, &c->hash_type);
    (void)wgt_rd_u8(blob, 38, &c->platform);
    (void)wgt_rd_u8(blob, 39, &c->page_shift);
    if (c->version < CD_EARLIEST || c->version > CD_LIMIT)
        return WGT_E_UNSUPPORTED;
    if (blob.len < cd_header(c->version))
        return WGT_E_MALFORMED;
    if (c->version >= CD_SCATTER)
        (void)wgt_rd_be32(blob, 44, &scatter);
    if (c->version >= CD_TEAM)
        (void)wgt_rd_be32(blob, 48, &c->team_off);
    if (c->version >= CD_LIMIT64)
        (void)wgt_rd_be64(blob, 56, &lim64);
    if (c->version >= CD_EXECSEG)
        (void)wgt_rd_be64(blob, 80, &c->exec_flags);
    if (c->version >= CD_RUNTIME)
        (void)wgt_rd_be32(blob, 88, &c->runtime);
    c->limit = lim64 != 0 ? lim64 : lim32;

    if (!string_at(blob, c->ident_off) || (c->team_off != 0 && !string_at(blob, c->team_off)))
        return WGT_E_MALFORMED;
    c->alg = wgt_codesign_hash_alg(c->hash_type);
    if (c->alg != WGT_HASH_NONE && c->hash_size != type_size(c->hash_type))
        return WGT_E_MALFORMED;
    if (c->hash_size == 0)
        return WGT_E_MALFORMED;
    /* The special slots sit below hashOffset, the code slots from it. */
    sp = (uint64_t)c->n_special * c->hash_size;
    end = (uint64_t)c->hash_off + (uint64_t)c->n_code * c->hash_size;
    if (sp > c->hash_off || end > blob.len)
        return WGT_E_MALFORMED;
    if (scatter != 0)
        return WGT_E_UNSUPPORTED; /* scatter lists (never seen in the wild since 2010) */
    if (c->page_shift != 0) {
        if (c->page_shift > 31u)
            return WGT_E_UNSUPPORTED;
        if (c->limit == 0 || ((c->limit - 1u) >> c->page_shift) + 1u != c->n_code)
            return WGT_E_MALFORMED;
    } else if (c->n_code != (c->limit > 0 ? 1u : 0u)) {
        return WGT_E_MALFORMED;
    }
    return WGT_OK;
}

/* Hash priority, as bestHashOf ranks types: SHA-384, SHA-256, truncated, SHA-1. */
static unsigned type_rank(uint32_t type)
{
    switch (type) {
    case WGT_CS_HASH_SHA384:           return 4;
    case WGT_CS_HASH_SHA256:           return 3;
    case WGT_CS_HASH_SHA256_TRUNCATED: return 2;
    case WGT_CS_HASH_SHA1:             return 1;
    default:                           return 0;
    }
}

/* Reads every CodeDirectory, hashes each, and picks the best. */
static wgt_status load_cds(cs_work *w, wgt_span cd0, const wgt_span *alts,
                           const wgt_ac_params *p, const wgt_alloc *a, wgt_codesign *out,
                           const cd_view **best)
{
    uint32_t i, j;
    cd_view *c;

    *best = NULL;
    if (cd0.len == 0)
        return WGT_E_MALFORMED; /* a SuperBlob without a CodeDirectory */
    for (i = 0; i <= CSSLOT_ALTERNATE_LIMIT - CSSLOT_ALTERNATE; i++) {
        wgt_span b = i == 0 ? cd0 : alts[i - 1];
        if (b.len == 0)
            break; /* alternates end at the first missing slot */
        c = &w->cds[w->ncd];
        CHECK(parse_cd(b, i == 0 ? CSSLOT_CODEDIRECTORY : CSSLOT_ALTERNATE + i - 1, c));
        out->cd_types[w->ncd] = c->hash_type;
        for (j = 0; j < w->ncd; j++)
            if (w->cds[j].hash_type == c->hash_type)
                return WGT_E_MALFORMED; /* two CodeDirectories of one type */
        w->ncd++;
        if (c->alg == WGT_HASH_NONE)
            continue;
        c->digest_len = wgt_hash_size(c->alg);
        CHECK(wgt_hash_span(p->hash, a, c->alg, c->blob, c->digest, sizeof c->digest));
        if (*best == NULL || type_rank(c->hash_type) > type_rank((*best)->hash_type))
            *best = c;
    }
    out->cd_count = w->ncd;
    return *best == NULL ? WGT_E_UNSUPPORTED : WGT_OK;
}

/* ---- Hashing the image ------------------------------------------------- */

typedef struct hasher {
    const wgt_reader *r;
    const wgt_hash_provider *hp;
    void *state;
    uint8_t *buf;
} hasher;

/* Hashes len bytes of r at off into md. */
static wgt_status hash_range(const hasher *h, wgt_hash_alg alg, uint64_t off, uint64_t len,
                             uint8_t *md)
{
    const wgt_hash_provider *hp = h->hp;
    wgt_status st;
    size_t n;

    st = hp->init_fn(hp->ctx, h->state, alg);
    if (WGT_FAILED(st))
        return st;
    while (len != 0) {
        n = len < READ_CHUNK ? (size_t)len : READ_CHUNK;
        st = wgt_reader_read_exact(h->r, off, h->buf, n);
        if (WGT_SUCCEEDED(st))
            st = hp->update_fn(hp->ctx, h->state, h->buf, n);
        if (WGT_FAILED(st)) {
            hp->abort_fn(hp->ctx, h->state);
            return st;
        }
        off += n;
        len -= n;
    }
    return hp->final_fn(hp->ctx, h->state, md, WGT_HASH_MAX_SIZE);
}

/* Checks each code page against its slot in c. */
static wgt_status check_pages(const hasher *h, uint64_t base, uint64_t size, const cd_view *c,
                              uint8_t *md, uint32_t *bad)
{
    uint64_t page = c->page_shift != 0 ? (uint64_t)1 << c->page_shift : c->limit, start, n;
    uint32_t i;

    if (c->limit > size)
        return WGT_E_TRUNCATED;
    for (i = 0; i < c->n_code; i++) {
        start = (uint64_t)i * page;
        n = c->limit - start < page ? c->limit - start : page;
        CHECK(hash_range(h, c->alg, base + start, n, md));
        if (wgt_memcmp(md, c->blob.p + c->hash_off + (size_t)i * c->hash_size, c->hash_size) != 0) {
            *bad = i;
            return WGT_E_BAD_SIGNATURE;
        }
    }
    return WGT_OK;
}

/* The hash in special slot k of c. */
static const uint8_t *special(const cd_view *c, uint32_t k)
{
    return c->blob.p + c->hash_off - (size_t)k * c->hash_size;
}

/*
 * Checks the special slots of c. Components carried in the signature must
 * match a filled slot; a component whose slot is empty is not bound and
 * so ignored, as macOS ignores it. Slot 1 is checked against the embedded
 * Info.plist when there is one; slots 1, 3, and 4 otherwise name files of
 * a bundle.
 */
static void check_slots(cs_work *w, const hasher *h, const wgt_alloc *a, uint64_t base,
                        const wgt_macho *m, const cd_view *c, wgt_codesign *out)
{
    uint32_t k, n = c->n_special < SLOT_MAX ? c->n_special : SLOT_MAX;
    const uint8_t *s;
    bool match;

    for (k = 1; k <= n; k++) {
        s = special(c, k);
        if (all_zero(s, c->hash_size))
            continue;
        out->slots |= 1u << k;
        if (k == SLOT_INFO) {
            wgt_memcpy(out->info_hash, s, c->hash_size);
            if (m->flags & WGT_MACHO_F_INFO_PLIST) {
                out->flags |= WGT_CS_INFO_EMBEDDED;
                match = WGT_SUCCEEDED(hash_range(h, c->alg, base + m->info_off, m->info_size,
                                                 w->md)) &&
                        wgt_memcmp(w->md, s, c->hash_size) == 0;
                if (!match)
                    out->bad_slots |= 1u << k;
            }
            continue;
        }
        if (k == SLOT_RESOURCES) {
            wgt_memcpy(out->resources_hash, s, c->hash_size);
            continue;
        }
        if (k == SLOT_TOP_DIR)
            continue;
        match = w->comps[k].len != 0 &&
                WGT_SUCCEEDED(wgt_hash_span(h->hp, a, c->alg, w->comps[k], w->md, sizeof w->md)) &&
                wgt_memcmp(w->md, s, c->hash_size) == 0;
        if (!match)
            out->bad_slots |= 1u << k;
    }
    if (out->bad_slots == 0)
        out->flags |= WGT_CS_SLOTS_OK;
}

/* ---- Hash agility ------------------------------------------------------ */

/* The first value of attribute oid in signed attributes attrs, if any. */
static bool attr_values(wgt_span attrs, const uint8_t *oid, size_t oid_len, wgt_span *values)
{
    wgt_der_elem seq, type, set;
    wgt_span body;

    while (attrs.len != 0) {
        if (WGT_FAILED(wgt_der_expect(&attrs, WGT_DER_SEQUENCE, &seq)))
            return false;
        body = seq.value;
        if (WGT_FAILED(wgt_der_expect(&body, WGT_DER_OID, &type)) ||
            WGT_FAILED(wgt_der_expect(&body, WGT_DER_SET, &set)))
            return false;
        if (wgt_der_oid_is(&type, oid, oid_len)) {
            *values = set.value;
            return true;
        }
    }
    return false;
}

/* True when s starts with the text t, and then skips it. */
static bool take(wgt_span *s, const char *t)
{
    size_t n = 0;

    while (t[n] != '\0')
        n++;
    if (s->len < n || wgt_memcmp(s->p, t, n) != 0)
        return false;
    s->p += n;
    s->len -= n;
    return true;
}

static bool is_space(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static void skip_space(wgt_span *s)
{
    while (s->len != 0 && is_space(s->p[0])) {
        s->p++;
        s->len--;
    }
}

/* Moves *s past the first occurrence of t; false when there is none. */
static bool seek_past(wgt_span *s, const char *t)
{
    while (s->len != 0) {
        if (take(s, t))
            return true;
        s->p++;
        s->len--;
    }
    return false;
}

static int b64_value(uint8_t c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

/*
 * Decodes the base64 text of a plist <data> element, up to "</data>",
 * into out (at most cap bytes), ignoring whitespace. False for anything
 * else or a value too long.
 */
static bool b64_data(wgt_span *s, uint8_t *out, size_t cap, size_t *len)
{
    uint32_t acc = 0;
    unsigned bits = 0, pad = 0;
    int v;

    *len = 0;
    while (s->len != 0) {
        uint8_t c = s->p[0];
        if (c == '<')
            return take(s, "</data>") && bits < 6u;
        s->p++;
        s->len--;
        if (is_space(c))
            continue;
        if (c == '=') {
            pad++;
            continue;
        }
        v = b64_value(c);
        if (v < 0 || pad != 0)
            return false;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (*len == cap)
                return false;
            out[(*len)++] = (uint8_t)(acc >> bits);
            acc &= (1u << bits) - 1u;
        }
    }
    return false;
}

/*
 * The plist attribute: a <dict> whose "cdhashes" key holds an <array> of
 * <data>, the truncated cdhash of each CodeDirectory, in hash type order
 * (macOS compares the array with its own list exactly).
 */
static bool check_plist(cs_work *w, wgt_span values)
{
    wgt_der_elem v;
    wgt_span s;
    uint32_t order[WGT_CS_MAX_CDS], n = 0, i, j, t;
    size_t len;

    if (WGT_FAILED(wgt_der_expect(&values, WGT_DER_OCTET_STRING, &v)))
        return false;
    for (i = 0; i < w->ncd; i++)
        if (w->cds[i].alg != WGT_HASH_NONE)
            order[n++] = i;
    for (i = 1; i < n; i++) /* insertion sort by hash type */
        for (j = i; j > 0 && w->cds[order[j - 1]].hash_type > w->cds[order[j]].hash_type; j--) {
            t = order[j];
            order[j] = order[j - 1];
            order[j - 1] = t;
        }
    s = v.value;
    if (!seek_past(&s, "<key>cdhashes</key>"))
        return false;
    skip_space(&s);
    if (!take(&s, "<array>"))
        return false;
    for (i = 0;; i++) {
        skip_space(&s);
        if (take(&s, "</array>"))
            return i == n;
        if (i == n || !take(&s, "<data>") || !b64_data(&s, w->decoded, sizeof w->decoded, &len))
            return false;
        if (len != CDHASH_LEN || wgt_memcmp(w->decoded, w->cds[order[i]].digest, CDHASH_LEN) != 0)
            return false;
    }
}

/*
 * The SET attribute: one SEQUENCE { digest OID, OCTET STRING full cdhash }
 * per CodeDirectory. Each entry for a hash macOS can name must match the
 * CodeDirectory of that type, and the one checked against must be there.
 */
static bool check_v2(const cs_work *w, const cd_view *best, wgt_span values)
{
    wgt_der_elem seq, oid, dig;
    wgt_span body;
    uint32_t entries = 0, i, type;
    bool ours = false, found;

    while (values.len != 0) {
        if (WGT_FAILED(wgt_der_expect(&values, WGT_DER_SEQUENCE, &seq)))
            return false;
        body = seq.value;
        if (WGT_FAILED(wgt_der_expect(&body, WGT_DER_OID, &oid)) ||
            WGT_FAILED(wgt_der_expect(&body, WGT_DER_OCTET_STRING, &dig)))
            return false;
        entries++;
        type = wgt_der_oid_is(&oid, oid_sha1, sizeof oid_sha1)       ? WGT_CS_HASH_SHA1
               : wgt_der_oid_is(&oid, oid_sha256, sizeof oid_sha256) ? WGT_CS_HASH_SHA256
               : wgt_der_oid_is(&oid, oid_sha384, sizeof oid_sha384) ? WGT_CS_HASH_SHA384
                                                                     : 0u;
        if (type == 0)
            continue;
        found = false;
        for (i = 0; i < w->ncd; i++) {
            const cd_view *c = &w->cds[i];
            if (c->hash_type != type)
                continue;
            found = true;
            if (dig.value.len != c->digest_len ||
                wgt_memcmp(dig.value.p, c->digest, c->digest_len) != 0)
                return false;
        }
        if (!found)
            return false;
        if (type == best->hash_type)
            ours = true;
    }
    return entries == w->ncd && ours;
}

static void check_agility(cs_work *w, const cd_view *best, wgt_span attrs, wgt_codesign *out)
{
    wgt_span v;
    bool ok = true;

    if (attr_values(attrs, oid_cdhashes_plist, sizeof oid_cdhashes_plist, &v)) {
        out->flags |= WGT_CS_AGILITY_V1;
        ok = check_plist(w, v);
    }
    if (attr_values(attrs, oid_cdhashes_v2, sizeof oid_cdhashes_v2, &v)) {
        out->flags |= WGT_CS_AGILITY_V2;
        ok = ok && check_v2(w, best, v);
    }
    if (ok)
        out->flags |= WGT_CS_AGILITY_OK;
}

/* ---- The signature ----------------------------------------------------- */

static void copy_string(wgt_span blob, uint32_t off, char *buf, size_t cap, size_t *len)
{
    size_t n = 0;

    while (off + n < blob.len && blob.p[off + n] != 0 && n < cap) {
        buf[n] = (char)blob.p[off + n];
        n++;
    }
    *len = n;
}

static void report_cd(const cd_view *c, wgt_codesign *out)
{
    out->cd_slot = c->slot;
    out->cd_version = c->version;
    out->cd_flags = c->flags;
    out->hash_type = c->hash_type;
    out->hash_size = c->hash_size;
    out->page_shift = c->page_shift;
    out->platform = c->platform;
    out->code_slots = c->n_code;
    out->special_slots = c->n_special;
    out->code_limit = c->limit;
    out->runtime = c->runtime;
    out->exec_seg_flags = c->exec_flags;
    out->cdhash_len = (uint32_t)c->digest_len;
    wgt_memcpy(out->cdhash, c->digest, c->digest_len);
    copy_string(c->blob, c->ident_off, out->ident, sizeof out->ident, &out->ident_len);
    if (c->team_off != 0)
        copy_string(c->blob, c->team_off, out->team, sizeof out->team, &out->team_len);
    if (c->flags & WGT_CS_CD_ADHOC)
        out->flags |= WGT_CS_ADHOC;
}

/* The CMS signer over the CodeDirectory in slot 0, and what follows from it. */
static void check_cms(cs_work *w, const wgt_alloc *a, const wgt_ac_params *p, const cd_view *best,
                      wgt_codesign *out)
{
    wgt_span attrs, cert;
    wgt_ac_signer *r = &out->sig.signer;

    if (w->cms.len != 0)
        out->flags |= WGT_CS_HAS_CMS;
    if (out->flags & WGT_CS_ADHOC) {
        out->sig.status = WGT_E_NOT_FOUND; /* macOS does not look at it */
        return;
    }
    if (w->cms.len == 0) {
        out->sig.status = WGT_E_NOT_FOUND;
        return;
    }
    (void)wgt_sig_check_detached(a, p, w->cms, w->cds[0].blob, oid_kp_code_signing,
                                 sizeof oid_kp_code_signing, &out->sig, &attrs, &cert);
    if (WGT_FAILED(out->sig.status))
        return;
    check_agility(w, best, attrs, out);
    if (r->time_status == WGT_E_EXPIRED && !(out->sig.flags & WGT_AC_TIME_FROM_TS) &&
        !(best->flags & WGT_CS_CD_FORCE_EXPIRATION))
        out->flags |= WGT_CS_EXPIRY_OK;
    if (cert.len != 0 && WGT_SUCCEEDED(wgt_x509_parse(&cert, &w->signer)) &&
        WGT_SUCCEEDED(wgt_x509_name_ou(w->signer.subject, out->signer_team,
                                       sizeof out->signer_team, &out->signer_team_len)) &&
        out->team_len != 0 &&
        (out->team_len != out->signer_team_len ||
         wgt_memcmp(out->team, out->signer_team, out->team_len) != 0))
        out->flags |= WGT_CS_TEAM_DIFFERS;
}

static wgt_status check_signature(const wgt_reader *r, uint64_t base, uint64_t size,
                                  const wgt_alloc *a, const wgt_ac_params *p,
                                  const wgt_macho *m, wgt_span sig, cs_work *w,
                                  wgt_codesign *out)
{
    wgt_span cd0 = wgt_span_make(NULL, 0), alts[CSSLOT_ALTERNATE_LIMIT - CSSLOT_ALTERNATE];
    const cd_view *best;
    hasher h;
    wgt_status st;
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(alts); i++)
        alts[i] = wgt_span_make(NULL, 0);
    CHECK(parse_superblob(sig, w, out, &cd0, alts));
    if (cd0.len == 0)
        return WGT_E_MALFORMED;
    out->flags |= WGT_CS_SIGNED;
    CHECK(load_cds(w, cd0, alts, p, a, out, &best));
    report_cd(best, out);

    h.r = r;
    h.hp = p->hash;
    h.state = wgt_alloc_bytes(a, p->hash->state_size);
    h.buf = (uint8_t *)wgt_alloc_bytes(a, READ_CHUNK);
    if (h.state == NULL || h.buf == NULL) {
        st = WGT_E_NO_MEMORY;
    } else {
        out->page_status = check_pages(&h, base, size, best, w->md, &out->bad_page);
        if (out->page_status == WGT_OK)
            out->flags |= WGT_CS_PAGES_OK;
        check_slots(w, &h, a, base, m, best, out);
        st = out->page_status == WGT_E_NO_MEMORY || out->page_status == WGT_E_IO
                 ? out->page_status
                 : WGT_OK;
    }
    if (h.buf != NULL)
        wgt_free_bytes(a, h.buf, READ_CHUNK);
    if (h.state != NULL)
        wgt_free_bytes(a, h.state, p->hash->state_size);
    CHECK(st);
    check_cms(w, a, p, best, out);
    return WGT_OK;
}

wgt_status wgt_codesign_check(const wgt_reader *r, uint64_t base, uint64_t size,
                              const wgt_alloc *a, const wgt_ac_params *p, wgt_codesign *out)
{
    wgt_macho m;
    uint8_t *sig;
    cs_work *w;
    wgt_status st;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    out->sig.status = WGT_E_NOT_FOUND;
    if (r == NULL || !wgt_sig_params_ok(a, p))
        return WGT_E_INVALID_ARG;
    st = wgt_macho_parse(r, base, size, a, &m);
    if (WGT_FAILED(st))
        return st;
    if (!(m.flags & WGT_MACHO_F_SIGNED))
        return WGT_OK;
    out->sig_off = m.sig_off;
    out->sig_size = m.sig_size;
    if (m.sig_size > WGT_CS_MAX_SIG) {
        out->status = WGT_E_UNSUPPORTED;
        return out->status;
    }
    sig = (uint8_t *)wgt_alloc_bytes(a, m.sig_size ? m.sig_size : 1u);
    w = (cs_work *)wgt_alloc_bytes(a, sizeof *w);
    if (sig == NULL || w == NULL) {
        st = WGT_E_NO_MEMORY;
    } else {
        wgt_memset(w, 0, sizeof *w);
        st = wgt_reader_read_exact(r, base + m.sig_off, sig, m.sig_size);
        if (WGT_SUCCEEDED(st))
            st = check_signature(r, base, size, a, p, &m, wgt_span_make(sig, m.sig_size), w, out);
    }
    if (w != NULL)
        wgt_free_bytes(a, w, sizeof *w);
    if (sig != NULL)
        wgt_free_bytes(a, sig, m.sig_size ? m.sig_size : 1u);
    out->status = st;
    return st;
}
