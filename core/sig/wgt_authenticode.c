/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_authenticode.c - PE certificate table, PKCS#7 SignedData, and the
 * Authenticode image hash.
 *
 * References: "Windows Authenticode Portable Executable Signature Format"
 * (Microsoft, 2008), the PE/COFF specification (certificate table), and
 * RFC 5652 (CMS SignedData).
 */
#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_checked.h"
#include "wgt/wgt_der.h"
#include "wgt/wgt_pe.h"

#define READ_CHUNK (64u * 1024u)

#define WIN_CERT_REVISION_1_0          0x0100u
#define WIN_CERT_REVISION_2_0          0x0200u
#define WIN_CERT_TYPE_PKCS_SIGNED_DATA 0x0002u

/* OBJECT IDENTIFIER contents octets. */
static const uint8_t oid_signed_data[] = { /* 1.2.840.113549.1.7.2 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 };
static const uint8_t oid_spc_indirect_data[] = { /* 1.3.6.1.4.1.311.2.1.4 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04 };
static const uint8_t oid_message_digest[] = { /* 1.2.840.113549.1.9.4 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04 };
static const uint8_t oid_nested_signature[] = { /* 1.3.6.1.4.1.311.2.4.1 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01 };

static const struct {
    wgt_hash_alg alg;
    uint8_t len;
    uint8_t oid[9];
} k_digest_oids[] = {
    { WGT_HASH_MD5,    8, { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05 } },
    { WGT_HASH_SHA1,   5, { 0x2B, 0x0E, 0x03, 0x02, 0x1A } },
    { WGT_HASH_SHA256, 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 } },
    { WGT_HASH_SHA384, 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 } },
    { WGT_HASH_SHA512, 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 } },
};

/* What the first signature says, as views into the signature blob. */
typedef struct sig_info {
    wgt_hash_alg digest_alg;
    wgt_span digest;         /* image hash in SpcIndirectDataContent */
    wgt_span content;        /* SpcIndirectDataContent contents octets */
    wgt_hash_alg signer_alg;
    wgt_span message_digest; /* signer's messageDigest attribute; empty if absent */
    uint32_t signers;
    uint32_t nested;
} sig_info;

#define CHECK(expr)                                                            \
    do {                                                                       \
        wgt_status check_st_ = (expr);                                         \
        if (WGT_FAILED(check_st_))                                             \
            return check_st_;                                                  \
    } while (0)

/* ---- PKCS#7 ------------------------------------------------------------ */

/* AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL } */
static wgt_status parse_digest_alg(wgt_span *in, wgt_hash_alg *alg)
{
    wgt_der_elem seq, oid;
    wgt_span body;
    size_t i;

    CHECK(wgt_der_expect(in, WGT_DER_SEQUENCE, &seq));
    body = seq.value;
    CHECK(wgt_der_expect(&body, WGT_DER_OID, &oid));
    *alg = WGT_HASH_NONE;
    for (i = 0; i < WGT_ARRAY_COUNT(k_digest_oids); i++)
        if (wgt_der_oid_is(&oid, k_digest_oids[i].oid, k_digest_oids[i].len))
            *alg = k_digest_oids[i].alg;
    return WGT_OK;
}

/* Attribute ::= SEQUENCE { attrType OID, attrValues SET OF ANY } */
static wgt_status next_attr(wgt_span *attrs, wgt_der_elem *type, wgt_span *values)
{
    wgt_der_elem seq, set;
    wgt_span body;

    CHECK(wgt_der_expect(attrs, WGT_DER_SEQUENCE, &seq));
    body = seq.value;
    CHECK(wgt_der_expect(&body, WGT_DER_OID, type));
    CHECK(wgt_der_expect(&body, WGT_DER_SET, &set));
    *values = set.value;
    return WGT_OK;
}

/*
 * SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm,
 *   signedAttrs [0] IMPLICIT OPTIONAL, signatureAlgorithm, signature,
 *   unsignedAttrs [1] IMPLICIT OPTIONAL }
 */
static wgt_status parse_signer(wgt_span in, sig_info *si)
{
    wgt_der_elem e, type;
    wgt_span attrs, values;

    CHECK(wgt_der_expect(&in, WGT_DER_INTEGER, &e));
    CHECK(wgt_der_read(&in, &e)); /* issuerAndSerialNumber or [0] subjectKeyIdentifier */
    CHECK(parse_digest_alg(&in, &si->signer_alg));
    if (wgt_der_peek(in, WGT_DER_CTX_CONS(0))) {
        CHECK(wgt_der_read(&in, &e));
        attrs = e.value;
        while (attrs.len != 0) {
            CHECK(next_attr(&attrs, &type, &values));
            if (wgt_der_oid_is(&type, oid_message_digest, sizeof oid_message_digest)) {
                if (si->message_digest.len != 0)
                    return WGT_E_MALFORMED; /* must appear once */
                CHECK(wgt_der_expect(&values, WGT_DER_OCTET_STRING, &e));
                if (values.len != 0 || e.value.len == 0)
                    return WGT_E_MALFORMED; /* exactly one non-empty value */
                si->message_digest = e.value;
            }
        }
    }
    CHECK(wgt_der_expect(&in, WGT_DER_SEQUENCE, &e));     /* signatureAlgorithm */
    CHECK(wgt_der_expect(&in, WGT_DER_OCTET_STRING, &e)); /* signature */
    if (wgt_der_peek(in, WGT_DER_CTX_CONS(1))) {
        CHECK(wgt_der_read(&in, &e));
        attrs = e.value;
        while (attrs.len != 0) {
            CHECK(next_attr(&attrs, &type, &values));
            if (!wgt_der_oid_is(&type, oid_nested_signature, sizeof oid_nested_signature))
                continue;
            while (values.len != 0) {
                CHECK(wgt_der_expect(&values, WGT_DER_SEQUENCE, &e));
                si->nested++;
            }
        }
    }
    return WGT_OK;
}

/*
 * ContentInfo ::= SEQUENCE { contentType OID (signedData), content [0] EXPLICIT SignedData }
 * SignedData ::= SEQUENCE { version, digestAlgorithms SET,
 *   encapContentInfo SEQUENCE { eContentType OID, eContent [0] EXPLICIT },
 *   certificates [0] IMPLICIT OPTIONAL, crls [1] IMPLICIT OPTIONAL,
 *   signerInfos SET OF SignerInfo }
 * SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue,
 *   messageDigest DigestInfo }
 * DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
 *
 * The blob may carry zero padding after the ContentInfo.
 */
static wgt_status parse_signed_data(wgt_span blob, sig_info *si)
{
    wgt_der_elem e, spc, signer;
    wgt_span body, sd, t;

    CHECK(wgt_der_expect(&blob, WGT_DER_SEQUENCE, &e));
    body = e.value;
    CHECK(wgt_der_expect(&body, WGT_DER_OID, &e));
    if (!wgt_der_oid_is(&e, oid_signed_data, sizeof oid_signed_data))
        return WGT_E_MALFORMED;
    CHECK(wgt_der_expect(&body, WGT_DER_CTX_CONS(0), &e));
    t = e.value;
    CHECK(wgt_der_expect(&t, WGT_DER_SEQUENCE, &e));
    sd = e.value;

    CHECK(wgt_der_expect(&sd, WGT_DER_INTEGER, &e));
    CHECK(wgt_der_expect(&sd, WGT_DER_SET, &e));
    CHECK(wgt_der_expect(&sd, WGT_DER_SEQUENCE, &e));
    t = e.value;
    CHECK(wgt_der_expect(&t, WGT_DER_OID, &e));
    if (!wgt_der_oid_is(&e, oid_spc_indirect_data, sizeof oid_spc_indirect_data))
        return WGT_E_MALFORMED;
    CHECK(wgt_der_expect(&t, WGT_DER_CTX_CONS(0), &e));
    t = e.value;
    CHECK(wgt_der_expect(&t, WGT_DER_SEQUENCE, &spc));
    si->content = spc.value;

    t = spc.value;
    CHECK(wgt_der_expect(&t, WGT_DER_SEQUENCE, &e)); /* SpcAttributeTypeAndOptionalValue */
    CHECK(wgt_der_expect(&t, WGT_DER_SEQUENCE, &e)); /* DigestInfo */
    body = e.value;
    CHECK(parse_digest_alg(&body, &si->digest_alg));
    CHECK(wgt_der_expect(&body, WGT_DER_OCTET_STRING, &e));
    si->digest = e.value;

    if (wgt_der_peek(sd, WGT_DER_CTX_CONS(0)))
        CHECK(wgt_der_read(&sd, &e)); /* certificates */
    if (wgt_der_peek(sd, WGT_DER_CTX_CONS(1)))
        CHECK(wgt_der_read(&sd, &e)); /* crls */
    CHECK(wgt_der_expect(&sd, WGT_DER_SET, &e));
    t = e.value;
    wgt_memset(&signer, 0, sizeof signer);
    while (t.len != 0) {
        CHECK(wgt_der_expect(&t, WGT_DER_SEQUENCE, &e));
        if (si->signers++ == 0)
            signer = e;
    }
    if (si->signers == 0)
        return WGT_E_MALFORMED;
    return parse_signer(signer.value, si);
}

/* ---- Certificate table ------------------------------------------------- */

/*
 * Walks the WIN_CERTIFICATE entries (dwLength, wRevision, wCertificateType,
 * then data, each padded to 8 bytes) and reports the first one.
 */
static wgt_status walk_entries(const wgt_reader *r, const wgt_pe_image *pe,
                               uint32_t *count, uint32_t *first_len,
                               uint16_t *first_rev, uint16_t *first_type)
{
    uint8_t h[8];
    uint64_t off = pe->cert_off, end = (uint64_t)pe->cert_off + pe->cert_size;
    uint32_t len;
    uint16_t rev, type;
    wgt_span s;

    *count = 0;
    while (end - off >= 8) {
        CHECK(wgt_reader_read_exact(r, off, h, sizeof h));
        s = wgt_span_make(h, sizeof h);
        (void)wgt_rd_le32(s, 0, &len);
        (void)wgt_rd_le16(s, 4, &rev);
        (void)wgt_rd_le16(s, 6, &type);
        if (len < 8 || len > end - off)
            return WGT_E_MALFORMED;
        if (*count == 0) {
            *first_len = len;
            *first_rev = rev;
            *first_type = type;
        }
        (*count)++;
        off += ((uint64_t)len + 7u) & ~(uint64_t)7u;
        if (off > end)
            break; /* the last entry's padding may be cut off */
    }
    return *count != 0 ? WGT_OK : WGT_E_MALFORMED;
}

/* ---- Image hash -------------------------------------------------------- */

/*
 * Hashes [0, cert_off) minus CheckSum (4 bytes) and the certificate
 * directory entry (8 bytes).
 *
 * This is the linear form used by signtool and osslsigncode. The 2008
 * specification instead hashes the headers, then each section in file
 * order, then data after the last section; the two agree unless there are
 * bytes outside every section between the headers and the certificate
 * table. Such bytes are hashed here, so changing them is detected.
 */
static wgt_status image_digest(const wgt_reader *r, const wgt_alloc *a,
                               const wgt_hash_provider *hp, const wgt_pe_image *pe,
                               wgt_hash_alg alg, uint8_t *digest)
{
    uint64_t from[3], to[3], off;
    uint8_t *buf;
    void *state;
    size_t n;
    unsigned k;
    wgt_status st;

    if (pe->checksum_off + 4 > pe->secdir_off || pe->secdir_off + 8 > pe->cert_off)
        return WGT_E_MALFORMED;
    from[0] = 0;
    to[0] = pe->checksum_off;
    from[1] = pe->checksum_off + 4;
    to[1] = pe->secdir_off;
    from[2] = pe->secdir_off + 8;
    to[2] = pe->cert_off;

    buf = (uint8_t *)wgt_alloc_bytes(a, READ_CHUNK);
    state = wgt_alloc_bytes(a, hp->state_size);
    if (buf == NULL || state == NULL) {
        wgt_free_bytes(a, buf, READ_CHUNK);
        wgt_free_bytes(a, state, hp->state_size);
        return WGT_E_NO_MEMORY;
    }
    st = hp->init_fn(hp->ctx, state, alg);
    if (WGT_SUCCEEDED(st)) {
        for (k = 0; k < 3 && WGT_SUCCEEDED(st); k++) {
            for (off = from[k]; off < to[k] && WGT_SUCCEEDED(st); off += n) {
                n = to[k] - off > READ_CHUNK ? READ_CHUNK : (size_t)(to[k] - off);
                st = wgt_reader_read_exact(r, off, buf, n);
                if (WGT_SUCCEEDED(st))
                    st = hp->update_fn(hp->ctx, state, buf, n);
            }
        }
        if (WGT_SUCCEEDED(st))
            st = hp->final_fn(hp->ctx, state, digest, WGT_HASH_MAX_SIZE);
        else
            hp->abort_fn(hp->ctx, state);
    }
    wgt_free_bytes(a, buf, READ_CHUNK);
    wgt_free_bytes(a, state, hp->state_size);
    return st;
}

/* ---- Entry point ------------------------------------------------------- */

static wgt_status check_signature(const wgt_reader *r, const wgt_alloc *a,
                                  const wgt_hash_provider *hp, const wgt_pe_image *pe,
                                  wgt_span blob, wgt_authenticode *out)
{
    uint8_t md[WGT_HASH_MAX_SIZE];
    sig_info si;
    size_t n, m;

    wgt_memset(&si, 0, sizeof si);
    CHECK(parse_signed_data(blob, &si));
    out->flags |= WGT_AC_SIGNED;
    out->signers = si.signers;
    out->nested = si.nested;
    out->digest_alg = si.digest_alg;
    out->signer_alg = si.signer_alg;

    n = wgt_hash_size(si.digest_alg);
    if (n == 0)
        return WGT_E_UNSUPPORTED;
    if (si.digest.len != n)
        return WGT_E_MALFORMED;
    wgt_memcpy(out->signed_digest, si.digest.p, n);
    out->digest_len = (uint32_t)n;

    CHECK(image_digest(r, a, hp, pe, si.digest_alg, out->file_digest));
    if (wgt_memcmp(out->file_digest, out->signed_digest, n) == 0)
        out->flags |= WGT_AC_DIGEST_OK;

    /* Authenticode hashes SpcIndirectDataContent without its tag and length. */
    if (si.message_digest.len != 0) {
        m = wgt_hash_size(si.signer_alg);
        if (m == 0)
            return WGT_E_UNSUPPORTED;
        CHECK(wgt_hash_span(hp, a, si.signer_alg, si.content, md, sizeof md));
        if (si.message_digest.len == m && wgt_memcmp(md, si.message_digest.p, m) == 0)
            out->flags |= WGT_AC_CONTENT_OK;
    }
    return WGT_OK;
}

wgt_status wgt_authenticode_check(const wgt_reader *r, const wgt_alloc *a,
                                  const wgt_hash_provider *hp,
                                  wgt_authenticode *out)
{
    wgt_pe_image pe;
    uint32_t first_len = 0;
    uint16_t rev = 0, type = 0;
    uint8_t *blob;
    size_t blob_len;
    wgt_status st;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    if (r == NULL || a == NULL || hp == NULL)
        return WGT_E_INVALID_ARG;

    CHECK(wgt_pe_parse(r, &pe));
    out->pe_flags = pe.flags;
    if (pe.cert_size == 0)
        return WGT_OK; /* no embedded signature */
    if (pe.flags & WGT_PE_F_CERT_RANGE)
        return WGT_E_MALFORMED;

    CHECK(walk_entries(r, &pe, &out->entries, &first_len, &rev, &type));
    if ((rev != WIN_CERT_REVISION_2_0 && rev != WIN_CERT_REVISION_1_0) ||
        type != WIN_CERT_TYPE_PKCS_SIGNED_DATA)
        return WGT_E_UNSUPPORTED;
    blob_len = first_len - 8u;
    if (blob_len == 0)
        return WGT_E_MALFORMED;
    if (blob_len > WGT_AUTHENTICODE_MAX_SIG)
        return WGT_E_UNSUPPORTED;

    blob = (uint8_t *)wgt_alloc_bytes(a, blob_len);
    if (blob == NULL)
        return WGT_E_NO_MEMORY;
    st = wgt_reader_read_exact(r, (uint64_t)pe.cert_off + 8u, blob, blob_len);
    if (WGT_SUCCEEDED(st))
        st = check_signature(r, a, hp, &pe, wgt_span_make(blob, blob_len), out);
    wgt_free_bytes(a, blob, blob_len);
    return st;
}
