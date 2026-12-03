/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_authenticode.c - PE certificate table, PKCS#7 SignedData, the
 * Authenticode image hash, nested signatures, and timestamps.
 *
 * References: "Windows Authenticode Portable Executable Signature Format"
 * (Microsoft, 2008), the PE/COFF specification (certificate table),
 * RFC 5652 (CMS SignedData), RFC 2985 (PKCS#9 countersignature and
 * signingTime), and RFC 3161 (time-stamp tokens).
 */
#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_checked.h"
#include "wgt/wgt_der.h"
#include "wgt/wgt_pe.h"
#include "wgt/wgt_x509.h"
#include "wgt_sig_int.h"

#define READ_CHUNK (64u * 1024u)

/* Bounds on chain building, so crafted signatures cannot make it expensive. */
#define MAX_CHAIN  16u /* certificates from the signer up */
#define MAX_CHECKS 128u /* certificate signature verifications per file */
#define MAX_ANCHORS 16u /* trust anchors tried per name */

#define WIN_CERT_REVISION_1_0          0x0100u
#define WIN_CERT_REVISION_2_0          0x0200u
#define WIN_CERT_TYPE_PKCS_SIGNED_DATA 0x0002u

/* OBJECT IDENTIFIER contents octets. */
static const uint8_t oid_signed_data[] = { /* 1.2.840.113549.1.7.2 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 };
static const uint8_t oid_spc_indirect_data[] = { /* 1.3.6.1.4.1.311.2.1.4 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04 };
static const uint8_t oid_tst_info[] = { /* 1.2.840.113549.1.9.16.1.4 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04 };
static const uint8_t oid_message_digest[] = { /* 1.2.840.113549.1.9.4 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04 };
static const uint8_t oid_signing_time[] = { /* 1.2.840.113549.1.9.5 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05 };
static const uint8_t oid_countersignature[] = { /* 1.2.840.113549.1.9.6 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06 };
static const uint8_t oid_nested_signature[] = { /* 1.3.6.1.4.1.311.2.4.1 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01 };
static const uint8_t oid_kp_code_signing[] = { /* 1.3.6.1.5.5.7.3.3 */
    0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
static const uint8_t oid_kp_time_stamping[] = { /* 1.3.6.1.5.5.7.3.8 */
    0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08 };
static const uint8_t oid_rfc3161_timestamp[] = { /* 1.3.6.1.4.1.311.3.3.1 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01 };
static const uint8_t oid_data[] = { /* 1.2.840.113549.1.7.1 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };
static const uint8_t oid_time_stamp_token[] = { /* 1.2.840.113549.1.9.16.2.14 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x0E };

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

/* A SignerInfo, as views into the signature blob. */
typedef struct cms_signer {
    wgt_hash_alg alg;        /* digestAlgorithm */
    wgt_span sid;            /* SignerIdentifier, whole encoding */
    wgt_span signed_attrs;   /* signedAttrs [0], whole encoding; empty if absent */
    wgt_span message_digest; /* messageDigest attribute value; empty if absent */
    wgt_span signing_time;   /* signingTime attribute value, whole Time; empty if absent */
    wgt_span sig_alg;        /* signatureAlgorithm, whole encoding */
    wgt_span signature;      /* signature value */
    wgt_span unsigned_attrs; /* unsignedAttrs [1] contents; empty if absent */
    bool bare_ok;            /* set by the caller: accept WGT_SIG_RSA_PKCS1_BARE */
} cms_signer;

/* A SignedData and its first SignerInfo. */
typedef struct cms_signed {
    wgt_span content; /* what messageDigest covers (see parse_signed_data) */
    wgt_span certs;   /* certificates [0] contents; empty if absent */
    uint32_t signers;
    cms_signer signer;
} cms_signed;

/* Working state for one signature, taken from the allocator. */
typedef struct sig_work {
    cms_signed sd;  /* the Authenticode signature */
    cms_signed tok; /* its RFC 3161 token */
    cms_signer cs;  /* its PKCS#9 countersignature */
    wgt_x509 cur;   /* a signer certificate, then each certificate up its chain */
    wgt_x509 cand;  /* a candidate issuer */
    wgt_pubkey key;
    uint32_t checks; /* certificate verifications so far, against MAX_CHECKS */
    uint8_t digest[WGT_HASH_MAX_SIZE];

    /* What signers' chains are judged for (set once), and the chain being checked. */
    const uint8_t *sig_purpose; /* extended key usage OID contents */
    size_t sig_purpose_len;
    const uint8_t *purpose; /* this chain's: sig_purpose, or time stamping */
    size_t purpose_len;
    bool have_nb;           /* leaf_nb is set */
    int64_t leaf_nb;        /* the end certificate's notBefore */

    /* How signatures are framed (set once; see sig_work_init). */
    bool ber;                /* indefinite lengths in the SignedData's outer layers */
    const uint8_t *ts_oid;   /* the unsigned attribute holding an RFC 3161 token */
    size_t ts_oid_len;
    bool ms;                 /* Windows' rules: a PKCS#9 countersignature is a
                                timestamp too, and lifetime signing counts */
    wgt_span detached;       /* the content of an id-data signature */
    wgt_span signer_cert;    /* the last signature's signer certificate, once found */
} sig_work;

#define CHECK(expr)                                                            \
    do {                                                                       \
        wgt_status check_st_ = (expr);                                         \
        if (WGT_FAILED(check_st_))                                             \
            return check_st_;                                                  \
    } while (0)

#define OID_IS(e, o) wgt_der_oid_is((e), (o), sizeof(o))

/* ---- CMS --------------------------------------------------------------- */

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

wgt_status wgt_sig_digest_alg(wgt_span *in, wgt_hash_alg *alg)
{
    return parse_digest_alg(in, alg);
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

/* The single value of an attribute that must appear once with one value. */
static wgt_status single_value(wgt_span values, wgt_span *seen, wgt_der_elem *e)
{
    if (seen->len != 0)
        return WGT_E_MALFORMED;
    CHECK(wgt_der_read(&values, e));
    if (values.len != 0 || e->value.len == 0)
        return WGT_E_MALFORMED;
    return WGT_OK;
}

static wgt_status parse_signed_attrs(wgt_span attrs, cms_signer *s)
{
    wgt_der_elem type, e;
    wgt_span values;

    while (attrs.len != 0) {
        CHECK(next_attr(&attrs, &type, &values));
        if (OID_IS(&type, oid_message_digest)) {
            CHECK(single_value(values, &s->message_digest, &e));
            if (e.tag != WGT_DER_OCTET_STRING)
                return WGT_E_MALFORMED;
            s->message_digest = e.value;
        } else if (OID_IS(&type, oid_signing_time)) {
            CHECK(single_value(values, &s->signing_time, &e));
            s->signing_time = e.whole;
        }
    }
    return WGT_OK;
}

/*
 * The unsigned attributes are only checked for shape here; nested
 * signatures and timestamps are read from them later. Each nested
 * signature value must be a SEQUENCE (a ContentInfo).
 */
static wgt_status check_unsigned_attrs(wgt_span attrs)
{
    wgt_der_elem type, e;
    wgt_span values;

    while (attrs.len != 0) {
        CHECK(next_attr(&attrs, &type, &values));
        if (OID_IS(&type, oid_nested_signature))
            while (values.len != 0)
                CHECK(wgt_der_expect(&values, WGT_DER_SEQUENCE, &e));
    }
    return WGT_OK;
}

/*
 * SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm,
 *   signedAttrs [0] IMPLICIT OPTIONAL, signatureAlgorithm, signature,
 *   unsignedAttrs [1] IMPLICIT OPTIONAL }
 */
static wgt_status parse_signer(wgt_span in, cms_signer *s)
{
    wgt_der_elem e;

    wgt_memset(s, 0, sizeof *s);
    CHECK(wgt_der_expect(&in, WGT_DER_INTEGER, &e));
    CHECK(wgt_der_read(&in, &e)); /* issuerAndSerialNumber or [0] subjectKeyIdentifier */
    s->sid = e.whole;
    CHECK(parse_digest_alg(&in, &s->alg));
    if (wgt_der_peek(in, WGT_DER_CTX_CONS(0))) {
        CHECK(wgt_der_read(&in, &e));
        s->signed_attrs = e.whole;
        CHECK(parse_signed_attrs(e.value, s));
    }
    CHECK(wgt_der_expect(&in, WGT_DER_SEQUENCE, &e)); /* signatureAlgorithm */
    s->sig_alg = e.whole;
    CHECK(wgt_der_expect(&in, WGT_DER_OCTET_STRING, &e));
    s->signature = e.value;
    if (wgt_der_peek(in, WGT_DER_CTX_CONS(1))) {
        CHECK(wgt_der_read(&in, &e));
        s->unsigned_attrs = e.value;
        CHECK(check_unsigned_attrs(e.value));
    }
    return WGT_OK;
}

/*
 * ContentInfo ::= SEQUENCE { contentType OID (signedData), content [0] EXPLICIT SignedData }
 * SignedData ::= SEQUENCE { version, digestAlgorithms SET,
 *   encapContentInfo SEQUENCE { eContentType OID, eContent [0] EXPLICIT },
 *   certificates [0] IMPLICIT OPTIONAL, crls [1] IMPLICIT OPTIONAL,
 *   signerInfos SET OF SignerInfo }
 *
 * The eContentType must be type. Authenticode's content is a
 * SpcIndirectDataContent SEQUENCE whose messageDigest covers only its
 * contents octets (a PKCS#7 v1.5 quirk); an RFC 3161 token's is an OCTET
 * STRING holding the DER TSTInfo, which messageDigest covers whole. Either
 * way out->content is what messageDigest covers. For id-data the content
 * must be detached (absent here), as Apple's code signatures are; the
 * caller supplies it. Anything after the ContentInfo (the certificate
 * table's zero padding) is ignored.
 *
 * With ber, the ContentInfo, its [0], the SignedData, and the
 * encapContentInfo may have indefinite lengths, as Apple's CMS encoder
 * writes them; everything inside them must still be DER.
 */

/*
 * Opens the constructed element tag at the front of *in. A definite one
 * is read past and *body is its contents. An indefinite one (only with
 * ber) leaves *in alone, *body runs to the end of *in, and cons_close
 * must then find its end-of-contents octets.
 */
static wgt_status cons_open(wgt_span *in, uint8_t tag, bool ber, wgt_span *body, bool *indef)
{
    wgt_der_elem e;

    if (ber && in->len >= 2 && in->p[0] == tag && in->p[1] == 0x80u) {
        *body = wgt_span_make(in->p + 2, in->len - 2);
        *indef = true;
        return WGT_OK;
    }
    *indef = false;
    CHECK(wgt_der_expect(in, tag, &e));
    *body = e.value;
    return WGT_OK;
}

/* Closes what cons_open opened; body is what is left of its contents. */
static wgt_status cons_close(wgt_span *in, wgt_span body, bool indef)
{
    if (!indef)
        return WGT_OK;
    if (body.len < 2 || body.p[0] != 0 || body.p[1] != 0)
        return WGT_E_MALFORMED;
    *in = wgt_span_make(body.p + 2, body.len - 2);
    return WGT_OK;
}

static wgt_status parse_signed_data(wgt_span blob, const uint8_t *type, size_t type_len,
                                    bool ber, cms_signed *out)
{
    wgt_der_elem e, signer;
    wgt_span body, x, sd, enc, t;
    bool i_ci, i_x, i_sd, i_enc;

    wgt_memset(out, 0, sizeof *out);
    CHECK(cons_open(&blob, WGT_DER_SEQUENCE, ber, &body, &i_ci));
    CHECK(wgt_der_expect(&body, WGT_DER_OID, &e));
    if (!OID_IS(&e, oid_signed_data))
        return WGT_E_MALFORMED;
    CHECK(cons_open(&body, WGT_DER_CTX_CONS(0), ber, &x, &i_x));
    CHECK(cons_open(&x, WGT_DER_SEQUENCE, ber, &sd, &i_sd));

    CHECK(wgt_der_expect(&sd, WGT_DER_INTEGER, &e));
    CHECK(wgt_der_expect(&sd, WGT_DER_SET, &e));
    CHECK(cons_open(&sd, WGT_DER_SEQUENCE, ber, &enc, &i_enc));
    CHECK(wgt_der_expect(&enc, WGT_DER_OID, &e));
    if (!wgt_der_oid_is(&e, type, type_len))
        return WGT_E_MALFORMED;
    if (type == oid_data) {
        if (wgt_der_peek(enc, WGT_DER_CTX_CONS(0)))
            return WGT_E_UNSUPPORTED; /* only detached content */
    } else {
        CHECK(wgt_der_expect(&enc, WGT_DER_CTX_CONS(0), &e));
        t = e.value;
        CHECK(wgt_der_expect(&t, type == oid_tst_info ? WGT_DER_OCTET_STRING : WGT_DER_SEQUENCE,
                             &e));
        out->content = e.value;
    }
    CHECK(cons_close(&sd, enc, i_enc));

    if (wgt_der_peek(sd, WGT_DER_CTX_CONS(0))) {
        CHECK(wgt_der_read(&sd, &e));
        out->certs = e.value;
    }
    if (wgt_der_peek(sd, WGT_DER_CTX_CONS(1)))
        CHECK(wgt_der_read(&sd, &e)); /* crls */
    CHECK(wgt_der_expect(&sd, WGT_DER_SET, &e));
    t = e.value;
    wgt_memset(&signer, 0, sizeof signer);
    while (t.len != 0) {
        CHECK(wgt_der_expect(&t, WGT_DER_SEQUENCE, &e));
        if (out->signers++ == 0)
            signer = e;
    }
    if (out->signers == 0)
        return WGT_E_MALFORMED;
    /* The end-of-contents octets of whatever was indefinite, innermost first. */
    CHECK(cons_close(&x, sd, i_sd));
    CHECK(cons_close(&body, x, i_x));
    CHECK(cons_close(&blob, body, i_ci));
    return parse_signer(signer.value, &out->signer);
}

wgt_status wgt_sig_content(wgt_span ci, const uint8_t *type, size_t type_len, wgt_span *content)
{
    cms_signed sd;

    CHECK(parse_signed_data(ci, type, type_len, false, &sd));
    *content = sd.content;
    return WGT_OK;
}

/*
 * SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue,
 *   messageDigest DigestInfo }
 * DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
 * content is the SEQUENCE's contents octets.
 */
static wgt_status parse_spc(wgt_span content, wgt_hash_alg *alg, wgt_span *digest)
{
    wgt_der_elem e;
    wgt_span body;

    CHECK(wgt_der_expect(&content, WGT_DER_SEQUENCE, &e)); /* SpcAttributeTypeAndOptionalValue */
    CHECK(wgt_der_expect(&content, WGT_DER_SEQUENCE, &e)); /* DigestInfo */
    body = e.value;
    CHECK(parse_digest_alg(&body, alg));
    CHECK(wgt_der_expect(&body, WGT_DER_OCTET_STRING, &e));
    *digest = e.value;
    return WGT_OK;
}

/*
 * TSTInfo ::= SEQUENCE { version INTEGER, policy OID,
 *   messageImprint SEQUENCE { hashAlgorithm AlgorithmIdentifier,
 *     hashedMessage OCTET STRING },
 *   serialNumber INTEGER, genTime GeneralizedTime, ... }
 */
static wgt_status parse_tst_info(wgt_span der, wgt_hash_alg *alg, wgt_span *imprint,
                                 int64_t *time)
{
    wgt_der_elem e;
    wgt_span body, mi;

    CHECK(wgt_der_expect(&der, WGT_DER_SEQUENCE, &e));
    if (der.len != 0)
        return WGT_E_MALFORMED;
    body = e.value;
    CHECK(wgt_der_expect(&body, WGT_DER_INTEGER, &e));
    CHECK(wgt_der_expect(&body, WGT_DER_OID, &e));
    CHECK(wgt_der_expect(&body, WGT_DER_SEQUENCE, &e));
    mi = e.value;
    CHECK(parse_digest_alg(&mi, alg));
    CHECK(wgt_der_expect(&mi, WGT_DER_OCTET_STRING, &e));
    *imprint = e.value;
    CHECK(wgt_der_expect(&body, WGT_DER_INTEGER, &e));
    CHECK(wgt_der_expect(&body, WGT_DER_GENERALIZED_TIME, &e));
    return wgt_der_time(&e, time);
}

/* The first value of the first attribute named oid, if any. */
static bool find_attr_value(wgt_span attrs, const uint8_t *oid, size_t oid_len,
                            wgt_der_elem *value)
{
    wgt_der_elem type;
    wgt_span values;

    while (attrs.len != 0) {
        if (WGT_FAILED(next_attr(&attrs, &type, &values)))
            return false;
        if (wgt_der_oid_is(&type, oid, oid_len))
            return WGT_SUCCEEDED(wgt_der_read(&values, value));
    }
    return false;
}

/* ---- Hashes ------------------------------------------------------------ */

static bool span_eq(wgt_span a, wgt_span b)
{
    return a.len == b.len && (a.len == 0 || wgt_memcmp(a.p, b.p, a.len) == 0);
}

/* True when expect is the alg hash of data; buf receives the hash. */
static bool digest_matches(const wgt_hash_provider *hp, const wgt_alloc *a, wgt_hash_alg alg,
                           wgt_span data, wgt_span expect, uint8_t *buf)
{
    size_t n = wgt_hash_size(alg);

    if (n == 0 || expect.len != n)
        return false;
    if (WGT_FAILED(wgt_hash_span(hp, a, alg, data, buf, WGT_HASH_MAX_SIZE)))
        return false;
    return wgt_memcmp(buf, expect.p, n) == 0;
}

/* The signer signs DER(SET OF Attribute): the [0] IMPLICIT tag becomes SET. */
static wgt_status hash_signed_attrs(const wgt_hash_provider *hp, const wgt_alloc *a,
                                    wgt_hash_alg alg, wgt_span attrs, uint8_t *digest)
{
    static const uint8_t set_tag = WGT_DER_SET;
    void *state;
    wgt_status st;

    state = wgt_alloc_bytes(a, hp->state_size);
    if (state == NULL)
        return WGT_E_NO_MEMORY;
    st = hp->init_fn(hp->ctx, state, alg);
    if (WGT_SUCCEEDED(st)) {
        st = hp->update_fn(hp->ctx, state, &set_tag, 1);
        if (WGT_SUCCEEDED(st))
            st = hp->update_fn(hp->ctx, state, attrs.p + 1, attrs.len - 1);
        if (WGT_SUCCEEDED(st))
            st = hp->final_fn(hp->ctx, state, digest, WGT_HASH_MAX_SIZE);
        else
            hp->abort_fn(hp->ctx, state);
    }
    wgt_free_bytes(a, state, hp->state_size);
    return st;
}

/* ---- Signers and chains ------------------------------------------------ */

/*
 * SignerIdentifier ::= CHOICE { issuerAndSerialNumber SEQUENCE { issuer
 *   Name, serialNumber INTEGER }, subjectKeyIdentifier [0] IMPLICIT OCTET STRING }
 */
static bool sid_matches(wgt_span sid, const wgt_x509 *c)
{
    wgt_der_elem e, name, serial;
    wgt_span body;

    if (WGT_FAILED(wgt_der_read(&sid, &e)))
        return false;
    if (e.tag == WGT_DER_CTX(0))
        return c->ski.len != 0 && span_eq(e.value, c->ski);
    if (e.tag != WGT_DER_SEQUENCE)
        return false;
    body = e.value;
    if (WGT_FAILED(wgt_der_expect(&body, WGT_DER_SEQUENCE, &name)) ||
        WGT_FAILED(wgt_der_expect(&body, WGT_DER_INTEGER, &serial)))
        return false;
    return span_eq(name.whole, c->issuer) && span_eq(serial.value, c->serial);
}

/*
 * CertificateChoices: only plain certificates (SEQUENCE) are used; the
 * obsolete extended and attribute certificate choices are skipped, and so
 * are certificates this parser rejects.
 */
static bool next_cert(wgt_span *certs, wgt_x509 *out)
{
    wgt_der_elem e;
    wgt_span one;

    while (certs->len != 0) {
        if (WGT_FAILED(wgt_der_read(certs, &e)))
            return false;
        if (e.tag != WGT_DER_SEQUENCE)
            continue;
        one = e.whole;
        if (WGT_SUCCEEDED(wgt_x509_parse(&one, out)))
            return true;
    }
    return false;
}

static uint32_t count_certs(wgt_span certs)
{
    wgt_der_elem e;
    uint32_t n = 0;

    while (certs.len != 0 && WGT_SUCCEEDED(wgt_der_read(&certs, &e)))
        n++;
    return n;
}

static void set_name(char *buf, size_t *len, wgt_span name)
{
    if (WGT_FAILED(wgt_x509_display_name(name, buf, WGT_AC_NAME_MAX, len)))
        *len = 0;
}

/*
 * Verifies the signature of s over w->digest (what the signer signed) with
 * the key of w->cur.
 */
static wgt_status verify_digest(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p,
                                const cms_signer *s, wgt_ac_signer *r)
{
    wgt_sig_alg alg;
    wgt_status st;
    size_t n;

    CHECK(wgt_pubkey_parse(w->cur.spki, &w->key));
    r->key = w->key.type;
    r->key_bits = w->key.bits;
    CHECK(wgt_x509_sig_alg(s->sig_alg, &alg));
    if (alg.scheme == WGT_SIG_RSA_PSS) {
        r->flags |= WGT_AC_S_PSS;
        if (alg.hash != s->alg)
            return WGT_E_MALFORMED; /* RFC 4056 2.2: the same hash as digestAlgorithm */
    }
    alg.hash = s->alg; /* the signature OID's own hash, if any, is not used */
    n = wgt_hash_size(s->alg);
    if (n == 0)
        return WGT_E_UNSUPPORTED;
    st = wgt_pubkey_verify(p->pubkey, a, &w->key, &alg, w->digest, n, s->signature);
    if (st == WGT_E_BAD_SIGNATURE && s->bare_ok && alg.scheme == WGT_SIG_RSA_PKCS1) {
        alg.scheme = WGT_SIG_RSA_PKCS1_BARE;
        if (wgt_pubkey_verify(p->pubkey, a, &w->key, &alg, w->digest, n, s->signature) ==
            WGT_OK) {
            r->flags |= WGT_AC_S_BARE_DIGEST;
            st = WGT_OK;
        }
    }
    return st;
}

/* Verifies the signature of s with w->cur, its certificate. */
static wgt_status check_signature(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p,
                                  const cms_signer *s, wgt_span content, wgt_ac_signer *r)
{
    /* With signed attributes the signer signs them; without, the content.
     * verify_digest reports an unknown digest algorithm. */
    if (wgt_hash_size(s->alg) != 0) {
        if (s->signed_attrs.len != 0)
            CHECK(hash_signed_attrs(p->hash, a, s->alg, s->signed_attrs, w->digest));
        else
            CHECK(wgt_hash_span(p->hash, a, s->alg, content, w->digest, sizeof w->digest));
    }
    return verify_digest(w, a, p, s, r);
}

/*
 * Finds the certificate in certs that s names and verifies s's signature
 * with it, leaving the certificate in w->cur. eku is the
 * WGT_X509_F_EKU_* purpose to report as WGT_AC_S_EKU. False when there is
 * no public-key provider or no certificate matches.
 */
static bool check_signer(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p,
                         const cms_signer *s, wgt_span content, wgt_span certs, uint32_t eku,
                         wgt_ac_signer *r)
{
    bool found = false;

    if (p->pubkey == NULL)
        return false; /* statuses stay WGT_E_UNSUPPORTED */
    while (!found && next_cert(&certs, &w->cur))
        found = sid_matches(s->sid, &w->cur);
    if (!found) {
        r->status = r->chain_status = r->time_status = r->trust_status = WGT_E_NOT_FOUND;
        return false;
    }
    set_name(r->name, &r->name_len, w->cur.subject);
    if (w->cur.flags & eku)
        r->flags |= WGT_AC_S_EKU;
    r->status = check_signature(w, a, p, s, content, r);
    if (r->status == WGT_OK)
        r->flags |= WGT_AC_S_SIG_OK;
    return true;
}

/* Checks that w->cand issued w->cur, through p->links when given. */
static wgt_status check_link(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p)
{
    const wgt_ac_link_cache *c = p->links;
    wgt_status st;

    if (c != NULL && c->lookup_fn != NULL && c->lookup_fn(c->ctx, w->cur.whole, w->cand.whole))
        return WGT_OK;
    st = wgt_x509_check_issued(&w->cur, &w->cand, p->hash, p->pubkey, a);
    if (st == WGT_OK && c != NULL && c->store_fn != NULL)
        c->store_fn(c->ctx, w->cur.whole, w->cand.whole);
    return st;
}

/* How a candidate issuer fared in try_issuer. */
#define CAND_NO    0 /* not w->cur's issuer */
#define CAND_YES   1 /* its issuer, valid at t */
#define CAND_LATER 2 /* its issuer, but not valid at t */
#define CAND_STOP  3 /* the verification budget is spent */

/*
 * Tries w->cand as the issuer of w->cur: it must have w->cur's issuer as
 * its subject and, when both key identifiers are present, the matching key
 * identifier, and its key must verify w->cur. *st gets the last
 * verification failure.
 */
static int try_issuer(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p, bool have_t,
                      int64_t t, wgt_status *st)
{
    if (span_eq(w->cand.whole, w->cur.whole) || !span_eq(w->cand.subject, w->cur.issuer))
        return CAND_NO;
    if (w->cur.aki.len != 0 && w->cand.ski.len != 0 && !span_eq(w->cur.aki, w->cand.ski))
        return CAND_NO;
    if (++w->checks > MAX_CHECKS) {
        *st = WGT_E_UNSUPPORTED;
        return CAND_STOP;
    }
    *st = check_link(w, a, p);
    if (*st != WGT_OK)
        return CAND_NO;
    return !have_t || wgt_x509_valid_at(&w->cand, t) == WGT_OK ? CAND_YES : CAND_LATER;
}

/*
 * Replaces w->cur with the certificate that issued it: one in certs, else
 * one of p->intermediates. A candidate valid at t is preferred, since a
 * signature may carry several certificates for the same key (renewed or
 * cross-signed). Returns WGT_E_NOT_FOUND when no candidate names it, or the
 * last verification failure when candidates exist but none verifies.
 */
static wgt_status find_issuer(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p,
                              wgt_span certs, bool have_t, int64_t t)
{
    const wgt_trust_store *more = p->intermediates;
    wgt_status st = WGT_E_NOT_FOUND;
    wgt_span fallback = wgt_span_make(NULL, 0), c;
    size_t i;
    int k = CAND_NO;

    while (k != CAND_STOP && next_cert(&certs, &w->cand)) {
        k = try_issuer(w, a, p, have_t, t, &st);
        if (k == CAND_YES) {
            w->cur = w->cand;
            return WGT_OK;
        }
        if (k == CAND_LATER && fallback.len == 0)
            fallback = w->cand.whole;
    }
    for (i = 0; k != CAND_STOP && more != NULL && i < MAX_ANCHORS; i++) {
        if (more->find_fn(more->ctx, w->cur.issuer, i, &c) != WGT_OK)
            break; /* no more, or the store failed */
        if (WGT_FAILED(wgt_x509_parse(&c, &w->cand)))
            continue;
        k = try_issuer(w, a, p, have_t, t, &st);
        if (k == CAND_YES) {
            w->cur = w->cand;
            return WGT_OK;
        }
        if (k == CAND_LATER && fallback.len == 0)
            fallback = w->cand.whole;
    }
    if (fallback.len != 0 && WGT_SUCCEEDED(wgt_x509_parse(&fallback, &w->cur)))
        return WGT_OK;
    return st;
}

/* The outcome of one walk up a chain. */
typedef struct chain_walk {
    wgt_status st;     /* the chain */
    wgt_status vt;     /* validity at t */
    uint32_t len;
    uint32_t flags;    /* WGT_AC_S_ROOT_INCLUDED, WGT_AC_S_TRUSTED */
    uint32_t distrust; /* WGT_AC_D_* */
    wgt_span root;     /* name where the chain ends */
    wgt_span expired;  /* subject of the lowest certificate not valid at t */
    uint32_t links;    /* certificates looked up for revocation */
    uint32_t good;     /* of those, the ones known not to be revoked */
    uint32_t rev;      /* 0, WGT_AC_REV_LATER, or WGT_AC_REV_REVOKED */
    int32_t rev_reason;
    int64_t rev_time;
    wgt_span revoked;  /* subject of the lowest certificate behind rev */
} chain_walk;

/*
 * Checks one certificate of the chain: validity at t, the store's
 * distrust, and that its extended key usage allows the chain's purpose.
 */
static void walk_cert(const sig_work *w, const wgt_ac_params *p, const wgt_x509 *x, bool have_t,
                      int64_t t, chain_walk *c)
{
    const wgt_trust_store *ts = p->trust;

    if (ts != NULL && ts->distrust_fn != NULL && ts->distrust_fn(ts->ctx, x->whole))
        c->distrust |= WGT_AC_D_DISALLOWED;
    if (ts != NULL && w->purpose != NULL && !wgt_x509_eku_allows(x, w->purpose, w->purpose_len))
        c->distrust |= WGT_AC_D_USAGE;
    if (c->vt != WGT_OK)
        return;
    c->vt = have_t ? wgt_x509_valid_at(x, t) : WGT_E_UNSUPPORTED;
    if (c->vt == WGT_E_EXPIRED)
        c->expired = x->subject;
}

/*
 * Looks cert (whose subject is subject), which issuer issued, up in
 * p->revocation for a chain judged at t. A revocation at or before t (any,
 * without a t) distrusts the chain; a later one is only reported, as
 * Windows judges revocation at the time it judges validity at.
 */
static void walk_revocation(const wgt_ac_params *p, wgt_span cert, wgt_span subject,
                            wgt_span issuer, bool have_t, int64_t t, chain_walk *c)
{
    const wgt_revocation_source *rs = p->revocation;
    wgt_rev_info ri;

    if (rs == NULL || rs->check_fn == NULL)
        return;
    c->links++;
    wgt_memset(&ri, 0, sizeof ri);
    ri.state = WGT_REV_UNKNOWN;
    rs->check_fn(rs->ctx, cert, issuer, &ri);
    if (ri.state == WGT_REV_GOOD) {
        c->good++;
        return;
    }
    if (ri.state != WGT_REV_REVOKED || c->rev == WGT_AC_REV_REVOKED)
        return;
    if (!have_t || ri.time <= t) {
        c->rev = WGT_AC_REV_REVOKED;
        if (p->trust != NULL)
            c->distrust |= WGT_AC_D_REVOKED;
    } else if (c->rev == 0) {
        c->rev = WGT_AC_REV_LATER;
    } else {
        return; /* a lower certificate was already revoked later */
    }
    c->rev_reason = ri.reason;
    c->rev_time = ri.time;
    c->revoked = subject;
}

/* True when a policy rule limited to the purposes in l applies to w's chain. */
static bool rule_applies(const sig_work *w, wgt_span l)
{
    if (l.len == 0)
        return true; /* the rule covers every purpose */
    return w->purpose != NULL && wgt_trust_purposes_have(l, w->purpose, w->purpose_len);
}

/* Applies the store's restrictions on anchor to a chain whose signature was made at t. */
static void walk_policy(const sig_work *w, const wgt_ac_params *p, wgt_span anchor, bool have_t,
                        int64_t t, chain_walk *c)
{
    const wgt_trust_store *ts = p->trust;
    wgt_trust_policy pol;

    if (ts->policy_fn == NULL)
        return;
    wgt_memset(&pol, 0, sizeof pol);
    if (ts->policy_fn(ts->ctx, anchor, &pol) != WGT_OK)
        return; /* not restricted */
    if ((pol.flags & WGT_TP_PURPOSES) && w->purpose != NULL &&
        !wgt_trust_purposes_have(pol.purposes, w->purpose, w->purpose_len))
        c->distrust |= WGT_AC_D_PURPOSE;
    /* Without a time to judge at, a disabled anchor is not trusted. */
    if ((pol.flags & WGT_TP_DISABLED) && rule_applies(w, pol.disabled_purposes) &&
        (!have_t || t >= pol.disabled))
        c->distrust |= WGT_AC_D_DISABLED;
    if ((pol.flags & WGT_TP_NOT_BEFORE) && rule_applies(w, pol.not_before_purposes) &&
        (!w->have_nb || w->leaf_nb >= pol.not_before))
        c->distrust |= WGT_AC_D_NOT_BEFORE;
}

/*
 * True when the anchor in w->cand would end the chain cleanly: valid at t,
 * and neither distrusted, restricted against this chain, nor limited by
 * its extended key usage.
 */
static bool anchor_clean(const sig_work *w, const wgt_ac_params *p, bool have_t, int64_t t)
{
    chain_walk c;

    c.vt = WGT_OK;
    c.distrust = 0;
    c.expired = wgt_span_make(NULL, 0);
    walk_cert(w, p, &w->cand, have_t, t, &c);
    walk_policy(w, p, w->cand.whole, have_t, t, &c);
    return c.distrust == 0 && (!have_t || c.vt == WGT_OK);
}

/*
 * Looks in p->trust for an anchor that issued w->cur, leaving it in
 * w->cand. *same is set when the anchor is w->cur itself (a self-issued
 * certificate that is trusted as it is). Like find_issuer, an anchor valid
 * at t is preferred. With strict, only an anchor that ends the chain
 * cleanly (anchor_clean) is taken, so that the caller may look for
 * another path past one that does not.
 */
static bool find_anchor(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p, bool have_t,
                        int64_t t, bool strict, bool *same)
{
    wgt_span c, fallback = wgt_span_make(NULL, 0);
    size_t i;

    for (i = 0; i < MAX_ANCHORS; i++) {
        if (p->trust->find_fn(p->trust->ctx, w->cur.issuer, i, &c) != WGT_OK)
            break; /* no more, or the store failed */
        if (WGT_FAILED(wgt_x509_parse(&c, &w->cand)) || !span_eq(w->cand.subject, w->cur.issuer))
            continue; /* not what was asked for */
        if (span_eq(w->cand.whole, w->cur.whole)) {
            if (strict && !anchor_clean(w, p, have_t, t))
                continue;
            *same = true;
            return true;
        }
        if (w->cur.aki.len != 0 && w->cand.ski.len != 0 && !span_eq(w->cur.aki, w->cand.ski))
            continue;
        if (++w->checks > MAX_CHECKS)
            break;
        if (check_link(w, a, p) != WGT_OK)
            continue;
        if (strict) {
            if (!anchor_clean(w, p, have_t, t))
                continue;
            *same = false;
            return true;
        }
        if (!have_t || wgt_x509_valid_at(&w->cand, t) == WGT_OK) {
            *same = false;
            return true;
        }
        if (fallback.len == 0)
            fallback = w->cand.whole;
    }
    *same = false;
    return fallback.len != 0 && WGT_SUCCEEDED(wgt_x509_parse(&fallback, &w->cand));
}

/* Ends the walk at the anchor find_anchor left in w->cand. */
static void walk_anchor(sig_work *w, const wgt_ac_params *p, bool same, bool have_t, int64_t t,
                        chain_walk *c)
{
    if (same) {
        c->flags |= WGT_AC_S_ROOT_INCLUDED;
    } else {
        c->len++;
        walk_revocation(p, w->cur.whole, w->cur.subject, w->cand.whole, have_t, t, c);
        walk_cert(w, p, &w->cand, have_t, t, c);
    }
    walk_policy(w, p, w->cand.whole, have_t, t, c);
    c->flags |= WGT_AC_S_TRUSTED;
    c->root = w->cand.subject;
    c->st = WGT_OK;
}

/*
 * Follows the chain up from w->cur, and checks each certificate in it
 * against t when have_t. At each step a trust anchor that issued the
 * certificate is preferred to the certificates carried, except that with
 * strict an anchor that would not end the chain cleanly (anchor_clean) is
 * used only where the carried certificates lead nowhere.
 */
static void walk_chain(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p,
                       wgt_span certs, bool have_t, int64_t t, bool strict, chain_walk *c)
{
    wgt_span below, below_subject;
    bool same;

    c->st = WGT_OK;
    c->vt = WGT_OK;
    c->len = 1;
    c->flags = 0;
    c->distrust = 0;
    c->root = c->expired = c->revoked = wgt_span_make(NULL, 0);
    c->links = c->good = c->rev = 0;
    c->rev_reason = WGT_CRL_REASON_NONE;
    c->rev_time = 0;
    for (;;) {
        walk_cert(w, p, &w->cur, have_t, t, c);
        if (p->trust != NULL && find_anchor(w, a, p, have_t, t, strict, &same)) {
            walk_anchor(w, p, same, have_t, t, c);
            return;
        }
        if (w->cur.flags & WGT_X509_F_SELF_ISSUED) {
            c->flags |= WGT_AC_S_ROOT_INCLUDED;
            c->root = w->cur.subject;
            return;
        }
        if (c->len == MAX_CHAIN) {
            c->st = WGT_E_MALFORMED; /* a cycle, or absurdly long */
            break;
        }
        below = w->cur.whole;
        below_subject = w->cur.subject;
        c->st = find_issuer(w, a, p, certs, have_t, t);
        if (c->st == WGT_OK)
            walk_revocation(p, below, below_subject, w->cur.whole, have_t, t, c);
        if (WGT_FAILED(c->st) && strict && find_anchor(w, a, p, have_t, t, false, &same)) {
            walk_anchor(w, p, same, have_t, t, c);
            return;
        }
        if (c->st == WGT_E_NOT_FOUND) {
            c->st = WGT_OK; /* the issuer is not carried; usually the root */
            break;
        }
        if (WGT_FAILED(c->st))
            break;
        c->len++;
    }
    c->root = w->cur.issuer;
}

/*
 * Checks the chain up from w->cur for purpose (OID contents octets). When
 * it ends at a trusted anchor that was not valid at t, or that is
 * distrusted, restricted, or limited by its extended key usage, the
 * carried certificates may still lead to another (a cross-certificate to
 * an older or newer root, say), so that path is tried as well, and used if
 * it is trusted and valid throughout.
 */
static void check_chain(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p,
                        wgt_span certs, bool have_t, int64_t t, const uint8_t *purpose,
                        size_t purpose_len, wgt_ac_signer *r)
{
    chain_walk c, alt;
    wgt_span start = w->cur.whole, nb = w->cur.not_before;
    wgt_der_elem e;

    w->purpose = purpose;
    w->purpose_len = purpose_len;
    w->have_nb = WGT_SUCCEEDED(wgt_der_read(&nb, &e)) && WGT_SUCCEEDED(wgt_der_time(&e, &w->leaf_nb));
    walk_chain(w, a, p, certs, have_t, t, false, &c);
    if ((c.flags & WGT_AC_S_TRUSTED) && (c.vt == WGT_E_EXPIRED || c.distrust != 0) &&
        WGT_SUCCEEDED(wgt_x509_parse(&start, &w->cur))) {
        walk_chain(w, a, p, certs, have_t, t, true, &alt);
        if (alt.st == WGT_OK && alt.vt == WGT_OK && (alt.flags & WGT_AC_S_TRUSTED) &&
            alt.distrust == 0)
            c = alt;
    }
    if (c.distrust != 0)
        c.flags &= ~WGT_AC_S_TRUSTED;
    r->distrust = c.distrust;
    r->chain_len = c.len;
    r->flags |= c.flags;
    r->chain_status = c.st;
    if (c.st == WGT_OK)
        r->flags |= WGT_AC_S_CHAIN_OK;
    r->time_status = have_t ? c.vt : WGT_E_UNSUPPORTED;
    if (r->time_status == WGT_OK)
        r->flags |= WGT_AC_S_VALID;
    r->trust_status = p->trust == NULL               ? WGT_E_UNSUPPORTED
                      : c.distrust != 0              ? WGT_E_DISTRUSTED
                      : (c.flags & WGT_AC_S_TRUSTED) ? WGT_OK
                                                     : WGT_E_NOT_FOUND;
    if (c.expired.len != 0)
        set_name(r->expired_name, &r->expired_name_len, c.expired);
    set_name(r->root_name, &r->root_name_len, c.root);
    r->rev = p->revocation == NULL               ? WGT_AC_REV_NOT_CHECKED
             : c.rev != 0                        ? c.rev
             : c.links != 0 && c.good == c.links ? WGT_AC_REV_GOOD
                                                 : WGT_AC_REV_UNKNOWN;
    r->rev_reason = c.rev_reason;
    r->rev_time = c.rev_time;
    if (c.revoked.len != 0)
        set_name(r->revoked_name, &r->revoked_name_len, c.revoked);
}

/* ---- Timestamps -------------------------------------------------------- */

/*
 * An RFC 3161 token: a SignedData over a TSTInfo whose messageImprint is
 * the hash of the signature value. The authority's certificates are in
 * the token.
 */
static void check_rfc3161(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p,
                          wgt_span token, wgt_span sig_value, wgt_ac_timestamp *ts)
{
    uint8_t md[WGT_HASH_MAX_SIZE];
    wgt_span imprint = wgt_span_make(NULL, 0);

    ts->kind = WGT_AC_TS_RFC3161;
    ts->status = parse_signed_data(token, oid_tst_info, sizeof oid_tst_info, w->ber, &w->tok);
    if (WGT_SUCCEEDED(ts->status))
        ts->status = parse_tst_info(w->tok.content, &ts->alg, &imprint, &ts->time);
    if (WGT_FAILED(ts->status))
        return;
    if (digest_matches(p->hash, a, ts->alg, sig_value, imprint, md))
        ts->flags |= WGT_AC_TS_IMPRINT_OK;
    if (digest_matches(p->hash, a, w->tok.signer.alg, w->tok.content,
                       w->tok.signer.message_digest, md))
        ts->flags |= WGT_AC_TS_CONTENT_OK;
    if (check_signer(w, a, p, &w->tok.signer, w->tok.content, w->tok.certs,
                     WGT_X509_F_EKU_TIME_STAMP, &ts->tsa))
        check_chain(w, a, p, w->tok.certs, true, ts->time, oid_kp_time_stamping,
                    sizeof oid_kp_time_stamping, &ts->tsa);
}

/*
 * A PKCS#9 countersignature: a SignerInfo whose messageDigest is the hash
 * of the signature value and whose signingTime is the time. The
 * authority's certificates are in the signature it countersigns.
 */
static void check_pkcs9(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p,
                        const wgt_der_elem *value, wgt_span sig_value, wgt_span certs,
                        wgt_ac_timestamp *ts)
{
    uint8_t md[WGT_HASH_MAX_SIZE];
    wgt_der_elem t;
    wgt_span s;

    ts->kind = WGT_AC_TS_PKCS9;
    ts->status = value->tag == WGT_DER_SEQUENCE ? parse_signer(value->value, &w->cs)
                                                : WGT_E_MALFORMED;
    if (WGT_SUCCEEDED(ts->status) && w->cs.signing_time.len == 0)
        ts->status = WGT_E_MALFORMED; /* a timestamp without a time */
    if (WGT_SUCCEEDED(ts->status)) {
        s = w->cs.signing_time;
        ts->status = wgt_der_read(&s, &t);
        if (WGT_SUCCEEDED(ts->status))
            ts->status = wgt_der_time(&t, &ts->time);
    }
    if (WGT_FAILED(ts->status))
        return;
    w->cs.bare_ok = true; /* as old VeriSign and Symantec authorities signed */
    ts->alg = w->cs.alg;
    if (digest_matches(p->hash, a, w->cs.alg, sig_value, w->cs.message_digest, md))
        ts->flags |= WGT_AC_TS_IMPRINT_OK | WGT_AC_TS_CONTENT_OK;
    if (check_signer(w, a, p, &w->cs, sig_value, certs, WGT_X509_F_EKU_TIME_STAMP, &ts->tsa))
        check_chain(w, a, p, certs, true, ts->time, oid_kp_time_stamping,
                    sizeof oid_kp_time_stamping, &ts->tsa);
}

/* Checks the timestamp of w->sd's signer, preferring an RFC 3161 token. */
static void check_timestamp(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p,
                            wgt_ac_timestamp *ts)
{
    const uint32_t verified = WGT_AC_TS_IMPRINT_OK | WGT_AC_TS_CONTENT_OK;
    const uint32_t tsa_ok = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_VALID |
                            (p->trust != NULL ? WGT_AC_S_TRUSTED : 0u);
    wgt_span attrs = w->sd.signer.unsigned_attrs, sig_value = w->sd.signer.signature;
    wgt_span certs = w->sd.certs;
    wgt_der_elem v;

    if (find_attr_value(attrs, w->ts_oid, w->ts_oid_len, &v))
        check_rfc3161(w, a, p, v.whole, sig_value, ts);
    else if (w->ms && find_attr_value(attrs, oid_countersignature, sizeof oid_countersignature, &v))
        check_pkcs9(w, a, p, &v, sig_value, certs, ts);
    else
        ts->status = WGT_E_NOT_FOUND;
    if ((ts->flags & verified) == verified && (ts->tsa.flags & tsa_ok) == tsa_ok)
        ts->flags |= WGT_AC_TS_VERIFIED;
}

/* ---- One signature ----------------------------------------------------- */

/*
 * Clears w (the check budget starts at zero) and sets how signatures are
 * framed: Windows' (DER, Microsoft's RFC 3161 attribute, PKCS#9
 * countersignatures, lifetime signing) or Apple's (BER outer layers,
 * id-aa-timeStampToken).
 */
static void sig_work_init(sig_work *w, bool ms)
{
    wgt_memset(w, 0, sizeof *w);
    w->ms = ms;
    w->ber = !ms;
    if (ms) {
        w->ts_oid = oid_rfc3161_timestamp;
        w->ts_oid_len = sizeof oid_rfc3161_timestamp;
    } else {
        w->ts_oid = oid_time_stamp_token;
        w->ts_oid_len = sizeof oid_time_stamp_token;
    }
}

static void init_signer(wgt_ac_signer *r)
{
    r->status = r->chain_status = r->time_status = r->trust_status =
        WGT_E_UNSUPPORTED; /* not checked */
    r->rev_reason = WGT_CRL_REASON_NONE;
}

/*
 * Checks everything about the signature ci, a SignedData of content type
 * type, except the image hash, which is computed for all signatures at
 * once. For Authenticode's SpcIndirectDataContent, the image hash it
 * records is read too; for id-data, the content is w->detached. Returns
 * false when ci does not parse.
 */
static bool check_one(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p, wgt_span ci,
                      const uint8_t *type, size_t type_len, wgt_ac_sig *s)
{
    uint8_t md[WGT_HASH_MAX_SIZE];
    wgt_span digest = wgt_span_make(NULL, 0);
    wgt_status st;
    bool have_t = p->have_now;
    bool spc = type == oid_spc_indirect_data;
    int64_t t = p->now;
    size_t n;

    init_signer(&s->signer);
    init_signer(&s->ts.tsa);
    s->ts.status = WGT_E_NOT_FOUND;
    st = parse_signed_data(ci, type, type_len, w->ber, &w->sd);
    if (WGT_SUCCEEDED(st) && spc)
        st = parse_spc(w->sd.content, &s->digest_alg, &digest);
    if (WGT_FAILED(st)) {
        s->status = st;
        return false;
    }
    if (type == oid_data)
        w->sd.content = w->detached;
    s->signers = w->sd.signers;
    s->certs = count_certs(w->sd.certs);
    s->signer_alg = w->sd.signer.alg;

    /* The timestamp first: it gives the time the signer's chain is judged at. */
    check_timestamp(w, a, p, &s->ts);
    if (s->ts.flags & WGT_AC_TS_VERIFIED) {
        have_t = true;
        t = s->ts.time;
        s->flags |= WGT_AC_TIME_FROM_TS;
    }
    if (check_signer(w, a, p, &w->sd.signer, w->sd.content, w->sd.certs,
                     WGT_X509_F_EKU_CODE_SIGN, &s->signer)) {
        w->signer_cert = w->cur.whole;
        /* A lifetime-signing certificate's signatures expire with it. */
        if (w->ms && (w->cur.flags & WGT_X509_F_EKU_LIFETIME)) {
            s->flags |= WGT_AC_LIFETIME;
            if (s->flags & WGT_AC_TIME_FROM_TS) {
                s->flags &= ~WGT_AC_TIME_FROM_TS;
                have_t = p->have_now;
                t = p->now;
            }
        }
        check_chain(w, a, p, w->sd.certs, have_t, t, w->sig_purpose, w->sig_purpose_len,
                    &s->signer);
    }

    /* Authenticode hashes SpcIndirectDataContent without its tag and length. */
    if (w->sd.signer.message_digest.len != 0) {
        if (wgt_hash_size(s->signer_alg) == 0)
            st = WGT_E_UNSUPPORTED;
        else if (digest_matches(p->hash, a, s->signer_alg, w->sd.content,
                                w->sd.signer.message_digest, md))
            s->flags |= WGT_AC_CONTENT_OK;
    }

    n = wgt_hash_size(s->digest_alg);
    if (!spc) {
        /* no image hash in this content */
    } else if (n == 0) {
        st = WGT_E_UNSUPPORTED;
    } else if (digest.len != n) {
        st = WGT_E_MALFORMED;
    } else {
        wgt_memcpy(s->signed_digest, digest.p, n);
        s->digest_len = (uint32_t)n;
    }
    s->status = st;
    return true;
}

bool wgt_sig_params_ok(const wgt_alloc *a, const wgt_ac_params *p)
{
    return a != NULL && p != NULL && p->hash != NULL &&
           (p->trust == NULL || p->trust->find_fn != NULL) &&
           (p->intermediates == NULL || p->intermediates->find_fn != NULL) &&
           (p->revocation == NULL || p->revocation->check_fn != NULL);
}

wgt_status wgt_sig_check(const wgt_alloc *a, const wgt_ac_params *p, wgt_span ci,
                         const uint8_t *type, size_t type_len, const uint8_t *purpose,
                         size_t purpose_len, wgt_ac_sig *out)
{
    sig_work *w;

    wgt_memset(out, 0, sizeof *out);
    w = (sig_work *)wgt_alloc_bytes(a, sizeof *w);
    if (w == NULL) {
        out->status = WGT_E_NO_MEMORY;
        return out->status;
    }
    sig_work_init(w, true);
    w->sig_purpose = purpose;
    w->sig_purpose_len = purpose_len;
    (void)check_one(w, a, p, ci, type, type_len, out);
    wgt_free_bytes(a, w, sizeof *w);
    return out->status;
}

wgt_status wgt_sig_check_detached(const wgt_alloc *a, const wgt_ac_params *p, wgt_span ci,
                                  wgt_span content, const uint8_t *purpose, size_t purpose_len,
                                  wgt_ac_sig *out, wgt_span *signed_attrs,
                                  wgt_span *signer_cert)
{
    sig_work *w;

    wgt_memset(out, 0, sizeof *out);
    *signed_attrs = *signer_cert = wgt_span_make(NULL, 0);
    w = (sig_work *)wgt_alloc_bytes(a, sizeof *w);
    if (w == NULL) {
        out->status = WGT_E_NO_MEMORY;
        return out->status;
    }
    sig_work_init(w, false);
    w->sig_purpose = purpose;
    w->sig_purpose_len = purpose_len;
    w->detached = content;
    if (check_one(w, a, p, ci, oid_data, sizeof oid_data, out) &&
        w->sd.signer.signed_attrs.len != 0) {
        /* The [0] IMPLICIT SET's contents: the attributes. */
        wgt_span sa = w->sd.signer.signed_attrs;
        wgt_der_elem e;
        if (WGT_SUCCEEDED(wgt_der_read(&sa, &e)))
            *signed_attrs = e.value;
    }
    *signer_cert = w->signer_cert;
    wgt_free_bytes(a, w, sizeof *w);
    return out->status;
}

/* ---- The Linux kernel's rules ------------------------------------------ */

/*
 * Signature algorithms the kernel's PKCS#7 parser takes
 * (pkcs7_sig_note_pkey_algo): rsaEncryption, ECDSA with SHA-1, SHA-2, or
 * SHA-3, GOST R 34.10-2012, and ML-DSA. Anything else, sha256WithRSAEncryption
 * and RSASSA-PSS included, fails with ENOPKG.
 */
static const struct {
    uint8_t len;
    uint8_t oid[9];
} k_kernel_sig_oids[] = {
    { 9, { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 } }, /* rsaEncryption */
    { 7, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01 } },             /* ecdsa-with-SHA1 */
    { 8, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x01 } },       /* ecdsa-with-SHA224 */
    { 8, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 } },       /* ecdsa-with-SHA256 */
    { 8, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 } },       /* ecdsa-with-SHA384 */
    { 8, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 } },       /* ecdsa-with-SHA512 */
    { 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0A } }, /* ecdsa-with-SHA3-256 */
    { 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0B } }, /* ecdsa-with-SHA3-384 */
    { 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0C } }, /* ecdsa-with-SHA3-512 */
    { 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 } }, /* ML-DSA-44 */
    { 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 } }, /* ML-DSA-65 */
    { 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13 } }, /* ML-DSA-87 */
    { 8, { 0x2A, 0x85, 0x03, 0x07, 0x01, 0x01, 0x01, 0x01 } },       /* GOST 2012 256 */
    { 8, { 0x2A, 0x85, 0x03, 0x07, 0x01, 0x01, 0x01, 0x02 } },       /* GOST 2012 512 */
};

static bool kernel_sig_alg(wgt_span alg)
{
    wgt_der_elem seq, oid;
    wgt_span body;
    size_t i;

    if (WGT_FAILED(wgt_der_expect(&alg, WGT_DER_SEQUENCE, &seq)))
        return false;
    body = seq.value;
    if (WGT_FAILED(wgt_der_expect(&body, WGT_DER_OID, &oid)))
        return false;
    for (i = 0; i < WGT_ARRAY_COUNT(k_kernel_sig_oids); i++)
        if (wgt_der_oid_is(&oid, k_kernel_sig_oids[i].oid, k_kernel_sig_oids[i].len))
            return true;
    return false;
}

/* Splits a SignerIdentifier into the issuer Name and serial, or the SKID. */
static wgt_status parse_sid(wgt_span sid, wgt_sig_kernel *k)
{
    wgt_der_elem e, name, serial;
    wgt_span body;

    CHECK(wgt_der_read(&sid, &e));
    if (e.tag == WGT_DER_CTX(0)) {
        k->sid_skid = true;
        k->sid_issuer = wgt_span_make(NULL, 0);
        k->sid_id = e.value;
        return e.value.len != 0 ? WGT_OK : WGT_E_MALFORMED;
    }
    if (e.tag != WGT_DER_SEQUENCE)
        return WGT_E_MALFORMED;
    body = e.value;
    CHECK(wgt_der_expect(&body, WGT_DER_SEQUENCE, &name));
    CHECK(wgt_der_expect(&body, WGT_DER_INTEGER, &serial));
    k->sid_skid = false;
    k->sid_issuer = name.whole;
    k->sid_id = serial.value;
    return WGT_OK;
}

/* How find_key matches a key (keyring certificate) in w->cand. */
#define KEY_IS_CUR   0 /* it is w->cur: the same issuer and serial, or the same SKID */
#define KEY_ISSUED   1 /* it issued w->cur: its SKID is w->cur's authority key id */
#define KEY_IS_SIGNER 2 /* the SignerIdentifier names it */

static bool key_matches(const sig_work *w, const wgt_sig_kernel *k, int how)
{
    const wgt_x509 *c = &w->cand, *x = &w->cur;

    switch (how) {
    case KEY_IS_CUR:
        return (span_eq(c->issuer, x->issuer) && span_eq(c->serial, x->serial)) ||
               (x->ski.len != 0 && span_eq(c->ski, x->ski));
    case KEY_ISSUED:
        return x->aki.len != 0 && span_eq(c->ski, x->aki);
    default:
        if (k->sid_skid)
            return span_eq(c->ski, k->sid_id);
        return span_eq(c->issuer, k->sid_issuer) && span_eq(c->serial, k->sid_id);
    }
}

/* Finds the first key that matches as how says, leaving it in w->cand. */
static bool find_key(sig_work *w, wgt_sig_kernel *k, int how, int32_t *idx)
{
    wgt_span c;
    size_t i;

    for (i = 0; i < k->key_count && i < (size_t)INT32_MAX; i++) {
        c = k->keys[i];
        if (WGT_FAILED(wgt_x509_parse(&c, &w->cand)))
            continue;
        if (key_matches(w, k, how)) {
            *idx = (int32_t)i;
            return true;
        }
    }
    return false;
}

/* Notes whether x was within its validity period at p->now. */
static void kernel_note_valid(const wgt_x509 *x, const wgt_ac_params *p, wgt_ac_signer *r)
{
    if (!p->have_now || r->time_status != WGT_OK)
        return;
    if (wgt_x509_valid_at(x, p->now) != WGT_OK) {
        r->time_status = WGT_E_EXPIRED;
        set_name(r->expired_name, &r->expired_name_len, x->subject);
    }
}

/* Records the outcome of verifying with the key in w->cand. */
static void kernel_trusted(sig_work *w, wgt_sig_kernel *k, wgt_status st, uint32_t len,
                           int32_t idx, wgt_ac_signer *r)
{
    r->trust_status = st;
    if (st != WGT_OK)
        return;
    r->flags |= WGT_AC_S_TRUSTED | WGT_AC_S_CHAIN_OK;
    r->chain_status = WGT_OK;
    r->chain_len = len;
    set_name(r->root_name, &r->root_name_len, w->cand.subject);
    k->key_index = idx;
}

/*
 * pkcs7_verify_one, pkcs7_verify_sig_chain, and pkcs7_validate_trust_one:
 * the signer's certificate is looked for among those carried only by
 * issuer and serial number. When found, it must verify the signature, and
 * each certificate up from it whose issuer is carried (by authority key
 * identifier) must verify; a failure is fatal. The first certificate on
 * that path that is itself a key vouches for the signature below it;
 * failing that, a key that issued the top certificate vouches for it;
 * and an unknown self-signed certificate ends the search. Last, a key
 * that the SignerIdentifier names vouches for the signature directly.
 */
static void kernel_trust(sig_work *w, const wgt_alloc *a, const wgt_ac_params *p,
                         wgt_sig_kernel *k, wgt_ac_signer *r)
{
    const cms_signer *s = &w->sd.signer;
    wgt_span certs, below = wgt_span_make(NULL, 0);
    wgt_status st;
    uint32_t len = 1;
    int32_t idx;
    bool found = false;

    certs = w->sd.certs;
    if (!k->sid_skid)
        while (!found && next_cert(&certs, &w->cur))
            found = sid_matches(s->sid, &w->cur);
    if (found) {
        set_name(r->name, &r->name_len, w->cur.subject);
        r->status = verify_digest(w, a, p, s, r);
        if (r->status != WGT_OK) {
            r->chain_status = r->trust_status = r->status;
            return;
        }
        r->flags |= WGT_AC_S_SIG_OK;
        for (;;) {
            kernel_note_valid(&w->cur, p, r);
            if (find_key(w, k, KEY_IS_CUR, &idx)) {
                /* The key vouches for what the certificate signed. */
                kernel_note_valid(&w->cand, p, r);
                if (below.len == 0) {
                    w->cur = w->cand;
                    st = verify_digest(w, a, p, s, r);
                } else if (WGT_FAILED(wgt_x509_parse(&below, &w->cur))) {
                    st = WGT_E_MALFORMED;
                } else {
                    st = ++w->checks > MAX_CHECKS ? WGT_E_UNSUPPORTED : check_link(w, a, p);
                }
                kernel_trusted(w, k, st, len, idx, r);
                return;
            }
            if (w->cur.flags & WGT_X509_F_SELF_ISSUED) {
                r->flags |= WGT_AC_S_CHAIN_OK | WGT_AC_S_ROOT_INCLUDED;
                r->chain_status = WGT_OK;
                r->chain_len = len;
                set_name(r->root_name, &r->root_name_len, w->cur.subject);
                r->trust_status = WGT_E_NOT_FOUND; /* an unknown root */
                return;
            }
            found = false;
            certs = w->sd.certs;
            while (!found && w->cur.aki.len != 0 && next_cert(&certs, &w->cand))
                found = span_eq(w->cand.ski, w->cur.aki) && !span_eq(w->cand.whole, w->cur.whole);
            if (!found)
                break;
            st = ++w->checks > MAX_CHECKS || len == MAX_CHAIN ? WGT_E_UNSUPPORTED
                                                               : check_link(w, a, p);
            if (st != WGT_OK) {
                r->chain_status = r->trust_status = st;
                return;
            }
            below = w->cur.whole;
            w->cur = w->cand;
            len++;
        }
        r->flags |= WGT_AC_S_CHAIN_OK;
        r->chain_status = WGT_OK;
        r->chain_len = len;
        set_name(r->root_name, &r->root_name_len, w->cur.issuer);
        if (find_key(w, k, KEY_ISSUED, &idx)) {
            st = ++w->checks > MAX_CHECKS ? WGT_E_UNSUPPORTED : check_link(w, a, p);
            if (st == WGT_OK)
                kernel_note_valid(&w->cand, p, r);
            kernel_trusted(w, k, st, len + 1, idx, r);
            return;
        }
        found = true;
    }
    if (find_key(w, k, KEY_IS_SIGNER, &idx)) {
        w->cur = w->cand;
        if (!found)
            set_name(r->name, &r->name_len, w->cur.subject);
        kernel_note_valid(&w->cur, p, r);
        st = verify_digest(w, a, p, s, r);
        if (!found) {
            r->status = st;
            if (st == WGT_OK)
                r->flags |= WGT_AC_S_SIG_OK;
        }
        kernel_trusted(w, k, st, 1, idx, r);
        return;
    }
    if (!found)
        r->status = r->chain_status = r->time_status = WGT_E_NOT_FOUND;
    r->trust_status = WGT_E_NOT_FOUND;
}

wgt_status wgt_sig_check_kernel(const wgt_alloc *a, const wgt_ac_params *p, wgt_span ci,
                                wgt_sig_kernel *k, wgt_ac_sig *out)
{
    uint8_t md[WGT_HASH_MAX_SIZE];
    const cms_signer *s;
    wgt_ac_signer *r = &out->signer;
    sig_work *w;
    wgt_status st;
    size_t n;

    wgt_memset(out, 0, sizeof *out);
    k->authattrs = k->alg_ok = k->sid_skid = false;
    k->sid_issuer = k->sid_id = wgt_span_make(NULL, 0);
    k->key_index = -1;
    init_signer(r);
    init_signer(&out->ts.tsa);
    out->ts.status = WGT_E_NOT_FOUND;
    w = (sig_work *)wgt_alloc_bytes(a, sizeof *w);
    if (w == NULL) {
        out->status = WGT_E_NO_MEMORY;
        return out->status;
    }
    sig_work_init(w, false);
    st = parse_signed_data(ci, oid_data, sizeof oid_data, true, &w->sd);
    s = &w->sd.signer;
    if (WGT_SUCCEEDED(st))
        st = parse_sid(s->sid, k);
    if (WGT_FAILED(st))
        goto done;
    out->signers = w->sd.signers;
    out->certs = count_certs(w->sd.certs);
    out->signer_alg = s->alg;
    k->authattrs = s->signed_attrs.len != 0;
    k->alg_ok = kernel_sig_alg(s->sig_alg);
    n = wgt_hash_size(s->alg);
    if (n == 0 || s->alg == WGT_HASH_MD5) {
        st = WGT_E_UNSUPPORTED; /* pkcs7_sig_note_digest_algo: ENOPKG */
        goto done;
    }
    st = k->digest_fn(k->ctx, s->alg, md);
    if (WGT_FAILED(st))
        goto done;
    if (!k->authattrs) {
        out->flags |= WGT_AC_CONTENT_OK; /* the signer signs the content itself */
        wgt_memcpy(w->digest, md, n);
    } else {
        if (s->message_digest.len == n && wgt_memcmp(s->message_digest.p, md, n) == 0)
            out->flags |= WGT_AC_CONTENT_OK;
        st = hash_signed_attrs(p->hash, a, s->alg, s->signed_attrs, w->digest);
        if (WGT_FAILED(st))
            goto done;
    }
    if (p->pubkey != NULL) {
        r->time_status = p->have_now ? WGT_OK : WGT_E_UNSUPPORTED;
        kernel_trust(w, a, p, k, r);
        if (r->time_status == WGT_OK)
            r->flags |= WGT_AC_S_VALID;
    }
done:
    out->status = st;
    wgt_free_bytes(a, w, sizeof *w);
    return out->status;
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
 * Hashes [0, end) minus CheckSum (4 bytes) and the certificate directory
 * entry (8 bytes), then pad zero bytes, with each of algs[0..nalgs) in one
 * pass. end is the certificate table's offset, or the file size when
 * there is none.
 *
 * This is the linear form used by signtool and osslsigncode. The 2008
 * specification instead hashes the headers, then each section in file
 * order, then data after the last section; the two agree unless there are
 * bytes outside every section between the headers and the certificate
 * table. Such bytes are hashed here, so changing them is detected.
 */
static wgt_status image_digests(const wgt_reader *r, const wgt_alloc *a,
                                const wgt_hash_provider *hp, const wgt_pe_image *pe,
                                uint64_t end, size_t pad, const wgt_hash_alg *algs,
                                size_t nalgs, uint8_t (*digests)[WGT_HASH_MAX_SIZE])
{
    static const uint8_t zeros[8] = { 0 };
    uint64_t from[3], to[3], off;
    uint8_t *buf, *states;
    size_t n, i, states_size;
    unsigned k;
    wgt_status st = WGT_OK;

    if (pe->secdir_off == 0)
        return WGT_E_UNSUPPORTED; /* no certificate directory entry to leave out */
    if (pe->checksum_off + 4 > pe->secdir_off || pe->secdir_off + 8 > end ||
        pad > sizeof zeros)
        return WGT_E_MALFORMED;
    from[0] = 0;
    to[0] = pe->checksum_off;
    from[1] = pe->checksum_off + 4;
    to[1] = pe->secdir_off;
    from[2] = pe->secdir_off + 8;
    to[2] = end;

    states_size = hp->state_size * nalgs; /* nalgs <= WGT_AC_MAX_SIGS */
    buf = (uint8_t *)wgt_alloc_bytes(a, READ_CHUNK);
    states = (uint8_t *)wgt_alloc_bytes(a, states_size);
    if (buf == NULL || states == NULL) {
        wgt_free_bytes(a, buf, READ_CHUNK);
        wgt_free_bytes(a, states, states_size);
        return WGT_E_NO_MEMORY;
    }
    for (i = 0; i < nalgs; i++) {
        st = hp->init_fn(hp->ctx, states + i * hp->state_size, algs[i]);
        if (WGT_FAILED(st))
            break;
    }
    nalgs = i; /* states started */
    for (k = 0; k < 3 && WGT_SUCCEEDED(st); k++) {
        for (off = from[k]; off < to[k] && WGT_SUCCEEDED(st); off += n) {
            n = to[k] - off > READ_CHUNK ? READ_CHUNK : (size_t)(to[k] - off);
            st = wgt_reader_read_exact(r, off, buf, n);
            for (i = 0; i < nalgs && WGT_SUCCEEDED(st); i++)
                st = hp->update_fn(hp->ctx, states + i * hp->state_size, buf, n);
        }
    }
    for (i = 0; i < nalgs && pad != 0 && WGT_SUCCEEDED(st); i++)
        st = hp->update_fn(hp->ctx, states + i * hp->state_size, zeros, pad);
    for (i = 0; i < nalgs; i++) {
        if (WGT_SUCCEEDED(st))
            st = hp->final_fn(hp->ctx, states + i * hp->state_size, digests[i],
                              WGT_HASH_MAX_SIZE);
        else
            hp->abort_fn(hp->ctx, states + i * hp->state_size);
    }
    wgt_free_bytes(a, buf, READ_CHUNK);
    wgt_free_bytes(a, states, states_size);
    return st;
}

/* Index of alg in algs[0..n), or n. */
static size_t alg_index(const wgt_hash_alg *algs, size_t n, wgt_hash_alg alg)
{
    size_t i;

    for (i = 0; i < n; i++)
        if (algs[i] == alg)
            break;
    return i;
}

/*
 * Hashes the image to end once for each algorithm the signatures use and
 * each in p->image_algs, compares the signatures' hashes, and stores the
 * others in out->image_digest.
 */
static void check_image_hashes(const wgt_reader *r, const wgt_alloc *a,
                               const wgt_ac_params *p, const wgt_pe_image *pe, uint64_t end,
                               size_t pad, wgt_authenticode *out)
{
    wgt_hash_alg algs[WGT_AC_MAX_SIGS + WGT_AC_MAX_IMAGE_ALGS];
    uint8_t (*digests)[WGT_HASH_MAX_SIZE];
    size_t nalgs = 0, i, j, size;
    bool want = false;
    wgt_ac_sig *s;
    wgt_status st;

    for (i = 0; i < out->count; i++)
        if (out->sig[i].digest_len != 0 &&
            alg_index(algs, nalgs, out->sig[i].digest_alg) == nalgs)
            algs[nalgs++] = out->sig[i].digest_alg;
    for (i = 0; i < WGT_AC_MAX_IMAGE_ALGS; i++) {
        if (p->image_algs[i] == WGT_HASH_NONE)
            continue;
        want = true;
        if (wgt_hash_size(p->image_algs[i]) == 0) {
            out->image_status = WGT_E_UNSUPPORTED;
            want = false;
            break;
        }
        if (alg_index(algs, nalgs, p->image_algs[i]) == nalgs)
            algs[nalgs++] = p->image_algs[i];
    }
    if (nalgs == 0)
        return;
    size = nalgs * WGT_HASH_MAX_SIZE;
    digests = (uint8_t (*)[WGT_HASH_MAX_SIZE])wgt_alloc_bytes(a, size);
    st = digests == NULL ? WGT_E_NO_MEMORY
                         : image_digests(r, a, p->hash, pe, end, pad, algs, nalgs, digests);
    if (want) {
        out->image_status = st;
        for (i = 0; i < WGT_AC_MAX_IMAGE_ALGS && WGT_SUCCEEDED(st); i++)
            if (p->image_algs[i] != WGT_HASH_NONE)
                wgt_memcpy(out->image_digest[i],
                           digests[alg_index(algs, nalgs, p->image_algs[i])],
                           wgt_hash_size(p->image_algs[i]));
    }
    for (i = 0; i < out->count; i++) {
        s = &out->sig[i];
        if (s->digest_len == 0)
            continue;
        if (WGT_FAILED(st)) {
            if (WGT_SUCCEEDED(s->status))
                s->status = st;
            continue;
        }
        j = alg_index(algs, nalgs, s->digest_alg);
        wgt_memcpy(s->file_digest, digests[j], s->digest_len);
        if (wgt_memcmp(s->file_digest, s->signed_digest, s->digest_len) == 0)
            s->flags |= WGT_AC_DIGEST_OK;
    }
    wgt_free_bytes(a, digests, size);
}

/* ---- Entry point ------------------------------------------------------- */

/*
 * Checks the primary signature in blob and the signatures nested in it,
 * all but their image hashes.
 */
static wgt_status check_signatures(const wgt_alloc *a, const wgt_ac_params *p, wgt_span blob,
                                   wgt_authenticode *out)
{
    wgt_der_elem type, e;
    wgt_span attrs, values;
    sig_work *w;

    w = (sig_work *)wgt_alloc_bytes(a, sizeof *w);
    out->count = 1;
    if (w == NULL) {
        out->sig[0].status = WGT_E_NO_MEMORY;
        return WGT_E_NO_MEMORY;
    }
    sig_work_init(w, true);
    w->sig_purpose = oid_kp_code_signing;
    w->sig_purpose_len = sizeof oid_kp_code_signing;
    if (check_one(w, a, p, blob, oid_spc_indirect_data, sizeof oid_spc_indirect_data,
                  &out->sig[0])) {
        out->flags |= WGT_AC_SIGNED;
        /* All nested signatures sit in the primary signer's unsigned attributes. */
        attrs = w->sd.signer.unsigned_attrs;
        while (attrs.len != 0 && WGT_SUCCEEDED(next_attr(&attrs, &type, &values))) {
            if (!OID_IS(&type, oid_nested_signature))
                continue;
            while (values.len != 0 && WGT_SUCCEEDED(wgt_der_read(&values, &e))) {
                out->nested++;
                if (out->count < WGT_AC_MAX_SIGS)
                    (void)check_one(w, a, p, e.whole, oid_spc_indirect_data,
                                    sizeof oid_spc_indirect_data, &out->sig[out->count++]);
            }
        }
    }
    wgt_free_bytes(a, w, sizeof *w);
    return out->sig[0].status;
}

/* Reads the certificate table and checks the signatures in it. */
static wgt_status check_table(const wgt_reader *r, const wgt_alloc *a, const wgt_ac_params *p,
                              const wgt_pe_image *pe, wgt_authenticode *out)
{
    uint32_t first_len = 0;
    uint16_t rev = 0, type = 0;
    uint8_t *blob;
    size_t blob_len;
    wgt_status st;

    CHECK(walk_entries(r, pe, &out->entries, &first_len, &rev, &type));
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
    st = wgt_reader_read_exact(r, (uint64_t)pe->cert_off + 8u, blob, blob_len);
    if (WGT_SUCCEEDED(st))
        st = check_signatures(a, p, wgt_span_make(blob, blob_len), out);
    wgt_free_bytes(a, blob, blob_len);
    return st;
}

wgt_status wgt_authenticode_check(const wgt_reader *r, const wgt_alloc *a,
                                  const wgt_ac_params *p, wgt_authenticode *out)
{
    wgt_pe_image pe;
    wgt_status st;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    out->image_status = WGT_E_UNSUPPORTED; /* until computed */
    if (r == NULL || !wgt_sig_params_ok(a, p))
        return WGT_E_INVALID_ARG;

    st = wgt_pe_parse(r, &pe);
    if (WGT_FAILED(st)) {
        out->image_status = st;
        return st;
    }
    out->pe_flags = pe.flags;
    if (pe.cert_size == 0) {
        /* No embedded signature. As Windows hashes such an image for a
         * catalog, it is padded to a multiple of 8 bytes. */
        check_image_hashes(r, a, p, &pe, r->size, (size_t)((8u - r->size % 8u) % 8u), out);
        return WGT_OK;
    }
    if (pe.flags & WGT_PE_F_CERT_RANGE) {
        out->image_status = WGT_E_MALFORMED;
        return WGT_E_MALFORMED;
    }
    st = check_table(r, a, p, &pe, out);
    check_image_hashes(r, a, p, &pe, pe.cert_off, 0, out);
    return st;
}
