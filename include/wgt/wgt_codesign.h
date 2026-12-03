/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_codesign.h - Apple code signatures embedded in Mach-O images.
 *
 * A code signature (LC_CODE_SIGNATURE) is a SuperBlob holding one or more
 * CodeDirectories, the components they bind (requirements, entitlements,
 * launch constraints), and a CMS signature. wgt_codesign_check checks it
 * the way macOS's static validation does (codesign --verify):
 *
 * - Each CodeDirectory is checked for integrity, and the one with the
 *   strongest hash (SHA-384, SHA-256, truncated SHA-256, then SHA-1) is
 *   used for the rest: every page of the image up to its code limit must
 *   hash to its code slot, and every special slot it fills for a
 *   component in the signature must hold that component's hash. Slot 1
 *   (Info.plist) is checked against a __TEXT,__info_plist section when
 *   the image has one; otherwise it, and slot 3 (sealed resources), name
 *   files of a bundle, so they are reported for the caller to check. The
 *   main executable of a bundle seals the bundle's Info.plist in slot 1
 *   even when it embeds one too, so a caller that knows the image is one
 *   checks info_hash against that file and disregards bit 1 of bad_slots.
 * - The CMS signature is over the CodeDirectory in slot 0 (detached
 *   content, messageDigest over that blob). Its signer, chain, timestamp,
 *   trust, and revocation are checked as for Authenticode, with the
 *   chain judged for code signing. The hash-agility attributes Apple
 *   adds (1.2.840.113635.100.9.1, a plist of truncated cdhashes, and
 *   .9.2, a SET of full ones) must match the CodeDirectories when they
 *   are present, so a weaker CodeDirectory cannot be swapped in.
 * - Validity is judged at the timestamp's time when one verifies, else
 *   now. Without a verified timestamp macOS accepts certificates that
 *   have expired since (WGT_CS_EXPIRY_OK), unless the CodeDirectory has
 *   the CS_FORCE_EXPIRATION flag.
 * - An ad hoc signature (CS_ADHOC) has no signer: its CMS, if any, is not
 *   checked, and the cdhash is its only identity.
 *
 * Code requirements (the designated requirement) are not evaluated, and
 * the files of a bundle are not read here.
 */
#ifndef WGT_CODESIGN_H
#define WGT_CODESIGN_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/* Largest code signature read into memory. */
#define WGT_CS_MAX_SIG (64u * 1024u * 1024u)

/* CodeDirectories per signature: slot 0 and up to five alternates. */
#define WGT_CS_MAX_CDS 6u

#define WGT_CS_ID_MAX   128u /* identifier bytes kept */
#define WGT_CS_TEAM_MAX 64u  /* team identifier bytes kept */

/* CodeDirectory hash types (cs_blobs.h CS_HASHTYPE_*). */
#define WGT_CS_HASH_SHA1             1u
#define WGT_CS_HASH_SHA256           2u
#define WGT_CS_HASH_SHA256_TRUNCATED 3u /* SHA-256 cut to 20 bytes */
#define WGT_CS_HASH_SHA384           4u

/* CodeDirectory flags reported in cd_flags (cs_blobs.h CS_*), among others. */
#define WGT_CS_CD_ADHOC            0x00000002u
#define WGT_CS_CD_FORCE_EXPIRATION 0x00000400u
#define WGT_CS_CD_RUNTIME          0x00010000u

/* wgt_codesign.flags */
#define WGT_CS_SIGNED      0x0001u /* a SuperBlob with a CodeDirectory in slot 0 */
#define WGT_CS_ADHOC       0x0002u /* the CodeDirectory has CS_ADHOC: no signer */
#define WGT_CS_PAGES_OK    0x0004u /* every page up to the code limit matches its slot */
#define WGT_CS_SLOTS_OK    0x0008u /* every special slot filled for a component of the
                                      signature (or the embedded Info.plist) matches */
#define WGT_CS_HAS_CMS     0x0010u /* the CMS blob is not empty */
#define WGT_CS_AGILITY_OK  0x0020u /* every hash-agility attribute present matches the
                                      CodeDirectories */
#define WGT_CS_AGILITY_V1  0x0040u /* the signer has the cdhashes plist attribute */
#define WGT_CS_AGILITY_V2  0x0080u /* the signer has the cdhash SET attribute */
#define WGT_CS_EXPIRY_OK   0x0100u /* the chain was not valid now, but there is no verified
                                      timestamp and no CS_FORCE_EXPIRATION, so macOS
                                      accepts it */
#define WGT_CS_TEAM_DIFFERS 0x0200u /* the team identifier differs from the signer
                                       certificate's organizational unit */
#define WGT_CS_INFO_EMBEDDED 0x0400u /* slot 1 was checked against __TEXT,__info_plist */

typedef struct wgt_codesign {
    /*
     * WGT_OK, or why the signature could not be checked: WGT_E_MALFORMED
     * (a damaged SuperBlob or CodeDirectory), WGT_E_UNSUPPORTED (an
     * unknown hash type, scatter lists, a signature over
     * WGT_CS_MAX_SIG), WGT_E_IO. Fields parsed before a failure stay set.
     */
    wgt_status status;
    uint32_t flags;          /* WGT_CS_* */
    uint64_t sig_off;        /* LC_CODE_SIGNATURE, relative to the image */
    uint32_t sig_size;
    uint32_t blobs;          /* SuperBlob index entries */
    uint32_t cd_count;       /* CodeDirectories */
    uint8_t cd_types[WGT_CS_MAX_CDS]; /* their hash types, in slot order */

    /* The CodeDirectory the image and components are checked against. */
    uint32_t cd_slot;        /* 0, or 0x1000.. for an alternate */
    uint32_t cd_version;
    uint32_t cd_flags;       /* WGT_CS_CD_* among others */
    uint8_t hash_type;       /* WGT_CS_HASH_* */
    uint8_t hash_size;       /* bytes per slot */
    uint8_t page_shift;      /* log2 of the page size; 0: one page */
    uint8_t platform;        /* nonzero for an Apple platform binary */
    uint32_t code_slots;
    uint32_t special_slots;
    uint64_t code_limit;     /* bytes of the image covered by code slots */
    uint32_t runtime;        /* hardened runtime version (CodeDirectory 0x20500+) */
    uint64_t exec_seg_flags; /* CodeDirectory 0x20400+ */
    uint32_t cdhash_len;     /* bytes in cdhash: the hash's own length */
    uint8_t cdhash[WGT_HASH_MAX_SIZE]; /* hash of the whole CodeDirectory; its first
                                          20 bytes are the cdhash macOS shows */
    size_t ident_len;
    size_t team_len;
    char ident[WGT_CS_ID_MAX];  /* identifier, unterminated */
    char team[WGT_CS_TEAM_MAX]; /* team identifier (0x20200+), unterminated */

    /* Pages: WGT_OK, WGT_E_BAD_SIGNATURE (bad_page differs first), or
     * WGT_E_TRUNCATED (the code limit is past the image), WGT_E_IO. */
    wgt_status page_status;
    uint32_t bad_page;

    uint32_t slots;     /* bit k: special slot k is filled (k = 1..11) */
    uint32_t bad_slots; /* bit k: slot k's component is missing or differs */
    uint8_t info_hash[WGT_HASH_MAX_SIZE];      /* slot 1, hash_size bytes, when filled */
    uint8_t resources_hash[WGT_HASH_MAX_SIZE]; /* slot 3, when filled */

    wgt_ac_sig sig; /* the CMS signer; sig.status is WGT_E_NOT_FOUND without one */
    size_t signer_team_len;
    char signer_team[WGT_CS_TEAM_MAX]; /* the signer certificate's organizational unit */
} wgt_codesign;

/*
 * Checks the code signature of the Mach-O image that occupies size bytes
 * of r from base (a thin file, or one slice of a universal one). An
 * unsigned image returns WGT_OK with flags 0. Fails with
 * WGT_E_INVALID_ARG when the image is not Mach-O, and as
 * wgt_macho_parse fails for damaged load commands; otherwise returns
 * out->status. Memory for the signature, a read buffer, hash states, and
 * verification scratch comes from a. p is as for wgt_authenticode_check
 * (image_algs is not used).
 */
wgt_status wgt_codesign_check(const wgt_reader *r, uint64_t base, uint64_t size,
                              const wgt_alloc *a, const wgt_ac_params *p, wgt_codesign *out);

/* The hash a CodeDirectory hash type uses (WGT_HASH_NONE for an unknown
 * type); slots of type WGT_CS_HASH_SHA256_TRUNCATED keep 20 bytes of it. */
wgt_hash_alg wgt_codesign_hash_alg(uint32_t type);

WGT_END_DECLS

#endif /* WGT_CODESIGN_H */
