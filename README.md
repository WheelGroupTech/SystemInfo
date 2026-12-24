# SystemInfo

Tools for analyzing entire systems running Windows, Linux, macOS, the BSDs,
and Solaris. The first tool, `wgtscan`, finds every executable file on a
system and identifies its format. Signature verification is under way:
`wgtscan -s` checks the Authenticode signatures of PE files, embedded or in
a Windows catalog: the image hash, the signer's RSA (PKCS#1 v1.5 or PSS) or
ECDSA signature, the certificate chain up to a trusted root, the
restrictions Microsoft's root program places on that root, the extended key
usage of each certificate, distrusted certificates, revocation against the
CRLs at hand, the timestamp, validity periods, and nested signatures (see
[Signatures](#signatures)). It also checks the code signatures of Mach-O
files as macOS does: every page of code, the components they bind, the
signer and its chain to Apple's roots, and the timestamp (see
[Mach-O code signatures](#mach-o-code-signatures)), and the signatures
appended to Linux kernel modules, compressed or not, as the kernel checks
them when it loads one (see
[Linux kernel module signatures](#linux-kernel-module-signatures)).
Other ELF signature schemes, such as Solaris's `elfsign`, come next.

All analysis code is portable C11 in one common core that compiles unchanged
in user space and in kernel space.

## Layout

```
include/wgt/              Core public headers
  wgt_platform.h          The ONLY place that tests OS, compiler, or user/kernel
  wgt_status.h            Status codes (never errno/NTSTATUS in core)
  wgt_checked.h           Overflow-checked arithmetic for untrusted values
  wgt_span.h              Bounds-checked byte views, endian-explicit readers
  wgt_alloc.h             Allocator contract (caller supplies memory)
  wgt_reader.h            Positional read interface (caller supplies file access)
  wgt_text.h              UTF-8 / WTF-8 / UTF-16
  wgt_detect.h            Executable format detection
  wgt_hash.h              Hash algorithms and the hash provider contract
  wgt_der.h               Strict, non-recursive DER reader
  wgt_pubkey.h            Public keys and the signature verifier contract
  wgt_x509.h              X.509 certificates
  wgt_trust.h             Trust anchors, their restrictions, and distrusted certificates
  wgt_crl.h               Certificate revocation lists and the revocation source contract
  wgt_pe.h                PE image layout (checksum, certificate table, sections)
  wgt_macho.h             Mach-O load commands (segments, code signature)
  wgt_authenticode.h      Embedded Authenticode signature checks
  wgt_catalog.h           Windows catalog files (.cat)
  wgt_ctl.h               Certificate trust lists (catalogs, authroot.stl, disallowedcert.stl)
  wgt_codesign.h          Apple code signatures embedded in Mach-O images
  wgt_modsig.h            Signatures appended to Linux kernel modules
core/                     Portable, OS-free, kernel-safe C (list in core/sources.cmake)
crypto/                   Hash and signature providers (list in crypto/sources.cmake), same rules as core/
  soft/                   Portable MD5, SHA-1, SHA-2, RSA (PKCS#1 v1.5, PSS) and ECDSA verification
  compare/                Providers that ask two others and report where they disagree
  selftest/               Known-answer tests for any provider
pal/                      Platform abstraction layers
  include/wgt/wgt_pal.h   User-space PAL API
  include/wgt/wgt_os_crypto.h  The system's own crypto as providers (CNG on Windows)
  win-user/               Win32
  posix-user/             Linux, macOS, BSD, Solaris
tools/wgtscan/            Scanner CLI (filesystem walk lives here, not in core)
tests/                    Unit tests (dependency-free harness)
  data/                   Generated test vectors and signed images (make-fixtures.ps1)
fuzz/                     libFuzzer targets plus a replay driver
  corpus/                 Seed inputs
scripts/                  Developer scripts (remote macOS build over SSH)
```

Planned: `pal/win-km`, `pal/linux-km`, `pal/netbsd-km`, ... (kernel PALs);
providers for the system's crypto on Linux and macOS;
a `core/elf` parser.

## Rules for core/

These keep the core usable in a Windows driver, a Linux module, and a CLI.

1. **No OS or C runtime headers.** Include only `wgt/` headers;
   `wgt_platform.h` provides the fixed-width types, `bool`, `size_t`, and
   `wgt_memcpy`/`wgt_memset`/`wgt_memcmp`.
2. **No hidden resources.** Memory comes from a caller's `wgt_alloc`, file
   data from a caller's `wgt_reader`. No globals with mutable state, no locks,
   no logging, no threads.
3. **Never overlay structs on file data.** Read every field with the
   `wgt_rd_*` accessors. Check all offset/size arithmetic with `wgt_checked.h`.
4. **Kernel-safe code.** No floating point, no VLAs, no recursion bounded by
   input, stack frames under 1 KB (enforced with `-Wframe-larger-than`).
5. **Portable C11.** Must build warning-free with MSVC, Clang, and GCC.
   Never use `long` for sizes (it is 32-bit on 64-bit Windows).
6. **Names are length-counted bytes.** WTF-8 on Windows so unpaired UTF-16
   surrogates round-trip; arbitrary bytes on Unix.
7. **Every parser gets a fuzz target.**

## Building

Requires CMake 3.22+ and a C11 compiler. Presets:

| Preset  | Toolchain                              | Hosts               |
|---------|----------------------------------------|---------------------|
| `msvc`  | Newest installed Visual Studio, x64    | Windows             |
| `clang` | Clang + Ninja, Debug                   | all                 |
| `gcc`   | GCC + Ninja, Debug                     | Linux, BSD, Solaris |
| `asan`  | Clang + AddressSanitizer/UBSan         | all                 |
| `fuzz`  | Clang + libFuzzer + ASan, optimized    | Linux, macOS        |

```sh
cmake --preset clang
cmake --build --preset clang
ctest --preset clang
```

All presets build with warnings as errors.

On Windows, libFuzzer targets are not supported (LLVM's prebuilt Windows
libFuzzer depends on a specific MSVC STL). Use the `asan` preset and
`fuzz_detect_replay` to re-run inputs there.

To build and test on a Mac from a Windows machine, add the Mac's checkout as
an SSH remote and run the script; it builds the last commit in a separate
worktree on the Mac, so the Mac's own checkout is left alone:

```powershell
git remote add mac user@host:path/to/SystemInfo
./scripts/mac-build.ps1            # presets clang and asan
./scripts/mac-build.ps1 -Preset clang
```

## Running wgtscan

```sh
wgtscan [-a] [-s [-T] [-t FILE]... [-A FILE]... [-R PATH]... [-C] [-c PATH]... [-K FILE]...]
        [-P soft|os|both] [-x] PATH...
```

Walks each path and prints one JSON object per line for every recognised
executable:

```json
{"path":"C:\\Windows\\System32\\kernel32.dll","size":862016,"format":"pe","kind":"dll","bits":64,"endian":"le","machine":"x64","machine_id":34404,"subtype":3,"flags":["dll"]}
{"path":"/usr/bin/ldd","size":5383,"format":"script","kind":"script","exec_perm":true,"interp":"/bin/bash"}
{"path":"/bin/cat","size":118992,"format":"macho-fat","kind":"universal","endian":"be","machine":"x86_64","machine_id":16777223,"subtype":2,"slices":[{"arch":"x86_64","machine":"x86_64","machine_id":16777223,"cpusubtype":3,"offset":16384,"size":32832},{"arch":"arm64e","machine":"arm64","machine_id":16777228,"cpusubtype":2147483650,"offset":65536,"size":53456}],"exec_perm":true}
```

- `-a` also reports unrecognised files; `-x` stays on one filesystem (Unix);
  `-s` checks the Authenticode signatures of PE files, the code
  signatures of Mach-O files, and the signatures of kernel modules (see
  [Signatures](#signatures); this reads every PE file, each Mach-O file's
  signed code, and each signed module in full).
- `-K FILE` gives the kernel's module signing keys (repeatable; see
  [Linux kernel module signatures](#linux-kernel-module-signatures)).
  With `-s`, compressed modules (`*.ko.xz`, `*.ko.zst`, `*.ko.gz`) are
  decompressed in memory and checked too.
- With `-s`, the certificates in the Windows Root and AuthRoot stores are
  trusted, with the restrictions their store properties hold (see
  [Root program restrictions](#root-program-restrictions)); the CA store's
  certificates complete chains that leave an intermediate out; and the
  Disallowed store and Windows Update's disallowed-certificate list are
  distrusted. `-t FILE` also trusts the certificates in a PEM or DER file
  (repeatable), and `-T` leaves the system's stores out. On macOS the
  system's trusted roots (`SecTrustCopyAnchorCertificates`, without the
  trust settings users or administrators add) are trusted instead. Other
  systems have no such store for code signing, so there roots come from
  `-t` only.
- `-A FILE` applies one of Microsoft's lists (repeatable): `authroot.stl`
  gives the trusted roots it names its restrictions, and
  `disallowedcert.stl` names certificates never to trust. Its signature is
  checked and reported, but the list is applied either way. Both are
  published by Windows Update (`authrootstl.cab` and
  `disallowedcertstl.cab`), and a Windows system keeps the current ones in
  the registry under
  `HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate`.
- With `-s`, revocation is checked against the CRLs Windows has: those in
  the CA and Root stores, and those it has fetched into the URL cache
  (`AppData\LocalLow\Microsoft\CryptnetUrlCache\Content`) of the current
  user and, when readable (run elevated), of the system's own accounts.
  `-R PATH` also uses the CRLs in a PEM or DER file, or in every file
  under a directory that holds one (repeatable); `-T` leaves the system's
  out. Nothing is downloaded (see [Revocation](#revocation)).
- With `-s`, the catalogs under `System32\CatRoot` are read first (on one
  Windows 11 machine, 4,817 catalogs and 338 MB: about 10 seconds in a
  release build), and each one's signature is checked once. `-c PATH` also
  reads a catalog file, or every `*.cat` file under a directory
  (repeatable), and `-C` leaves the system's out. Elsewhere catalogs come
  from `-c` only, for checking a Windows image from another system.
- `-P` chooses the crypto that verifies: `soft`, the code in `crypto/soft`
  (the default); `os`, the system's own; or `both`, which reports ours and
  checks the system's against it (Windows only so far; see
  [Checking the system's crypto](#checking-the-systems-crypto)).
- Universal (fat) Mach-O files list every architecture in `slices`, in file
  order, with `arch` named as `lipo -archs` names it (`arm64e`, `x86_64h`,
  `i386`, ...). The top-level `machine` is the first slice and `subtype` is
  the slice count. A slice that runs past the end of the file has
  `"flags":["truncated"]`; an unreadable table entry ends the list and sets
  `slices_error`. With `-s`, each slice has its own `codesign` object.
- Symbolic links, junctions, and reparse points are not followed inside a
  walk; a symlink named on the command line is resolved.
- Paths that are not valid UTF-8 are written with U+FFFD plus an exact
  `path_hex` copy.
- Errors (for example `"error":"access"`) are reported per path; the exit
  status is 1 if any occurred, or 3 when `-P` found the system's crypto
  wrong. Run elevated for a complete inventory.

Detected formats: PE (PE32/PE32+, DLL, native/driver, EFI, .NET), DOS MZ,
ELF (32/64, either byte order), Mach-O (thin and universal), `#!` scripts,
Java class files, WebAssembly.

## Signatures

With `-s`, each PE file gets an `authenticode` object. The primary
signature's fields are in the object itself; signatures nested in it are
in `nested_sigs`, with the same fields:

```json
{"path":"C:\\Windows\\System32\\ntoskrnl.exe",...,"authenticode":{"signed":true,"digest_alg":"sha256","digest_ok":true,"content_ok":true,"digest":"4e50...7073","signer_ok":true,"signer":"Microsoft Windows","signer_key":"rsa-2048","code_signing":true,"chain_ok":true,"chain":3,"certs":2,"root":"Microsoft Root Certificate Authority 2010","root_included":false,"trusted":true,"valid":true,"valid_at":"timestamp","timestamp":{"kind":"rfc3161","time":"2026-11-08T23:19:25Z","alg":"sha256","verified":true,"imprint_ok":true,"content_ok":true,"signer_ok":true,"signer":"Microsoft Time-Stamp Service","signer_key":"rsa-4096","time_stamping":true,"chain_ok":true,"chain":3,"root":"Microsoft Root Certificate Authority 2010","root_included":false,"trusted":true,"valid":true},"nested":1,"nested_sigs":[{"index":1,"digest_alg":"sha256",...}]}}
```

- `signed` means the certificate table holds a PKCS#7 SignedData. Files
  signed only through a Windows catalog (most of `System32`) show
  `"signed":false` and a `catalog` object.
- `catalog`: a catalog that lists the file's image hash (see below), with
  that catalog's signature checked as an embedded one is: `file` names it,
  `alg` is the hash it lists (`sha256`, or `sha1` in older catalogs), and
  `listed` counts the catalogs that list the file when there is more than
  one. Of those, the one reported is trusted if any is, then valid at its
  time, then verified. `content_ok` means the signer's `messageDigest`
  matches the list of hashes, so the signer signed this list; the signer,
  chain, `trusted`, `valid`, and `timestamp` fields follow, as below. A file
  can have both an embedded signature and a catalog;
  `Get-AuthenticodeSignature` then reports the catalog's signer.
- `digest_ok`: the Authenticode hash of the file equals the hash recorded
  in the signature. On a mismatch, `file_digest` gives the computed hash.
- `content_ok`: the signer's `messageDigest` attribute matches the signed
  content, which links the recorded hash to what the signer signed.
- `signer_ok`: the signer's signature over its signed attributes verifies
  with the public key of the certificate that the SignerInfo names
  (`signer`, `signer_key`). When it cannot be checked, `signer_ok_error`
  says why: `not_found` (no such certificate in the signature) or
  `unsupported` (for now EC keys given as compressed points). RSA
  signatures may be PKCS#1 v1.5 or RSA-PSS (`"pss":true`), in the
  signature and in the certificates, and ECDSA works on P-256, P-384, and
  P-521. `code_signing` tells whether that certificate's extended key
  usage includes code signing.
- `chain_ok`: starting at the signer certificate, each certificate is
  signed by the next one (matched by name and key identifier), until a
  trusted certificate, a self-signed one (`"root_included":true`), or one
  whose issuer is neither trusted nor carried nor in the CA store. At each
  step a trusted issuer is preferred to one carried in the signature, and a
  carried one to one from the CA store. `chain` counts the
  certificates verified that way, including a trusted root that was not
  carried; `certs` counts those carried. `root` names where the chain
  ends: the trusted certificate, the self-signed one, or the issuer of the
  last certificate.
- `trusted`: the chain ends at a trusted certificate, whose restrictions
  allow this signature, every certificate in it may be used for code
  signing, and nothing in it is distrusted (left out when nothing is
  trusted, as with `-T` and no `-t`). Any certificate may be trusted, not
  only a root. When `trusted` is false for a chain that reaches a trusted
  certificate, `distrust` says why: `purpose` (the root is not trusted for
  code signing), `disabled` or `not_before` (see
  [Root program restrictions](#root-program-restrictions)), `usage` (a
  certificate's extended key usage, the root's included, leaves out code
  signing; see [Extended key usage](#extended-key-usage)), `revoked` (a
  certificate in the chain was revoked at or before `valid_at`; see
  [Revocation](#revocation)), or `disallowed` (a certificate in the chain
  is distrusted).
- `revocation` (only when there are CRLs): `good` when a CRL covers every
  certificate in the chain below its root and lists none of them,
  `unknown` when one is not covered, `revoked` when one was revoked at or
  before the time the chain is judged at (`valid_at`), and `revoked_later`
  when one was revoked only after it, which Windows does not hold against
  the signature. For the last two, `revoked_cert`, `revoked_at`, and
  `revocation_reason` (when the CRL gives one, such as `key_compromise`)
  say which certificate and when. A timestamp's authority has the same
  fields, judged at the timestamp's time.
- `valid`: every certificate in the chain was within its validity period
  at `valid_at`: the time of the timestamp when it verifies, else the time
  of the scan (`now`). This is how Windows judges it: a timestamped
  signature stays valid after its certificates expire, unless the signer's
  certificate has the lifetime-signing usage (`"lifetime_signing":true`),
  which makes its signatures expire with it. When it is false,
  `expired_cert` names the lowest certificate in the chain that was outside
  its validity period. Without trusted roots that is often a
  cross-certificate, such as one issued by Microsoft Code Verification
  Root for kernel-mode signing (these all expired in 2021). A trusted root
  for the same CA is preferred to such a certificate, as Windows does, and
  so is a trusted certificate that is valid at the time over one that is
  not. When the only trusted certificate for a CA had expired by then (as
  UTN-USERFirst-Object had by 2020), a path through the carried
  certificates to another trusted root is used instead if it is valid
  throughout.
- `timestamp`: an RFC 3161 token (`"kind":"rfc3161"`) or an older PKCS#9
  countersignature (`"pkcs9"`), from a time-stamping authority. `time` is
  when it says the signature existed. `imprint_ok`: it covers this
  signature (it records the hash of the signature value); `content_ok`:
  the authority's `messageDigest` matches what it signed. The authority's
  own `signer_ok`, `chain_ok`, `trusted`, and `valid` (at `time`) follow,
  with `time_stamping` for its extended key usage. Its chain is judged for
  time stamping where a signer's is judged for code signing. `verified`
  means all of those hold (`trusted` only when something is trusted).
  `"bare_digest":true` means the authority's RSA signature holds the bare
  digest, without the DigestInfo that PKCS#1 requires.
  Old VeriSign and Symantec authorities signed PKCS#9 countersignatures
  this way, and Windows accepts it there, so this does too, but only for
  PKCS#9 countersignatures.
- A file whose `digest_ok`, `content_ok`, `signer_ok`, `chain_ok`,
  `trusted`, and `valid` are all true is unmodified since it was signed by
  a key that chains to a trusted root, while the certificates in that chain
  were valid.
- `nested` counts nested signatures (for example a SHA-256 signature next
  to an older SHA-1 one, or Microsoft's hardware-compatibility signature
  next to a vendor's). The first 7 are checked like the primary one and
  listed in `nested_sigs`; one that does not parse has only `index` and
  `error`.
- `pe_flags` reports layouts that are often used to hide data, such as
  `data_after_cert_table`.
- `error` means the signature could not be checked (for example
  `malformed`, often an uninstaller whose certificate entry points past the
  end of the file). `digest_ok` and `content_ok` are then left out.
- Old files signed with MD5 are checked like any other (`"digest_alg":"md5"`),
  but MD5 collisions are practical, so a match there is weak evidence.

**What this does not check yet:** OCSP, and revocation beyond the CRLs at
hand: nothing is downloaded. Windows downloads intermediates missing from
the signature and its CA store from the address in the certificate, and
roots from its root program when it first needs them, so a chain Windows
would complete or trust may end early here. When the path found ends at a root that is expired, distrusted, or
restricted against the signature, one other path through the carried
certificates is tried (preferring roots that are none of those), but
Windows searches more widely.

### Root program restrictions

Microsoft's root program restricts many of the roots Windows trusts, and
Windows keeps the restrictions as properties of each root in its store
(for AuthRoot, copies of those in Microsoft's `authroot.stl`). With `-s`
they are read from the store; `-A authroot.stl` applies the list itself,
on any system. Microsoft does not document how Windows applies them, so
the rules here were worked out against Windows 11, by finding signatures on
one machine whose roots carry each kind of restriction:

- **Purposes.** A root restricted to purposes that leave out code signing
  is not trusted for a signer, and one that leaves out time stamping is not
  trusted for a timestamp's authority. Windows then looks for another
  path: 235 files on that machine are timestamped by authorities under
  Certum Trusted Network CA 2, which is not enabled for time stamping, and
  each signature carries a cross-certificate for that CA from the older
  Certum Trusted Network CA, which is. The chains that `WinVerifyTrust`
  builds for them go through the cross-certificate, and so do these.
  In the files checked, Windows takes the cross-certificate for the signers
  too, though Certum Trusted Network CA 2 is enabled for code signing; this
  stops at the first root that allows the signature, so it names the newer
  root as the signer's. The trust is the same either way.
- **Disable date.** Signatures made at or after it (the timestamp's time,
  or the time of the scan without one) are not trusted; signatures
  timestamped before it still are. With a purpose list, only those
  purposes are disabled, so a disable for code signing leaves a root's
  timestamps alone.
- **Not-before date.** Certificates issued at or after it are not trusted,
  for the purposes listed or for all. The end certificate is the one
  judged: VeriSign Class 3 Public Primary Certification Authority - G5
  stopped being trusted for code signing in certificates issued from
  2021-02-01, and Windows still accepts signatures from certificates issued
  before that, even ones timestamped in 2022.
- **Roots Windows installs itself.** The Root store's own copies of
  Microsoft Root Authority and Microsoft Root Certificate Authority carry
  none of the dates that `authroot.stl` gives them (disabled from 2018 and
  2021), so Windows still trusts the 34,000 signatures on that machine that
  chain to them, and so does this.

### Extended key usage

Windows asks its chain engine for code signing when it builds a signer's
chain and for time stamping when it builds a timestamp authority's. The
engine then requires every certificate in the chain, the root included,
to allow that purpose: one with no extended key usage, or with
`anyExtendedKeyUsage`, allows every purpose. This was worked out by
signing test files under intermediates and roots limited to other
purposes, and reading the chain contexts `WinVerifyTrust` leaves in its
state data (`WTHelperProvDataFromStateData`): an intermediate limited to
server authentication or time stamping gives the signer's chain
`CERT_TRUST_IS_NOT_VALID_FOR_USAGE`, and one limited to code signing or
server authentication does the same to a timestamp authority's chain. The
Authenticode chain policy itself does not look at usages, so they matter
only because of what `WinVerifyTrust` asks for. On the scanned machine
every certificate authority in a signature that is limited to other
purposes is a time-stamping authority's, so no real signature there is
ruled out this way.

Microsoft's `authroot.stl` and `disallowedcert.stl` are signed by
certificates whose only usage is Microsoft's root list signer
(1.3.6.1.4.1.311.10.3.9), so `-A` judges those lists for that purpose;
catalogs are judged for code signing.

### Revocation

Each certificate in a chain whose issuer the chain found is looked up in
the CRLs that issuer signed, the timestamp authority's chain as well as the
signer's. As for validity, the chain is judged at the timestamp's time
when there is a verified one, else now. The rules were worked out against
Windows 11's chain engine, by building chains to a test root it was told
to trust (`CertGetCertificateChain` with an exclusive root store), with
CRLs it fetched from a local web server or found in the signature:

- A revocation counts only when its date is at or before the time the
  chain is judged at. A certificate revoked after a signature was
  timestamped does not spoil it, whatever the reason, key compromise
  included; CAs that want old signatures to fail date the revocation back.
  `certificateHold` counts like any other reason.
- A CRL past its `nextUpdate` still revokes what it lists; one that does
  not list a certificate then leaves its status unknown to Windows. Here
  any CRL that covers a certificate makes it `good`, since a scan is
  offline and the CRLs it has are rarely current.
- A CRL with a bad signature is not used, and a revoked intermediate also
  makes the status of the certificates below it unknown.
- The chain engine also uses CRLs in the store of extra certificates it is
  given, which `WinVerifyTrust` fills from the signature. None of the
  165,442 signed files on the scanned machine carries a CRL, so they are
  not read here.

Windows does not check revocation at all for a chain that does not end at
a trusted root, and `WinVerifyTrust` by default checks only the signer's
chain (without its root); with `WTD_REVOKE_WHOLECHAIN` it checks the
timestamp authority's chain too. This checks both, the root excepted.
Only complete CRLs are used: delta CRLs, indirect CRLs, CRLs for some
revocation reasons, and CRLs with unknown critical extensions cover
nothing, and an issuing distribution point must name one of the
certificate's own distribution points (RFC 5280).

Distrusted certificates are those in Windows' Disallowed store and in its
disallowed-certificate list (96 entries on that machine), or in a
`-A disallowedcert.stl`. The list names each certificate by its signature
hash: its signed part hashed with the algorithm of its signature, as
Windows' `CERT_SIGNATURE_HASH_PROP_ID` property is (it matches that
property on 239 of the 241 certificates stored on that machine; the other
2 are signed with MD2).

A full scan of that machine with these rules (165,442 signed PE files, 182
trusted roots, 167 of them with restrictions, 142 certificates in the CA
store, and 96 listed as distrusted) found no signature that a restriction,
a usage, or a distrusted certificate rules out, nested and timestamp
signatures included, which matches Windows: the restricted roots that
signers there chain to are trusted for code signing at the times they
signed. Compared with the scan before restrictions, no file lost trust,
and 28 gained it through an intermediate from the CA store
(`Get-AuthenticodeSignature` reports all 28 as `Valid`). Checking usages
changed only the 235 Certum timestamps above, whose root is now the one
Windows reports. No signature on that machine uses RSA-PSS; those are
tested with signatures made by .NET and OpenSSL. 5 signers have the
lifetime-signing usage; their certificates have expired, so they are not
`valid`, and none is trusted either (they chain to Microsoft's development
root).

With revocation (155 CRLs in that machine's stores and URL cache, listing
611,310 certificates) the trust results are unchanged, and no certificate
was revoked by the time a chain is judged at. CRLs cover the whole chain
of only 1,171 signers (558 nested, 4 catalog); the rest are `unknown`
(most CRLs in the URL cache are for TLS certificates). 74
timestamps in 71 files, made from 2010 to 2020, are `revoked_later`: their
CA, GlobalSign Timestamping CA (G1 or G2), was revoked on 2026-08-31 for
cessation of operation. `WinVerifyTrust` with `WTD_REVOKE_WHOLECHAIN`
accepts them, reporting no revocation on the timestamp chain.

The image hash covers the file up to the certificate table, leaving out the
PE checksum and the certificate directory entry. This is the linear method
signtool uses. It also covers bytes between sections, which the 2008
Authenticode specification leaves out, so tampering there is detected. A
catalog lists the same hash for a PE file; for one without a certificate
table, the hash runs to the end of the file followed by zero bytes up to a
multiple of 8, as Windows computes it (`makecat` agrees). Only PE files are
looked up: a catalog's hashes of whole files (INF files, scripts, and other
data) are not used.

Checked against Windows on one Windows 11 machine (`System32` and both
`Program Files` trees, 188,641 PE files, 166,118 with embedded signatures):
the two hash mismatches found are the two files `Get-AuthenticodeSignature`
reports as `HashMismatch`, the files with `malformed` certificate tables are
the ones it reports as `NotSigned`, and a random sample of 1,500 `digest_ok`
files had no mismatch on the Windows side. Every signer signature verified
(one of them ECDSA P-384), and every chain verified as far as the
certificates carried allow. In a random sample of
1,000 verified files, all were `Valid` in Windows, and each of the 970 that
Windows checked by embedded signature names the same signer; the other 30
are also listed in a catalog, and Windows reports the catalog signer for
them.

With the 182 certificates in that machine's Root and AuthRoot stores
trusted, 165,800 signers chain to one, and in a random sample of 400 of
those that were also `valid`, all were `Valid` in Windows. Of the 318 that
do not:
- 219 are in catalogs, and Windows checks them by the catalog signature
  instead. Their embedded signatures come from test, internal, or
  retired roots (WDK test certificates, Microsoft Digital Media Authority
  2005), or lack an intermediate. With `-C`, every one of them is listed in
  a catalog whose signature verifies and chains to a trusted root.
- 80 are not in a catalog, and Windows does not trust them either: they
  end in Microsoft's test and partner roots, a vendor's test root, or other
  roots not in the stores.
- 19 lack an intermediate that the signature does not carry, which Windows
  found in its CA store or downloaded. Using the CA store now completes
  these chains (see [Root program restrictions](#root-program-restrictions)).

166,051 of the signed files have a timestamp that verifies (1,093 of them
`bare_digest`, 2 from an ECDSA P-256 authority), and 67 have none. All
40,653 nested signatures verify. 166,046 signers were valid at their time.
Of the 72 that were not:
- 52 have no timestamp, and their certificates have expired since.
- 20 were signed with certificates that had expired by the time of the
  timestamp. `Get-AuthenticodeSignature` agrees for those it checks by
  embedded signature.

Before ECDSA and trusted roots, 80 were not valid. 6 chained through
expired cross-certificates (4 signers, and the authorities of 2
timestamps) and now end at a trusted root that was valid at the time, and
2 had a timestamp from the ECDSA authority. `Get-AuthenticodeSignature`
reports all 3 files with ECDSA signers or authorities as `Valid`.

A later scan of the same trees with `-C` (188,736 PE files) loaded 4,817
system catalogs, all of which parse and have signatures that verify, chain
to a trusted root, and were valid at their time. They hold 375,825 members,
68,333 of them PE image hashes. 15,549 files are listed, 7,867 of which have
no embedded signature. Every listed file is in a catalog that is trusted and
valid. 10,857 are listed in more than one catalog. All 22,516 files without
an embedded signature were also checked with `Get-AuthenticodeSignature`:
- None of the 14,649 files that are not listed is `Valid` in Windows, so no
  catalog entry was missed.
- 7,852 of the 7,867 listed files are `Valid` with signature type `Catalog`.
  In a sample of 60, Windows names the same signer.
- The other 15 are `NotSigned` in `Get-AuthenticodeSignature`, but
  `signtool verify /pa /a` finds each in the same catalog this reports and
  verifies it. They are AMD drivers, a Goodix service, and Office's VSTA
  assemblies.

A sample of 60 of the 219 files with an embedded signature that is not
trusted or not valid also showed `Valid` with type `Catalog`.

### Checking the system's crypto

`wgtscan -s` verifies with its own code and never asks the system's crypto
library. With `-P both` it puts every hash and signature check to the
system's library as well (CNG on Windows) and compares the answers. The
results reported are still ours; a disagreement means that the system's
library has been tampered with or is broken, or that ours is.

- Each file gets `"crypto_check":{"compared":37,"conflicts":0,"not_compared":0,"os_errors":0}`.
  `not_compared` counts what one side does not support, and `os_errors`
  what failed without an answer.
- A conflict is two different digests, or a signature that one side accepts
  and the other rejects. Each has a line of its own after the file's, with
  `"event":"crypto_conflict"`, both answers (`ours`, `os`), and the digest,
  public key (`spki`), and signature, so that it can be checked elsewhere.
  Those found while loading catalogs, CRLs, or trust lists have `phase` in
  place of `path`.
- Certificate links are verified once and remembered, so a conflict in a
  chain shows on the first file that uses it only.
- Both libraries first go through a self-test with known answers. If the
  system's fails, `both` goes on and `os` stops.
- The exit status is 3 after any conflict or failed self-test.

**What agreement does not show.** No conflict means that the system's crypto
gave this process the right answers, not that the system is sound:

- `WinVerifyTrust` and the providers registered for it are not used or
  checked, so signature checking hijacked there goes unnoticed.
- Code hooked in other processes only is not seen.
- With any `-P`, the root certificates, CRLs, clock, and file contents come
  from the system. A rogue root in its store is trusted (use `-T -t FILE` to
  bring your own), and a compromised kernel can show clean files. To rule
  that out, scan the disk from another system.
- A wgtscan that was tampered with proves nothing; run a copy you trust.

`-P os` verifies with the system's library alone, with our parsing and chain
building. The memory of links already verified still uses our SHA-256.

Results of `-P both` on one Windows 11 machine, with no conflicts, nothing
left uncompared, and no errors from CNG:

| Tree | Results compared |
|---|---|
| `C:\Windows\System32` | 99,555 |
| `C:\Program Files` | 930,371 |
| `C:\Program Files (x86)` | 866,587 |

On `System32\drivers` without catalogs (warm cache), `-P soft` took 2.1 s,
`-P both` 2.5 s, and `-P os` 1.3 s.

### Mach-O code signatures

With `-s`, each Mach-O image (a thin file, or each slice of a universal
one) gets a `codesign` object, checked the way `codesign --verify` checks
it:

```json
{"path":"/Applications/CMake.app/Contents/MacOS/CMake",...,"slices":[{"arch":"x86_64",...,"codesign":{"signed":true,"adhoc":false,"identifier":"org.cmake.cmake","team":"W38PE5Y733","cdhash":"3dbf3a7f4cf2afdc93a16e673a75990548fa983a","hash":"sha256","cds":1,"cd_version":132352,"cd_flags":65536,"runtime":true,"code_limit":15893248,"pages_ok":true,"slots_ok":true,"info_plist_ok":true,"resources_ok":true,"signer_alg":"sha256","content_ok":true,"agility_ok":true,"signer_ok":true,"signer":"Developer ID Application: Kitware Inc. (W38PE5Y733)",...,"root":"Apple Root CA","trusted":true,"valid":true,"valid_at":"timestamp","timestamp":{"kind":"rfc3161",...,"signer":"Timestamp Signer ST02",...},"signer_team":"W38PE5Y733","verified":true}},...]}
```

- A signature holds one or more CodeDirectories (`cds`; Apple adds a
  SHA-256 one beside SHA-1 for old systems). Each is checked for
  integrity, and the strongest (`hash`) is used for the rest. `cdhash` is
  its hash, cut to 20 bytes as `codesign -d` shows it; `identifier`,
  `team`, `cd_flags` (`runtime` for the hardened runtime), and `platform`
  (Apple's own binaries) come from it.
- `pages_ok`: every page of the image up to `code_limit` hashes to its
  slot (`bad_page` is the first that does not). `slots_ok`: the
  requirements, entitlements, and launch constraints carried in the
  signature match the slots that bind them (`bad_slots` names the others).
- `info_plist_ok` and `resources_ok`: a bundle's `Info.plist` and
  `_CodeSignature/CodeResources` match their slots, for executables in
  `X.app/Contents/MacOS`, `X.framework/Versions/A`, or a directory that
  holds an `Info.plist` (a shallow bundle). A bundle's main executable
  seals the bundle's `Info.plist` even when it embeds one too, and a
  helper tool beside it seals its embedded one; which one an executable is
  would take the bundle's `CFBundleExecutable`, so either may match. An
  embedded `Info.plist` (a `__TEXT,__info_plist` section) is checked by
  itself. The files `CodeResources` lists are not checked yet.
- `content_ok`: the CMS signature's `messageDigest` covers the first
  CodeDirectory. `agility_ok`: the hashes of every CodeDirectory that the
  signer lists in Apple's hash-agility attributes match, so a weaker
  CodeDirectory cannot be put in place of the one signed. The signer,
  chain, `trusted`, and `timestamp` fields are as for Authenticode, with
  Apple's RFC 3161 attribute for the timestamp.
- `valid` is judged at the timestamp's time when one verifies, else now.
  macOS accepts a signature whose certificates have expired since when it
  has no timestamp, unless its CodeDirectory has the force-expiration
  flag; `"expiry_allowed":true` marks those.
- `signer_team` is the signer certificate's organizational unit, which
  for Developer ID is the team identifier; `team_differs` flags a
  CodeDirectory that names another team. Apple's own Software Signing
  certificate has `Apple Software` there while some of its signatures name
  team `59GAB85EFG`, so this does not count against a signature.
- `adhoc`: no signer, only the CodeDirectories (the `cdhash` is the
  identity), as the linker signs arm64 binaries by default.
- `verified`: the pages, slots, and bundle files match, and, unless ad
  hoc, `content_ok`, `agility_ok`, `signer_ok`, `chain_ok`, `trusted` (when
  roots are trusted), and `valid` or `expiry_allowed` hold. Code
  requirements, including the designated requirement, are not evaluated.

On macOS 15.8.3 on an Intel Mac mini, a release build checked `/bin`,
`/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/System/Applications`,
`/Applications` (with Xcode), and `/System/Library/Frameworks` in four and
a half minutes: 10,721 Mach-O images in 5,525 files, of which 10,640 are
signed (17 ad hoc) and all verify. Every signer chains to Apple Root CA.
`codesign -v --all-architectures` agrees on a random sample of 300 of the
files, and on the 2 files not verified: universal files whose x86_64 slice
is not signed at all. Along the way:

- Apple's own binaries (7,129 images signed by Software Signing, and 364
  Mac App Store ones signed by Apple Mac OS Application Signing) have no
  timestamp, and their certificates expired in August and October 2026.
  macOS runs them anyway, as described above.
- All 2,762 Developer ID signatures carry an Apple timestamp that
  verifies, so they stay valid after their certificates expire.
- A universal static library (`.a`) has ar archives for slices; they are
  not Mach-O images and get no `codesign` object.
- `codesign` rejects a universal file whose slices mix signed and ad hoc
  signatures ("invalid or unsupported format for signature"), and
  timestamps from authorities other than Apple's. The test images are
  built to its rules, except the timestamped ones.

### Linux kernel module signatures

With `-s`, each ELF file with a signature appended (and every relocatable
one, signed or not: modules and object files) gets a `modsig` object,
checked the way the kernel checks a module it loads, against the keys
given with `-K FILE` (PEM or DER, repeatable):

```json
{"path":"mods/bfq.rsa256-keyid.ko","size":196511,"format":"elf","kind":"object","bits":64,"endian":"le","machine":"x86_64","machine_id":62,"subtype":1,"modsig":{"signed":true,"id_type":2,"sig_len":631,"info_ok":true,"hash":"sha256","alg_ok":true,"key_id_kind":"skid","key_id":"da6bf54e62ca42913a94b1b48622e062d63aa1bb","content_ok":true,"signer_ok":true,"signer":"Build time autogenerated kernel key","signer_key":"rsa-4096","chain":1,"key":"Build time autogenerated kernel key","trusted":true,"valid":true,"verified":true},"exec_perm":false}
```

A signed module is the module, then a PKCS#7 SignedData, then a 12-byte
`struct module_signature`, then the marker `~Module signature appended~\n`
(`scripts/sign-file`). The rules follow the kernel's
`kernel/module/signing.c` and `crypto/asymmetric_keys/pkcs7_*.c`:

- `info_ok`: `module_signature` names PKCS#7 (`id_type` 2; the older
  formats are reported as unsupported) and every field but `sig_len` is
  zero.
- The SignedData must be of id-data with the module as detached content.
  `hash` is its digest algorithm; `alg_ok` says the kernel takes its
  signature algorithm (`rsaEncryption`, not `sha256WithRSAEncryption` or
  RSASSA-PSS; ECDSA; GOST; ML-DSA). `authattrs` marks a signer with signed
  attributes, which the kernel refuses for modules.
- `key_id` and `issuer` name the signer as the SignerInfo does, by issuer
  and serial number or, with `sign-file -k`, by subject key identifier
  (`key_id_kind`): what `modinfo` shows as `sig_key` and `signer`.
- `trusted`: a key vouches for the signer. sign-file carries no
  certificates, so normally the key the SignerInfo names verifies the
  signature (`signer_ok`) and is the `key`. When the signer's certificate
  is carried, it must verify the signature and each carried certificate
  above it its issuer, and then a key that is the same certificate, or
  that issued the top one, vouches for it (`chain` counts the
  certificates).
- Validity periods, key usage, and extended key usage do not count, as the
  kernel does not check them; `valid` reports the signer's and key's
  validity at the current time.
- `verified`: `info_ok`, `alg_ok`, no `authattrs`, and `trusted`.

The keys are the kernel's built-in, secondary, and machine keyrings. The
kernel does not let user space read them (`keyctl list
%:.builtin_trusted_keys` names them), so they come from `-K`: a kernel built
from source keeps its own in `certs/signing_key.x509` in the build tree,
and a machine owner's key enrolled with `mokutil` (for modules DKMS builds)
is, on Ubuntu, `/var/lib/shim-signed/mok/MOK.der`. Not checked: the
kernel's blacklist keyring (hashes of certificates and modules, and
revocation certificates) and signers past the first.

Distributions compress their modules (`.ko.zst`, `.ko.xz`, `.ko.gz`), and
the signature is inside the compressed data. wgtscan decompresses them in
memory with the system's libzstd, liblzma, and zlib, whichever the build
found (on Windows none; the macOS SDK has zlib only), and reports
`compressed` and `uncompressed_size`; one it cannot decompress gets
`decompress_error`.

In WSL (Ubuntu 24.04, whose kernel's own modules are not signed), 40 of
those modules were signed with OpenSSL the way sign-file signs them
(`cms -sign -binary -noattr -nocerts`, detached): RSA-4096 with SHA-512,
RSA with SHA-256 named by key identifier (`-keyid`), ECDSA P-384 with
SHA-384, and a key not given to `-K`. Copies were compressed with xz,
gzip, and zstd. Every module signed with a given key verified, those
signed with the other key had no key, and a module with one byte changed
and a truncated `.xz` file failed. These checks have not yet been run on a
distribution's own signed modules.

## Status

| Platform | User-space build | Kernel build |
|----------|------------------|--------------|
| Windows  | Tested (MSVC 2022, Clang 22) | Not started |
| Linux    | Tested (GCC 13)  | Not started  |
| macOS    | Tested (Apple clang 17, macOS 15 x86_64) | Not planned (use Endpoint Security) |
| BSD, Solaris | Untested     | Not started  |

The BSD, Solaris, and Darwin kernel branches of `wgt_platform.h` have not
been compiled yet.

## License

Dual-licensed under the [MIT License](LICENSE-MIT) or the
[GNU GPL, version 2 only](LICENSE-GPL-2.0), at your option; see
[LICENSE](LICENSE). Each source file starts with
`SPDX-License-Identifier: MIT OR GPL-2.0-only`.

The GPL option allows the core to be linked into GPL-licensed kernels; a
Linux module built from it declares `MODULE_LICENSE("Dual MIT/GPL")`. The MIT
option covers everything else, including proprietary products and Windows
drivers.
