# SystemInfo

Tools for analyzing entire systems running Windows, Linux, macOS, the BSDs,
and Solaris. The first tool, `wgtscan`, finds every executable file on a
system and identifies its format. Signature verification is under way:
`wgtscan -s` checks embedded Authenticode signatures of PE files: the image
hash, the signer's RSA signature, and the certificate chain carried in the
signature (see [Signatures](#signatures)). Trust roots, timestamps, ECDSA,
Windows catalogs, Mach-O code signatures, and ELF signature schemes come
next.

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
  wgt_pe.h                PE image layout (checksum, certificate table, sections)
  wgt_authenticode.h      Embedded Authenticode signature checks
core/                     Portable, OS-free, kernel-safe C (list in core/sources.cmake)
crypto/                   Hash and signature providers (list in crypto/sources.cmake)
  soft/                   Portable MD5, SHA-1, SHA-2, RSA verification, same rules as core/
pal/                      Platform abstraction layers
  include/wgt/wgt_pal.h   User-space PAL API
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
more `crypto/` providers (CNG, Linux kernel crypto, CommonCrypto) and
ECDSA; `core/elf`, `core/macho` parsers.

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
wgtscan [-a] [-s] [-x] PATH...
```

Walks each path and prints one JSON object per line for every recognised
executable:

```json
{"path":"C:\\Windows\\System32\\kernel32.dll","size":862016,"format":"pe","kind":"dll","bits":64,"endian":"le","machine":"x64","machine_id":34404,"subtype":3,"flags":["dll"]}
{"path":"/usr/bin/ldd","size":5383,"format":"script","kind":"script","exec_perm":true,"interp":"/bin/bash"}
{"path":"/bin/cat","size":118992,"format":"macho-fat","kind":"universal","endian":"be","machine":"x86_64","machine_id":16777223,"subtype":2,"slices":[{"arch":"x86_64","machine":"x86_64","machine_id":16777223,"cpusubtype":3,"offset":16384,"size":32832},{"arch":"arm64e","machine":"arm64","machine_id":16777228,"cpusubtype":2147483650,"offset":65536,"size":53456}],"exec_perm":true}
```

- `-a` also reports unrecognised files; `-x` stays on one filesystem (Unix);
  `-s` checks embedded Authenticode signatures of PE files (see
  [Signatures](#signatures); this reads every PE file in full).
- Universal (fat) Mach-O files list every architecture in `slices`, in file
  order, with `arch` named as `lipo -archs` names it (`arm64e`, `x86_64h`,
  `i386`, ...). The top-level `machine` is the first slice and `subtype` is
  the slice count. A slice that runs past the end of the file has
  `"flags":["truncated"]`; an unreadable table entry ends the list and sets
  `slices_error`.
- Symbolic links, junctions, and reparse points are not followed inside a
  walk; a symlink named on the command line is resolved.
- Paths that are not valid UTF-8 are written with U+FFFD plus an exact
  `path_hex` copy.
- Errors (for example `"error":"access"`) are reported per path; the exit
  status is 1 if any occurred. Run elevated for a complete inventory.

Detected formats: PE (PE32/PE32+, DLL, native/driver, EFI, .NET), DOS MZ,
ELF (32/64, either byte order), Mach-O (thin and universal), `#!` scripts,
Java class files, WebAssembly.

## Signatures

With `-s`, each PE file gets an `authenticode` object:

```json
{"path":"C:\\Windows\\System32\\ntoskrnl.exe",...,"authenticode":{"signed":true,"digest_alg":"sha256","digest_ok":true,"content_ok":true,"digest":"4e50...7073","signer_ok":true,"signer":"Microsoft Windows","signer_key":"rsa-2048","code_signing":true,"chain_ok":true,"chain":2,"certs":2,"root":"Microsoft Root Certificate Authority 2010","root_included":false,"signers":1,"nested":1}}
```

- `signed` means the certificate table holds a PKCS#7 SignedData. Files
  signed only through a Windows catalog (most of `System32`) show
  `"signed":false`; catalogs are not read yet.
- `digest_ok`: the Authenticode hash of the file equals the hash recorded
  in the signature. On a mismatch, `file_digest` gives the computed hash.
- `content_ok`: the signer's `messageDigest` attribute matches the signed
  content, which links the recorded hash to what the signer signed.
- `signer_ok`: the signer's signature over its signed attributes verifies
  with the public key of the certificate that the SignerInfo names
  (`signer`, `signer_key`). When it cannot be checked, `signer_ok_error`
  says why: `not_found` (no such certificate in the signature) or
  `unsupported` (ECDSA and RSA-PSS for now). `code_signing` tells whether
  that certificate's extended key usage includes code signing.
- `chain_ok`: starting at the signer certificate, each certificate is
  signed by the next one found in the signature (matched by name and key
  identifier), until a self-signed certificate (`"root_included":true`) or
  one whose issuer is not included. `chain` counts the certificates
  verified that way, `certs` those carried, and `root` names where the
  chain ends: the root itself, or the issuer of the last certificate.
- A file whose `digest_ok`, `content_ok`, `signer_ok`, and `chain_ok` are
  all true is unmodified since a key in that chain signed it. Whether to
  trust `root` is not decided yet.
- `nested` counts nested signatures (for example a SHA-256 signature next
  to an older SHA-1 one); they are not checked yet.
- `pe_flags` reports layouts that are often used to hide data, such as
  `data_after_cert_table`.
- `error` means the signature could not be checked (for example
  `malformed`, often an uninstaller whose certificate entry points past the
  end of the file). `digest_ok` and `content_ok` are then left out.
- Old files signed with MD5 are checked like any other (`"digest_alg":"md5"`),
  but MD5 collisions are practical, so a match there is weak evidence.

**What this does not check yet:** whether the root is trusted, validity
periods, revocation, timestamps (countersignatures), ECDSA and RSA-PSS
signers, and nested signatures. Most roots are not embedded, so the last
link (the root's signature on the top intermediate) is left to whoever
supplies the trusted root.

The image hash covers the file up to the certificate table, leaving out the
PE checksum and the certificate directory entry. This is the linear method
signtool uses. It also covers bytes between sections, which the 2008
Authenticode specification leaves out, so tampering there is detected.

Checked against Windows on one Windows 11 machine (`System32` and both
`Program Files` trees, 188,692 PE files, 166,169 with embedded signatures):
the two hash mismatches found are the two files `Get-AuthenticodeSignature`
reports as `HashMismatch`, the files with `malformed` certificate tables are
the ones it reports as `NotSigned`, and a random sample of 1,500 `digest_ok`
files had no mismatch on the Windows side. Every signer signature verified
except one ECDSA P-384 signer (`unsupported`), none failed, and every chain
verified as far as the certificates carried allow. In a random sample of
1,000 verified files, all were `Valid` in Windows, and each of the 970 that
Windows checked by embedded signature names the same signer; the other 30
are also listed in a catalog, and Windows reports the catalog signer for
them.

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
