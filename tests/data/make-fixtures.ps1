# SPDX-License-Identifier: MIT OR GPL-2.0-only
using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates
using namespace System.Security.Cryptography.Pkcs
<#
.SYNOPSIS
Regenerates tests/data/fixtures.h: RSA and ECDSA test vectors, Authenticode-signed
PE images, and catalogs, made with Windows' own signtool and makecat.

.DESCRIPTION
Every key is created fresh in memory and thrown away; nothing is added to a
certificate store. The signed images give the tests signatures made by an
independent implementation (signtool and CNG), over certificate chains made
by .NET:

  rsa_chain   PE32+ signed with SHA-256 by an RSA-2048 leaf, issued by an
              RSA-3072 intermediate (SHA-256), issued by a self-signed
              RSA-4096 root (SHA-384). All three certificates are included.
  ec_leaf     PE32+ signed with SHA-256 by a self-signed ECDSA P-256 leaf.
  ts_nested   rsa_chain's image and signer, plus a nested SHA-1 signature
              (signtool /as). The primary signature carries an RFC 3161
              token and the nested one a PKCS#9 countersignature, both made
              here with .NET by a time-stamping authority issued by the
              root, at FX_TS_TIME.
  cat_v2/v1   catalogs (makecat, versions 2 and 1) listing an unsigned
              image, rsa_chain's image, and a text file, signed by
              rsa_chain's signer and timestamped like ts_nested.
  leaf_only   rsa_chain's signer, carrying no other certificate.
  lifetime    signed by a leaf with the lifetime-signing usage, with an
              RFC 3161 token like ts_nested's.
  ctl_roots   trust lists in the formats of Windows' authroot.stl and
  ctl_disallowed  disallowedcert.stl, encoded here and signed by
              rsa_chain's signer (makecat only makes catalogs).

signtool can only timestamp through a network service, so the timestamps
are added afterwards: the signature is decoded with SignedCms, the
unsigned attributes are added, and the result is written back into the
certificate table (which the image hash does not cover).

Needs PowerShell 7, and signtool.exe and makecat.exe from the Windows SDK.

.EXAMPLE
./tests/data/make-fixtures.ps1
#>
param(
    [string] $SignTool,
    [string] $MakeCat
)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$out = Join-Path $here 'fixtures.h'

if (-not $SignTool) {
    $SignTool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter signtool.exe |
        Where-Object FullName -match '\\x64\\' | Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName
}
if (-not $SignTool) { throw 'signtool.exe not found; pass -SignTool.' }
if (-not $MakeCat) {
    $MakeCat = Join-Path (Split-Path -Parent $SignTool) 'makecat.exe'
}
if (-not (Test-Path $MakeCat)) { throw 'makecat.exe not found; pass -MakeCat.' }

$work = Join-Path ([IO.Path]::GetTempPath()) "wgt-fixtures-$PID"
New-Item -ItemType Directory -Force $work | Out-Null

$sb = [Text.StringBuilder]::new()
function Emit([string] $s) { [void]$sb.AppendLine($s) }

function Emit-Bytes([string] $name, [byte[]] $b) {
    Emit "static const uint8_t $name[$($b.Length)] = {"
    for ($i = 0; $i -lt $b.Length; $i += 16) {
        $row = ($b[$i..([Math]::Min($i + 15, $b.Length - 1))] | ForEach-Object { '0x{0:x2}' -f $_ }) -join ', '
        Emit "    $row,"
    }
    Emit '};'
}

# ---- RSA verification vectors ---------------------------------------------

function ConvertTo-BigInteger([byte[]] $be) {
    $le = [byte[]]::new($be.Length + 1) # a zero top byte keeps it positive
    for ($i = 0; $i -lt $be.Length; $i++) { $le[$i] = $be[$be.Length - 1 - $i] }
    return [Numerics.BigInteger]::new($le)
}

function ConvertFrom-BigInteger([Numerics.BigInteger] $x, [int] $len) {
    $b = $x.ToByteArray($true, $true)
    $out = [byte[]]::new($len)
    [Array]::Copy($b, 0, $out, $len - $b.Length, $b.Length)
    return , $out
}

# PKCS#1 v1.5 type 1 padding around the bare digest, with no DigestInfo, as
# old VeriSign and Symantec timestamp authorities signed. .NET will not make
# these, so this is raw RSA with the private exponent.
function New-BareSignature($rsa, [byte[]] $digest) {
    $p = $rsa.ExportParameters($true)
    $k = $p.Modulus.Length
    $em = [byte[]]::new($k)
    $em[1] = 0x01
    for ($i = 2; $i -lt $k - $digest.Length - 1; $i++) { $em[$i] = 0xFF }
    [Array]::Copy($digest, 0, $em, $k - $digest.Length, $digest.Length)
    $s = [Numerics.BigInteger]::ModPow((ConvertTo-BigInteger $em), (ConvertTo-BigInteger $p.D),
        (ConvertTo-BigInteger $p.Modulus))
    return , (ConvertFrom-BigInteger $s $k)
}

# The digest inside a PKCS#1 v1.5 signature: the last bytes of the
# public-key operation, whether or not a DigestInfo precedes them.
function Get-SignedDigest($rsa, [byte[]] $sig, [int] $len) {
    $p = $rsa.ExportParameters($false)
    $m = [Numerics.BigInteger]::ModPow((ConvertTo-BigInteger $sig), (ConvertTo-BigInteger $p.Exponent),
        (ConvertTo-BigInteger $p.Modulus))
    $em = ConvertFrom-BigInteger $m $p.Modulus.Length
    return , $em[($em.Length - $len)..($em.Length - 1)]
}

$hashes = @{
    SHA1   = @([HashAlgorithmName]::SHA1,   'WGT_HASH_SHA1')
    SHA256 = @([HashAlgorithmName]::SHA256, 'WGT_HASH_SHA256')
    SHA384 = @([HashAlgorithmName]::SHA384, 'WGT_HASH_SHA384')
    SHA512 = @([HashAlgorithmName]::SHA512, 'WGT_HASH_SHA512')
}
# Sizes cover 32-bit limb counts that are not powers of two (1088, 2112).
$vectors = @(
    @(1024, 'SHA1'), @(1088, 'SHA256'), @(2048, 'SHA256'), @(2112, 'SHA384'),
    @(3072, 'SHA384'), @(4096, 'SHA512'), @(8192, 'SHA256')
)
$msg = [Text.Encoding]::ASCII.GetBytes('abc')
$rows = @()
foreach ($v in $vectors) {
    $bits = $v[0]
    $h = $hashes[$v[1]]
    $rsa = [RSA]::Create($bits)
    $p = $rsa.ExportParameters($false)
    $sig = $rsa.SignData($msg, $h[0], [RSASignaturePadding]::Pkcs1)
    $pss = $rsa.SignData($msg, $h[0], [RSASignaturePadding]::Pss)
    Emit-Bytes "k_rsa${bits}_n" $p.Modulus
    Emit-Bytes "k_rsa${bits}_e" $p.Exponent
    Emit-Bytes "k_rsa${bits}_sig" $sig
    Emit-Bytes "k_rsa${bits}_pss" $pss
    $rows += "    { $bits, $($h[1]), k_rsa${bits}_n, sizeof k_rsa${bits}_n, k_rsa${bits}_e, sizeof k_rsa${bits}_e, k_rsa${bits}_sig, sizeof k_rsa${bits}_sig, k_rsa${bits}_pss, sizeof k_rsa${bits}_pss },"
    if ($bits -eq 2048) {
        $sha1 = [SHA1]::HashData($msg)
        $bare = New-BareSignature $rsa $sha1
        if ([Convert]::ToHexString((Get-SignedDigest $rsa $bare 20)) -ne [Convert]::ToHexString($sha1)) {
            throw 'bare signature does not round-trip'
        }
        Emit '/* k_rsa2048 key: the bare SHA-1 digest of "abc", without a DigestInfo. */'
        Emit-Bytes 'k_rsa2048_bare_sha1_sig' $bare
    }
    $rsa.Dispose()
}
Emit ''
Emit '/* Each sig is RSASSA-PKCS1-v1_5 over the message "abc", each pss is'
Emit '   RSASSA-PSS made by CNG: MGF1 with the same hash, a salt of its length. */'
Emit 'typedef struct fx_rsa {'
Emit '    unsigned bits;'
Emit '    wgt_hash_alg hash;'
Emit '    const uint8_t *n;'
Emit '    size_t n_len;'
Emit '    const uint8_t *e;'
Emit '    size_t e_len;'
Emit '    const uint8_t *sig;'
Emit '    size_t sig_len;'
Emit '    const uint8_t *pss;'
Emit '    size_t pss_len;'
Emit '} fx_rsa;'
Emit ''
Emit 'static const fx_rsa k_rsa_vectors[] = {'
$rows | ForEach-Object { Emit $_ }
Emit '};'
Emit ''

# ---- ECDSA verification vectors -------------------------------------------

# Digests longer than the curve (SHA-512 on P-256) are truncated, and
# shorter ones (SHA-1 on P-521) are not padded.
$ecVectors = @(
    @('nistP256', 'SHA256'), @('nistP256', 'SHA512'), @('nistP384', 'SHA384'),
    @('nistP384', 'SHA1'), @('nistP521', 'SHA512'), @('nistP521', 'SHA256')
)
$rows = @()
$i = 0
foreach ($v in $ecVectors) {
    $h = $hashes[$v[1]]
    $ec = [ECDsa]::Create([ECCurve]::CreateFromFriendlyName($v[0]))
    $sig = $ec.SignData($msg, $h[0], [DSASignatureFormat]::Rfc3279DerSequence)
    if (-not $ec.VerifyData($msg, $sig, $h[0], [DSASignatureFormat]::Rfc3279DerSequence)) {
        throw 'ECDSA signature does not verify'
    }
    Emit-Bytes "k_ec${i}_spki" $ec.ExportSubjectPublicKeyInfo()
    Emit-Bytes "k_ec${i}_sig" $sig
    $rows += "    { $($h[1]), k_ec${i}_spki, sizeof k_ec${i}_spki, k_ec${i}_sig, sizeof k_ec${i}_sig },"
    $ec.Dispose()
    $i++
}
Emit ''
Emit '/* Each signature is a DER Ecdsa-Sig-Value over the message "abc". */'
Emit 'typedef struct fx_ec {'
Emit '    wgt_hash_alg hash;'
Emit '    const uint8_t *spki;'
Emit '    size_t spki_len;'
Emit '    const uint8_t *sig;'
Emit '    size_t sig_len;'
Emit '} fx_ec;'
Emit ''
Emit 'static const fx_ec k_ec_vectors[] = {'
$rows | ForEach-Object { Emit $_ }
Emit '};'
Emit ''

# ---- Certificates ----------------------------------------------------------

$now = [DateTimeOffset]::UtcNow.Date
$serial = 0
function New-Cert($subject, $key, $issuerCert, $issuerKey, $hash, [switch] $Ca, [switch] $CodeSigning,
                  [switch] $TimeStamping, [string[]] $Ekus = @(), $NotBefore = $now.AddDays(-1),
                  $NotAfter = $null, [switch] $Pss, [string[]] $Cdp = @()) {
    if ($key -is [RSA]) {
        $req = [CertificateRequest]::new($subject, $key, $hash, [RSASignaturePadding]::Pkcs1)
    } else {
        $req = [CertificateRequest]::new($subject, $key, $hash)
    }
    if ($Ca) {
        $req.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $req.CertificateExtensions.Add([X509KeyUsageExtension]::new(
            [X509KeyUsageFlags]::KeyCertSign -bor [X509KeyUsageFlags]::CrlSign, $true))
    } else {
        $req.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($false, $false, 0, $true))
        $req.CertificateExtensions.Add([X509KeyUsageExtension]::new([X509KeyUsageFlags]::DigitalSignature, $true))
    }
    if ($CodeSigning -or $TimeStamping -or $Ekus.Count -gt 0) {
        $eku = [OidCollection]::new()
        if ($CodeSigning) { [void]$eku.Add([Oid]::new('1.3.6.1.5.5.7.3.3')) }
        if ($TimeStamping) { [void]$eku.Add([Oid]::new('1.3.6.1.5.5.7.3.8')) }
        foreach ($o in $Ekus) { [void]$eku.Add([Oid]::new($o)) }
        $req.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($eku, [bool]$TimeStamping))
    }
    $ski = [X509SubjectKeyIdentifierExtension]::new($req.PublicKey, $false)
    $req.CertificateExtensions.Add($ski)
    if ($Cdp.Count -gt 0) {
        $req.CertificateExtensions.Add([CertificateRevocationListBuilder]::BuildCrlDistributionPointExtension($Cdp, $false))
    }
    if ($issuerCert) {
        $req.CertificateExtensions.Add([X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($issuerCert, $true, $false))
        $script:serial++
        $sn = [byte[]](0x10, 0x00, $script:serial)
        if ($issuerKey -is [RSA]) {
            $pad = if ($Pss) { [RSASignaturePadding]::Pss } else { [RSASignaturePadding]::Pkcs1 }
            $gen = [X509SignatureGenerator]::CreateForRSA($issuerKey, $pad)
        } else {
            $gen = [X509SignatureGenerator]::CreateForECDsa($issuerKey)
        }
        $end = if ($NotAfter) { $NotAfter } else { $now.AddYears(20) }
        $c = $req.Create($issuerCert.SubjectName, $gen, $NotBefore, $end, $sn)
    } else {
        $end = if ($NotAfter) { $NotAfter } else { $now.AddYears(30) }
        $c = $req.CreateSelfSigned($NotBefore, $end)
    }
    return $c
}

# ---- A minimal PE32+ image ------------------------------------------------

function New-Image {
    $img = [byte[]]::new(0x600)
    $w16 = { param($o, $v) $img[$o] = [byte]($v -band 0xFF); $img[$o + 1] = [byte](($v -shr 8) -band 0xFF) }
    $w32 = { param($o, $v) & $w16 $o ($v -band 0xFFFF); & $w16 ($o + 2) (($v -shr 16) -band 0xFFFF) }
    $img[0] = 0x4D; $img[1] = 0x5A
    & $w32 0x3C 0x80
    $img[0x80] = 0x50; $img[0x81] = 0x45
    $pe = 0x80; $opt = $pe + 24; $sec = $opt + 0xF0
    & $w16 ($pe + 4) 0x8664
    & $w16 ($pe + 6) 1
    & $w16 ($pe + 20) 0xF0
    & $w16 ($pe + 22) 0x0022
    & $w16 $opt 0x20B
    & $w32 ($opt + 16) 0x1000          # AddressOfEntryPoint
    & $w32 ($opt + 28) 0x1             # ImageBase 0x1_4000_0000 (high dword)
    & $w32 ($opt + 24) 0x40000000
    & $w32 ($opt + 32) 0x1000          # SectionAlignment
    & $w32 ($opt + 36) 0x200           # FileAlignment
    & $w16 ($opt + 40) 6               # MajorOperatingSystemVersion
    & $w16 ($opt + 48) 6               # MajorSubsystemVersion
    & $w32 ($opt + 56) 0x2000          # SizeOfImage
    & $w32 ($opt + 60) 0x400           # SizeOfHeaders
    & $w16 ($opt + 68) 3               # console
    & $w32 ($opt + 72) 0x100000        # SizeOfStackReserve
    & $w32 ($opt + 80) 0x1000          # SizeOfStackCommit
    & $w32 ($opt + 88) 0x100000        # SizeOfHeapReserve
    & $w32 ($opt + 96) 0x1000          # SizeOfHeapCommit
    & $w32 ($opt + 108) 16             # NumberOfRvaAndSizes
    [Text.Encoding]::ASCII.GetBytes('.text').CopyTo($img, $sec)
    & $w32 ($sec + 8) 0x200
    & $w32 ($sec + 12) 0x1000
    & $w32 ($sec + 16) 0x200
    & $w32 ($sec + 20) 0x400
    & $w32 ($sec + 36) 0x60000020
    $img[0x400] = 0xC3                 # ret
    for ($i = 1; $i -lt 0x200; $i++) { $img[0x400 + $i] = [byte](($i * 7 + 1) -band 0xFF) }
    return $img
}

function Sign-Image([string] $name, $leaf, [X509Certificate2[]] $extra, [switch] $Nested) {
    $pfx = Join-Path $work "$name.pfx"
    $pw = [Convert]::ToBase64String([RandomNumberGenerator]::GetBytes(18))
    # The issuers go in the PFX next to the leaf; signtool builds the chain
    # from them and embeds it.
    $coll = [X509Certificate2Collection]::new()
    [void]$coll.Add($leaf)
    foreach ($c in $extra) { [void]$coll.Add([X509Certificate2]::new($c.RawData)) }
    [IO.File]::WriteAllBytes($pfx, $coll.Export([X509ContentType]::Pfx, $pw))
    $file = Join-Path $work "$name.exe"
    [IO.File]::WriteAllBytes($file, (New-Image))
    $signArgs = @('sign', '/fd', 'sha256', '/f', $pfx, '/p', $pw)
    $signArgs += $file
    $log = & $SignTool @signArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw "signtool failed for ${name}:`n$($log -join "`n")" }
    if ($Nested) {
        $log = & $SignTool sign /as /fd sha1 /f $pfx /p $pw $file 2>&1
        if ($LASTEXITCODE -ne 0) { throw "signtool /as failed for ${name}:`n$($log -join "`n")" }
    }
    return [IO.File]::ReadAllBytes($file)
}

# ---- Timestamps ------------------------------------------------------------

# The certificate table entry of a signed image: the security directory
# entry's offset, the table's offset, and the PKCS#7 blob.
function Get-SignatureBlob([byte[]] $img) {
    $pe = [BitConverter]::ToInt32($img, 0x3C)
    $magic = [BitConverter]::ToUInt16($img, $pe + 24)
    $dd = $pe + 24 + $(if ($magic -eq 0x20B) { 112 } else { 96 }) + 4 * 8
    $off = [BitConverter]::ToInt32($img, $dd)
    $len = [BitConverter]::ToInt32($img, $off)
    return @($dd, $off, [byte[]]$img[($off + 8)..($off + $len - 1)])
}

# Replaces the image's only WIN_CERTIFICATE (at the end of the file) with blob.
function Set-SignatureBlob([byte[]] $img, [byte[]] $blob) {
    $dd, $off, $old = Get-SignatureBlob $img
    $len = 8 + $blob.Length
    $pad = (8 - $len % 8) % 8
    $ms = [IO.MemoryStream]::new()
    $ms.Write($img, 0, $off)
    $ms.Write([BitConverter]::GetBytes([int]$len), 0, 4)
    $ms.Write([byte[]](0x00, 0x02, 0x02, 0x00), 0, 4) # WIN_CERT_REVISION_2_0, PKCS_SIGNED_DATA
    $ms.Write($blob, 0, $blob.Length)
    $ms.Write([byte[]]::new($pad), 0, $pad)
    $new = $ms.ToArray()
    [BitConverter]::GetBytes([int]($len + $pad)).CopyTo($new, $dd + 4)
    return , $new
}

$oidSha1 = '1.3.14.3.2.26'
$oidSha256 = '2.16.840.1.101.3.4.2.1'

# An RFC 3161 token over sigValue, as a time-stamping authority would return it.
function New-Rfc3161Token([byte[]] $sigValue, $tsa, [DateTimeOffset] $time, [X509Certificate2[]] $extra = @()) {
    $imprint = [SHA256]::HashData($sigValue)
    $info = [Rfc3161TimestampTokenInfo]::new([Oid]::new('1.3.6.1.4.1.311.97'), [Oid]::new($oidSha256),
        $imprint, [byte[]](0x01, 0x02, 0x03), $time, $null, $false, $null, $null, $null)
    $content = [ContentInfo]::new([Oid]::new('1.2.840.113549.1.9.16.1.4'), $info.Encode())
    $cms = [SignedCms]::new($content, $false)
    $signer = [CmsSigner]::new($tsa)
    $signer.DigestAlgorithm = [Oid]::new($oidSha256)
    $signer.IncludeOption = [X509IncludeOption]::EndCertOnly
    foreach ($c in $extra) { [void]$signer.Certificates.Add([X509Certificate2]::new($c.RawData)) }
    $cms.ComputeSignature($signer)
    return , $cms.Encode()
}

# Adds an RFC 3161 token to the primary signature and a PKCS#9
# countersignature to the first nested one.
function Add-Timestamps([byte[]] $img, $tsa, [DateTimeOffset] $time) {
    $nestedOid = '1.3.6.1.4.1.311.2.4.1'
    $dd, $off, $blob = Get-SignatureBlob $img
    $cms = [SignedCms]::new()
    $cms.Decode($blob)

    $attr = $cms.SignerInfos[0].UnsignedAttributes | Where-Object { $_.Oid.Value -eq $nestedOid }
    $nested = [SignedCms]::new()
    $nested.Decode($attr.Values[0].RawData)
    $counter = [CmsSigner]::new($tsa)
    $counter.DigestAlgorithm = [Oid]::new($oidSha1)
    $counter.IncludeOption = [X509IncludeOption]::EndCertOnly
    [void]$counter.SignedAttributes.Add([Pkcs9SigningTime]::new($time.UtcDateTime))
    $nested.SignerInfos[0].ComputeCounterSignature($counter)
    $cms.SignerInfos[0].RemoveUnsignedAttribute($attr.Values[0])
    $cms.SignerInfos[0].AddUnsignedAttribute([AsnEncodedData]::new($nestedOid, $nested.Encode()))

    $token = New-Rfc3161Token $cms.SignerInfos[0].GetSignature() $tsa $time
    $cms.SignerInfos[0].AddUnsignedAttribute([AsnEncodedData]::new('1.3.6.1.4.1.311.3.3.1', $token))
    return , (Set-SignatureBlob $img $cms.Encode())
}

$rootKey = [RSA]::Create(4096)
$interKey = [RSA]::Create(3072)
$leafKey = [RSA]::Create(2048)
$root = New-Cert 'CN=SystemInfo Test Root, O=SystemInfo Tests' $rootKey $null $null ([HashAlgorithmName]::SHA384) -Ca
$inter = New-Cert 'CN=SystemInfo Test Intermediate, O=SystemInfo Tests' $interKey $root $rootKey ([HashAlgorithmName]::SHA384) -Ca
$leaf = New-Cert "CN=SystemInfo T$([char]0xEB)st Signer, O=SystemInfo Tests" $leafKey $inter $interKey ([HashAlgorithmName]::SHA256) -CodeSigning
$leaf = [RSACertificateExtensions]::CopyWithPrivateKey($leaf, $leafKey)
$rsaImage = Sign-Image 'rsa_chain' $leaf @($inter, $root)

# A whole number of seconds, an hour after the certificates' notBefore.
$tsTime = [DateTimeOffset]::new([DateTime]::SpecifyKind($now, 'Utc')).AddHours(1)
$tsaKey = [RSA]::Create(2048)
$tsa = New-Cert 'CN=SystemInfo Test TSA, O=SystemInfo Tests' $tsaKey $root $rootKey ([HashAlgorithmName]::SHA256) -TimeStamping
$tsa = [RSACertificateExtensions]::CopyWithPrivateKey($tsa, $tsaKey)
$tsImage = Sign-Image 'ts_nested' $leaf @($inter, $root) -Nested
$tsImage = Add-Timestamps $tsImage $tsa $tsTime

# The countersignature on the first nested signature, re-signed in the
# bare-digest form, and where its signature value is in the image.
$dd, $off, $blob = Get-SignatureBlob $tsImage
$cms = [SignedCms]::new()
$cms.Decode($blob)
$attr = $cms.SignerInfos[0].UnsignedAttributes | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.2.4.1' }
$nested = [SignedCms]::new()
$nested.Decode($attr.Values[0].RawData)
$csSig = $nested.SignerInfos[0].CounterSignerInfos[0].GetSignature()
$csDigest = Get-SignedDigest $tsaKey $csSig 20 # SHA-1, as Add-Timestamps chose
$csBare = New-BareSignature $tsaKey $csDigest
if ([Convert]::ToHexString((Get-SignedDigest $tsaKey $csBare 20)) -ne [Convert]::ToHexString($csDigest)) {
    throw 'bare countersignature does not round-trip'
}
$hex = [Convert]::ToHexString($tsImage)
$at = $hex.IndexOf([Convert]::ToHexString($csSig))
if ($at -lt 0 -or ($at % 2) -ne 0 -or $hex.IndexOf([Convert]::ToHexString($csSig), $at + 2) -ge 0) {
    throw 'countersignature value not found once in the image'
}
$csOff = $at / 2

# A cross-certificate for the root's key, issued by another root and
# expired a day before the others begin, as Microsoft's kernel-mode
# cross-certificates did. signtool leaves the root out of rsa_chain; this
# image adds the cross-certificate.
$oldKey = [RSA]::Create(2048)
$oldRoot = New-Cert 'CN=SystemInfo Old Root, O=SystemInfo Tests' $oldKey $null $null ([HashAlgorithmName]::SHA256) -Ca -NotBefore $now.AddYears(-5)
$cross = New-Cert $root.SubjectName $rootKey $oldRoot $oldKey ([HashAlgorithmName]::SHA256) -Ca -NotBefore $now.AddYears(-5) -NotAfter $now.AddDays(-2)
$dd, $off, $blob = Get-SignatureBlob $rsaImage
$cms = [SignedCms]::new()
$cms.Decode($blob)
$cms.AddCertificate([X509Certificate2]::new($cross.RawData))
$crossImage = Set-SignatureBlob $rsaImage $cms.Encode()

# A second cross-certificate from the old root, still valid. Trusting the
# expired one and the old root then gives two paths, as with Sectigo's
# UTN-USERFirst-Object: the expired anchor, or this one up to the old root.
$cross2 = New-Cert $root.SubjectName $rootKey $oldRoot $oldKey ([HashAlgorithmName]::SHA256) -Ca -NotBefore $now.AddYears(-5)
$cms = [SignedCms]::new()
$cms.Decode($blob)
$cms.AddCertificate([X509Certificate2]::new($cross2.RawData))
$cross2Image = Set-SignatureBlob $rsaImage $cms.Encode()

$ecKey = [ECDsa]::Create([ECCurve]::CreateFromFriendlyName('nistP256'))
$ec = New-Cert 'CN=SystemInfo Test EC Signer, O=SystemInfo Tests' $ecKey $null $null ([HashAlgorithmName]::SHA256) -CodeSigning
$ecImage = Sign-Image 'ec_leaf' $ec @()

# rsa_chain's signer alone: its issuer must come from elsewhere.
$leafOnlyImage = Sign-Image 'leaf_only' $leaf @()

# A lifetime-signing leaf: its signatures expire with it, timestamp or not.
$lifeKey = [RSA]::Create(2048)
$life = New-Cert 'CN=SystemInfo Test Lifetime Signer, O=SystemInfo Tests' $lifeKey $inter $interKey ([HashAlgorithmName]::SHA256) -CodeSigning -Ekus '1.3.6.1.4.1.311.10.3.13'
$life = [RSACertificateExtensions]::CopyWithPrivateKey($life, $lifeKey)
$lifeImage = Sign-Image 'lifetime' $life @($inter, $root)
$dd, $off, $blob = Get-SignatureBlob $lifeImage
$cms = [SignedCms]::new()
$cms.Decode($blob)
$token = New-Rfc3161Token $cms.SignerInfos[0].GetSignature() $tsa $tsTime
$cms.SignerInfos[0].AddUnsignedAttribute([AsnEncodedData]::new('1.3.6.1.4.1.311.3.3.1', $token))
$lifeImage = Set-SignatureBlob $lifeImage $cms.Encode()

# ---- Certificate trust lists -----------------------------------------------

# Windows' own certificate properties, for independent expected values.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WgtCertProp {
    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CertGetCertificateContextProperty(IntPtr ctx, uint id, byte[] data, ref uint len);
    public static byte[] Get(IntPtr ctx, uint id) {
        uint n = 0;
        if (!CertGetCertificateContextProperty(ctx, id, null, ref n)) return null;
        byte[] b = new byte[n];
        if (!CertGetCertificateContextProperty(ctx, id, b, ref n)) return null;
        return b;
    }
}
'@
$interSigHash = [WgtCertProp]::Get($inter.Handle, 15) # CERT_SIGNATURE_HASH_PROP_ID
$interKeyMd5 = [WgtCertProp]::Get($inter.Handle, 25)  # CERT_SUBJECT_PUBLIC_KEY_MD5_HASH_PROP_ID
if (-not $interSigHash -or -not $interKeyMd5) { throw 'certificate properties not available' }

function New-Asn { return [System.Formats.Asn1.AsnWriter]::new([System.Formats.Asn1.AsnEncodingRules]::DER) }

# A SEQUENCE OF OBJECT IDENTIFIER, as Windows stores purpose lists.
function New-OidList([string[]] $oids) {
    $w = New-Asn
    [void]$w.PushSequence()
    foreach ($o in $oids) { $w.WriteObjectIdentifier($o) }
    $w.PopSequence()
    return , $w.Encode()
}

function New-FileTime([DateTimeOffset] $t) { return , [BitConverter]::GetBytes([long]$t.ToFileTime()) }

# The CTL_INFO SEQUENCE: entries are @{ Id = bytes; Attrs = @(@{ Oid; Value }) }.
function New-CtlInfo([string] $usage, [string] $subjectAlg, $entries) {
    $w = New-Asn
    [void]$w.PushSequence()
    [void]$w.PushSequence(); $w.WriteObjectIdentifier($usage); $w.PopSequence()
    $w.WriteOctetString([Text.Encoding]::Unicode.GetBytes("SystemInfo test list`0"))
    $w.WriteInteger(7)
    $w.WriteUtcTime($tsTime)
    [void]$w.PushSequence(); $w.WriteObjectIdentifier($subjectAlg); $w.WriteNull(); $w.PopSequence()
    [void]$w.PushSequence()
    foreach ($e in $entries) {
        [void]$w.PushSequence()
        $w.WriteOctetString($e.Id)
        if ($e.Attrs.Count -gt 0) {
            [void]$w.PushSetOf()
            foreach ($a in $e.Attrs) {
                [void]$w.PushSequence()
                $w.WriteObjectIdentifier($a.Oid)
                [void]$w.PushSetOf(); $w.WriteOctetString($a.Value); $w.PopSetOf()
                $w.PopSequence()
            }
            $w.PopSetOf()
        }
        $w.PopSequence()
    }
    $w.PopSequence()
    $w.PopSequence()
    return , $w.Encode()
}

# A PKCS#7 v1.5 SignedData over content as Windows makes CTLs and
# Authenticode signatures: the content is a SEQUENCE itself, and
# messageDigest covers its contents octets. .NET's SignedCms would wrap it
# in an OCTET STRING instead. With -Pss the signer signs with RSASSA-PSS
# (SHA-256, MGF1 with SHA-256, a 32-byte salt).
function New-SignedData([byte[]] $ctl, [string] $oidCtl, $signer, $signerKey, [X509Certificate2[]] $certs,
                        [switch] $Pss) {
    $hdr = if ($ctl[1] -lt 0x80) { 2 } else { 2 + ($ctl[1] -band 0x7F) }
    $digest = [SHA256]::HashData([byte[]]$ctl[$hdr..($ctl.Length - 1)])

    $a = New-Asn
    [void]$a.PushSetOf()
    [void]$a.PushSequence(); $a.WriteObjectIdentifier('1.2.840.113549.1.9.3')
    [void]$a.PushSetOf(); $a.WriteObjectIdentifier($oidCtl); $a.PopSetOf(); $a.PopSequence()
    [void]$a.PushSequence(); $a.WriteObjectIdentifier('1.2.840.113549.1.9.4')
    [void]$a.PushSetOf(); $a.WriteOctetString($digest); $a.PopSetOf(); $a.PopSequence()
    $a.PopSetOf()
    $attrs = $a.Encode()
    $pad = if ($Pss) { [RSASignaturePadding]::Pss } else { [RSASignaturePadding]::Pkcs1 }
    $sig = $signerKey.SignData($attrs, [HashAlgorithmName]::SHA256, $pad)
    $attrs[0] = 0xA0 # [0] IMPLICIT in the SignerInfo; the signature covers the SET

    $w = New-Asn
    [void]$w.PushSequence()
    $w.WriteObjectIdentifier('1.2.840.113549.1.7.2')
    [void]$w.PushSequence([System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true))
    [void]$w.PushSequence()
    $w.WriteInteger(1)
    [void]$w.PushSetOf()
    [void]$w.PushSequence(); $w.WriteObjectIdentifier($oidSha256); $w.WriteNull(); $w.PopSequence()
    $w.PopSetOf()
    [void]$w.PushSequence()
    $w.WriteObjectIdentifier($oidCtl)
    [void]$w.PushSequence([System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true))
    $w.WriteEncodedValue($ctl)
    $w.PopSequence([System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true))
    $w.PopSequence()
    [void]$w.PushSetOf([System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true))
    foreach ($c in $certs) { $w.WriteEncodedValue($c.RawData) }
    $w.PopSetOf([System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true))
    [void]$w.PushSetOf()
    [void]$w.PushSequence()
    $w.WriteInteger(1)
    [void]$w.PushSequence()
    $w.WriteEncodedValue($signer.IssuerName.RawData)
    $w.WriteInteger([Numerics.BigInteger]::new([byte[]]$signer.SerialNumberBytes.ToArray(), $true, $true))
    $w.PopSequence()
    [void]$w.PushSequence(); $w.WriteObjectIdentifier($oidSha256); $w.WriteNull(); $w.PopSequence()
    $w.WriteEncodedValue($attrs)
    [void]$w.PushSequence()
    if ($Pss) {
        $ctx = { param($n) [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, $n, $true) }
        $w.WriteObjectIdentifier('1.2.840.113549.1.1.10')
        [void]$w.PushSequence()
        [void]$w.PushSequence((& $ctx 0))
        [void]$w.PushSequence(); $w.WriteObjectIdentifier($oidSha256); $w.WriteNull(); $w.PopSequence()
        $w.PopSequence((& $ctx 0))
        [void]$w.PushSequence((& $ctx 1))
        [void]$w.PushSequence(); $w.WriteObjectIdentifier('1.2.840.113549.1.1.8')
        [void]$w.PushSequence(); $w.WriteObjectIdentifier($oidSha256); $w.WriteNull(); $w.PopSequence()
        $w.PopSequence()
        $w.PopSequence((& $ctx 1))
        [void]$w.PushSequence((& $ctx 2)); $w.WriteInteger(32); $w.PopSequence((& $ctx 2))
        $w.PopSequence()
    } else {
        $w.WriteObjectIdentifier('1.2.840.113549.1.1.1'); $w.WriteNull()
    }
    $w.PopSequence()
    $w.WriteOctetString($sig)
    $w.PopSequence()
    $w.PopSetOf()
    $w.PopSequence()
    $w.PopSequence([System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true))
    $w.PopSequence()
    $der = $w.Encode()

    # Check it with Windows' own CMS code before using it.
    $check = [SignedCms]::new()
    $check.Decode($der)
    $check.CheckSignature($true)
    return , $der
}

function New-SignedCtl([byte[]] $ctl, $signer, $signerKey, [X509Certificate2[]] $certs) {
    return , (New-SignedData $ctl '1.3.6.1.4.1.311.10.1' $signer $signerKey $certs)
}

# Windows' verdict on a signed image whose root it does not trust: the
# chain must be the only complaint (CERT_E_CHAINING or CERT_E_UNTRUSTEDROOT).
function Assert-OnlyChainFails([string] $name, [byte[]] $img) {
    $file = Join-Path $work "$name.exe"
    [IO.File]::WriteAllBytes($file, $img)
    $log = (& $SignTool verify /pa $file 2>&1) -join "`n"
    if ($log -notmatch 'WinVerifyTrust returned error: 0x800B010[9A]') {
        throw "Windows does not accept the signature of ${name}:`n$log"
    }
}

# ---- RSA-PSS and extended key usage ----------------------------------------

# An image signed with RSASSA-PSS by a leaf whose certificate the
# intermediate signed with RSASSA-PSS, over rsa_chain's SpcIndirectData.
$pssKey = [RSA]::Create(2048)
$pssLeaf = New-Cert 'CN=SystemInfo Test PSS Signer, O=SystemInfo Tests' $pssKey $inter $interKey ([HashAlgorithmName]::SHA256) -CodeSigning -Pss
$dd, $off, $blob = Get-SignatureBlob $rsaImage
$cms = [SignedCms]::new()
$cms.Decode($blob)
$spc = $cms.ContentInfo.Content
if ($spc[0] -ne 0x30) { throw 'SpcIndirectDataContent is not a SEQUENCE' }
$pssImage = Set-SignatureBlob $rsaImage (New-SignedData $spc '1.3.6.1.4.1.311.2.1.4' $pssLeaf $pssKey @($pssLeaf, $inter) -Pss)
Assert-OnlyChainFails 'pss' $pssImage

# A leaf under an intermediate whose extended key usage is server
# authentication only, so not code signing.
$srvKey = [RSA]::Create(2048)
$srvInter = New-Cert 'CN=SystemInfo Test Server CA, O=SystemInfo Tests' $srvKey $root $rootKey ([HashAlgorithmName]::SHA256) -Ca -Ekus '1.3.6.1.5.5.7.3.1'
$srvLeafKey = [RSA]::Create(2048)
$srvLeaf = New-Cert 'CN=SystemInfo Test Server CA Signer, O=SystemInfo Tests' $srvLeafKey $srvInter $srvKey ([HashAlgorithmName]::SHA256) -CodeSigning
$srvLeaf = [RSACertificateExtensions]::CopyWithPrivateKey($srvLeaf, $srvLeafKey)
$ekuImage = Sign-Image 'eku_inter' $srvLeaf @($srvInter, $root)

# rsa_chain with an RFC 3161 token from an authority whose intermediate's
# extended key usage is code signing only, so not time stamping.
$tsInterKey = [RSA]::Create(2048)
$tsInter = New-Cert 'CN=SystemInfo Test Code Signing TSA CA, O=SystemInfo Tests' $tsInterKey $root $rootKey ([HashAlgorithmName]::SHA256) -Ca -Ekus '1.3.6.1.5.5.7.3.3'
$tsa2Key = [RSA]::Create(2048)
$tsa2 = New-Cert 'CN=SystemInfo Test TSA 2, O=SystemInfo Tests' $tsa2Key $tsInter $tsInterKey ([HashAlgorithmName]::SHA256) -TimeStamping
$tsa2 = [RSACertificateExtensions]::CopyWithPrivateKey($tsa2, $tsa2Key)
$cms = [SignedCms]::new()
$cms.Decode($blob)
$token = New-Rfc3161Token $cms.SignerInfos[0].GetSignature() $tsa2 $tsTime @($tsInter)
$cms.SignerInfos[0].AddUnsignedAttribute([AsnEncodedData]::new('1.3.6.1.4.1.311.3.3.1', $token))
$tsUsageImage = Set-SignatureBlob $rsaImage $cms.Encode()

$prop = '1.3.6.1.4.1.311.10.11.'
$ctlNotBefore = $tsTime.AddDays(1)
$ctlDisabled = $tsTime.AddDays(-2)
$rootsCtl = New-CtlInfo '1.3.6.1.4.1.311.10.3.9' $oidSha1 @(
    @{ Id = $root.GetCertHash(); Attrs = @(
        @{ Oid = "${prop}11"; Value = [Text.Encoding]::Unicode.GetBytes("SystemInfo Test Root`0") },
        @{ Oid = "${prop}9"; Value = (New-OidList @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.3')) },
        @{ Oid = "${prop}104"; Value = [byte[]]::new(8) },
        @{ Oid = "${prop}126"; Value = (New-FileTime $ctlNotBefore) },
        @{ Oid = "${prop}127"; Value = (New-OidList @('1.3.6.1.5.5.7.3.3')) }) },
    @{ Id = $oldRoot.GetCertHash(); Attrs = @(
        @{ Oid = "${prop}104"; Value = (New-FileTime $ctlDisabled) },
        @{ Oid = "${prop}122"; Value = (New-OidList @('1.3.6.1.5.5.7.3.8')) }) },
    @{ Id = [byte[]](1..20); Attrs = @() })
# Microsoft signs its lists with a root list signer (1.3.6.1.4.1.311.10.3.9).
$listKey = [RSA]::Create(2048)
$listSigner = New-Cert 'CN=SystemInfo Test List Signer, O=SystemInfo Tests' $listKey $inter $interKey ([HashAlgorithmName]::SHA256) -Ekus '1.3.6.1.4.1.311.10.3.9'
$ctlRoots = New-SignedCtl $rootsCtl $listSigner $listKey @($listSigner, $inter)
$disallowedCtl = New-CtlInfo '1.3.6.1.4.1.311.10.3.30' "${prop}15" @(
    @{ Id = [byte[]](0xA0..0xAF); Attrs = @() },
    @{ Id = $interSigHash; Attrs = @() })
$ctlDisallowed = New-SignedCtl $disallowedCtl $listSigner $listKey @($listSigner, $inter)

# ---- Certificate revocation lists ------------------------------------------

# A CRL (RFC 5280) from $issuer, signed with $key (SHA-256, PKCS#1 v1.5),
# written by hand so that it can carry any extension. Each entry is
# @{ Serial = cert or [byte[]]; Time; Reason (CRLReason or $null);
# Issuer = $true for a certificateIssuer extension }. $Idp is $null or
# @{ Names = URIs; OnlyCa; OnlyUser; Reasons }.
function New-Crl($issuer, $key, $entries, [DateTimeOffset] $ThisUpdate, [DateTimeOffset] $NextUpdate,
                 $Idp = $null, [switch] $Delta, [switch] $UnknownCrit) {
    $ia5 = [System.Formats.Asn1.UniversalTagNumber]::IA5String
    $c0 = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true)
    $p0 = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $false)
    $p1 = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 1, $false)
    $p2 = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 2, $false)
    $p3 = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 3, $false)
    $p6 = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 6, $false)
    $w = New-Asn
    [void]$w.PushSequence()
    $w.WriteInteger(1)
    [void]$w.PushSequence(); $w.WriteObjectIdentifier('1.2.840.113549.1.1.11'); $w.WriteNull(); $w.PopSequence()
    $w.WriteEncodedValue($issuer.SubjectName.RawData)
    $w.WriteUtcTime($ThisUpdate)
    $w.WriteUtcTime($NextUpdate)
    if ($entries.Count -gt 0) {
        [void]$w.PushSequence()
        foreach ($e in $entries) {
            [byte[]]$sn = if ($e.Serial -is [byte[]]) { $e.Serial } else { [Convert]::FromHexString($e.Serial.SerialNumber) }
            [void]$w.PushSequence()
            $w.WriteInteger([Numerics.BigInteger]::new($sn, $false, $true))
            $w.WriteUtcTime($e.Time)
            if ($null -ne $e.Reason -or $e.Issuer) {
                [void]$w.PushSequence()
                if ($null -ne $e.Reason) {
                    [void]$w.PushSequence(); $w.WriteObjectIdentifier('2.5.29.21')
                    $w.WriteOctetString([byte[]](0x0A, 0x01, [byte]$e.Reason)); $w.PopSequence()
                }
                if ($e.Issuer) {
                    [void]$w.PushSequence(); $w.WriteObjectIdentifier('2.5.29.29'); $w.WriteBoolean($true)
                    $g = New-Asn; [void]$g.PushSequence(); $g.WriteCharacterString($ia5, 'http://ca.test/', $p6); $g.PopSequence()
                    $w.WriteOctetString($g.Encode()); $w.PopSequence()
                }
                $w.PopSequence()
            }
            $w.PopSequence()
        }
        $w.PopSequence()
    }
    [void]$w.PushSequence($c0)
    [void]$w.PushSequence()
    $ski = [X509SubjectKeyIdentifierExtension]::new()
    $ski.CopyFrom(($issuer.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' }))
    [void]$w.PushSequence(); $w.WriteObjectIdentifier('2.5.29.35')
    $a = New-Asn; [void]$a.PushSequence(); $a.WriteOctetString([Convert]::FromHexString($ski.SubjectKeyIdentifier), $p0); $a.PopSequence()
    $w.WriteOctetString($a.Encode()); $w.PopSequence()
    [void]$w.PushSequence(); $w.WriteObjectIdentifier('2.5.29.20')
    $n = New-Asn; $n.WriteInteger(7); $w.WriteOctetString($n.Encode()); $w.PopSequence()
    if ($Delta) {
        [void]$w.PushSequence(); $w.WriteObjectIdentifier('2.5.29.27'); $w.WriteBoolean($true)
        $n = New-Asn; $n.WriteInteger(6); $w.WriteOctetString($n.Encode()); $w.PopSequence()
    }
    if ($Idp) {
        [void]$w.PushSequence(); $w.WriteObjectIdentifier('2.5.29.28'); $w.WriteBoolean($true)
        $i = New-Asn; [void]$i.PushSequence()
        if ($Idp.Names) {
            [void]$i.PushSequence($c0); [void]$i.PushSequence($c0)
            foreach ($u in $Idp.Names) { $i.WriteCharacterString($ia5, $u, $p6) }
            $i.PopSequence($c0); $i.PopSequence($c0)
        }
        if ($Idp.OnlyUser) { $i.WriteBoolean($true, $p1) }
        if ($Idp.OnlyCa) { $i.WriteBoolean($true, $p2) }
        if ($Idp.Reasons) { $i.WriteBitString([byte[]](0x40), 6, $p3) }
        $i.PopSequence(); $w.WriteOctetString($i.Encode()); $w.PopSequence()
    }
    if ($UnknownCrit) {
        [void]$w.PushSequence(); $w.WriteObjectIdentifier('1.3.6.1.4.1.55555.1'); $w.WriteBoolean($true)
        $w.WriteOctetString([byte[]](0x05, 0x00)); $w.PopSequence()
    }
    $w.PopSequence()
    $w.PopSequence($c0)
    $w.PopSequence()
    $tbsDer = $w.Encode()
    $sig = $key.SignData($tbsDer, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)
    $o = New-Asn
    [void]$o.PushSequence()
    $o.WriteEncodedValue($tbsDer)
    [void]$o.PushSequence(); $o.WriteObjectIdentifier('1.2.840.113549.1.1.11'); $o.WriteNull(); $o.PopSequence()
    $o.WriteBitString($sig)
    $o.PopSequence()
    return , $o.Encode()
}

# The leaf rsa_chain and ts_nested are signed by, revoked an hour before
# their timestamp (FX_TS_TIME) or a day after it, and the TSA revoked (on
# hold) before it; CRLs that list nothing; and CRLs that list the leaf but
# do not cover it, or that its issuer did not sign.
$revBefore = $tsTime.AddMinutes(-30)
$revLater = $tsTime.AddDays(1)
$crlThis = $tsTime.AddDays(2)
$crlNext = $tsTime.AddDays(9)
$otherSerial = [byte[]](0x00, 0x9F, 0x01)
$crlLeafLater = New-Crl $inter $interKey @(@{ Serial = $otherSerial; Time = $revBefore },
    @{ Serial = $leaf; Time = $revLater; Reason = 1 }) $crlThis $crlNext
$crlLeafBefore = New-Crl $inter $interKey @(@{ Serial = $leaf; Time = $revBefore }) $crlThis $crlNext
$crlInterEmpty = New-Crl $inter $interKey @() $crlThis $crlNext
$crlRoot = New-Crl $root $rootKey @() $crlThis.AddDays(-1) $crlNext
$crlRootTsa = New-Crl $root $rootKey @(@{ Serial = $tsa; Time = $revBefore; Reason = 6 }) $crlThis $crlNext
$crlBadSig = [byte[]]$crlLeafBefore.Clone(); $crlBadSig[$crlBadSig.Length - 1] = $crlBadSig[$crlBadSig.Length - 1] -bxor 0x01
$crlDelta = New-Crl $inter $interKey @(@{ Serial = $leaf; Time = $revBefore }) $crlThis $crlNext -Delta
$crlUnknownCrit = New-Crl $inter $interKey @(@{ Serial = $leaf; Time = $revBefore }) $crlThis $crlNext -UnknownCrit
$crlIdpCa = New-Crl $inter $interKey @(@{ Serial = $leaf; Time = $revBefore }) $crlThis $crlNext -Idp @{ OnlyCa = $true }
$crlIdpUser = New-Crl $inter $interKey @(@{ Serial = $leaf; Time = $revBefore }) $crlThis $crlNext -Idp @{ OnlyUser = $true }
$crlIdpReasons = New-Crl $inter $interKey @(@{ Serial = $leaf; Time = $revBefore }) $crlThis $crlNext -Idp @{ Reasons = $true }
$crlIdpNames = New-Crl $inter $interKey @(@{ Serial = $leaf; Time = $revBefore }) $crlThis $crlNext -Idp @{ Names = @('http://crl.test/a.crl', 'http://crl.test/inter.crl') }
$crlEntryIssuer = New-Crl $inter $interKey @(@{ Serial = $otherSerial; Time = $revBefore; Issuer = $true },
    @{ Serial = $leaf; Time = $revBefore }) $crlThis $crlNext
$crlOtherKey = New-Crl $inter $leafKey @(@{ Serial = $leaf; Time = $revBefore }) $crlThis $crlNext
# A leaf whose certificate names a CRL distribution point that $crlIdpNames covers.
$cdpKey = [RSA]::Create(2048)
$cdpLeaf = New-Cert 'CN=SystemInfo Test CDP Signer, O=SystemInfo Tests' $cdpKey $inter $interKey ([HashAlgorithmName]::SHA256) -CodeSigning -Cdp @('http://crl.test/inter.crl')

# ---- Catalogs --------------------------------------------------------------

# An unsigned image whose size is not a multiple of 8, so that its catalog
# hash includes Windows' zero padding, and a file that is not a PE image.
$plainImage = [byte[]]((New-Image) + [byte[]](0x53, 0x49, 0x6E, 0x66, 0x6F))
$textFile = [Text.Encoding]::ASCII.GetBytes("SystemInfo catalog member`n")

# A catalog made by makecat, signed by signtool as rsa_chain's images are,
# with an RFC 3161 token added. Version 2 lists SHA-256 hashes, version 1
# SHA-1.
function New-Catalog([string] $name, [int] $version) {
    $dir = Join-Path $work $name
    New-Item -ItemType Directory -Force $dir | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $dir 'plain.exe'), $plainImage)
    [IO.File]::WriteAllBytes((Join-Path $dir 'signed.exe'), $rsaImage)
    [IO.File]::WriteAllBytes((Join-Path $dir 'member.txt'), $textFile)
    $cat = Join-Path $dir "$name.cat"
    $cdf = Join-Path $dir "$name.cdf"
    $alg = if ($version -eq 2) { 'SHA256' } else { 'SHA1' }
    @(
        '[CatalogHeader]', "Name=$cat", "CatalogVersion=$version", "HashAlgorithms=$alg",
        'PageHashes=false', '[CatalogFiles]',
        "<hash>plain=$(Join-Path $dir 'plain.exe')",
        "<hash>signed=$(Join-Path $dir 'signed.exe')",
        "<hash>text=$(Join-Path $dir 'member.txt')"
    ) | Set-Content -Encoding ascii $cdf
    $log = & $MakeCat -v $cdf 2>&1
    if ($LASTEXITCODE -ne 0) { throw "makecat failed for ${name}:`n$($log -join "`n")" }

    $pfx = Join-Path $work "$name.pfx"
    $pw = [Convert]::ToBase64String([RandomNumberGenerator]::GetBytes(18))
    $coll = [X509Certificate2Collection]::new()
    [void]$coll.Add($leaf)
    foreach ($c in @($inter, $root)) { [void]$coll.Add([X509Certificate2]::new($c.RawData)) }
    [IO.File]::WriteAllBytes($pfx, $coll.Export([X509ContentType]::Pfx, $pw))
    $log = & $SignTool sign /fd sha256 /f $pfx /p $pw $cat 2>&1
    if ($LASTEXITCODE -ne 0) { throw "signtool failed for ${name}:`n$($log -join "`n")" }

    $cms = [SignedCms]::new()
    $cms.Decode([IO.File]::ReadAllBytes($cat))
    $token = New-Rfc3161Token $cms.SignerInfos[0].GetSignature() $tsa $tsTime
    $cms.SignerInfos[0].AddUnsignedAttribute([AsnEncodedData]::new('1.3.6.1.4.1.311.3.3.1', $token))
    return , $cms.Encode()
}

$catV2 = New-Catalog 'cat_v2' 2
$catV1 = New-Catalog 'cat_v1' 1

Emit '/* Signed with signtool; see make-fixtures.ps1 for the chains. */'
Emit-Bytes 'k_pe_rsa_chain' $rsaImage
Emit-Bytes 'k_pe_ec_leaf' $ecImage
Emit ''
Emit '/* ts_nested: both timestamps are at FX_TS_TIME, by "SystemInfo Test TSA". */'
Emit "#define FX_TS_TIME $($tsTime.ToUnixTimeSeconds())LL"
Emit-Bytes 'k_pe_ts_nested' $tsImage
Emit '/* The countersignature value in k_pe_ts_nested, and the same signature in'
Emit '   the bare-digest form (no DigestInfo) that old authorities made. */'
Emit "#define FX_TS_CS_SIG_OFF $($csOff)u"
Emit-Bytes 'k_ts_cs_bare_sig' $csBare
Emit ''
Emit '/* rsa_chain''s signer alone, without its intermediate. */'
Emit-Bytes 'k_pe_leaf_only' $leafOnlyImage
Emit '/* Signed by a lifetime-signing leaf issued by the intermediate; an RFC 3161'
Emit '   token at FX_TS_TIME. */'
Emit-Bytes 'k_pe_lifetime' $lifeImage
Emit ''
Emit '/* Every certificate here but the old root and the cross-certificates. */'
Emit "#define FX_CERT_NOT_BEFORE $([DateTimeOffset]::new($leaf.NotBefore.ToUniversalTime()).ToUnixTimeSeconds())LL"
Emit ''
Emit '/* rsa_chain plus an expired cross-certificate for the root, issued by'
Emit '   "SystemInfo Old Root". */'
Emit-Bytes 'k_pe_cross' $crossImage
Emit '/* rsa_chain plus a valid cross-certificate from "SystemInfo Old Root". */'
Emit-Bytes 'k_pe_cross_valid' $cross2Image
Emit ''
Emit '/* rsa_chain''s content signed with RSASSA-PSS (SHA-256, MGF1 SHA-256, salt 32)'
Emit '   by "SystemInfo Test PSS Signer", whose certificate the intermediate signed'
Emit '   with RSASSA-PSS too. */'
Emit-Bytes 'k_pe_pss' $pssImage
Emit '/* Signed by a leaf under "SystemInfo Test Server CA", an intermediate whose'
Emit '   extended key usage is server authentication only. */'
Emit-Bytes 'k_pe_eku_inter' $ekuImage
Emit '/* rsa_chain with an RFC 3161 token at FX_TS_TIME from "SystemInfo Test TSA 2",'
Emit '   under an intermediate whose extended key usage is code signing only. */'
Emit-Bytes 'k_pe_ts_usage' $tsUsageImage
Emit ''
Emit '/* The certificates, as signtool embedded them. */'
Emit-Bytes 'k_cert_root' $root.RawData
Emit-Bytes 'k_cert_inter' $inter.RawData
Emit-Bytes 'k_cert_leaf' $leaf.RawData
Emit-Bytes 'k_cert_tsa' $tsa.RawData
Emit-Bytes 'k_cert_old_root' $oldRoot.RawData
Emit-Bytes 'k_cert_cross' $cross.RawData
Emit-Bytes 'k_cert_ec' $ec.RawData
Emit ''
Emit '/* Catalogs made by makecat listing k_pe_plain (unsigned, its size not a'
Emit '   multiple of 8), k_pe_rsa_chain, and k_cat_text, signed by signtool with'
Emit '   rsa_chain''s signer, and timestamped at FX_TS_TIME. v2 lists SHA-256'
Emit '   hashes, v1 SHA-1. */'
Emit-Bytes 'k_pe_plain' $plainImage
Emit-Bytes 'k_cat_text' $textFile
Emit-Bytes 'k_cat_v2' $catV2
Emit-Bytes 'k_cat_v1' $catV1
Emit ''
Emit '/* A root list in the format of authroot.stl, signed by a root list signer under k_cert_inter:'
Emit '   k_cert_root (by SHA-1) for server authentication and code signing, not'
Emit '   trusted for code signing in certificates issued from FX_CTL_NOT_BEFORE,'
Emit '   with a zero disable time; k_cert_old_root disabled for time stamping'
Emit '   from FX_CTL_DISABLED; and an unknown root with no attributes. */'
Emit "#define FX_CTL_NOT_BEFORE $($ctlNotBefore.ToUnixTimeSeconds())LL"
Emit "#define FX_CTL_DISABLED $($ctlDisabled.ToUnixTimeSeconds())LL"
Emit-Bytes 'k_ctl_roots' $ctlRoots
Emit '/* A disallowed list in the format of disallowedcert.stl, naming'
Emit '   certificates by signature hash: 16 bytes A0..AF, then k_cert_inter. */'
Emit-Bytes 'k_ctl_disallowed' $ctlDisallowed
Emit '/* Windows'' own signature hash (property 15) and public key MD5 (25) of'
Emit '   k_cert_inter. */'
Emit-Bytes 'k_cert_inter_sig_hash' $interSigHash
Emit-Bytes 'k_cert_inter_key_md5' $interKeyMd5
Emit ''
Emit '/* CRLs (thisUpdate FX_CRL_THIS, nextUpdate FX_CRL_NEXT, except k_crl_root,'
Emit '   a day older) from k_cert_inter unless named for the root. leaf_later lists'
Emit '   an unrelated serial at FX_REV_BEFORE, then k_cert_leaf at FX_REV_LATER'
Emit '   (key compromise); leaf_before lists k_cert_leaf at FX_REV_BEFORE (no'
Emit '   reason); root_tsa lists k_cert_tsa at FX_REV_BEFORE (certificate hold);'
Emit '   inter_empty and root list nothing. The rest list k_cert_leaf at'
Emit '   FX_REV_BEFORE but cannot be used for it: bad_sig (one bit of the'
Emit '   signature flipped), delta (a delta CRL), unknown_crit (a critical'
Emit '   extension), idp_ca (only CA certificates), idp_user (only end'
Emit '   certificates, so it does cover k_cert_leaf), idp_reasons (some reasons),'
Emit '   idp_names (points http://crl.test/a.crl and http://crl.test/inter.crl,'
Emit '   which k_cert_cdp_leaf names), entry_issuer (an indirect entry before'
Emit '   it), other_key (signed by another key under the intermediate''s name). */'
Emit "#define FX_CRL_THIS $($crlThis.ToUnixTimeSeconds())LL"
Emit "#define FX_CRL_NEXT $($crlNext.ToUnixTimeSeconds())LL"
Emit "#define FX_REV_BEFORE $($revBefore.ToUnixTimeSeconds())LL"
Emit "#define FX_REV_LATER $($revLater.ToUnixTimeSeconds())LL"
Emit-Bytes 'k_crl_leaf_later' $crlLeafLater
Emit-Bytes 'k_crl_leaf_before' $crlLeafBefore
Emit-Bytes 'k_crl_inter_empty' $crlInterEmpty
Emit-Bytes 'k_crl_root' $crlRoot
Emit-Bytes 'k_crl_root_tsa' $crlRootTsa
Emit-Bytes 'k_crl_bad_sig' $crlBadSig
Emit-Bytes 'k_crl_delta' $crlDelta
Emit-Bytes 'k_crl_unknown_crit' $crlUnknownCrit
Emit-Bytes 'k_crl_idp_ca' $crlIdpCa
Emit-Bytes 'k_crl_idp_user' $crlIdpUser
Emit-Bytes 'k_crl_idp_reasons' $crlIdpReasons
Emit-Bytes 'k_crl_idp_names' $crlIdpNames
Emit-Bytes 'k_crl_entry_issuer' $crlEntryIssuer
Emit-Bytes 'k_crl_other_key' $crlOtherKey
Emit '/* A code-signing leaf under k_cert_inter whose cRLDistributionPoints names'
Emit '   http://crl.test/inter.crl. */'
Emit-Bytes 'k_cert_cdp_leaf' $cdpLeaf.RawData

Remove-Item -Recurse -Force $work

# The same images and certificates seed the fuzz corpora.
$corpus = Join-Path (Split-Path -Parent (Split-Path -Parent $here)) 'fuzz/corpus'
$seeds = @{
    'authenticode/rsa_chain.bin' = $rsaImage
    'authenticode/ec_leaf.bin'   = $ecImage
    'authenticode/ts_nested.bin' = $tsImage
    'authenticode/cross.bin'     = $crossImage
    'authenticode/cross_valid.bin' = $cross2Image
    'x509/root.der'              = $root.RawData
    'x509/inter.der'             = $inter.RawData
    'x509/leaf.der'              = $leaf.RawData
    'x509/ec.der'                = $ec.RawData
    'catalog/v2.cat'             = $catV2
    'catalog/v1.cat'             = $catV1
    'authenticode/leaf_only.bin' = $leafOnlyImage
    'authenticode/lifetime.bin'  = $lifeImage
    'ctl/roots.stl'              = $ctlRoots
    'ctl/disallowed.stl'         = $ctlDisallowed
    'authenticode/pss.bin'       = $pssImage
    'authenticode/eku_inter.bin' = $ekuImage
    'authenticode/ts_usage.bin'  = $tsUsageImage
    'x509/pss_leaf.der'          = $pssLeaf.RawData
    'x509/cdp_leaf.der'          = $cdpLeaf.RawData
    'crl/leaf_later.crl'         = $crlLeafLater
    'crl/chain.bin'              = [byte[]]($crlLeafLater + $inter.RawData + $leaf.RawData + $crlRoot + $root.RawData)
    'crl/root_tsa.crl'           = $crlRootTsa
    'crl/idp_names.crl'          = $crlIdpNames
    'crl/entry_issuer.crl'       = $crlEntryIssuer
    'crl/delta_crit.crl'         = (New-Crl $inter $interKey @(@{ Serial = $leaf; Time = $revBefore; Reason = 0 }) $crlThis $crlNext -Delta -UnknownCrit -Idp @{ OnlyUser = $true; Reasons = $true })
}
foreach ($s in $seeds.GetEnumerator()) {
    $path = Join-Path $corpus $s.Key
    New-Item -ItemType Directory -Force (Split-Path -Parent $path) | Out-Null
    [IO.File]::WriteAllBytes($path, $s.Value)
}

$header = @"
/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fixtures.h - generated by tests/data/make-fixtures.ps1; do not edit.
 *
 * Test keys and certificates only: every private key was thrown away.
 */
#ifndef WGT_TEST_FIXTURES_H
#define WGT_TEST_FIXTURES_H

#include "wgt/wgt_hash.h"

"@
$footer = @"

#endif /* WGT_TEST_FIXTURES_H */
"@
[IO.File]::WriteAllText($out, ($header + $sb.ToString() + $footer + "`n").Replace("`r`n", "`n"))
Write-Host "Wrote $out"
