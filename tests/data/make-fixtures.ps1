# SPDX-License-Identifier: MIT OR GPL-2.0-only
using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates
<#
.SYNOPSIS
Regenerates tests/data/fixtures.h: RSA test vectors and Authenticode-signed
PE images made with Windows' own signtool.

.DESCRIPTION
Every key is created fresh in memory and thrown away; nothing is added to a
certificate store. The signed images give the tests signatures made by an
independent implementation (signtool and CNG), over certificate chains made
by .NET:

  rsa_chain   PE32+ signed with SHA-256 by an RSA-2048 leaf, issued by an
              RSA-3072 intermediate (SHA-256), issued by a self-signed
              RSA-4096 root (SHA-384). All three certificates are included.
  ec_leaf     PE32+ signed with SHA-256 by a self-signed ECDSA P-256 leaf.

Needs PowerShell 7 and signtool.exe from the Windows SDK.

.EXAMPLE
./tests/data/make-fixtures.ps1
#>
param(
    [string] $SignTool
)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$out = Join-Path $here 'fixtures.h'

if (-not $SignTool) {
    $SignTool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter signtool.exe |
        Where-Object FullName -match '\\x64\\' | Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName
}
if (-not $SignTool) { throw 'signtool.exe not found; pass -SignTool.' }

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
    Emit-Bytes "k_rsa${bits}_n" $p.Modulus
    Emit-Bytes "k_rsa${bits}_e" $p.Exponent
    Emit-Bytes "k_rsa${bits}_sig" $sig
    $rows += "    { $bits, $($h[1]), k_rsa${bits}_n, sizeof k_rsa${bits}_n, k_rsa${bits}_e, sizeof k_rsa${bits}_e, k_rsa${bits}_sig, sizeof k_rsa${bits}_sig },"
    $rsa.Dispose()
}
Emit ''
Emit '/* Each signature is RSASSA-PKCS1-v1_5 over the message "abc". */'
Emit 'typedef struct fx_rsa {'
Emit '    unsigned bits;'
Emit '    wgt_hash_alg hash;'
Emit '    const uint8_t *n;'
Emit '    size_t n_len;'
Emit '    const uint8_t *e;'
Emit '    size_t e_len;'
Emit '    const uint8_t *sig;'
Emit '    size_t sig_len;'
Emit '} fx_rsa;'
Emit ''
Emit 'static const fx_rsa k_rsa_vectors[] = {'
$rows | ForEach-Object { Emit $_ }
Emit '};'
Emit ''

# ---- Certificates ----------------------------------------------------------

$now = [DateTimeOffset]::UtcNow.Date
$serial = 0
function New-Cert($subject, $key, $issuerCert, $issuerKey, $hash, [switch] $Ca, [switch] $CodeSigning) {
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
    if ($CodeSigning) {
        $eku = [OidCollection]::new()
        [void]$eku.Add([Oid]::new('1.3.6.1.5.5.7.3.3'))
        $req.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($eku, $false))
    }
    $ski = [X509SubjectKeyIdentifierExtension]::new($req.PublicKey, $false)
    $req.CertificateExtensions.Add($ski)
    if ($issuerCert) {
        $req.CertificateExtensions.Add([X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($issuerCert, $true, $false))
        $script:serial++
        $sn = [byte[]](0x10, 0x00, $script:serial)
        if ($issuerKey -is [RSA]) {
            $gen = [X509SignatureGenerator]::CreateForRSA($issuerKey, [RSASignaturePadding]::Pkcs1)
        } else {
            $gen = [X509SignatureGenerator]::CreateForECDsa($issuerKey)
        }
        $c = $req.Create($issuerCert.SubjectName, $gen, $now.AddDays(-1), $now.AddYears(20), $sn)
    } else {
        $c = $req.CreateSelfSigned($now.AddDays(-1), $now.AddYears(30))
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

function Sign-Image([string] $name, $leaf, [X509Certificate2[]] $extra) {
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
    return [IO.File]::ReadAllBytes($file)
}

$rootKey = [RSA]::Create(4096)
$interKey = [RSA]::Create(3072)
$leafKey = [RSA]::Create(2048)
$root = New-Cert 'CN=SystemInfo Test Root, O=SystemInfo Tests' $rootKey $null $null ([HashAlgorithmName]::SHA384) -Ca
$inter = New-Cert 'CN=SystemInfo Test Intermediate, O=SystemInfo Tests' $interKey $root $rootKey ([HashAlgorithmName]::SHA384) -Ca
$leaf = New-Cert "CN=SystemInfo T$([char]0xEB)st Signer, O=SystemInfo Tests" $leafKey $inter $interKey ([HashAlgorithmName]::SHA256) -CodeSigning
$leaf = [RSACertificateExtensions]::CopyWithPrivateKey($leaf, $leafKey)
$rsaImage = Sign-Image 'rsa_chain' $leaf @($inter, $root)

$ecKey = [ECDsa]::Create([ECCurve]::CreateFromFriendlyName('nistP256'))
$ec = New-Cert 'CN=SystemInfo Test EC Signer, O=SystemInfo Tests' $ecKey $null $null ([HashAlgorithmName]::SHA256) -CodeSigning
$ecImage = Sign-Image 'ec_leaf' $ec @()

Emit '/* Signed with signtool; see make-fixtures.ps1 for the chains. */'
Emit-Bytes 'k_pe_rsa_chain' $rsaImage
Emit-Bytes 'k_pe_ec_leaf' $ecImage
Emit ''
Emit '/* The certificates, as signtool embedded them. */'
Emit-Bytes 'k_cert_root' $root.RawData
Emit-Bytes 'k_cert_inter' $inter.RawData
Emit-Bytes 'k_cert_leaf' $leaf.RawData

Remove-Item -Recurse -Force $work

# The same images and certificates seed the fuzz corpora.
$corpus = Join-Path (Split-Path -Parent (Split-Path -Parent $here)) 'fuzz/corpus'
$seeds = @{
    'authenticode/rsa_chain.bin' = $rsaImage
    'authenticode/ec_leaf.bin'   = $ecImage
    'x509/root.der'              = $root.RawData
    'x509/inter.der'             = $inter.RawData
    'x509/leaf.der'              = $leaf.RawData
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
