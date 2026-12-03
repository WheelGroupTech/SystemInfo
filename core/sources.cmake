# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Portable core sources, relative to core/.
# Kernel build systems (Kbuild, WDK, BSD makefiles) compile this same list;
# keep it free of anything that is not pure portable C.
set(WGT_CORE_SOURCES
    wgt_status.c
    wgt_reader.c
    text/wgt_text.c
    detect/wgt_detect.c
    hash/wgt_hash.c
    der/wgt_der.c
    pe/wgt_pe.c
    macho/wgt_macho.c
    pk/wgt_pubkey.c
    x509/wgt_x509.c
    x509/wgt_trust.c
    x509/wgt_crl.c
    sig/wgt_authenticode.c
    sig/wgt_catalog.c
    sig/wgt_ctl.c
    sig/wgt_codesign.c
    sig/wgt_modsig.c
)
