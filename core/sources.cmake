# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Portable core sources, relative to core/.
# Kernel build systems (Kbuild, WDK, BSD makefiles) compile this same list;
# keep it free of anything that is not pure portable C.
set(WGT_CORE_SOURCES
    wgt_status.c
    wgt_reader.c
    text/wgt_text.c
    detect/wgt_detect.c
)
