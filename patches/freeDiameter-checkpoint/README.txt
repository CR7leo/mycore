freeDiameter dependency checkpoint

Apply working-tree.patch with git apply to a clean checkout of the exact base in manifest.json before building. Verify resulting file SHA256 values against the manifest. Do not apply again to the already patched workspace dependency.

Contains the existing SCTP accepted-connection handling fix in libfdcore/cnxctx.c and server.c plus the existing Meson build overlay. DRA routing sources are unchanged. Rebuild DRA with the matching Open5GS libraries and freeDiameter extensions; do not replace a single shared library in an existing deployment. This checkpoint does not claim a fresh build or acceptance test.
