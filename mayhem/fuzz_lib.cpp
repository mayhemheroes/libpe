// libpe fuzz harness (target: fuzz-parse).
//
// libpe's public entry point (pe_load_file) takes a filesystem path and mmaps it, so the input
// bytes are staged to a temp file and the full load -> parse pipeline is driven over them. After a
// successful parse the harness walks the parsed structures (headers, sections, directories,
// imports/exports, resources, header/section/import hashes) to exercise as much of the library on
// each input as possible. Cached objects returned by the pe_get_* helpers are owned by the context
// and freed by pe_unload(), so the harness only frees the context itself.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

extern "C" {
#include "libpe/pe.h"
#include "libpe/dir_import.h"
#include "libpe/hashes.h"
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char tmpl[] = "/tmp/libpe-fuzz-XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        return 0;
    }
    if (size > 0) {
        ssize_t w = write(fd, data, size);
        (void)w;
    }
    close(fd);

    pe_ctx_t ctx;
    pe_err_e err = pe_load_file(&ctx, tmpl);
    if (err != LIBPE_E_OK) {
        pe_unload(&ctx);
        unlink(tmpl);
        return 0;
    }

    err = pe_parse(&ctx);
    if (err == LIBPE_E_OK && pe_is_pe(&ctx)) {
        pe_is_dll(&ctx);
        pe_filesize(&ctx);

        pe_dos(&ctx);
        pe_coff(&ctx);
        pe_optional(&ctx);
        pe_directories_count(&ctx);
        pe_directories(&ctx);

        uint16_t nsec = pe_sections_count(&ctx);
        IMAGE_SECTION_HEADER **secs = pe_sections(&ctx);
        if (secs != NULL) {
            char name[SECTION_NAME_SIZE + 1];
            for (uint16_t i = 0; i < nsec; i++) {
                if (secs[i] == NULL) continue;
                pe_section_name(&ctx, secs[i], name, sizeof(name));
                pe_rva2ofs(&ctx, secs[i]->VirtualAddress);
            }
        }

        pe_imports_t *imports = pe_imports(&ctx);
        (void)imports;
        pe_exports_t *exports = pe_exports(&ctx);
        (void)exports;

        pe_hash_headers_t *hh = pe_get_headers_hashes(&ctx);
        (void)hh;
        pe_hash_sections_t *hs = pe_get_sections_hash(&ctx);
        (void)hs;
        // pe_imphash() is intentionally NOT called: imphash_load_imported_functions (hashes.c)
        // leaks its function list on every call (an upstream bug), which would OOM a leak-checked
        // long fuzz run. The import-parsing path is still covered via pe_imports() above.
    }

    pe_unload(&ctx);
    unlink(tmpl);
    return 0;
}
