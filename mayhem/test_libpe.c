/*
 * mayhem/test_libpe.c — behavioral known-answer oracle for libpe.
 *
 * libpe ships no upstream unit-test suite, so this is a genuine behavioral oracle: it drives the
 * public API over two committed sample PE binaries and asserts KNOWN-ANSWER values (machine type,
 * section count/names, entry point, and the header MD5 hashes libpe computes), plus known-answer
 * checks of the pure string/error utilities. A patch that neuters the program (exit 0) or that
 * regresses parsing, section walking, or hashing FAILS these assertions — it is NOT satisfied by
 * "ran without crashing".
 *
 * Usage: test_libpe <testsuite-dir>   (dir containing example.exe and pr_153.exe)
 * Prints "RESULT passed=<P> failed=<F>" and exits non-zero iff F>0.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include "libpe/pe.h"
#include "libpe/hashes.h"
#include "libpe/error.h"
#include "libpe/utils.h"

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

#define CHECK_STR(got, want, label) do { \
    const char *_g = (got); \
    if (_g && strcmp(_g, (want)) == 0) { g_pass++; } \
    else { g_fail++; printf("FAIL: %s: got '%s' want '%s'\n", (label), _g ? _g : "(null)", (want)); } \
} while (0)

static void test_example(const char *path) {
    pe_ctx_t ctx;
    CHECK(pe_load_file(&ctx, path) == LIBPE_E_OK, "example: pe_load_file(%s) failed", path);
    CHECK(pe_parse(&ctx) == LIBPE_E_OK, "example: pe_parse failed");
    CHECK(pe_is_pe(&ctx), "example: pe_is_pe false");
    CHECK(pe_filesize(&ctx) == 119296, "example: filesize=%" PRIu64 " want 119296", pe_filesize(&ctx));

    IMAGE_COFF_HEADER *coff = pe_coff(&ctx);
    CHECK(coff != NULL, "example: pe_coff null");
    if (coff) {
        CHECK(coff->Machine == 0x8664, "example: machine=0x%x want 0x8664", coff->Machine);
        CHECK(coff->NumberOfSections == 5, "example: nsections=%u want 5", coff->NumberOfSections);
    }
    IMAGE_OPTIONAL_HEADER *opt = pe_optional(&ctx);
    CHECK(opt != NULL && opt->type == 0x20b, "example: optional magic wrong (want 0x20b PE32+)");
    CHECK(opt && opt->_64 && opt->_64->AddressOfEntryPoint == 0x1348,
          "example: entrypoint wrong (want 0x1348)");

    CHECK(pe_sections_count(&ctx) == 5, "example: sections_count=%u want 5", pe_sections_count(&ctx));
    IMAGE_SECTION_HEADER **secs = pe_sections(&ctx);
    const char *want_names[5] = { ".text", ".rdata", ".data", ".pdata", ".reloc" };
    if (secs) {
        char name[SECTION_NAME_SIZE + 1];
        for (uint16_t i = 0; i < 5 && i < pe_sections_count(&ctx); i++) {
            const char *nm = pe_section_name(&ctx, secs[i], name, sizeof(name));
            CHECK_STR(nm, want_names[i], "example: section name");
        }
    }

    pe_hash_headers_t *hh = pe_get_headers_hashes(&ctx);
    CHECK(hh != NULL && hh->err == LIBPE_E_OK, "example: header hashes failed");
    if (hh && hh->err == LIBPE_E_OK) {
        CHECK_STR(hh->dos ? hh->dos->md5 : NULL, "5084c5d5cfe99932e67450023c068941", "example: dos md5");
        CHECK_STR(hh->coff ? hh->coff->md5 : NULL, "274ec1f75dda5b43cd431b3bc0d52b07", "example: coff md5");
        CHECK_STR(hh->optional ? hh->optional->md5 : NULL, "e334014943d90b5a269d2eb15048902b", "example: optional md5");
    }
    pe_unload(&ctx);
}

static void test_pr153(const char *path) {
    pe_ctx_t ctx;
    CHECK(pe_load_file(&ctx, path) == LIBPE_E_OK, "pr153: pe_load_file(%s) failed", path);
    CHECK(pe_parse(&ctx) == LIBPE_E_OK, "pr153: pe_parse failed");
    CHECK(pe_is_pe(&ctx), "pr153: pe_is_pe false");
    CHECK(pe_filesize(&ctx) == 252, "pr153: filesize=%" PRIu64 " want 252", pe_filesize(&ctx));

    IMAGE_COFF_HEADER *coff = pe_coff(&ctx);
    CHECK(coff != NULL, "pr153: pe_coff null");
    if (coff) {
        CHECK(coff->Machine == 0x14c, "pr153: machine=0x%x want 0x14c", coff->Machine);
        CHECK(coff->NumberOfSections == 0, "pr153: nsections=%u want 0", coff->NumberOfSections);
    }
    IMAGE_OPTIONAL_HEADER *opt = pe_optional(&ctx);
    CHECK(opt != NULL && opt->type == 0x10b, "pr153: optional magic wrong (want 0x10b PE32)");

    pe_hash_headers_t *hh = pe_get_headers_hashes(&ctx);
    CHECK(hh != NULL && hh->err == LIBPE_E_OK, "pr153: header hashes failed");
    if (hh && hh->err == LIBPE_E_OK) {
        CHECK_STR(hh->dos ? hh->dos->md5 : NULL, "0c632524979860ab260c0da4f31d90d3", "pr153: dos md5");
        CHECK_STR(hh->coff ? hh->coff->md5 : NULL, "827c3f01a308f6c965e2456b623f5479", "pr153: coff md5");
        CHECK_STR(hh->optional ? hh->optional->md5 : NULL, "3a7c6425c029ccfaf6435521313fc710", "pr153: optional md5");
    }
    pe_unload(&ctx);
}

static void test_utils(void) {
    /* pe_error_msg known answers */
    CHECK_STR(pe_error_msg(LIBPE_E_OK), "no error", "error_msg(OK)");

    /* pe_utils_str_ends_with */
    CHECK(pe_utils_str_ends_with("kernel32.dll", ".dll") == true, "ends_with(.dll) true");
    CHECK(pe_utils_str_ends_with("kernel32.dll", ".exe") == false, "ends_with(.exe) false");
    CHECK(pe_utils_str_ends_with("a", "abc") == false, "ends_with longer suffix false");
    CHECK(pe_utils_str_ends_with(NULL, ".dll") == false, "ends_with(NULL) false");

    /* pe_utils_str_inplace_trim */
    char buf[] = "  hello  ";
    CHECK_STR(pe_utils_str_inplace_trim(buf), "hello", "inplace_trim");

    /* pe_utils_str_array_join */
    char *parts[] = { (char *)"a", (char *)"b", (char *)"c" };
    char *joined = pe_utils_str_array_join(parts, 3, '/');
    CHECK_STR(joined, "a/b/c", "str_array_join");
    free(joined);
}

int main(int argc, char *argv[]) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) {
        fprintf(stderr, "usage: %s <testsuite-dir>\n", argv[0]);
        return 2;
    }
    char p1[4096], p2[4096];
    snprintf(p1, sizeof(p1), "%s/example.exe", argv[1]);
    snprintf(p2, sizeof(p2), "%s/pr_153.exe", argv[1]);

    test_example(p1);
    test_pr153(p2);
    test_utils();

    printf("RESULT passed=%d failed=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
