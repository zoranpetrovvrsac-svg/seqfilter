/* fuzz/fuzz_gate.c - coverage-guided libFuzzer target for the generated row matcher (sf_match).
 *
 * This complements tools/fuzz_gate.py (mutation fuzzing of the whole gateway under ASan+UBSan):
 * here libFuzzer drives the compiled matcher directly with coverage feedback, which explores the
 * generated branch logic far more thoroughly than random mutation.
 *
 * sf_match is `static inline`, so there is no symbol to link; we #include the generated C. Generate
 * it first, then build and run:
 *
 *   python3 fuzz/gen_target.py fuzz/generated_gate.c
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
 *         -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION fuzz/fuzz_gate.c -o fuzz_gate
 *   ./fuzz_gate fuzz/corpus -max_total_time=60 -max_len=65536
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "generated_gate.c" /* static inline int sf_match(const char *p, const char *end, const char **stop) */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 65536)                 /* past the gate's max message size; keep inputs realistic */
        return 0;
    /* sf_match's contract (see the generated PRELUDE): a row runs over [p, end) and end[-1] must be
     * '\n'. The gateway calls it as sf_match(record, record + len + 1, &stop). Mirror that: copy the
     * input into an exact-size heap block (so AddressSanitizer catches any over-read by a single
     * byte) and append one '\n' sentinel as the required terminator. */
    char *buf = (char *)malloc(size + 1);
    if (!buf)
        return 0;
    if (size)
        memcpy(buf, data, size);
    buf[size] = '\n';
    const char *stop = NULL;
    (void)sf_match(buf, buf + size + 1, &stop);
    free(buf);
    return 0;
}
