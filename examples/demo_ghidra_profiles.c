/*
 * demo_ghidra_profiles.c — Eseguibile di test per confrontare i Profili Ghidra in Kitsune.
 *
 * Ogni funzione mette in risalto specifiche opzioni di DecompileOptions:
 *  - NoCastPrinting       : cast misti int8 / uint16 / uint32 / int64 / void*
 *  - InPlaceOps           : operatori compatti (+=, ^=, *=) vs forma estesa
 *  - IntegerFormat (Hex)  : bitmask e costanti 0xDEADBEEF / 0x1337C0DE / 0x5A5A
 *  - NullPrinting         : confronti `ptr == NULL` vs `(void *)0x0`
 *  - RespectReadOnly      : tabella `const` in .rodata risolta in linea
 *  - EliminateUnreachable : rami morti / predicati impossibili + warning
 *  - MaxWidth             : espressioni lunghe su una o più righe
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static const uint32_t RODATA_KEYS[4] = {
    0x1337C0DEu,
    0xDEADBEEFu,
    0xCAFEBABEu,
    0x5A5A5A5Au,
};

/* 1. Evidenzia NoCastPrinting, InPlaceOps, IntegerFormat (Hex vs Dec) e RespectReadOnly */
__attribute__((noinline))
uint64_t crypto_mix(const uint8_t *buf, size_t len, int16_t salt) {
    if (buf == NULL || len == 0) {
        return 0xFFFFFFFFu;
    }

    uint64_t acc = (uint64_t)RODATA_KEYS[0] ^ (uint64_t)(uint16_t)salt;
    for (size_t i = 0; i < len; i++) {
        uint32_t k = RODATA_KEYS[i & 3u];
        uint32_t b = (uint32_t)(int8_t)buf[i];
        acc ^= (uint64_t)((b * 0x101u) ^ k);
        acc += (uint64_t)((int32_t)(int16_t)(i * 17u) & 0x7FFFu);
        acc = (acc << 5) | (acc >> 59);
    }

    /* Espressione lunga (evidenzia MaxWidth) */
    uint64_t final_val = ((acc ^ 0xA5A5A5A5u) + ((uint64_t)RODATA_KEYS[1] & 0xFFFF0000u)) ^ ((uint64_t)(uint8_t)salt * 0x33u);
    return final_val;
}

/* 2. Evidenzia NullPrinting, SimplifyPredication, EliminateUnreachable e WarnUnreachable */
__attribute__((noinline))
int check_license(const char *user, const uint32_t *token_ptr) {
    if (user == NULL || token_ptr == NULL) {
        return -1;
    }

    uint32_t t = *token_ptr;
    int score = 0;

    if ((t & 0xFFu) == 0x42u) {
        score += 100;
    } else if ((t & 0xFFu) == 0x7Fu) {
        score += 50;
    } else {
        score -= 10;
    }

    /* Condizione impossibile (codice morto): Audit la mostra, Clean la semplifica */
    volatile uint32_t v = t;
    if ((v & 1u) != 0u && (v & 1u) == 0u) {
        puts("DEAD_BRANCH_NEVER_REACHED");
        score ^= 0x9999;
    }

    return (score >= 100) ? 1 : 0;
}

int main(int argc, char **argv) {
    const uint8_t sample[8] = {'K', 'I', 'T', 'S', 'U', 'N', 'E', '!'};
    uint32_t tok = (argc > 1) ? (uint32_t)strtoul(argv[1], NULL, 0) : 0x12340042u;

    uint64_t h = crypto_mix(sample, sizeof(sample), 0x002A);
    int ok = check_license("player", &tok);

    printf("crypto_mix = 0x%016lx | check_license = %d\n", (unsigned long)h, ok);
    return ok ? 0 : 1;
}
