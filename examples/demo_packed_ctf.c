/*
 * demo_packed_ctf.c — Binario ELF Linux nativo di test per Kitsune Unpacker.
 *
 * Contiene una sezione `.packed` ad alta entropia (> 7.4 bit/byte) con un payload
 * cifrato XOR + codice x86-64 nascosto. A runtime `main()` chiama `mprotect` (RWX),
 * decripta il payload direttamente nella sezione `.packed` e lo esegue.
 *
 * Test in Kitsune:
 * 1. Apri `examples/demo_packed_ctf` -> la tab `📦 Unpacker` rileva subito `.packed` (🔴 PACKED).
 * 2. Premi `🎯 Break OEP (mprotect/mmap)` e poi `F9` (Continua).
 * 3. Premi `Shift+F8` (esci da mprotect) e fai qualche `F8` oltre il ciclo XOR di decifrazione.
 * 4. Premi `🧩 Esporta Binario Unpacked` e ricarica il file: ora codice e flag sono in chiaro!
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* 4096 byte in sezione `.packed` (alta entropia, cifrata con chiave XOR 0x5A) */
__attribute__((section(".packed"), aligned(4096)))
static uint8_t packed_region[4096] = {
    /* I primi byte contengono codice x86-64 reale cifrato con XOR 0x5A:
     *   mov eax, 0x1337   (b8 37 13 00 00) -> XOR 0x5A -> e2 6d 49 5a 5a
     *   ret               (c3)             -> XOR 0x5A -> 99
     * Seguono la flag cifrata `KITSUNE{UNPACKED_OK}\0` (offset 16) e byte ad alta entropia.
     */
    0xe2, 0x6d, 0x49, 0x5a, 0x5a, 0x99, 0xca, 0xca,
    0xca, 0xca, 0xca, 0xca, 0xca, 0xca, 0xca, 0xca,
    /* "KITSUNE{UNPACKED_OK}\0" XOR 0x5A */
    0x11, 0x13, 0x0e, 0x09, 0x0f, 0x14, 0x1f, 0x21,
    0x0f, 0x14, 0x0a, 0x1b, 0x19, 0x11, 0x1f, 0x1e,
    0x05, 0x15, 0x11, 0x27, 0x5a
};

/* Riempie il resto della sezione su disco tramite script di build o in fase di compilazione */
__attribute__((noinline))
static void unpack_payload_in_memory(void) {
    /* 1. Rende la pagina `.packed` RWX con mprotect (intercettabile con Break OEP!) */
    uintptr_t page = (uintptr_t)packed_region & ~(uintptr_t)0xFFF;
    if (mprotect((void *)page, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("mprotect");
        return;
    }

    /* 2. Decifra il codice macchina (primi 6 byte) e la flag (offset 16..36) */
    for (size_t i = 0; i < 64; i++) {
        packed_region[i] ^= 0x5A;
    }
}

int main(void) {
    printf("=== Kitsune CTF Unpacker Demo ===\n");
    printf("[1] Avvio unpacker in memoria...\n");
    unpack_payload_in_memory();

    typedef int (*unpacked_fn_t)(void);
    unpacked_fn_t fn = (unpacked_fn_t)(void *)packed_region;
    int magic = fn();
    const char *flag = (const char *)&packed_region[16];

    printf("[2] Codice decriptato eseguito! Ritorno: 0x%x\n", magic);
    printf("[3] Flag in chiaro: %s\n", flag);
    return 0;
}
