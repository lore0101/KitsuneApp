#include <stdint.h>
#include <stdio.h>
#include <string.h>

/*
 * Demo educational target for Kitsune Reverse Engineering Workbench.
 * Great for testing:
 *   - String & PLT XREFs [X]
 *   - Scoped stack variable renaming [N]
 *   - PIE/ASLR pending breakpoints [F2] + Follow RIP
 *   - Live ON/OFF branch patching (je <-> jne) & ELF export
 */

static uint32_t g_vault_seed = 0x4B495453u; /* "KITS" */

static int verify_token(const char *user_pin) {
    int acc = (int)(g_vault_seed & 0xFFu);
    for (size_t i = 0; user_pin[i] != '\0'; ++i) {
        acc = (acc * 33) ^ (unsigned char)user_pin[i];
    }
    return (acc & 0xFFFF) == 0x29A4;
}

int main(int argc, char **argv) {
    char buf[64];
    puts("=== Kitsune Demo Vault (Linux x86-64) ===");

    if (argc > 1) {
        strncpy(buf, argv[1], sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\0';
    } else {
        printf("Enter access token: ");
        fflush(stdout);
        if (!fgets(buf, sizeof(buf), stdin)) {
            return 1;
        }
        buf[strcspn(buf, "\r\n")] = '\0';
    }

    if (verify_token(buf)) {
        puts("[+] ACCESS GRANTED — Vault unlocked!");
        return 0;
    }

    puts("[-] ACCESS DENIED — Invalid token.");
    return 1;
}
