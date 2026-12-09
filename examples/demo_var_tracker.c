#include <stdio.h>
#include <stdlib.h>

/* Variabili globali in .data ideali per testare "Chi tocca questa variabile?" */
volatile int player_hp = 100;
volatile int gold_coins = 50;
volatile int secret_godmode = 0;

__attribute__((noinline))
void reset_player(void) {
    player_hp = 100;       /* WRITE */
    gold_coins = 50;       /* WRITE */
}

__attribute__((noinline))
void take_damage(int dmg) {
    if (secret_godmode != 0) {
        puts("[GODMODE] Danno bloccato!");
        return;
    }
    player_hp = player_hp - dmg;   /* READ + WRITE / MODIFY */
}

__attribute__((noinline))
void tick_poison(void) {
    player_hp--;           /* MODIFY (Decrementa -1) */
}

__attribute__((noinline))
void heal_player(int amount) {
    player_hp += amount;   /* MODIFY (Somma / Incrementa) */
}

__attribute__((noinline))
void collect_coin(void) {
    gold_coins += 10;      /* MODIFY */
}

__attribute__((noinline))
int check_alive(void) {
    if (player_hp <= 0) {  /* COMPARE */
        puts("[GAME OVER] player_hp <= 0!");
        return 0;
    }
    return 1;
}

__attribute__((noinline))
void print_hud(void) {
    int hp = player_hp;        /* READ */
    int gold = gold_coins;     /* READ */
    volatile int *hp_ptr = &player_hp; /* ADDR (LEA) */
    printf("\n=== HUD ===\n");
    printf("  player_hp      = %d   (addr: %p)\n", hp, (const void *)hp_ptr);
    printf("  gold_coins     = %d   (addr: %p)\n", gold, (const void *)&gold_coins);
    printf("  secret_godmode = %d   (addr: %p)\n", secret_godmode, (const void *)&secret_godmode);
    fflush(stdout);
}

__attribute__((noinline))
void combat_round(int hits) {
    /* Variabile locale di stack [rbp-0x...] per testare anche gli accessi sullo stack */
    volatile int combo_counter = 0;   /* WRITE */
    for (int i = 0; i < hits; i++) {
        combo_counter++;              /* MODIFY */
        take_damage(10);
        tick_poison();
    }
    if (combo_counter >= 2) {         /* COMPARE */
        printf("[COMBO] Subiti %d colpi consecutivi!\n", combo_counter); /* READ */
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("==============================================");
    puts(" Kitsune Demo — Variable Access & Watchpoint");
    puts("==============================================");
    reset_player();

    while (1) {
        print_hud();
        if (!check_alive()) {
            puts("Premi 'r' per resettare o '0' per uscire.");
        }
        puts("\nComandi:");
        puts("  1) Subisci danno (-20 HP)");
        puts("  2) Veleno (-1 HP)");
        puts("  3) Cura (+15 HP)");
        puts("  4) Raccogli monete (+10 Gold)");
        puts("  5) Round combattimento (combo x2)");
        puts("  r) Reset giocatore");
        puts("  0) Esci");
        printf("> ");

        char buf[32];
        if (!fgets(buf, sizeof(buf), stdin)) {
            break;
        }
        char c = buf[0];
        if (c == '0') {
            break;
        } else if (c == '1') {
            take_damage(20);
        } else if (c == '2') {
            tick_poison();
        } else if (c == '3') {
            heal_player(15);
        } else if (c == '4') {
            collect_coin();
        } else if (c == '5') {
            combat_round(2);
        } else if (c == 'r' || c == 'R') {
            reset_player();
        }
    }

    puts("Arrivederci!");
    return 0;
}
