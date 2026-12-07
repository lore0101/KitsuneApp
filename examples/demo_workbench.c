#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <math.h>
#include <time.h>

#define MAX_STR 256
#define MAX_NOTE 10

// Struttura per il blocco note
typedef struct {
    char testo[MAX_STR];
    int attivo;
} Nota;

Nota blocco_note[MAX_NOTE];

// Prototipi delle funzioni principali
void menu_principale();
void modulo_matematica();
void modulo_stringhe();
void modulo_giochi();
void modulo_note();
void modulo_conversioni();
void modulo_arte_ascii();
void pulisci_buffer();

// --- FUNZIONI DI UTILITÀ RICORSIVE (SOSTITUTO DEI CICLI) ---

void pulisci_buffer_ricorsivo() {
    int c = getchar();
    if (c != '\n' && c != EOF) {
        pulisci_buffer_ricorsivo();
    }
}

void pulisci_buffer() {
    pulisci_buffer_ricorsivo();
}

void stampa_caratteri_ricorsivo(char c, int n) {
    if (n <= 0) return;
    putchar(c);
    stampa_caratteri_ricorsivo(c, n - 1);
}

// --- MODULO 1: MATEMATICA AVANZATA ---

unsigned long long fattoriale(int n) {
    if (n <= 1) return 1;
    return n * fattoriale(n - 1);
}

int fibonacci(int n) {
    if (n <= 0) return 0;
    if (n == 1) return 1;
    return fibonacci(n - 1) + fibonacci(n - 2);
}

int mcd(int a, int b) {
    if (b == 0) return a;
    return mcd(b, a % b);
}

int e_primo_ricorsivo(int n, int divisore) {
    if (n <= 2) return (n == 2) ? 1 : 0;
    if (n % divisore == 0) return 0;
    if (divisore * divisore > n) return 1;
    return e_primo_ricorsivo(n, divisore + 1);
}

void modulo_matematica() {
    int scelta, a, b;
    printf("\n--- MODULO MATEMATICA ---\n");
    printf("1. Fattoriale\n2. N-esimo numero di Fibonacci\n3. Massimo Comune Divisore (MCD)\n4. Verifica numero primo\n5. Risolvi equazione di 2° grado\nScelta: ");
    if (scanf("%d", &scelta) != 1) { pulisci_buffer(); return; }
    pulisci_buffer();

    switch (scelta) {
        case 1:
            printf("Inserisci un numero (max 20): ");
            scanf("%d", &a); pulisci_buffer();
            if (a < 0 || a > 20) printf("Numero fuori range.\n");
            else printf("Fattoriale di %d = %llu\n", a, fattoriale(a));
            break;
        case 2:
            printf("Inserisci la posizione N (max 40): ");
            scanf("%d", &a); pulisci_buffer();
            if (a < 0 || a > 40) printf("Posizione non valida.\n");
            else printf("Fibonacci(%d) = %d\n", a, fibonacci(a));
            break;
        case 3:
            printf("Inserisci due numeri separati da spazio: ");
            scanf("%d %d", &a, &b); pulisci_buffer();
            printf("MCD(%d, %d) = %d\n", abs(a), abs(b), mcd(abs(a), abs(b)));
            break;
        case 4:
            printf("Inserisci un numero intero: ");
            scanf("%d", &a); pulisci_buffer();
            if (e_primo_ricorsivo(a, 2)) printf("%d E' un numero primo!\n", a);
            else printf("%d NON e' un numero primo.\n", a);
            break;
        case 5: {
            double ca, cb, cc, delta;
            printf("Inserisci coefficienti a, b, c (ax^2 + bx + c = 0): ");
            scanf("%lf %lf %lf", &ca, &cb, &cc); pulisci_buffer();
            if (ca == 0) {
                printf("Non e' un'equazione di secondo grado.\n");
            } else {
                delta = cb * cb - 4 * ca * cc;
                if (delta > 0) {
                    printf("Due soluzioni reali: x1 = %.2f, x2 = %.2f\n", (-cb + sqrt(delta))/(2*ca), (-cb - sqrt(delta))/(2*ca));
                } else if (delta == 0) {
                    printf("Una soluzione reale coincidente: x = %.2f\n", -cb / (2*ca));
                } else {
                    printf("Nessuna soluzione reale (Delta < 0).\n");
                }
            }
            break;
        }
        default:
            printf("Scelta non valida.\n");
    }
}

// --- MODULO 2: MANIPOLAZIONE STRINGHE & CRITTOGRAFIA ---

void inverti_stringa(char *str, int inizio, int fine) {
    if (inizio >= fine) return;
    char temp = str[inizio];
    str[inizio] = str[fine];
    str[fine] = temp;
    inverti_stringa(str, inizio + 1, fine - 1);
}

int conta_vocali(const char *str) {
    if (*str == '\0') return 0;
    char c = tolower(*str);
    int is_vocale = (c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u');
    return is_vocale + conta_vocali(str + 1);
}

void cifrario_cesare(char *str, int chiave) {
    if (*str == '\0') return;
    if (isalpha(*str)) {
        char base = isupper(*str) ? 'A' : 'a';
        *str = (char)((((*str - base) + chiave) % 26 + 26) % 26 + base);
    }
    cifrario_cesare(str + 1, chiave);
}

int e_palindroma(const char *str, int sx, int dx) {
    if (sx >= dx) return 1;
    if (!isalnum(str[sx])) return e_palindroma(str, sx + 1, dx);
    if (!isalnum(str[dx])) return e_palindroma(str, sx, dx - 1);
    if (tolower(str[sx]) != tolower(str[dx])) return 0;
    return e_palindroma(str, sx + 1, dx - 1);
}

void modulo_stringhe() {
    char testo[MAX_STR];
    int scelta, chiave;
    printf("\n--- ANALISI E CRITTOGRAFIA TESTI ---\n");
    printf("Inserisci una frase: ");
    fgets(testo, MAX_STR, stdin);
    testo[strcspn(testo, "\n")] = 0; // Rimuove newline

    printf("1. Inverti frase\n2. Conta vocali e lunghezza\n3. Cifra con Cifrario di Cesare\n4. Verifica se e' palindroma\nScelta: ");
    scanf("%d", &scelta); pulisci_buffer();

    switch (scelta) {
        case 1:
            inverti_stringa(testo, 0, strlen(testo) - 1);
            printf("Invertita: %s\n", testo);
            break;
        case 2:
            printf("Lunghezza totale: %zu caratteri | Vocali: %d\n", strlen(testo), conta_vocali(testo));
            break;
        case 3:
            printf("Inserisci chiave numerica (es. 3 o -3): ");
            scanf("%d", &chiave); pulisci_buffer();
            cifrario_cesare(testo, chiave);
            printf("Testo cifrato: %s\n", testo);
            break;
        case 4:
            if (e_palindroma(testo, 0, strlen(testo) - 1)) printf("La frase E' palindroma!\n");
            else printf("La frase NON e' palindroma.\n");
            break;
        default:
            printf("Opzione non riconosciuta.\n");
    }
}

// --- MODULO 3: GIOCHI ---

void gioca_indovina_numero(int segreto, int tentativi) {
    int guess;
    printf("Tentativo #%d - Inserisci un numero (1-100): ", tentativi);
    if (scanf("%d", &guess) != 1) {
        pulisci_buffer();
        printf("Input non valido.\n");
        gioca_indovina_numero(segreto, tentativi);
        return;
    }
    pulisci_buffer();

    if (guess == segreto) {
        printf("ESATTO! Hai indovinato in %d tentativi!\n", tentativi);
    } else if (tentativi >= 7) {
        printf("Hai esaurito i tentativi! Il numero era %d.\n", segreto);
    } else if (guess < segreto) {
        printf("Troppo BASSO!\n");
        gioca_indovina_numero(segreto, tentativi + 1);
    } else {
        printf("Troppo ALTO!\n");
        gioca_indovina_numero(segreto, tentativi + 1);
    }
}

void torre_di_hanoi(int n, char sorgente, char destinazione, char ausiliario) {
    if (n == 1) {
        printf("Sposta disco 1 da %c a %c\n", sorgente, destinazione);
        return;
    }
    torre_di_hanoi(n - 1, sorgente, ausiliario, destinazione);
    printf("Sposta disco %d da %c a %c\n", n, sorgente, destinazione);
    torre_di_hanoi(n - 1, ausiliario, destinazione, sorgente);
}

void modulo_giochi() {
    int scelta;
    printf("\n--- SALA GIOCHI ---\n");
    printf("1. Indovina il Numero (Max 7 tentativi)\n2. Morra Cinese (Sasso, Carta, Forbice)\n3. Risolutore Torre di Hanoi\nScelta: ");
    scanf("%d", &scelta); pulisci_buffer();

    if (scelta == 1) {
        int segreto = (rand() % 100) + 1;
        gioca_indovina_numero(segreto, 1);
    } else if (scelta == 2) {
        int utente, pc = (rand() % 3) + 1;
        const char *nomi[] = {"", "Sasso", "Carta", "Forbice"};
        printf("Scegli: 1. Sasso | 2. Carta | 3. Forbice: ");
        scanf("%d", &utente); pulisci_buffer();
        if (utente < 1 || utente > 3) { printf("Mossa non valida!\n"); return; }
        printf("Tu: %s vs PC: %s -> ", nomi[utente], nomi[pc]);
        if (utente == pc) printf("PAREGGIO!\n");
        else if ((utente == 1 && pc == 3) || (utente == 2 && pc == 1) || (utente == 3 && pc == 2))
            printf("HAI VINTO!\n");
        else printf("HAI PERSO!\n");
    } else if (scelta == 3) {
        int dischi;
        printf("Quanti dischi (1-5)? ");
        scanf("%d", &dischi); pulisci_buffer();
        if (dischi >= 1 && dischi <= 5) torre_di_hanoi(dischi, 'A', 'C', 'B');
        else printf("Numero dischi non valido.\n");
    }
}

// --- MODULO 4: CONVERSIONI E SISTEMI NUMERICI ---

void stampa_binario(unsigned int n) {
    if (n > 1) stampa_binario(n >> 1);
    printf("%d", n & 1);
}

void modulo_conversioni() {
    int scelta;
    double val;
    printf("\n--- CONVERTITORE UNIVERSALE ---\n");
    printf("1. Celsius -> Fahrenheit & Kelvin\n2. Decimale -> Binario & Esadecimale\n3. Chilometri -> Miglia & Anni Luce\nScelta: ");
    scanf("%d", &scelta); pulisci_buffer();

    switch (scelta) {
        case 1:
            printf("Gradi Celsius: ");
            scanf("%lf", &val); pulisci_buffer();
            printf("%.2f °C = %.2f °F | %.2f K\n", val, (val * 9.0/5.0) + 32, val + 273.15);
            break;
        case 2: {
            unsigned int num;
            printf("Inserisci intero positivo: ");
            scanf("%u", &num); pulisci_buffer();
            printf("Binario: "); stampa_binario(num);
            printf(" | Esadecimale: 0x%X | Ottale: 0%o\n", num, num);
            break;
        }
        case 3:
            printf("Chilometri: ");
            scanf("%lf", &val); pulisci_buffer();
            printf("%.2f km = %.2f miglia | %.12e anni luce\n", val, val * 0.621371, val / 9.461e12);
            break;
        default:
            printf("Scelta non valida.\n");
    }
}

// --- MODULO 5: BLOCCO NOTE IN MEMORIA ---

void mostra_note_ricorsivo(int idx) {
    if (idx >= MAX_NOTE) return;
    if (blocco_note[idx].attivo) {
        printf("[%d] %s\n", idx + 1, blocco_note[idx].testo);
    } else {
        printf("[%d] <Slot Vuoto>\n", idx + 1);
    }
    mostra_note_ricorsivo(idx + 1);
}

int trova_slot_libero(int idx) {
    if (idx >= MAX_NOTE) return -1;
    if (!blocco_note[idx].attivo) return idx;
    return trova_slot_libero(idx + 1);
}

void modulo_note() {
    int scelta, slot;
    printf("\n--- BLOCCO NOTE RAPIDO ---\n");
    printf("1. Leggi tutte le note\n2. Aggiungi nota\n3. Elimina nota\nScelta: ");
    scanf("%d", &scelta); pulisci_buffer();

    if (scelta == 1) {
        mostra_note_ricorsivo(0);
    } else if (scelta == 2) {
        slot = trova_slot_libero(0);
        if (slot == -1) {
            printf("Memoria piena! Elimina una nota prima.\n");
        } else {
            printf("Scrivi la nota: ");
            fgets(blocco_note[slot].testo, MAX_STR, stdin);
            blocco_note[slot].testo[strcspn(blocco_note[slot].testo, "\n")] = 0;
            blocco_note[slot].attivo = 1;
            printf("Nota salvata nello slot %d.\n", slot + 1);
        }
    } else if (scelta == 3) {
        printf("Numero slot da eliminare (1-%d): ", MAX_NOTE);
        scanf("%d", &slot); pulisci_buffer();
        if (slot >= 1 && slot <= MAX_NOTE && blocco_note[slot - 1].attivo) {
            blocco_note[slot - 1].attivo = 0;
            printf("Nota eliminata.\n");
        } else {
            printf("Slot non valido o gia' vuoto.\n");
        }
    }
}

// --- MODULO 6: GENERATORE DI GEOMETRIE ASCII ---

void disegna_piramide(int riga_attuale, int altezza) {
    if (riga_attuale > altezza) return;
    stampa_caratteri_ricorsivo(' ', altezza - riga_attuale);
    stampa_caratteri_ricorsivo('*', (2 * riga_attuale) - 1);
    putchar('\n');
    disegna_piramide(riga_attuale + 1, altezza);
}

void disegna_clessidra_sup(int n, int spazi) {
    if (n <= 0) return;
    stampa_caratteri_ricorsivo(' ', spazi);
    stampa_caratteri_ricorsivo('#', n);
    putchar('\n');
    disegna_clessidra_sup(n - 2, spazi + 1);
}

void disegna_clessidra_inf(int n, int max_n, int spazi) {
    if (n > max_n) return;
    stampa_caratteri_ricorsivo(' ', spazi);
    stampa_caratteri_ricorsivo('#', n);
    putchar('\n');
    disegna_clessidra_inf(n + 2, max_n, spazi - 1);
}

void modulo_arte_ascii() {
    int scelta, dim;
    printf("\n--- GENERATORE GEOMETRIE ASCII ---\n");
    printf("1. Piramide\n2. Clessidra\nScelta: ");
    scanf("%d", &scelta); pulisci_buffer();
    printf("Dimensione (es. 5-15): ");
    scanf("%d", &dim); pulisci_buffer();

    if (dim < 2 || dim > 30) { printf("Dimensione non consigliata.\n"); return; }

    if (scelta == 1) {
        disegna_piramide(1, dim);
    } else if (scelta == 2) {
        int larghezza = (dim % 2 == 0) ? dim + 1 : dim;
        disegna_clessidra_sup(larghezza, 0);
        disegna_clessidra_inf(3, larghezza, (larghezza / 2) - 1);
    }
}

// --- GESTIONE MENU TRAMITE PUNTATORI A FUNZIONE ---

void esci_programma() {
    printf("\nChiusura del sistema. Arrivederci!\n");
    exit(0);
}

void menu_principale() {
    // Array di puntatori a funzione per evitare lunghi switch nel menu principale
    void (*moduli[])() = {
        esci_programma,
        modulo_matematica,
        modulo_stringhe,
        modulo_giochi,
        modulo_conversioni,
        modulo_note,
        modulo_arte_ascii
    };

    int scelta = -1;
    time_t ora = time(NULL);
    
    printf("\n==========================================\n");
    printf("   MULTITOOL SUITE (ZERO-LOOP EDITION)\n");
    printf("   Data: %s", ctime(&ora));
    printf("==========================================\n");
    printf("1. Matematica & Equazioni\n");
    printf("2. Analisi Testi & Crittografia\n");
    printf("3. Sala Giochi (Indovina, Morra, Hanoi)\n");
    printf("4. Convertitore Unita' e Basi Numeriche\n");
    printf("5. Blocco Note Personale\n");
    printf("6. Generatore Forme ASCII\n");
    printf("0. Esci\n");
    printf("------------------------------------------\n");
    printf("Seleziona un modulo: ");

    if (scanf("%d", &scelta) != 1) {
        pulisci_buffer();
        printf("Errore: inserisci un numero valido.\n");
        menu_principale(); // Richiamo ricorsivo del menu
        return;
    }
    pulisci_buffer();

    if (scelta >= 0 && scelta <= 6) {
        moduli[scelta](); // Invoca la funzione corrispondente
    } else {
        printf("Modulo inesistente. Riprova.\n");
    }

    // Il programma continua richiamando se stesso invece di usare while(1)
    menu_principale();
}

int main() {
    srand((unsigned int)time(NULL));
    menu_principale();
    return 0;
}