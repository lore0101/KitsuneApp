# 🌐 Pacchetti Lingua Locali (`locales/`)

Tutte le traduzioni di **Kitsune** (interfaccia, dialoghi, menu contestuali e catalogo errori) vivono in questa cartella in formato **JSON UTF-8 locale** — zero dipendenze esterne e zero file Python giganti.

## Struttura di un file `locales/<codice>.json`
```json
{
  "_meta": { "code": "it", "name": "Italiano", "order": 1 },
  "strings": {
    "btn_open": "📂 Apri Binario",
    "mia_feature": { "titolo": "Nuova Feature" }
  },
  "errors": {
    "FILE_NOT_FOUND": { "title": "File non trovato", "desc": "...", "hint": "..." }
  }
}
```
- `it.json` e `en.json` contengono tutte le chiavi complete (407 stringhe UI + 36 codici errore).
- Le altre 18 lingue lavorano in **modalità delta**: salvano solo le stringhe tradotte; ogni chiave assente fa fallback automatico `lingua → en → it`.

## Aggiungere una nuova lingua (zero codice Python)
Crea `locales/<codice>.json` (es. `locales/ro.json`) con `_meta`, `strings` e (opzionale) `errors`: Kitsune lo rileva automaticamente all'avvio o dopo `tr.reload()`.

## Estendere per nuove funzionalità
1. Aggiungi una sezione annidata in `locales/it.json` e `locales/en.json` e usa `tr.t("sezione.chiave")`.
2. Oppure crea un pack drop-in `locales/ext/it_mia_feature.json` e `locales/ext/en_mia_feature.json` (fusi automaticamente all'avvio senza toccare i file base).
