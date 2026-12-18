"""Motore i18n locale, compatto ed estendibile basato su pacchetti JSON in `locales/`.

Caratteristiche:
- Zero dipendenze esterne: carica `locales/<code>.json` (UI + dialoghi + catalogo errori)
  e opzionali estensioni modulari `locales/ext/<code>*.json`.
- Auto-discovery lingue: per aggiungere una nuova lingua basta creare `locales/<codice>.json`.
- Supporta sia chiavi piatte (`"btn_open"`) sia chiavi annidate a sezioni (`"plugin.btn_run"`).
- Fallback deterministico: lingua attiva → `en` → `it` → `default` → `key`.
- Estendibile a runtime (`register_strings`, `reload`, `missing_keys`) senza toccare il core.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

LOCALES_DIR = Path(__file__).resolve().parent.parent / "locales"


def _flatten_strings(data: Any, prefix: str = "") -> Dict[str, str]:
    """Appiattisce dizionari annidati in chiavi dot-notation (`sezione.chiave`)."""
    out: Dict[str, str] = {}
    if not isinstance(data, dict):
        return out
    for k, v in data.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(_flatten_strings(v, key))
        elif v is not None:
            out[key] = str(v)
    return out


def _read_json_file(path: Path) -> Optional[Dict[str, Any]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def _normalize_errors_map(raw: Any) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    if not isinstance(raw, dict):
        return out
    for code, entry in raw.items():
        if isinstance(entry, dict):
            cleaned = {str(k): str(v) for k, v in entry.items() if v is not None}
            if cleaned:
                out[str(code)] = cleaned
        elif isinstance(entry, str) and entry:
            out[str(code)] = {"title": entry}
    return out


def load_locale_packs(
    locales_dir: Optional[Path] = None,
) -> Tuple[Dict[str, str], Dict[str, Dict[str, str]], Dict[str, Dict[str, Dict[str, str]]], Dict[str, set[str]]]:
    """Scopre e carica tutti i pacchetti lingua locali (`*.json` + `ext/*.json`)."""
    base = Path(locales_dir) if locales_dir is not None else LOCALES_DIR
    discovered: List[Tuple[int, str, str, Dict[str, str], Dict[str, Dict[str, str]]]] = []

    if base.is_dir():
        for jf in sorted(base.glob("*.json")):
            doc = _read_json_file(jf)
            if not doc:
                continue
            meta = doc.get("_meta") if isinstance(doc.get("_meta"), dict) else {}
            code = str(meta.get("code") or jf.stem).strip().lower()
            name = str(meta.get("name") or code.upper()).strip()
            try:
                order = int(meta.get("order", 999))
            except (ValueError, TypeError):
                order = 999
            raw_strings = doc.get("strings") if isinstance(doc.get("strings"), dict) else {
                k: v for k, v in doc.items() if k not in ("_meta", "errors")
            }
            raw_errors = _normalize_errors_map(doc.get("errors"))
            discovered.append((order, code, name, _flatten_strings(raw_strings), raw_errors))

    discovered.sort(key=lambda item: (item[0], item[1]))
    languages: Dict[str, str] = {}
    translations: Dict[str, Dict[str, str]] = {}
    error_translations: Dict[str, Dict[str, Dict[str, str]]] = {}
    for _order, code, name, strings, errs in discovered:
        languages[code] = name
        translations[code] = strings
        error_translations[code] = errs

    # Pack modulari drop-in per nuove feature: locales/ext/<code>_*.json o <code>.json
    ext_dir = base / "ext"
    if ext_dir.is_dir():
        for ef in sorted(ext_dir.glob("*.json")):
            doc = _read_json_file(ef)
            if not doc:
                continue
            meta = doc.get("_meta") if isinstance(doc.get("_meta"), dict) else {}
            code = str(meta.get("code") or ef.stem.split("_", 1)[0]).strip().lower()
            raw_strings = doc.get("strings") if isinstance(doc.get("strings"), dict) else {
                k: v for k, v in doc.items() if k not in ("_meta", "errors")
            }
            if code in translations:
                translations[code].update(_flatten_strings(raw_strings))
                for ecode, eentry in _normalize_errors_map(doc.get("errors")).items():
                    error_translations[code].setdefault(ecode, {}).update(eentry)

    # Garanzia minima in caso di cartella locales/ assente
    if "it" not in languages:
        languages["it"] = "Italiano"
        translations.setdefault("it", {})
        error_translations.setdefault("it", {})
    if "en" not in languages:
        languages["en"] = "English"
        translations.setdefault("en", {})
        error_translations.setdefault("en", {})

    # Salva le chiavi native presenti su disco prima del merge di fallback (usato da missing_keys)
    native_keys: Dict[str, set[str]] = {lc: set(tbl.keys()) for lc, tbl in translations.items()}

    # Garantisce parità al 100% in memoria su tutte le lingue (i JSON su disco restano compatti in modalità delta)
    en_base = translations.get("en", {})
    it_base = translations.get("it", {})
    all_keys = set(en_base.keys()) | set(it_base.keys())
    for lc, tbl in translations.items():
        for k in all_keys:
            if k not in tbl:
                tbl[k] = en_base.get(k, it_base.get(k, k))

    return languages, translations, error_translations, native_keys


LANGUAGES: Dict[str, str]
TRANSLATIONS: Dict[str, Dict[str, str]]
ERROR_TRANSLATIONS: Dict[str, Dict[str, Dict[str, str]]]
_NATIVE_KEYS: Dict[str, set[str]]
LANGUAGES, TRANSLATIONS, ERROR_TRANSLATIONS, _NATIVE_KEYS = load_locale_packs()


def get_error_translation(code: str, lang_code: str = "en") -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Restituisce `(title, desc, hint)` localizzati per `code` con fallback `lang → en → None`."""
    lc = (lang_code or "en").strip().lower()
    loc_e = ERROR_TRANSLATIONS.get(lc, {}).get(code, {})
    en_e = ERROR_TRANSLATIONS.get("en", {}).get(code, {})
    title = loc_e.get("title") or en_e.get("title")
    desc = loc_e.get("desc") or en_e.get("desc")
    hint = loc_e.get("hint") or en_e.get("hint")
    return title, desc, hint


class Translator:
    """Motore di traduzione live con fallback sicuro, hot-reload e registrazione dinamica di nuove chiavi."""

    def __init__(self, lang_code: str = "it", locales_dir: Optional[Path] = None):
        self._locales_dir = Path(locales_dir) if locales_dir is not None else None
        if self._locales_dir is not None:
            self._languages, self._translations, self._error_translations, self._native_keys = load_locale_packs(
                self._locales_dir
            )
        else:
            self._languages = LANGUAGES
            self._translations = TRANSLATIONS
            self._error_translations = ERROR_TRANSLATIONS
            self._native_keys = _NATIVE_KEYS
        self.lang = self._resolve_lang(lang_code)

    def _resolve_lang(self, lang_code: str) -> str:
        code = (lang_code or "it").strip().lower()
        return code if code in self._translations else ("en" if "en" in self._translations else "it")

    def set_language(self, lang_code: str) -> str:
        self.lang = self._resolve_lang(lang_code)
        return self.lang

    def available_languages(self) -> Dict[str, str]:
        return dict(self._languages)

    def reload(self) -> None:
        """Ricarica i file JSON locali da disco senza riavviare l'applicazione."""
        langs, trans, errs, nkeys = load_locale_packs(self._locales_dir)
        if self._locales_dir is None:
            LANGUAGES.clear()
            LANGUAGES.update(langs)
            TRANSLATIONS.clear()
            TRANSLATIONS.update(trans)
            ERROR_TRANSLATIONS.clear()
            ERROR_TRANSLATIONS.update(errs)
            _NATIVE_KEYS.clear()
            _NATIVE_KEYS.update(nkeys)
        else:
            self._languages, self._translations, self._error_translations, self._native_keys = langs, trans, errs, nkeys
        self.lang = self._resolve_lang(self.lang)

    def register_strings(self, lang_code: str, mapping: Dict[str, Any], display_name: Optional[str] = None) -> None:
        """Registra o estende chiavi a runtime (supporta anche dizionari annidati per nuove feature/plugin)."""
        code = (lang_code or "").strip().lower()
        if not code:
            return
        flat = _flatten_strings(mapping)
        if code not in self._translations:
            self._translations[code] = {}
            self._error_translations[code] = {}
            self._native_keys[code] = set()
            self._languages[code] = display_name or code.upper()
        self._translations[code].update(flat)
        self._native_keys.setdefault(code, set()).update(flat.keys())

    def missing_keys(self, lang_code: str) -> List[str]:
        """Restituisce le chiavi presenti in EN/IT ma non ancora tradotte nativamente in `lang_code`."""
        base_keys = set(self._translations.get("en", {})) | set(self._translations.get("it", {}))
        have_keys = self._native_keys.get((lang_code or "").strip().lower(), set())
        return sorted(base_keys - have_keys)

    def t(self, key: str, default: Optional[str] = None, **kwargs) -> str:
        raw = (
            self._translations.get(self.lang, {}).get(key)
            or self._translations.get("en", {}).get(key)
            or self._translations.get("it", {}).get(key)
            or (default if default is not None else key)
        )
        if kwargs:
            try:
                return raw.format(**kwargs)
            except Exception:
                return raw
        return raw
