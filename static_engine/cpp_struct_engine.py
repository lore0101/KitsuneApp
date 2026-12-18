from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


class CppDemangler:
    """
    Demangler C++ Itanium ABI (_Z...) basato su `c++filt` (GNU binutils) con cache O(1)
    e modalità batch per decodificare migliaia di simboli in < 15 ms.
    """

    _CACHE: dict[str, str] = {}
    _HAS_CPPFILT: bool | None = None

    @classmethod
    def clear_cache(cls) -> None:
        cls._CACHE.clear()

    @classmethod
    def _check_tool(cls) -> bool:
        if cls._HAS_CPPFILT is None:
            cls._HAS_CPPFILT = shutil.which("c++filt") is not None
        return cls._HAS_CPPFILT

    @classmethod
    def is_mangled(cls, name: str) -> bool:
        if not name or len(name) > 512 or any(ch in name for ch in ("\r", "\n", "\x00")):
            return False
        base = name.split("@", 1)[0]
        return base.startswith("_Z") and 3 < len(base) <= 512

    @classmethod
    def demangle_batch(cls, names: list[str]) -> dict[str, str]:
        """Demangla in una singola chiamata `c++filt` tutti i simboli _Z non ancora in cache."""
        todo: list[str] = []
        seen: set[str] = set()
        for raw in names:
            base = raw.split("@", 1)[0]
            if cls.is_mangled(base) and base not in cls._CACHE and base not in seen:
                seen.add(base)
                todo.append(base)

        if todo and cls._check_tool():
            try:
                proc = subprocess.run(
                    ["c++filt"],
                    input="\n".join(todo) + "\n",
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode == 0:
                    out_lines = proc.stdout.splitlines()
                    for src, dst in zip(todo, out_lines):
                        cls._CACHE[src] = dst.strip() or src
            except Exception:
                pass

        for s in todo:
            cls._CACHE.setdefault(s, s)

        return {n: cls.demangle(n) for n in names}

    @classmethod
    def demangle(cls, name: str) -> str:
        if not name:
            return name
        suffix = ""
        base = name
        if "@" in name:
            base, rest = name.split("@", 1)
            suffix = f"@{rest}"
        if not cls.is_mangled(base):
            return name
        cached = cls._CACHE.get(base)
        if cached is not None:
            return f"{cached}{suffix}"
        if not cls._check_tool():
            cls._CACHE[base] = base
            return name
        try:
            proc = subprocess.run(
                ["c++filt", "--", base],
                capture_output=True,
                text=True,
                timeout=3,
            )
            val = proc.stdout.strip() if proc.returncode == 0 else base
            cls._CACHE[base] = val or base
        except Exception:
            cls._CACHE[base] = base
        return f"{cls._CACHE[base]}{suffix}"


# Specifica tipi primitivi per l'Editor di Struct: tipo -> (byte_size, struct_fmt | None, label)
STRUCT_TYPES: dict[str, tuple[int, str | None, str]] = {
    "u8":    (1, "<B", "uint8_t"),
    "i8":    (1, "<b", "int8_t"),
    "u16":   (2, "<H", "uint16_t"),
    "i16":   (2, "<h", "int16_t"),
    "u32":   (4, "<I", "uint32_t"),
    "i32":   (4, "<i", "int32_t"),
    "u64":   (8, "<Q", "uint64_t"),
    "i64":   (8, "<q", "int64_t"),
    "f32":   (4, "<f", "float"),
    "f64":   (8, "<d", "double"),
    "ptr":   (8, "<Q", "void*"),
    "str16": (16, None, "char[16]"),
    "str32": (32, None, "char[32]"),
    "cstr":  (32, None, "char[32]"),
}


@dataclass(slots=True)
class StructField:
    name: str
    ftype: str
    offset: int
    size: int = 4

    def to_dict(self) -> dict:
        return {"name": self.name, "ftype": self.ftype, "offset": self.offset, "size": self.size}


@dataclass
class StructDef:
    name: str
    fields: list[StructField] = field(default_factory=list)

    @property
    def total_size(self) -> int:
        if not self.fields:
            return 0
        return max(f.offset + f.size for f in self.fields)

    def to_spec_text(self) -> str:
        return "\n".join(f"0x{f.offset:02x} {f.ftype} {f.name}" for f in self.fields) + "\n"

    def to_dict(self) -> dict:
        return {"name": self.name, "fields": [f.to_dict() for f in self.fields]}

    @classmethod
    def from_dict(cls, data: dict, max_size: int = 65536) -> "StructDef":
        if not isinstance(data, dict):
            raise ValueError("Definizione struct JSON non valida.")
        nm = str(data.get("name", "")).strip()
        if not nm:
            raise ValueError("Il nome della struct non può essere vuoto.")
        fields: list[StructField] = []
        seen: set[str] = set()
        for f in data.get("fields", []) or []:
            if not isinstance(f, dict):
                continue
            fname = str(f.get("name", "")).strip()
            ftype = str(f.get("ftype", "u32")).strip().lower()
            off = int(f.get("offset", 0))
            sz = int(f.get("size", STRUCT_TYPES.get(ftype, (4, None, ftype))[0]))
            if not fname or fname in seen or off < 0 or sz <= 0 or off + sz > max_size:
                continue
            seen.add(fname)
            fields.append(StructField(name=fname, ftype=ftype, offset=off, size=sz))
        if not fields:
            raise ValueError("Struct senza campi validi.")
        return cls(name=nm, fields=fields)

    @classmethod
    def from_spec_text(cls, name: str, spec_lines: str | list[str], max_size: int = 65536) -> "StructDef":
        clean_name = (name or "").strip()
        if not clean_name:
            raise ValueError("Il nome della struct non può essere vuoto.")
        fields: list[StructField] = []
        seen_names: set[str] = set()
        cur_off = 0
        raw_lines = spec_lines.splitlines() if isinstance(spec_lines, str) else list(spec_lines or [])
        for raw_ln in raw_lines:
            ln = raw_ln.split("//", 1)[0].split("#", 1)[0].strip().rstrip(";")
            if not ln:
                continue
            parts = ln.split()
            if len(parts) == 2:
                ftype, fname = parts[0].lower(), parts[1]
                off = cur_off
            elif len(parts) >= 3:
                off = int(parts[0], 0)
                ftype, fname = parts[1].lower(), parts[2]
            else:
                raise ValueError(f"Riga non valida: '{raw_ln}' (usa 'tipo nome' es. 'i32 hp')")
            if off < 0:
                raise ValueError(f"Offset negativo non consentito per '{fname}': {off}")
            if ftype not in STRUCT_TYPES:
                raise ValueError(f"Tipo sconosciuto '{ftype}'. Tipi validi: {', '.join(STRUCT_TYPES.keys())}")
            if fname in seen_names:
                raise ValueError(f"Campo duplicato nella struct: '{fname}'")
            sz = STRUCT_TYPES[ftype][0]
            if off + sz > max_size:
                raise ValueError(
                    f"Dimensione struct eccessiva ({off + sz} byte per '{fname}'; max {max_size} byte)."
                )
            seen_names.add(fname)
            fields.append(StructField(name=fname, ftype=ftype, offset=off, size=sz))
            cur_off = max(cur_off, off + sz)
        if not fields:
            raise ValueError("Inserisci almeno un campo valido.")
        return cls(name=clean_name, fields=fields)


class StructManager:
    """Gestisce definizioni di struct C personalizzate (persistenza JSON atomica + decoder memoria)."""

    MAX_STRUCT_SIZE = 65536  # 64 KB max per evitare letture RAM fuori controllo in GDB

    def __init__(self, conf_dir: Path | None = None) -> None:
        self.conf_dir = Path(conf_dir) if conf_dir else None
        self.structs: dict[str, StructDef] = {}
        self._load_defaults()

    def _load_defaults(self) -> None:
        """Inserisce una struct di esempio pronta all'uso (modificabile o eliminabile)."""
        self.structs["PlayerDemo"] = StructDef(
            name="PlayerDemo",
            fields=[
                StructField("hp", "i32", 0x00, 4),
                StructField("gold", "i32", 0x04, 4),
                StructField("flags", "u32", 0x08, 4),
                StructField("pad", "u32", 0x0C, 4),
            ],
        )

    def _storage_file(self) -> Path | None:
        if self.conf_dir is None:
            return None
        return self.conf_dir / "structs.json"

    def load(self) -> None:
        fp = self._storage_file()
        if not fp or not fp.is_file():
            return
        try:
            raw = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                self.structs.clear()
                for item in raw:
                    sname = str(item.get("name", "")).strip()
                    if not sname:
                        continue
                    fields: list[StructField] = []
                    for fi in item.get("fields", []):
                        ft = str(fi.get("ftype", "u32"))
                        sz = int(fi.get("size", STRUCT_TYPES.get(ft, (4, None, ""))[0]))
                        fields.append(
                            StructField(
                                name=str(fi.get("name", "field")),
                                ftype=ft,
                                offset=int(fi.get("offset", 0)),
                                size=sz,
                            )
                        )
                    self.structs[sname] = StructDef(name=sname, fields=fields)
        except Exception:
            pass

    def save(self) -> None:
        fp = self._storage_file()
        if not fp:
            return
        fp.parent.mkdir(parents=True, exist_ok=True)
        tmp = fp.with_suffix(".json.tmp")
        payload = [s.to_dict() for s in self.structs.values()]
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, fp)

    def upsert_from_spec(self, name: str, spec_lines: str) -> StructDef:
        """
        Parsa una definizione testuale compatta (una riga per campo):
          es:
            i32 hp
            i32 gold
            f32 speed
            str16 name
          oppure con offset esplicito:
            0x10 u64 ptr_data
        """
        sdef = StructDef.from_spec_text(name, spec_lines, max_size=self.MAX_STRUCT_SIZE)
        self.structs[sdef.name] = sdef
        self.save()
        return sdef

    def save_struct(self, sdef: StructDef) -> StructDef:
        """Salva o aggiorna una StructDef già costruita."""
        if sdef.total_size > self.MAX_STRUCT_SIZE:
            raise ValueError(f"Dimensione struct eccessiva ({sdef.total_size} > {self.MAX_STRUCT_SIZE} byte).")
        self.structs[sdef.name] = sdef
        self.save()
        return sdef

    upsert_struct = save_struct

    def get(self, name: str) -> StructDef | None:
        return self.structs.get(name)

    def list_structs(self) -> list[StructDef]:
        return list(self.structs.values())

    def delete(self, name: str) -> bool:
        if name in self.structs:
            del self.structs[name]
            self.save()
            return True
        return False

    delete_struct = delete

    @classmethod
    def decode_struct(cls, sdef: StructDef, raw_bytes: bytes, base_addr: int) -> list[dict]:
        """Decodifica i campi di `sdef` restituendo offset/addr numerici e `raw_hex` (per la UI Qt 6)."""
        rows = cls.decode_bytes(sdef, raw_bytes, base_addr)
        out: list[dict] = []
        for f, r in zip(sdef.fields, rows):
            out.append({
                "offset": f.offset,
                "addr": base_addr + f.offset,
                "name": r["name"],
                "ftype": r["ftype"],
                "value": r["value"],
                "raw_hex": r["hex"],
            })
        return out

    @staticmethod
    def decode_bytes(sdef: StructDef, raw_bytes: bytes, base_addr: int) -> list[dict]:
        """Decodifica tutti i campi di `sdef` a partire da `raw_bytes` letti da `base_addr`."""
        rows: list[dict] = []
        for f in sdef.fields:
            f_addr = base_addr + f.offset
            end = f.offset + f.size
            if end > len(raw_bytes):
                rows.append({
                    "offset": f"+0x{f.offset:02x}",
                    "addr": hex(f_addr),
                    "name": f.name,
                    "ftype": STRUCT_TYPES.get(f.ftype, (f.size, None, f.ftype))[2],
                    "value": "(fuori range)",
                    "hex": "-",
                })
                continue

            chunk = raw_bytes[f.offset : end]
            hex_str = " ".join(f"{b:02x}" for b in chunk[:8]) + ("…" if len(chunk) > 8 else "")
            spec = STRUCT_TYPES.get(f.ftype)
            fmt = spec[1] if spec else None
            if fmt is None:
                nul = chunk.find(b"\x00")
                s_raw = chunk[:nul] if nul != -1 else chunk
                val_str = f'"{s_raw.decode("utf-8", errors="replace")}"'
            elif f.ftype == "ptr":
                val = struct.unpack_from(fmt, chunk, 0)[0]
                val_str = hex(val)
            elif f.ftype in ("f32", "f64"):
                val = struct.unpack_from(fmt, chunk, 0)[0]
                val_str = f"{val:.6g}"
            else:
                val = struct.unpack_from(fmt, chunk, 0)[0]
                val_str = f"{val} ({hex(val)})" if val >= 0 else f"{val}"

            rows.append({
                "offset": f"+0x{f.offset:02x}",
                "addr": hex(f_addr),
                "name": f.name,
                "ftype": spec[2] if spec else f.ftype,
                "value": val_str,
                "hex": hex_str,
            })
        return rows
