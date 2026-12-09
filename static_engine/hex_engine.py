from __future__ import annotations

import re
import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .addr_mapper import AddressMapper
    from .project_db import PatchEntry, ProjectDB


class HexInspector:
    """
    Motore Hex offline/ibrido per leggere, formattare, patchare in anteprima e cercare
    pattern (Hex / AOB con wildcard ?? / ASCII) direttamente nei segmenti ELF senza GDB attivo.
    """

    @staticmethod
    def resolve_address_expr(
        addr_mapper: AddressMapper | None,
        project_db: ProjectDB | None,
        expr: str,
    ) -> int | None:
        """
        Risolve un'espressione offline in un indirizzo virtuale statico ELF:
        supporta hex ('0x2004'), nomi sezione ('.rodata', '.data', '.text'),
        'entry', offset file ('@0x400') e simboli/label del progetto.
        """
        if not addr_mapper or not addr_mapper.raw_elf:
            return None

        raw = (expr or "").strip()
        if not raw or raw.startswith("$"):
            return None

        # 1. File offset diretto: @0x...
        if raw.startswith("@"):
            try:
                foff = int(raw[1:].strip(), 0)
                return addr_mapper.file_offset_to_vaddr(foff)
            except ValueError:
                return None

        # 2. Entry point
        if raw.lower() in ("entry", "_start", "entrypoint"):
            return addr_mapper.entry_static

        # 3. Nome sezione ELF (.rodata, .data, .text, .got, ...)
        for sec in addr_mapper.sections:
            if sec.name == raw and sec.size > 0:
                return sec.vaddr if sec.vaddr else addr_mapper.file_offset_to_vaddr(sec.file_offset)

        # 4. Indirizzo esadecimale / decimale (normalizzato PIE -> statico)
        parsed = addr_mapper.parse_address(raw)
        if parsed is not None:
            st_addr, _ = addr_mapper.normalize_address(parsed)
            return st_addr if st_addr is not None else parsed

        # 5. Simbolo / funzione / label in ProjectDB o StaticProgram
        if project_db is not None:
            for faddr, alias in project_db.func_names_by_addr.items():
                if alias == raw:
                    return faddr
            for laddr, lbl in project_db.labels_by_addr.items():
                if lbl == raw:
                    return laddr
            if project_db.static_prog:
                faddr = project_db.static_prog.func_addr_by_orig_name.get(raw)
                if faddr is not None:
                    return faddr

        return None

    @staticmethod
    def read_effective_bytes(
        addr_mapper: AddressMapper | None,
        project_db: ProjectDB | None,
        start_vaddr: int,
        length: int = 256,
        ram_patches: dict[int, PatchEntry] | None = None,
    ) -> tuple[int, bytes, set[int]]:
        """
        Legge fino a `length` byte a partire da `start_vaddr` direttamente dall'ELF su disco,
        sovrapponendo in memoria tutte le patch attive (ON) salvate in ProjectDB.
        Ritorna: (start_vaddr, effective_bytes, patched_byte_offsets).
        """
        if not addr_mapper or not addr_mapper.raw_elf or length <= 0:
            return start_vaddr, b"", set()

        foff = addr_mapper.vaddr_to_file_offset(start_vaddr, 1)
        if foff is None:
            return start_vaddr, b"", set()

        # Trova il segmento PT_LOAD contenente start_vaddr per non leggere oltre filesz
        max_avail = len(addr_mapper.raw_elf) - foff
        for seg in addr_mapper.segments:
            if seg.vaddr <= start_vaddr < seg.vaddr + seg.filesz:
                max_avail = min(max_avail, (seg.vaddr + seg.filesz) - start_vaddr)
                break

        take = max(0, min(length, max_avail))
        if take == 0:
            return start_vaddr, b"", set()

        buf = bytearray(addr_mapper.raw_elf[foff : foff + take])
        patched_offsets: set[int] = set()
        end_vaddr = start_vaddr + take

        all_patches: list[PatchEntry] = []
        if project_db is not None:
            all_patches.extend(p for p in project_db.patches if p.enabled)
        if ram_patches:
            all_patches.extend(p for p in ram_patches.values() if p.enabled)

        for p in all_patches:
            p_bytes = p.patch_bytes
            if not p_bytes:
                continue
            p_start = p.static_addr
            p_end = p_start + len(p_bytes)
            if p_end <= start_vaddr or p_start >= end_vaddr:
                continue
            ov_start = max(start_vaddr, p_start)
            ov_end = min(end_vaddr, p_end)
            for va in range(ov_start, ov_end):
                buf_i = va - start_vaddr
                buf[buf_i] = p_bytes[va - p_start]
                patched_offsets.add(buf_i)

        return start_vaddr, bytes(buf), patched_offsets

    @staticmethod
    def format_hexdump_bytes(
        start_addr: int,
        raw_bytes: bytes,
        patched_offsets: set[int] | None = None,
    ) -> tuple[str, list[tuple[int, int, int]]]:
        """
        Formatta byte raw in Hex Dump a 16 byte/riga + colonna ASCII.
        Ritorna (testo_formattato, lista di (line_no_1based, start_col, end_col) per byte patchati).
        """
        if not raw_bytes:
            return "(Nessun dato leggibile nell'ELF a questo indirizzo)", []

        p_set = patched_offsets or set()
        rows: list[str] = []
        hl_spans: list[tuple[int, int, int]] = []

        for row_idx, offset in enumerate(range(0, len(raw_bytes), 16), start=1):
            chunk = raw_bytes[offset : offset + 16]
            addr_hex = f"{start_addr + offset:012x}"
            hex_left = " ".join(f"{b:02x}" for b in chunk[:8]).ljust(23)
            hex_right = " ".join(f"{b:02x}" for b in chunk[8:]).ljust(23)
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            # Prefisso: "0x" + 12 hex + "  |  " = 19 caratteri
            line = f"0x{addr_hex}  |  {hex_left}  {hex_right}  |  {ascii_part}"
            rows.append(line)

            if p_set:
                hex_base_col = 19
                ascii_base_col = 19 + 23 + 2 + 23 + 5  # 72
                for bi in range(len(chunk)):
                    if (offset + bi) in p_set:
                        h_col = hex_base_col + (bi * 3) + (2 if bi >= 8 else 0)
                        hl_spans.append((row_idx, h_col, h_col + 2))
                        hl_spans.append((row_idx, ascii_base_col + bi, ascii_base_col + bi + 1))

        return "\n".join(rows), hl_spans

    @staticmethod
    def parse_search_pattern(query: str, mode: str = "auto") -> list[int | None]:
        """
        Converte una query di ricerca in lista di byte o wildcard (None per '??').
        - mode='hex': es. '48 89 ?? 24' oppure '7f454c46'
        - mode='ascii': es. 'password'
        - mode='auto': se tutti i token sono esadecimali validi (2 cifre o '??') usa hex, altrimenti ASCII.
        """
        q = (query or "").strip()
        if not q:
            return []

        if mode == "ascii":
            return list(q.encode("utf-8"))

        tokens = q.replace(",", " ").split()
        is_hex_tokens = bool(tokens) and all(
            t in ("??", "?") or re.fullmatch(r"(?:0x)?[0-9a-fA-F]{2}", t)
            for t in tokens
        )
        is_compact_hex = (
            len(tokens) == 1
            and len(tokens[0]) >= 4
            and len(tokens[0]) % 2 == 0
            and bool(re.fullmatch(r"[0-9a-fA-F?]+", tokens[0]))
        )

        if mode == "hex" or (mode == "auto" and (is_hex_tokens or is_compact_hex)):
            if is_compact_hex and not is_hex_tokens:
                pairs = [tokens[0][i : i + 2] for i in range(0, len(tokens[0]), 2)]
            else:
                pairs = tokens
            out: list[int | None] = []
            for p in pairs:
                if p in ("??", "?"):
                    out.append(None)
                else:
                    out.append(int(p.replace("0x", ""), 16))
            return out

        return list(q.encode("utf-8"))

    @classmethod
    def search_bytes(
        cls,
        addr_mapper: AddressMapper | None,
        project_db: ProjectDB | None,
        query: str,
        mode: str = "auto",
        max_hits: int = 100,
    ) -> list[tuple[int, str, str]]:
        """
        Ricerca AOB (Array of Bytes con wildcard '??') o ASCII su tutti i segmenti PT_LOAD
        dell'ELF (includendo le patch attive ON di ProjectDB).
        Ritorna lista di (static_vaddr, section_name, preview_hex).
        """
        if not addr_mapper or not addr_mapper.raw_elf:
            return []
        pat = cls.parse_search_pattern(query, mode=mode)
        if not pat:
            return []

        pat_len = len(pat)
        has_wildcards = any(b is None for b in pat)
        exact_bytes = bytes(b for b in pat if b is not None) if not has_wildcards else b""

        hits: list[tuple[int, str, str]] = []
        seen_addrs: set[int] = set()

        for seg in addr_mapper.segments:
            if seg.filesz <= 0 or seg.file_offset >= len(addr_mapper.raw_elf):
                continue
            seg_len = min(seg.filesz, len(addr_mapper.raw_elf) - seg.file_offset)
            _, eff_bytes, _ = cls.read_effective_bytes(addr_mapper, project_db, seg.vaddr, seg_len)
            if len(eff_bytes) < pat_len:
                continue

            if not has_wildcards:
                pos = 0
                while len(hits) < max_hits:
                    idx = eff_bytes.find(exact_bytes, pos)
                    if idx == -1:
                        break
                    va = seg.vaddr + idx
                    if va not in seen_addrs:
                        seen_addrs.add(va)
                        sec = addr_mapper.section_at_vaddr(va)
                        sec_name = sec.name if sec else "PT_LOAD"
                        prev = " ".join(f"{b:02x}" for b in eff_bytes[idx : idx + min(12, len(eff_bytes) - idx)])
                        hits.append((va, sec_name, prev))
                    pos = idx + 1
            else:
                # Ricerca con wildcard '??' ancorata sul primo byte non-wildcard
                first_idx = next((i for i, b in enumerate(pat) if b is not None), None)
                if first_idx is None:
                    break
                anchor = pat[first_idx]
                assert anchor is not None
                limit = len(eff_bytes) - pat_len
                pos = first_idx
                while pos <= limit + first_idx and len(hits) < max_hits:
                    found = eff_bytes.find(anchor, pos)
                    if found == -1:
                        break
                    cand = found - first_idx
                    if cand < 0 or cand > limit:
                        pos = found + 1
                        continue
                    if all(pb is None or eff_bytes[cand + off] == pb for off, pb in enumerate(pat)):
                        va = seg.vaddr + cand
                        if va not in seen_addrs:
                            seen_addrs.add(va)
                            sec = addr_mapper.section_at_vaddr(va)
                            sec_name = sec.name if sec else "PT_LOAD"
                            prev = " ".join(f"{b:02x}" for b in eff_bytes[cand : cand + min(12, len(eff_bytes) - cand)])
                            hits.append((va, sec_name, prev))
                    pos = found + 1

            if len(hits) >= max_hits:
                break

        return hits

    @staticmethod
    def decode_data_inspector(raw_bytes: list[int] | bytes) -> str:
        """Decodifica istantanea 1..8 byte selezionati in uint8 / int32 / uint64 / ASCII."""
        b = bytes(raw_bytes)
        if not b:
            return "Data Inspector: seleziona 1-8 byte nel dump"

        parts = [f"u8: {b[0]} (0x{b[0]:02x})"]
        if len(b) >= 2:
            u16 = struct.unpack_from("<H", b, 0)[0]
            parts.append(f"u16: {u16}")
        if len(b) >= 4:
            i32 = struct.unpack_from("<i", b, 0)[0]
            u32 = struct.unpack_from("<I", b, 0)[0]
            parts.append(f"i32: {i32} (u32: 0x{u32:08x})")
        if len(b) >= 8:
            u64 = struct.unpack_from("<Q", b, 0)[0]
            parts.append(f"u64: 0x{u64:016x}")
        asc = "".join(chr(x) if 32 <= x <= 126 else "." for x in b[:16])
        parts.append(f'ASCII: "{asc}"')
        return "  |  ".join(parts)
