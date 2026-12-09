from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

FLAG_BITS = (
    ("ZF", 0x0040),
    ("SF", 0x0080),
    ("CF", 0x0001),
    ("OF", 0x0800),
)


@dataclass(slots=True)
class StateSnapshot:
    snap_id: int
    label: str
    timestamp: str
    rip: str
    regs: dict[str, str] = field(default_factory=dict)
    eflags: int | None = None
    dump_addr: str = ""
    dump_bytes: dict[int, int] = field(default_factory=dict)


@dataclass(slots=True)
class SnapshotDiff:
    baseline_label: str
    current_label: str
    changed_regs: list[tuple[str, str, str, str]]   # (reg, old_hex, new_hex, delta_txt)
    changed_flags: list[tuple[str, int, int]]        # (flag_name, old_bit, new_bit)
    changed_mem: list[tuple[str, str, str, str]]     # (addr_hex, old_byte, new_byte, ascii_change)
    unchanged_regs: int = 0


def parse_hexdump_text_bytes(dump_text: str) -> dict[int, int]:
    """Estrae una mappa {addr_int: byte_val} dal testo formattato dell'Hex Dump di Kitsune."""
    out: dict[int, int] = {}
    if not dump_text:
        return out
    for line in dump_text.splitlines():
        m_addr = re.match(r"^\s*(0x[0-9a-fA-F]+)", line)
        if not m_addr:
            continue
        p1 = line.find("|")
        p2 = line.find("|", p1 + 1) if p1 != -1 else -1
        if p1 == -1 or p2 == -1:
            continue
        base = int(m_addr.group(1), 16)
        hex_part = line[p1 + 1 : p2]
        for idx, b_hex in enumerate(re.findall(r"\b([0-9a-fA-F]{2})\b", hex_part)):
            out[base + idx] = int(b_hex, 16)
    return out


class SnapshotManager:
    """Gestisce snapshot dello stato CPU/Memoria e calcola Diff istantanei prima/dopo una call."""

    MAX_SNAPSHOTS = 20

    def __init__(self) -> None:
        self.snapshots: list[StateSnapshot] = []
        self.active_baseline: StateSnapshot | None = None
        self._next_id: int = 1

    def clear(self) -> None:
        self.snapshots.clear()
        self.active_baseline = None
        self._next_id = 1

    def capture(
        self,
        rip: str,
        regs: dict[str, str],
        eflags: int | None,
        dump_addr: str = "",
        dump_text: str = "",
        custom_label: str = "",
    ) -> StateSnapshot:
        sid = self._next_id
        self._next_id += 1
        ts = time.strftime("%H:%M:%S")
        lbl = custom_label.strip() or f"#{sid} @ {rip or 'N/D'} ({ts})"
        snap = StateSnapshot(
            snap_id=sid,
            label=lbl,
            timestamp=ts,
            rip=rip or "N/D",
            regs={k.lower(): v for k, v in regs.items()},
            eflags=eflags,
            dump_addr=dump_addr,
            dump_bytes=parse_hexdump_text_bytes(dump_text),
        )
        self.snapshots.append(snap)
        if len(self.snapshots) > self.MAX_SNAPSHOTS:
            self.snapshots.pop(0)
        self.active_baseline = snap
        return snap

    @staticmethod
    def _format_delta(old_hex: str, new_hex: str) -> str:
        try:
            o = int(old_hex, 16)
            n = int(new_hex, 16)
            d = n - o
            if d == 0:
                return "0"
            sign = "+" if d > 0 else "-"
            return f"{sign}{abs(d)} ({sign}{hex(abs(d))})"
        except ValueError:
            return "modificato"

    @classmethod
    def compute_diff(
        cls,
        baseline: StateSnapshot,
        current_regs: dict[str, str],
        current_eflags: int | None,
        current_dump_text: str = "",
        current_label: str = "Stato Attuale",
    ) -> SnapshotDiff:
        cur_regs_l = {k.lower(): v for k, v in current_regs.items()}
        changed_regs: list[tuple[str, str, str, str]] = []
        unchanged = 0

        all_reg_names = list(dict.fromkeys((*baseline.regs.keys(), *cur_regs_l.keys())))
        for rname in all_reg_names:
            old_v = baseline.regs.get(rname, "N/D")
            new_v = cur_regs_l.get(rname, "N/D")
            if old_v.lower() != new_v.lower():
                changed_regs.append((rname, old_v, new_v, cls._format_delta(old_v, new_v)))
            else:
                unchanged += 1

        changed_flags: list[tuple[str, int, int]] = []
        if baseline.eflags is not None and current_eflags is not None:
            for fname, mask in FLAG_BITS:
                ob = 1 if (baseline.eflags & mask) else 0
                nb = 1 if (current_eflags & mask) else 0
                if ob != nb:
                    changed_flags.append((fname, ob, nb))

        cur_bytes = parse_hexdump_text_bytes(current_dump_text)
        changed_mem: list[tuple[str, str, str, str]] = []
        common_addrs = sorted(set(baseline.dump_bytes.keys()) & set(cur_bytes.keys()))
        for addr in common_addrs:
            ob = baseline.dump_bytes[addr]
            nb = cur_bytes[addr]
            if ob != nb:
                oa = chr(ob) if 32 <= ob <= 126 else "."
                na = chr(nb) if 32 <= nb <= 126 else "."
                changed_mem.append((hex(addr), f"0x{ob:02x}", f"0x{nb:02x}", f"'{oa}' → '{na}'"))

        return SnapshotDiff(
            baseline_label=baseline.label,
            current_label=current_label,
            changed_regs=changed_regs,
            changed_flags=changed_flags,
            changed_mem=changed_mem,
            unchanged_regs=unchanged,
        )
