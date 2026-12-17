"""Parser strutturato GDB/MI2 + Framing JSON per query GDB Python affidabili.

Permette a Kitsune di:
1. Decodificare record GDB/MI2 (^done, *stopped, =event, ~"console") in strutture Python
2. Incapsulare ed estrarre payload JSON emessi da blocchi `python ... end` dentro GDB,
   rendendo scanner RAM, lettura struct e ispezioni immuni a output spuri CLI.
"""

from dataclasses import dataclass, field
import json
import re
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class MIRecord:
    record_type: str  # "result", "exec", "status", "notify", "console", "target", "log", "raw"
    token: Optional[str] = None
    cls: str = ""  # es. "done", "running", "stopped", "error"
    payload: Any = field(default_factory=dict)
    raw: str = ""


class GdbMIParser:
    """Parser leggero zero-dipendenze per GDB/MI2 e frame JSON."""

    _PREFIX_MAP = {
        "^": "result",
        "*": "exec",
        "+": "status",
        "=": "notify",
        "~": "console",
        "@": "target",
        "&": "log",
    }

    _HEADER_RE = re.compile(r"^(?P<token>\d+)?(?P<prefix>[\^\*\+=~@&])(?P<rest>.*)$")

    @classmethod
    def parse_line(cls, line: str) -> MIRecord:
        text = line.rstrip("\r\n")
        m = cls._HEADER_RE.match(text)
        if not m:
            return MIRecord(record_type="raw", raw=text, payload=text)

        token = m.group("token")
        prefix = m.group("prefix")
        rest = m.group("rest")
        rtype = cls._PREFIX_MAP[prefix]

        if rtype in ("console", "target", "log"):
            val, _ = cls._parse_c_string(rest, 0)
            return MIRecord(record_type=rtype, token=token, payload=val, raw=text)

        # Result / async record: <class>(,<key>=<val>)*
        comma = rest.find(",")
        if comma == -1:
            return MIRecord(record_type=rtype, token=token, cls=rest.strip(), payload={}, raw=text)

        rec_cls = rest[:comma].strip()
        kv_str = rest[comma + 1 :]
        parsed = cls._parse_kv_pairs(kv_str)
        return MIRecord(record_type=rtype, token=token, cls=rec_cls, payload=parsed, raw=text)

    @classmethod
    def _parse_kv_pairs(cls, text: str) -> Dict[str, Any]:
        res: Dict[str, Any] = {}
        i = 0
        n = len(text)
        while i < n:
            while i < n and text[i] in " ,":
                i += 1
            if i >= n:
                break
            eq = text.find("=", i)
            if eq == -1:
                break
            key = text[i:eq].strip()
            val, i = cls._parse_value(text, eq + 1)
            if key:
                res[key] = val
        return res

    @classmethod
    def _parse_value(cls, text: str, idx: int) -> Tuple[Any, int]:
        n = len(text)
        while idx < n and text[idx] == " ":
            idx += 1
        if idx >= n:
            return "", idx
        ch = text[idx]
        if ch == '"':
            return cls._parse_c_string(text, idx)
        if ch == "{":
            return cls._parse_tuple(text, idx)
        if ch == "[":
            return cls._parse_list(text, idx)
        # Fallback atom fino alla virgola o chiusura
        start = idx
        while idx < n and text[idx] not in ",}]":
            idx += 1
        return text[start:idx].strip(), idx

    @classmethod
    def _parse_c_string(cls, text: str, idx: int) -> Tuple[str, int]:
        n = len(text)
        if idx >= n or text[idx] != '"':
            return text[idx:], n
        idx += 1
        out: List[str] = []
        while idx < n:
            ch = text[idx]
            if ch == "\\" and idx + 1 < n:
                nxt = text[idx + 1]
                esc = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}.get(nxt, nxt)
                out.append(esc)
                idx += 2
            elif ch == '"':
                idx += 1
                break
            else:
                out.append(ch)
                idx += 1
        return "".join(out), idx

    @classmethod
    def _parse_tuple(cls, text: str, idx: int) -> Tuple[Dict[str, Any], int]:
        n = len(text)
        idx += 1  # skip '{'
        res: Dict[str, Any] = {}
        while idx < n:
            while idx < n and text[idx] in " ,":
                idx += 1
            if idx >= n:
                break
            if text[idx] == "}":
                idx += 1
                break
            eq = text.find("=", idx)
            if eq == -1:
                break
            key = text[idx:eq].strip()
            val, idx = cls._parse_value(text, eq + 1)
            if key:
                res[key] = val
        return res, idx

    @classmethod
    def _parse_list(cls, text: str, idx: int) -> Tuple[List[Any], int]:
        n = len(text)
        idx += 1  # skip '['
        items: List[Any] = []
        while idx < n:
            while idx < n and text[idx] in " ,":
                idx += 1
            if idx >= n:
                break
            if text[idx] == "]":
                idx += 1
                break
            # Gestisce sia [val1,val2] sia [key=val,key=val] tipici di GDB/MI
            next_eq = text.find("=", idx)
            next_delim = min(
                [p for p in (text.find(",", idx), text.find("]", idx), text.find("{", idx), text.find('"', idx)) if p != -1]
                or [n]
            )
            if next_eq != -1 and next_eq < next_delim:
                key = text[idx:next_eq].strip()
                val, idx = cls._parse_value(text, next_eq + 1)
                items.append({key: val})
            else:
                val, idx = cls._parse_value(text, idx)
                items.append(val)
        return items, idx

    @staticmethod
    def build_python_json_command(marker_start: str, marker_end: str, py_body: str) -> str:
        """Incapsula uno snippet Python GDB che imposta `_out` ed emette JSON incorniciato."""
        indented = "\n".join("    " + ln for ln in py_body.strip("\n").splitlines())
        return (
            "python\n"
            "import json as _kjson\n"
            "_out = {}\n"
            "try:\n"
            f"{indented}\n"
            "except Exception as _kexc:\n"
            "    _out = {'ok': False, 'error': str(_kexc)}\n"
            f"print({marker_start!r})\n"
            "print(_kjson.dumps(_out))\n"
            f"print({marker_end!r})\n"
            "end"
        )

    @staticmethod
    def extract_json_frame(lines: List[str], marker_start: str, marker_end: str) -> Optional[Dict[str, Any]]:
        """Estrae e decodifica il primo frame JSON tra marker_start e marker_end (tollerante a prompt '(gdb) >>>')."""
        collecting = False
        buf: List[str] = []
        for raw in lines:
            s = raw.strip()
            if marker_start in s:
                collecting = True
                buf = []
                continue
            if collecting:
                if marker_end in s:
                    return GdbMIParser.parse_json_payload("\n".join(buf))
                buf.append(raw)
        return None

    @staticmethod
    def parse_json_payload(raw_text: str) -> Optional[Dict[str, Any]]:
        text = raw_text.strip()
        if not text:
            return None
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                return data
            return {"ok": True, "data": data}
        except (ValueError, TypeError):
            return None
