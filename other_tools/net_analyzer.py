"""Analizzatore Statico & Comportamentale per Variabili Globali Usate e Attività di Rete.

Zero dipendenze esterne. Funziona su binari ELF Linux e PE Windows:
1. Variabili Globali: individua ogni variabile globale/puntatore referenziato, quali funzioni
   la leggono/scrivono/modificano/chiamano e quante volte.
2. Attività di Rete: classifica le operazioni di rete (PING, DOWNLOAD, UPLOAD, SOCKET,
   SERVER, TLS, TARGET) incrociando import PLT/IAT, stringhe (URL/IP/domini/comandi) e XREF.
3. Breakpoint GDB live su API di rete per intercettare IP, porte e payload a runtime.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Dict, List, Optional, Set, Tuple


@dataclass
class GlobalVarUsage:
    addr: int
    name: str
    orig_name: str
    section: str
    kind: str
    is_func_ptr: bool
    total_refs: int
    reads: int
    writes: int
    modifies: int
    compares: int
    addr_refs: int
    functions: List[Tuple[str, int]] = field(default_factory=list)
    first_insn_addr: Optional[int] = None

    @property
    def addr_hex(self) -> str:
        return f"0x{self.addr:x}"

    @property
    def ops_badge(self) -> str:
        parts: List[str] = []
        if self.is_func_ptr:
            parts.append("⚡CALL")
        if self.writes or self.modifies:
            parts.append(f"✏W({self.writes + self.modifies})")
        if self.reads:
            parts.append(f"👁R({self.reads})")
        if self.compares:
            parts.append(f"⚖CMP({self.compares})")
        if self.addr_refs:
            parts.append(f"🔗LEA({self.addr_refs})")
        return " ".join(parts) if parts else "—"

    @property
    def funcs_display(self) -> str:
        if not self.functions:
            return "—"
        names = [n for n, _ in self.functions[:5]]
        return ", ".join(names) + (f" (+{len(self.functions) - 5})" if len(self.functions) > 5 else "")


@dataclass
class NetworkFinding:
    category: str  # "PING" | "DOWNLOAD" | "UPLOAD" | "SOCKET" | "SERVER" | "TLS" | "TARGET"
    source: str    # "IMPORT" | "STRING"
    indicator: str
    detail: str
    addr: Optional[int] = None
    functions: List[Tuple[str, int]] = field(default_factory=list)

    @property
    def addr_hex(self) -> str:
        return f"0x{self.addr:x}" if self.addr is not None else "—"

    @property
    def funcs_display(self) -> str:
        if not self.functions:
            return "—"
        names = [n for n, _ in self.functions[:4]]
        return ", ".join(names) + (f" (+{len(self.functions) - 4})" if len(self.functions) > 4 else "")


@dataclass
class NetworkReport:
    findings: List[NetworkFinding] = field(default_factory=list)
    categories_found: Set[str] = field(default_factory=set)
    targets: List[str] = field(default_factory=list)

    @property
    def has_network(self) -> bool:
        return bool(self.findings)


# Mappa API importate (Linux glibc / POSIX / libcurl / OpenSSL / Windows WinSock & WinINet) -> (categoria, dettaglio)
_NET_IMPORT_RULES: Dict[str, Tuple[str, str]] = {
    # Ping / ICMP
    "IcmpSendEcho": ("PING", "ICMP Echo Request (Ping Windows)"),
    "IcmpSendEcho2": ("PING", "ICMP Echo Request v2 (Ping Windows)"),
    "IcmpCreateFile": ("PING", "ICMP Handle (Ping Windows)"),
    # Download / Fetch
    "URLDownloadToFileA": ("DOWNLOAD", "Download file da URL (Windows URLMon)"),
    "URLDownloadToFileW": ("DOWNLOAD", "Download file da URL (Windows URLMon)"),
    "InternetReadFile": ("DOWNLOAD", "Lettura/Download dati HTTP/FTP (WinINet)"),
    "WinHttpReadData": ("DOWNLOAD", "Lettura/Download dati HTTP (WinHTTP)"),
    "InternetOpenUrlA": ("DOWNLOAD", "Apertura URL remoto (WinINet)"),
    "InternetOpenUrlW": ("DOWNLOAD", "Apertura URL remoto (WinINet)"),
    "recv": ("DOWNLOAD", "Ricezione dati da socket (recv)"),
    "recvfrom": ("DOWNLOAD", "Ricezione datagramma UDP/RAW (recvfrom)"),
    "recvmsg": ("DOWNLOAD", "Ricezione messaggio socket (recvmsg)"),
    "WSARecv": ("DOWNLOAD", "Ricezione socket Windows (WSARecv)"),
    # Upload / Send
    "send": ("UPLOAD", "Invio/Upload dati su socket (send)"),
    "sendto": ("UPLOAD", "Invio datagramma UDP/RAW/ICMP (sendto)"),
    "sendmsg": ("UPLOAD", "Invio messaggio socket (sendmsg)"),
    "WSASend": ("UPLOAD", "Invio socket Windows (WSASend)"),
    "HttpSendRequestA": ("UPLOAD", "Invio richiesta HTTP (WinINet)"),
    "HttpSendRequestW": ("UPLOAD", "Invio richiesta HTTP (WinINet)"),
    "WinHttpSendRequest": ("UPLOAD", "Invio richiesta HTTP (WinHTTP)"),
    # Client Socket / DNS / HTTP library
    "socket": ("SOCKET", "Creazione socket TCP/UDP/RAW"),
    "connect": ("SOCKET", "Connessione verso server remoto"),
    "WSAConnect": ("SOCKET", "Connessione socket Windows"),
    "WSAStartup": ("SOCKET", "Inizializzazione WinSock"),
    "getaddrinfo": ("SOCKET", "Risoluzione DNS host/porta"),
    "gethostbyname": ("SOCKET", "Risoluzione DNS legacy"),
    "inet_pton": ("SOCKET", "Conversione indirizzo IP testuale"),
    "inet_addr": ("SOCKET", "Conversione indirizzo IPv4"),
    "curl_easy_perform": ("DOWNLOAD", "Trasferimento HTTP/FTP via libcurl"),
    "curl_easy_init": ("SOCKET", "Sessione client libcurl"),
    # Server / Listener
    "bind": ("SERVER", "Bind porta locale (server/listener)"),
    "listen": ("SERVER", "Ascolto connessioni in ingresso"),
    "accept": ("SERVER", "Accettazione client remoto"),
    "accept4": ("SERVER", "Accettazione client remoto (accept4)"),
    # TLS / Encrypted
    "SSL_connect": ("TLS", "Handshake TLS/SSL verso server"),
    "SSL_read": ("TLS", "Lettura cifrata TLS/SSL"),
    "SSL_write": ("TLS", "Invio/Upload cifrato TLS/SSL"),
}

_URL_RE = re.compile(r"(?:https?|ftp|ftps|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|dev|it|eu|de|fr|uk|ru|cn|xyz|top|app|cloud|site|online|local|ctf|htb|thm)\b"
)
_IGNORE_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255"}


class NetworkGlobalsAnalyzer:
    """Analizzatore di variabili globali referenziate e comportamento di rete."""

    @staticmethod
    def _clean_import_name(raw_name: str) -> str:
        name = (raw_name or "").strip()
        if "@" in name:
            name = name.split("@", 1)[0]
        if name.startswith("__imp_"):
            name = name[6:]
        return name

    @classmethod
    def analyze_globals(cls, static_prog, xref_engine, project_db=None) -> List[GlobalVarUsage]:
        """Raccoglie tutte le variabili globali/dati referenziati dal codice e le funzioni che li usano."""
        if static_prog is None or xref_engine is None:
            return []

        results: List[GlobalVarUsage] = []
        for st_addr, ds in static_prog.data_symbols_by_addr.items():
            # Salta simboli interni di boilerplate ELF non referenziati
            accesses = xref_engine.find_global_var_accesses(st_addr, size_bytes=max(ds.size or 0, 8))
            if not accesses and not ds.is_func_ptr:
                continue

            reads = writes = modifies = compares = addr_refs = 0
            funcs_seen: Dict[int, str] = {}
            first_insn: Optional[int] = None
            for rec in accesses:
                if first_insn is None:
                    first_insn = rec.insn_addr
                k = getattr(rec, "access_kind", "READ")
                if k == "READ":
                    reads += 1
                elif k == "WRITE":
                    writes += 1
                elif k == "MODIFY":
                    modifies += 1
                elif k == "COMPARE":
                    compares += 1
                elif k == "ADDR":
                    addr_refs += 1
                fn_a = getattr(rec, "func_addr", None)
                if fn_a is not None and fn_a not in funcs_seen:
                    fn_obj = static_prog.functions_by_addr.get(fn_a)
                    fn_orig = fn_obj.orig_name if fn_obj else f"sub_{fn_a:x}"
                    fn_disp = project_db.display_func_name(fn_orig, fn_a) if project_db else fn_orig
                    funcs_seen[fn_a] = fn_disp

            disp_name = project_db.display_data_name(ds.orig_name, st_addr) if project_db else ds.orig_name
            results.append(
                GlobalVarUsage(
                    addr=st_addr,
                    name=disp_name,
                    orig_name=ds.orig_name,
                    section=ds.section or "",
                    kind=ds.kind or "DATA",
                    is_func_ptr=bool(ds.is_func_ptr),
                    total_refs=len(accesses),
                    reads=reads,
                    writes=writes,
                    modifies=modifies,
                    compares=compares,
                    addr_refs=addr_refs,
                    functions=[(nm, fa) for fa, nm in funcs_seen.items()],
                    first_insn_addr=first_insn,
                )
            )

        # Ordina: prima i più usati (e puntatori a funzione), poi per indirizzo
        results.sort(key=lambda r: (-r.total_refs, not r.is_func_ptr, r.addr))
        return results

    @classmethod
    def analyze_network(cls, static_prog, xref_engine, project_db=None) -> NetworkReport:
        """Analizza import PLT/IAT, stringhe e XREF per identificare operazioni di rete (Ping/Download/Upload/Socket/Server/TLS)."""
        report = NetworkReport()
        if static_prog is None:
            return report

        def _callers_for_addr(addr: Optional[int]) -> List[Tuple[str, int]]:
            if addr is None or xref_engine is None:
                return []
            refs = xref_engine.get_xrefs_to(addr) or []
            seen: Dict[int, str] = {}
            for r in refs:
                fa = getattr(r, "from_func_addr", None)
                if fa is None:
                    ins = static_prog.insns_by_addr.get(getattr(r, "from_addr", -1))
                    fa = ins.func_addr if ins else None
                if fa is not None and fa not in seen:
                    fn_obj = static_prog.functions_by_addr.get(fa)
                    fn_orig = fn_obj.orig_name if fn_obj else f"sub_{fa:x}"
                    seen[fa] = project_db.display_func_name(fn_orig, fa) if project_db else fn_orig
            return [(nm, fa) for fa, nm in seen.items()]

        seen_findings: Set[Tuple[str, str]] = set()

        def _add(cat: str, src: str, ind: str, det: str, addr: Optional[int], funcs: List[Tuple[str, int]]):
            key = (cat, ind)
            if key in seen_findings:
                return
            seen_findings.add(key)
            report.findings.append(
                NetworkFinding(category=cat, source=src, indicator=ind, detail=det, addr=addr, functions=funcs)
            )
            report.categories_found.add(cat)

        # 1. Analisi Import PLT / GOT / IAT
        imports = list(getattr(static_prog, "imports_list", []) or [])
        if not imports and hasattr(static_prog, "imports_by_got"):
            imports = list(static_prog.imports_by_got.values())

        for imp in imports:
            cname = cls._clean_import_name(getattr(imp, "name", ""))
            rule = _NET_IMPORT_RULES.get(cname)
            if not rule:
                continue
            cat, det = rule
            plt_a = getattr(imp, "plt_addr", None)
            got_a = getattr(imp, "got_addr", None)
            funcs = _callers_for_addr(plt_a) or _callers_for_addr(got_a)
            _add(cat, "IMPORT", cname, det, plt_a or got_a, funcs)

        # 2. Analisi Stringhe (.rodata / .data) per comandi, verbi HTTP, URL, IP, domini
        strings_list = list(getattr(static_prog, "strings_list", []) or [])
        for srec in strings_list:
            txt = (getattr(srec, "value", "") or "").strip()
            if len(txt) < 4:
                continue
            vaddr = getattr(srec, "vaddr", None)
            low = txt.lower()
            funcs = _callers_for_addr(vaddr)

            # Comandi Ping / Download / Upload via shell
            if re.search(r"(?:^|\s|/)ping(?:\.exe)?(?:\s+-|\s+[0-9a-zA-Z])", low) or "icmp_echo" in low:
                _add("PING", "STRING", txt[:72], "Comando/Protocollo Ping ICMP", vaddr, funcs)
            if any(tok in low for tok in ("wget ", "curl ", "invoke-webrequest", "urldownloadtofile")):
                if any(up in low for up in (" -f ", " -d ", " --data", " --upload-file", " -t ", "post ")):
                    _add("UPLOAD", "STRING", txt[:72], "Comando Upload / Invio dati (curl/HTTP)", vaddr, funcs)
                else:
                    _add("DOWNLOAD", "STRING", txt[:72], "Comando Download remoto (wget/curl)", vaddr, funcs)
            if "/dev/tcp/" in low or re.search(r"(?:^|\s)(?:nc|ncat|socat)\s+", low):
                _add("SOCKET", "STRING", txt[:72], "Connessione Socket / Reverse Shell CLI", vaddr, funcs)

            # Verbi HTTP espliciti
            if re.search(r"\b(?:POST|PUT|PATCH)\s+/\S*", txt) or "multipart/form-data" in low:
                _add("UPLOAD", "STRING", txt[:72], "Richiesta HTTP Upload (POST/PUT)", vaddr, funcs)
            elif re.search(r"\bGET\s+/\S*\s+HTTP/", txt) or "http/1.1" in low or "user-agent:" in low:
                _add("DOWNLOAD", "STRING", txt[:72], "Richiesta/Header HTTP (GET)", vaddr, funcs)

            # URL completi
            for url in _URL_RE.findall(txt):
                cat = "TLS" if url.lower().startswith(("https://", "wss://", "ftps://")) else "TARGET"
                _add(cat, "STRING", url[:80], "URL server remoto", vaddr, funcs)
                if url not in report.targets:
                    report.targets.append(url)

            # Indirizzi IPv4 (esclude 0.0.0.0 / 255.255.255.255; include 127.0.0.1 solo se ha porta)
            for ip in _IPV4_RE.findall(txt):
                base_ip = ip.split(":", 1)[0]
                if base_ip in _IGNORE_IPS and ":" not in ip:
                    continue
                _add("TARGET", "STRING", ip, "Indirizzo IPv4 target", vaddr, funcs)
                if ip not in report.targets:
                    report.targets.append(ip)

            # Domini
            for dom in _DOMAIN_RE.findall(txt):
                if dom.lower().endswith((".so", ".dll", ".exe", ".c", ".h", ".o", ".py")):
                    continue
                if any(dom in u for u in report.targets):
                    continue
                _add("TARGET", "STRING", dom, "Dominio / Host remoto", vaddr, funcs)
                if dom not in report.targets:
                    report.targets.append(dom)

        # Ordina per priorità operativa (PING, DOWNLOAD, UPLOAD, TLS, SOCKET, SERVER, TARGET)
        prio = {"PING": 0, "DOWNLOAD": 1, "UPLOAD": 2, "TLS": 3, "SOCKET": 4, "SERVER": 5, "TARGET": 6}
        report.findings.sort(key=lambda f: (prio.get(f.category, 9), f.source != "IMPORT", f.indicator))
        return report

    @staticmethod
    def build_gdb_net_breakpoints_commands(is_pe: bool = False) -> List[str]:
        """Comandi GDB per intercettare live le connessioni e il traffico di rete."""
        if is_pe:
            return [
                "set breakpoint pending on",
                "break connect",
                "break send",
                "break recv",
                "break WSAConnect",
                "break HttpSendRequestA",
                "break InternetOpenUrlA",
                "break URLDownloadToFileA",
            ]
        return [
            "set breakpoint pending on",
            "break connect",
            "break sendto",
            "break recvfrom",
            "break send",
            "break recv",
            "break getaddrinfo",
            "break popen",
            "break system",
        ]
