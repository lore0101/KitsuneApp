from dataclasses import dataclass
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def _sanitize_profile_id(profile_id: str) -> str:
    """Sanitizza un profile_id prevenendo path traversal nella cache Ghidra."""
    clean = re.sub(r"[^a-zA-Z0-9._-]", "_", (profile_id or "").strip())
    clean = clean.replace("..", "_").strip(".")
    return clean[:64] or "standard"


@dataclass
class GhidraProfile:
    """Profilo di configurazione del decompilatore Ghidra (DecompileOptions)."""

    profile_id: str
    name: str
    description: str
    no_cast_printing: bool = False
    eliminate_unreachable: bool = True
    simplify_predication: bool = True
    respect_readonly: bool = True
    warn_unreachable: bool = False
    in_place_ops: bool = True
    null_printing: bool = True
    convention_print: bool = False
    integer_format: str = "best"  # "best" | "hex" | "dec"
    max_width: int = 120
    func_timeout_sec: int = 20
    simplification_style: str = "decompile"  # "decompile" | "normalize" | "register" | "firstpass"
    analysis_aggressiveness: str = "balanced"  # "light" | "balanced" | "aggressive"
    verbose_logs: bool = False
    include_comments: bool = True
    recover_switches: bool = True
    builtin: bool = True

    def to_cli_flags(self) -> str:
        return (
            f"nocast={1 if self.no_cast_printing else 0},"
            f"elim={1 if self.eliminate_unreachable else 0},"
            f"pred={1 if self.simplify_predication else 0},"
            f"ro={1 if self.respect_readonly else 0},"
            f"warn={1 if self.warn_unreachable else 0},"
            f"inplace={1 if self.in_place_ops else 0},"
            f"nullp={1 if self.null_printing else 0},"
            f"conv={1 if self.convention_print else 0},"
            f"intfmt={self.integer_format or 'best'},"
            f"maxw={max(60, min(240, int(self.max_width)))},"
            f"timeout={max(5, int(self.func_timeout_sec))},"
            f"style={self.simplification_style or 'decompile'},"
            f"aggr={self.analysis_aggressiveness or 'balanced'},"
            f"vlog={1 if self.verbose_logs else 0},"
            f"cmt={1 if self.include_comments else 0},"
            f"sw={1 if self.recover_switches else 0}"
        )

    def to_dict(self) -> dict:
        return {
            "profile_id": self.profile_id,
            "name": self.name,
            "description": self.description,
            "no_cast_printing": self.no_cast_printing,
            "eliminate_unreachable": self.eliminate_unreachable,
            "simplify_predication": self.simplify_predication,
            "respect_readonly": self.respect_readonly,
            "warn_unreachable": self.warn_unreachable,
            "in_place_ops": self.in_place_ops,
            "null_printing": self.null_printing,
            "convention_print": self.convention_print,
            "integer_format": self.integer_format,
            "max_width": self.max_width,
            "func_timeout_sec": self.func_timeout_sec,
            "simplification_style": self.simplification_style,
            "analysis_aggressiveness": self.analysis_aggressiveness,
            "verbose_logs": self.verbose_logs,
            "include_comments": self.include_comments,
            "recover_switches": self.recover_switches,
            "builtin": self.builtin,
        }


DEFAULT_GHIDRA_PROFILES: dict[str, GhidraProfile] = {
    "clean_ctf": GhidraProfile(
        profile_id="clean_ctf",
        name="✨ Clean / Leggibile (CTF)",
        description="Nasconde cast superflui e convenzioni, usa += / NULL e risolve costanti read-only: massima leggibilità.",
        no_cast_printing=True,
        eliminate_unreachable=True,
        simplify_predication=True,
        respect_readonly=True,
        warn_unreachable=False,
        in_place_ops=True,
        null_printing=True,
        convention_print=False,
        integer_format="best",
        max_width=130,
        func_timeout_sec=25,
        simplification_style="decompile",
        builtin=True,
    ),
    "crypto_hex": GhidraProfile(
        profile_id="crypto_hex",
        name="🔐 Crypto / Hex (0x)",
        description="Tutti gli interi in esadecimale (0x...), operatori compatti (^=, +=), NULL pulito e niente cast superflui.",
        no_cast_printing=True,
        eliminate_unreachable=True,
        simplify_predication=True,
        respect_readonly=True,
        warn_unreachable=False,
        in_place_ops=True,
        null_printing=True,
        convention_print=False,
        integer_format="hex",
        max_width=140,
        func_timeout_sec=25,
        simplification_style="decompile",
        builtin=True,
    ),
    "standard": GhidraProfile(
        profile_id="standard",
        name="⚙ Standard (Default Ghidra)",
        description="Configurazione bilanciata predefinita di Ghidra con cast espliciti e semplificazioni standard.",
        no_cast_printing=False,
        eliminate_unreachable=True,
        simplify_predication=True,
        respect_readonly=True,
        warn_unreachable=False,
        in_place_ops=False,
        null_printing=False,
        convention_print=True,
        integer_format="best",
        max_width=100,
        func_timeout_sec=20,
        simplification_style="decompile",
        builtin=True,
    ),
    "audit_detailed": GhidraProfile(
        profile_id="audit_detailed",
        name="🔬 Audit / Dettagliato (Bug Hunting)",
        description="Mostra tutti i cast, convenzioni, warning e codice non raggiungibile: ideale per overflow e bug sottili.",
        no_cast_printing=False,
        eliminate_unreachable=False,
        simplify_predication=False,
        respect_readonly=False,
        warn_unreachable=True,
        in_place_ops=False,
        null_printing=False,
        convention_print=True,
        integer_format="hex",
        max_width=120,
        func_timeout_sec=35,
        simplification_style="decompile",
        builtin=True,
    ),
    "fast_minimal": GhidraProfile(
        profile_id="fast_minimal",
        name="⚡ Veloce (Binari Grandi)",
        description="Timeout breve per funzione (10s) e semplificazione rapida per binari C++ o statici molto grandi.",
        no_cast_printing=True,
        eliminate_unreachable=True,
        simplify_predication=True,
        respect_readonly=True,
        warn_unreachable=False,
        in_place_ops=True,
        null_printing=True,
        convention_print=False,
        integer_format="best",
        max_width=130,
        func_timeout_sec=10,
        simplification_style="decompile",
        analysis_aggressiveness="light",
        verbose_logs=False,
        include_comments=False,
        recover_switches=False,
        builtin=True,
    ),
    "aggressive_deep": GhidraProfile(
        profile_id="aggressive_deep",
        name="🔥 Aggressivo (Deep Reverse)",
        description="Analisi profonda: massima semplificazione, recupero switch/jump-table, costanti RO e timeout lungo (60s).",
        no_cast_printing=True,
        eliminate_unreachable=True,
        simplify_predication=True,
        respect_readonly=True,
        warn_unreachable=False,
        in_place_ops=True,
        null_printing=True,
        convention_print=False,
        integer_format="best",
        max_width=140,
        func_timeout_sec=60,
        simplification_style="decompile",
        analysis_aggressiveness="aggressive",
        verbose_logs=False,
        include_comments=True,
        recover_switches=True,
        builtin=True,
    ),
    "light_raw": GhidraProfile(
        profile_id="light_raw",
        name="🪶 Leggero / Conservativo (Raw)",
        description="Meno aggressivo (firstpass): preserva codice grezzo, cast e rami morti — ottimo su offuscatori e VM.",
        no_cast_printing=False,
        eliminate_unreachable=False,
        simplify_predication=False,
        respect_readonly=False,
        warn_unreachable=True,
        in_place_ops=False,
        null_printing=False,
        convention_print=True,
        integer_format="hex",
        max_width=120,
        func_timeout_sec=15,
        simplification_style="firstpass",
        analysis_aggressiveness="light",
        verbose_logs=False,
        include_comments=True,
        recover_switches=False,
        builtin=True,
    ),
    "full_logs_debug": GhidraProfile(
        profile_id="full_logs_debug",
        name="📜 Full Log / Debug Ghidra",
        description="Abilita TUTTI i log Headless, tutti i warning del decompilatore, convenzioni e commenti completi.",
        no_cast_printing=False,
        eliminate_unreachable=False,
        simplify_predication=True,
        respect_readonly=True,
        warn_unreachable=True,
        in_place_ops=False,
        null_printing=False,
        convention_print=True,
        integer_format="hex",
        max_width=130,
        func_timeout_sec=45,
        simplification_style="decompile",
        analysis_aggressiveness="aggressive",
        verbose_logs=True,
        include_comments=True,
        recover_switches=True,
        builtin=True,
    ),
}


class GhidraProfileManager:
    """Gestisce i profili integrati e personalizzati di Ghidra (persistenza in conf/ghidra_profiles.json)."""

    def __init__(self, conf_dir: Path | str | None = None) -> None:
        self.conf_dir = Path(conf_dir) if conf_dir else None
        self.profiles: dict[str, GhidraProfile] = {
            k: GhidraProfile(**v.to_dict()) for k, v in DEFAULT_GHIDRA_PROFILES.items()
        }

    def _storage_file(self) -> Path | None:
        return (self.conf_dir / "ghidra_profiles.json") if self.conf_dir else None

    def load(self) -> None:
        fp = self._storage_file()
        if not fp or not fp.is_file():
            return
        try:
            raw = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                for item in raw:
                    raw_pid = str(item.get("profile_id", "")).strip()
                    if not raw_pid:
                        continue
                    pid = _sanitize_profile_id(raw_pid)
                    self.profiles[pid] = GhidraProfile(
                        profile_id=pid,
                        name=str(item.get("name", pid)),
                        description=str(item.get("description", "")),
                        no_cast_printing=bool(item.get("no_cast_printing", False)),
                        eliminate_unreachable=bool(item.get("eliminate_unreachable", True)),
                        simplify_predication=bool(item.get("simplify_predication", True)),
                        respect_readonly=bool(item.get("respect_readonly", True)),
                        warn_unreachable=bool(item.get("warn_unreachable", False)),
                        in_place_ops=bool(item.get("in_place_ops", True)),
                        null_printing=bool(item.get("null_printing", True)),
                        convention_print=bool(item.get("convention_print", False)),
                        integer_format=str(item.get("integer_format", "best")),
                        max_width=int(item.get("max_width", 120)),
                        func_timeout_sec=int(item.get("func_timeout_sec", 20)),
                        simplification_style=str(item.get("simplification_style", "decompile")),
                        analysis_aggressiveness=str(item.get("analysis_aggressiveness", "balanced")),
                        verbose_logs=bool(item.get("verbose_logs", False)),
                        include_comments=bool(item.get("include_comments", True)),
                        recover_switches=bool(item.get("recover_switches", True)),
                        builtin=pid in DEFAULT_GHIDRA_PROFILES,
                    )
        except Exception:
            pass

    def save(self) -> None:
        fp = self._storage_file()
        if not fp:
            return
        fp.parent.mkdir(parents=True, exist_ok=True)
        custom = [p.to_dict() for p in self.profiles.values() if not p.builtin]
        tmp = fp.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(custom, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, fp)

    def list_profiles(self) -> list[GhidraProfile]:
        return list(self.profiles.values())

    def get(self, profile_id: str) -> GhidraProfile:
        return self.profiles.get(profile_id) or self.profiles["clean_ctf"]

    def get_by_name(self, display_name: str) -> GhidraProfile:
        for p in self.profiles.values():
            if p.name == display_name:
                return p
        return self.profiles["clean_ctf"]

    def upsert(self, profile: GhidraProfile) -> GhidraProfile:
        raw_pid = profile.profile_id.strip() or profile.name.strip().lower().replace(" ", "_")
        pid = _sanitize_profile_id(raw_pid)
        profile.profile_id = pid
        profile.builtin = pid in DEFAULT_GHIDRA_PROFILES
        self.profiles[pid] = profile
        self.save()
        return profile

    def delete(self, profile_id: str) -> bool:
        p = self.profiles.get(profile_id)
        if not p or p.builtin:
            return False
        del self.profiles[profile_id]
        self.save()
        return True

GHIDRA_EXPORT_SCRIPT = r"""
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.FlowType;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class ExportDecomp extends GhidraScript {
    private String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\r", "")
                .replace("\n", "\\n")
                .replace("\t", "\\t");
    }

    private void applyBoolOpt(Object target, String[] methodNames, boolean val) {
        for (String methodName : methodNames) {
            try {
                java.lang.reflect.Method m = target.getClass().getMethod(methodName, boolean.class);
                m.invoke(target, val);
                return;
            } catch (Throwable ignored) {}
        }
    }

    private void applyIntOpt(Object target, String[] methodNames, int val) {
        for (String methodName : methodNames) {
            try {
                java.lang.reflect.Method m = target.getClass().getMethod(methodName, int.class);
                m.invoke(target, val);
                return;
            } catch (Throwable ignored) {}
        }
    }

    private void applyFormatOpt(Object target, String fmtKey) {
        try {
            String[] wanted = "hex".equals(fmtKey)
                ? new String[]{"HEX", "Hexadecimal", "FORCE_HEX"}
                : ("dec".equals(fmtKey)
                    ? new String[]{"DECIMAL", "Decimal", "FORCE_DEC"}
                    : new String[]{"BEST", "Best"});
            for (java.lang.reflect.Method m : target.getClass().getMethods()) {
                String mn = m.getName();
                if (("setIntegerFormat".equals(mn) || "setDisplayFormat".equals(mn)) && m.getParameterCount() == 1) {
                    Class<?> pType = m.getParameterTypes()[0];
                    if (pType.isEnum()) {
                        for (Object c : pType.getEnumConstants()) {
                            String cname = ((Enum<?>) c).name();
                            String cstr = c.toString();
                            for (String w : wanted) {
                                if (cname.equalsIgnoreCase(w) || cstr.equalsIgnoreCase(w)) {
                                    m.invoke(target, c);
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {}
    }

    private long toRel(long addr, long imgBase, boolean isPie) {
        if (isPie && addr >= imgBase) {
            return addr - imgBase;
        }
        return addr;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("Missing output JSON path");
            return;
        }
        String outPath = args[0];
        boolean isPie = (args.length >= 2 && "1".equals(args[1]));
        String profileFlags = (args.length >= 3) ? args[2] : "";

        boolean optNoCast = false;
        boolean optElim = true;
        boolean optPred = true;
        boolean optRo = true;
        boolean optWarn = false;
        boolean optInPlace = true;
        boolean optNull = true;
        boolean optConv = false;
        String optIntFmt = "best";
        int optMaxW = 120;
        int funcTimeout = 20;
        String simpStyle = "decompile";
        if (!profileFlags.isEmpty()) {
            for (String kv : profileFlags.split(",")) {
                String[] parts = kv.split("=", 2);
                if (parts.length != 2) continue;
                String k = parts[0].trim();
                String v = parts[1].trim();
                if ("nocast".equals(k)) optNoCast = "1".equals(v);
                else if ("elim".equals(k)) optElim = "1".equals(v);
                else if ("pred".equals(k)) optPred = "1".equals(v);
                else if ("ro".equals(k)) optRo = "1".equals(v);
                else if ("warn".equals(k)) optWarn = "1".equals(v);
                else if ("inplace".equals(k)) optInPlace = "1".equals(v);
                else if ("nullp".equals(k)) optNull = "1".equals(v);
                else if ("conv".equals(k)) optConv = "1".equals(v);
                else if ("intfmt".equals(k) && !v.isEmpty()) optIntFmt = v;
                else if ("maxw".equals(k)) {
                    try { optMaxW = Math.max(60, Integer.parseInt(v)); } catch (Exception ignored) {}
                }
                else if ("style".equals(k) && !v.isEmpty()) simpStyle = v;
                else if ("timeout".equals(k)) {
                    try { funcTimeout = Math.max(5, Integer.parseInt(v)); } catch (Exception ignored) {}
                }
            }
        }

        DecompInterface decomp = new DecompInterface();
        try {
            DecompileOptions opts = new DecompileOptions();
            try { opts.grabFromProgram(currentProgram); } catch (Throwable ignored) {}
            applyBoolOpt(opts, new String[]{"setNoCastPrint", "setNoCastPrinting"}, optNoCast);
            applyBoolOpt(opts, new String[]{"setEliminateUnreachable"}, optElim);
            applyBoolOpt(opts, new String[]{"setSimplifyPredication"}, optPred);
            applyBoolOpt(opts, new String[]{"setRespectReadOnly", "setRespectReadonly"}, optRo);
            applyBoolOpt(opts, new String[]{"setWarnUnreachable"}, optWarn);
            applyBoolOpt(opts, new String[]{"setInPlaceOps", "setInplaceOps"}, optInPlace);
            applyBoolOpt(opts, new String[]{"setNullPrint", "setNullPrinting"}, optNull);
            applyBoolOpt(opts, new String[]{"setConventionPrint", "setPrintCallingConvention"}, optConv);
            applyIntOpt(opts, new String[]{"setMaxWidth"}, optMaxW);
            applyFormatOpt(opts, optIntFmt);
            decomp.setOptions(opts);
            try { decomp.setSimplificationStyle(simpStyle); } catch (Throwable ignored) {}
        } catch (Throwable ignored) {}
        decomp.openProgram(currentProgram);
        BasicBlockModel bbm = new BasicBlockModel(currentProgram);

        long imgBase = currentProgram.getImageBase().getOffset();
        FunctionIterator funcs = currentProgram.getFunctionManager().getFunctions(true);

        try (PrintWriter pw = new PrintWriter(new FileWriter(outPath))) {
            pw.println("[");
            boolean firstFunc = true;
            while (funcs.hasNext() && !monitor.isCancelled()) {
                Function f = funcs.next();
                if (f.isExternal() || f.isThunk()) continue;

                DecompileResults res = decomp.decompileFunction(f, funcTimeout, monitor);
                if (res == null || !res.decompileCompleted() || res.getDecompiledFunction() == null) {
                    continue;
                }

                long startOff = toRel(f.getEntryPoint().getOffset(), imgBase, isPie);
                long endOff = toRel(f.getBody().getMaxAddress().getOffset(), imgBase, isPie);

                if (!firstFunc) pw.println(",");
                firstFunc = false;

                pw.print("  {\"name\": \"" + esc(f.getName()) + "\", ");
                pw.print("\"rel_start\": \"0x" + Long.toHexString(startOff) + "\", ");
                pw.print("\"rel_end\": \"0x" + Long.toHexString(endOff) + "\", ");
                pw.print("\"blocks\": [");

                try {
                    CodeBlockIterator cbi = bbm.getCodeBlocksContaining(f.getBody(), monitor);
                    boolean firstBlk = true;
                    while (cbi.hasNext() && !monitor.isCancelled()) {
                        CodeBlock cb = cbi.next();
                        Address minA = cb.getFirstStartAddress() != null ? cb.getFirstStartAddress() : cb.getMinAddress();
                        Address maxA = cb.getMaxAddress();
                        if (minA == null || maxA == null || !f.getBody().contains(minA)) {
                            continue;
                        }
                        long bStart = toRel(minA.getOffset(), imgBase, isPie);
                        long bEnd = toRel(maxA.getOffset(), imgBase, isPie);

                        List<CodeBlockReference> intraRefs = new ArrayList<>();
                        boolean hasCond = false;
                        CodeBlockReferenceIterator dsts = cb.getDestinations(monitor);
                        while (dsts.hasNext()) {
                            CodeBlockReference ref = dsts.next();
                            FlowType ft = ref.getFlowType();
                            if (ft != null && ft.isCall()) continue;
                            Address dstA = ref.getDestinationAddress();
                            if (dstA == null || !f.getBody().contains(dstA)) continue;
                            if (ft != null && ft.isConditional()) {
                                hasCond = true;
                            }
                            intraRefs.add(ref);
                        }

                        if (!firstBlk) pw.print(", ");
                        firstBlk = false;
                        pw.print("{\"start\": \"0x" + Long.toHexString(bStart) + "\", ");
                        pw.print("\"end\": \"0x" + Long.toHexString(bEnd) + "\", ");
                        pw.print("\"succs\": [");

                        Set<String> seenSuccs = new LinkedHashSet<>();
                        boolean firstSucc = true;
                        for (CodeBlockReference ref : intraRefs) {
                            long dstRel = toRel(ref.getDestinationAddress().getOffset(), imgBase, isPie);
                            FlowType ft = ref.getFlowType();
                            String kind = "jmp";
                            if (ft != null && ft.isConditional()) {
                                kind = "true";
                            } else if (ft != null && ft.isFallthrough()) {
                                kind = hasCond ? "false" : "jmp";
                            }
                            String toHex = "0x" + Long.toHexString(dstRel);
                            String dedupKey = toHex + ":" + kind;
                            if (!seenSuccs.add(dedupKey)) continue;

                            if (!firstSucc) pw.print(", ");
                            firstSucc = false;
                            pw.print("{\"to\": \"" + toHex + "\", \"kind\": \"" + kind + "\"}");
                        }
                        pw.print("]}");
                    }
                } catch (Exception e) {
                    // Fallback silenzioso a CFG statico nativo se BasicBlockModel fallisce su questa funzione
                }

                pw.print("], \"lines\": [");

                boolean wroteLines = false;
                try {
                    List<ClangLine> lines = DecompilerUtils.toLines(res.getCCodeMarkup());
                    boolean firstLine = true;
                    for (ClangLine cl : lines) {
                        StringBuilder textSb = new StringBuilder();
                        textSb.append(cl.getIndentString());
                        Set<String> lineAddrs = new LinkedHashSet<>();

                        for (ClangToken tok : cl.getAllTokens()) {
                            textSb.append(tok.getText());
                            Address a = tok.getMinAddress();
                            if (a != null) {
                                long relA = toRel(a.getOffset(), imgBase, isPie);
                                lineAddrs.add("0x" + Long.toHexString(relA));
                            }
                        }

                        if (!firstLine) pw.print(", ");
                        firstLine = false;
                        pw.print("{\"t\": \"" + esc(textSb.toString()) + "\", \"a\": [");
                        boolean firstA = true;
                        for (String hexA : lineAddrs) {
                            if (!firstA) pw.print(",");
                            firstA = false;
                            pw.print("\"" + hexA + "\"");
                        }
                        pw.print("]}");
                    }
                    wroteLines = true;
                } catch (Exception e) {
                    wroteLines = false;
                }

                if (!wroteLines) {
                    String[] fallbackLines = res.getDecompiledFunction().getC().split("\n", -1);
                    for (int i = 0; i < fallbackLines.length; i++) {
                        if (i > 0) pw.print(", ");
                        pw.print("{\"t\": \"" + esc(fallbackLines[i]) + "\", \"a\": []}");
                    }
                }

                pw.print("]}");
            }
            pw.println("\n]");
        } finally {
            decomp.dispose();
        }
    }
}
"""


class GhidraDecompiler:
    """Interfaccia headless verso Ghidra per estrarre C decompilato + BasicBlockModel CFG con cache SHA-256."""

    CACHE_SCHEMA = 3

    @staticmethod
    def compute_binary_sha256(binary_path: str) -> str:
        h = hashlib.sha256()
        with open(binary_path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    @classmethod
    def cache_path_for_binary(
        cls,
        binary_path: str,
        cache_dir: str | Path,
        profile_id: str = "standard",
    ) -> tuple[Path, str]:
        sha = cls.compute_binary_sha256(binary_path)
        pid = _sanitize_profile_id(profile_id)
        suffix = "" if pid == "standard" else f"_{pid}"
        return Path(cache_dir) / f"ghidra_cache_{sha[:16]}{suffix}.json", sha

    @classmethod
    def load_cached(
        cls,
        binary_path: str,
        cache_dir: str | Path | None,
        profile_id: str = "standard",
    ) -> list[dict] | None:
        if not cache_dir or not binary_path or not os.path.isfile(binary_path):
            return None
        try:
            cpath, sha = cls.cache_path_for_binary(binary_path, cache_dir, profile_id=profile_id)
            if not cpath.is_file():
                return None
            with open(cpath, "r", encoding="utf-8") as f:
                obj = json.load(f)
            if (
                isinstance(obj, dict)
                and obj.get("schema") == cls.CACHE_SCHEMA
                and obj.get("sha256") == sha
                and isinstance(obj.get("functions"), list)
            ):
                return obj["functions"]
        except (OSError, ValueError, TypeError):
            return None
        return None

    @classmethod
    def save_cache(
        cls,
        binary_path: str,
        cache_dir: str | Path | None,
        functions: list[dict],
        profile_id: str = "standard",
    ) -> Path | None:
        if not cache_dir or not binary_path or not os.path.isfile(binary_path):
            return None
        try:
            cdir = Path(cache_dir)
            cdir.mkdir(parents=True, exist_ok=True)
            cpath, sha = cls.cache_path_for_binary(binary_path, cdir, profile_id=profile_id)
            tmp_path = cpath.with_suffix(".json.tmp")
            payload = {
                "schema": cls.CACHE_SCHEMA,
                "sha256": sha,
                "profile_id": profile_id,
                "binary_name": os.path.basename(binary_path),
                "functions": functions,
            }
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False)
            os.replace(tmp_path, cpath)
            return cpath
        except OSError:
            return None

    @staticmethod
    def find_analyze_headless(custom_dir: str | None = None) -> str | None:
        candidates = []
        if custom_dir:
            cpath = Path(custom_dir).expanduser()
            candidates.append(cpath / "support" / "analyzeHeadless")
            candidates.append(cpath)
            # Gestisce anche la doppia cartella creata dall'estrazione dello zip (es. ghidra_12.x_.../ghidra_12.x_PUBLIC)
            for sub in sorted(glob.glob(str(cpath / "ghidra*" / "support" / "analyzeHeadless")), reverse=True):
                candidates.append(Path(sub))

        env_home = os.environ.get("GHIDRA_HOME")
        if env_home:
            candidates.append(Path(env_home) / "support" / "analyzeHeadless")

        in_path = shutil.which("analyzeHeadless")
        if in_path:
            candidates.append(Path(in_path))

        for pattern in (
            "/opt/ghidra*/support/analyzeHeadless",
            "/opt/ghidra*/ghidra*/support/analyzeHeadless",
            "/usr/share/ghidra*/support/analyzeHeadless",
            str(Path.home() / "ghidra*/support/analyzeHeadless"),
            str(Path.home() / "ghidra*/ghidra*/support/analyzeHeadless"),
            str(Path.home() / "Scaricati/ghidra*/support/analyzeHeadless"),
            str(Path.home() / "Scaricati/ghidra*/ghidra*/support/analyzeHeadless"),
            str(Path.home() / "Downloads/ghidra*/support/analyzeHeadless"),
            str(Path.home() / "Downloads/ghidra*/ghidra*/support/analyzeHeadless"),
        ):
            for match in sorted(glob.glob(pattern), reverse=True):
                candidates.append(Path(match))

        for path in candidates:
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
        return None

    @classmethod
    def decompile_binary(
        cls,
        binary_path: str,
        headless_bin: str,
        is_pie: bool = False,
        timeout: int = 120,
        cache_dir: str | Path | None = None,
        force_refresh: bool = False,
        profile: GhidraProfile | None = None,
    ) -> tuple[bool, list[dict] | str]:
        pid = profile.profile_id if profile else "standard"
        if cache_dir and not force_refresh:
            cached = cls.load_cached(binary_path, cache_dir, profile_id=pid)
            if cached is not None:
                return True, cached

        if not headless_bin or Path(headless_bin).name != "analyzeHeadless" or not os.path.isfile(headless_bin):
            # Tentativo di auto-recovery se il vecchio percorso salvato in settings.json è stato spostato/aggiornato
            recovered = cls.find_analyze_headless()
            if recovered:
                headless_bin = recovered
            else:
                bad_name = headless_bin or "(vuoto)"
                return False, (
                    f"Ghidra analyzeHeadless non trovato in:\n{bad_name}\n\n"
                    "Clicca 'Percorso…' accanto a Decompila e seleziona la cartella di Ghidra."
                )

        tmp_dir = tempfile.mkdtemp(prefix="ghidra_wb_")
        try:
            proj_dir = os.path.join(tmp_dir, "proj")
            script_dir = os.path.join(tmp_dir, "scripts")
            os.makedirs(proj_dir, exist_ok=True)
            os.makedirs(script_dir, exist_ok=True)

            script_path = os.path.join(script_dir, "ExportDecomp.java")
            out_json = os.path.join(tmp_dir, "decomp.json")

            with open(script_path, "w", encoding="utf-8") as f:
                f.write(GHIDRA_EXPORT_SCRIPT)

            pie_flag = "1" if is_pie else "0"
            p_flags = profile.to_cli_flags() if profile else ""
            cmd = [
                headless_bin,
                proj_dir,
                "tmp_proj",
                "-import", os.path.abspath(binary_path),
                "-overwrite",
                "-scriptPath", script_dir,
                "-postScript", "ExportDecomp.java", out_json, pie_flag, p_flags,
            ]

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if not os.path.isfile(out_json):
                combined = (proc.stdout + "\n" + proc.stderr).splitlines()
                err_lines = [l for l in combined if "ERROR" in l or "Exception" in l or "not a project" in l.lower()]
                details = "\n".join(err_lines[-10:] if err_lines else combined[-12:])
                return False, f"Decompilazione Ghidra fallita.\n{details}"

            with open(out_json, "r", encoding="utf-8") as f:
                data = json.load(f)

            if cache_dir and isinstance(data, list):
                cls.save_cache(binary_path, cache_dir, data, profile_id=pid)

            return True, data
        except subprocess.TimeoutExpired:
            return False, f"Timeout Ghidra superato ({timeout}s)."
        except Exception as exc:
            return False, f"Errore Ghidra: {exc}"
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    @staticmethod
    def normalize_ghidra_functions(payload: list[dict]) -> list[dict]:
        """Normalizza l'output JSON di ExportDecomp.java (indirizzi hex/int, righe C e BasicBlockModel CFG)."""
        normalized = []
        for fn in payload:
            rs_int = int(fn["rel_start"], 16) if isinstance(fn["rel_start"], str) else int(fn["rel_start"])
            re_int = int(fn["rel_end"], 16) if isinstance(fn["rel_end"], str) else int(fn["rel_end"])
            norm_lines = []
            for lo in fn.get("lines", []):
                addrs = []
                for x in lo.get("a", []):
                    try:
                        addrs.append(hex(int(x, 16) if isinstance(x, str) else int(x)))
                    except (ValueError, TypeError):
                        continue
                norm_lines.append({"t": lo.get("t", ""), "a": addrs})

            norm_blocks = []
            for blk in fn.get("blocks", []):
                try:
                    b_start = int(blk["start"], 16) if isinstance(blk["start"], str) else int(blk["start"])
                    b_end = int(blk["end"], 16) if isinstance(blk["end"], str) else int(blk["end"])
                except (KeyError, ValueError, TypeError):
                    continue
                succs = []
                for s in blk.get("succs", []):
                    try:
                        to_int = int(s["to"], 16) if isinstance(s["to"], str) else int(s["to"])
                    except (KeyError, ValueError, TypeError):
                        continue
                    kind = s.get("kind", "jmp")
                    if kind not in ("true", "false", "jmp"):
                        kind = "jmp"
                    succs.append({"to": to_int, "kind": kind})
                norm_blocks.append({"start": b_start, "end": b_end, "succs": succs})

            normalized.append({
                "name": fn["name"],
                "rel_start": hex(rs_int),
                "rel_end": hex(re_int),
                "rel_start_int": rs_int,
                "rel_end_int": re_int,
                "lines": norm_lines,
                "blocks": norm_blocks,
            })
        normalized.sort(key=lambda x: x["rel_start_int"])
        return normalized

    _C_COND_RE = re.compile(r"\b(?:if|while|for)\s*\(|==|!=|<=|>=|<(?!=)|>(?!=)")
    _C_CALL_RE = re.compile(r"\b(?!if\b|while\b|for\b|switch\b|return\b|sizeof\b|catch\b)[A-Za-z_][A-Za-z0-9_]*\s*\(")
    _CMP_MNEMS = frozenset({"cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd", "cmpsb", "cmpsw", "cmpsd", "cmpsq"})

    @classmethod
    def find_c_line_for_addr(cls, fn: dict, static_addr: int, static_prog=None) -> int | None:
        """Restituisce il numero di riga C (1-based) esatto per `static_addr` (exact -> range containment -> fallback ±16B)."""
        if not fn or static_addr is None:
            return None
        lines = fn.get("lines", [])
        if not lines:
            return None

        ins_mnem = ""
        if static_prog is not None:
            ins_obj = static_prog.insns_by_addr.get(int(static_addr))
            if ins_obj is not None:
                ins_mnem = (ins_obj.mnemonic or "").lower()

        def _sem_bonus(line_text: str) -> int:
            if not ins_mnem:
                return 0
            if ins_mnem == "call" and cls._C_CALL_RE.search(line_text):
                return 2
            if (ins_mnem in cls._CMP_MNEMS or ins_mnem.startswith("j")) and cls._C_COND_RE.search(line_text):
                return 2
            if ins_mnem in ("ret", "retn") and re.search(r"\breturn\b", line_text):
                return 2
            return 0

        exact_matches: list[tuple[int, int]] = []  # (score, l_idx)
        range_matches: list[tuple[int, int, int]] = []  # (span, -bonus, l_idx)
        addr_to_lines: dict[int, list[tuple[int, int]]] = {}  # addr -> [(bonus, l_idx), ...]
        near_matches: list[tuple[int, int, int, int]] = []  # (is_before, dist, -bonus, -l_idx)

        for l_idx, l_obj in enumerate(lines, start=1):
            l_txt = str(l_obj.get("t", ""))
            parsed_addrs: list[int] = []
            for a_hex in l_obj.get("a", []):
                try:
                    parsed_addrs.append(int(a_hex, 16))
                except ValueError:
                    continue
            if not parsed_addrs:
                continue
            bonus = _sem_bonus(l_txt)
            for a_int in parsed_addrs:
                addr_to_lines.setdefault(a_int, []).append((bonus, l_idx))
            if static_addr in parsed_addrs:
                exact_matches.append((bonus, l_idx))
                continue
            lo_a, hi_a = min(parsed_addrs), max(parsed_addrs)
            if lo_a <= static_addr <= hi_a:
                range_matches.append((hi_a - lo_a, -bonus, l_idx))
            for a_int in parsed_addrs:
                d = abs(a_int - static_addr)
                if d <= 16:
                    # Preferisce lo statement che segue (`a_int >= static_addr`, es. setup `mov/lea` -> `call`/`cmp`)
                    # invece dello statement sopra già concluso!
                    is_before = 0 if a_int >= static_addr else 1
                    near_matches.append((is_before, d, -bonus, -l_idx))

        if exact_matches:
            # Preferisce la riga con bonus semantico maggiore (e a parità l'ultima, non quella di setup sopra)
            exact_matches.sort(key=lambda x: (x[0], x[1]), reverse=True)
            return exact_matches[0][1]
        if range_matches:
            range_matches.sort()
            return range_matches[0][2]

        # Pass 3 (x86-64 statement forward-walk): le istruzioni `mov`/`lea`/`xor` di preparazione argomenti
        # appartengono alla `call`/`cmp` SUCCESSIVA, mai alla `call` precedente già conclusa!
        if static_prog is not None:
            fn_rec = static_prog.find_function_containing(int(static_addr))
            if fn_rec is not None and fn_rec.insn_addrs:
                try:
                    pos = fn_rec.insn_addrs.index(int(static_addr))
                except ValueError:
                    pos = -1
                if pos >= 0:
                    for step in range(1, 8):
                        if pos + step >= len(fn_rec.insn_addrs):
                            break
                        nxt_a = fn_rec.insn_addrs[pos + step]
                        if nxt_a in addr_to_lines:
                            hits = sorted(addr_to_lines[nxt_a], key=lambda x: (x[0], x[1]), reverse=True)
                            return hits[0][1]
                        nxt_ins = static_prog.insns_by_addr.get(nxt_a)
                        if nxt_ins is not None:
                            nm = (nxt_ins.mnemonic or "").lower()
                            if nm == "call" or nm.startswith("j") or nm in ("ret", "retn"):
                                break

        if near_matches:
            near_matches.sort()
            return -near_matches[0][3]
        return None

    @staticmethod
    def find_addrs_for_c_lines(fn: dict, start_line: int, end_line: int) -> list[int]:
        """Restituisce gli indirizzi statici ordinati associati alle righe C [start_line..end_line] (1-based)."""
        if not fn:
            return []
        lines = fn.get("lines", [])
        if not lines:
            return []
        lo = max(1, min(int(start_line), len(lines)))
        hi = max(lo, min(int(end_line), len(lines)))

        def _extract(idx_1based: int) -> list[int]:
            out: list[int] = []
            for a_hex in lines[idx_1based - 1].get("a", []):
                try:
                    out.append(int(a_hex, 16))
                except ValueError:
                    continue
            return out

        addrs: list[int] = []
        seen: set[int] = set()
        for ln in range(lo, hi + 1):
            for a in _extract(ln):
                if a not in seen:
                    seen.add(a)
                    addrs.append(a)
        if addrs:
            return addrs

        for delta in (1, -1, 2, -2):
            cand = lo + delta
            if 1 <= cand <= len(lines):
                found = _extract(cand)
                if found:
                    return found
        return []

    @classmethod
    def find_best_addr_for_c_line(
        cls,
        fn: dict,
        start_line: int,
        end_line: int | None = None,
        static_prog=None,
    ) -> int | None:
        """Sceglie l'istruzione Assembly ESATTA corrispondente alla riga C (es. `call` o `cmp`, non la `mov`/`lea` sopra)."""
        hi_line = start_line if end_line is None else end_line
        addrs = cls.find_addrs_for_c_lines(fn, start_line, hi_line)
        if not addrs:
            return None
        if static_prog is None:
            return addrs[-1]

        lines = fn.get("lines", [])
        lo = max(1, min(int(start_line), len(lines)))
        hi = max(lo, min(int(hi_line), len(lines)))
        c_text = " ".join(str(lines[i - 1].get("t", "")) for i in range(lo, hi + 1))

        # Costruisce la finestra di istruzioni coperte dalla riga C + lookahead breve (fino a 3 setup insn nella stessa funzione)
        sorted_addrs = sorted(addrs)
        cand_addrs: list[int] = list(sorted_addrs)
        seen_c = set(cand_addrs)
        fn_rec = static_prog.find_function_containing(sorted_addrs[0])
        if fn_rec is not None and fn_rec.insn_addrs:
            lo_a, hi_a = sorted_addrs[0], sorted_addrs[-1]
            hi_idx = -1
            for idx, a in enumerate(fn_rec.insn_addrs):
                if lo_a <= a <= hi_a:
                    if a not in seen_c:
                        seen_c.add(a)
                        cand_addrs.append(a)
                    hi_idx = idx
            if hi_idx >= 0:
                for step in range(1, 4):
                    if hi_idx + step >= len(fn_rec.insn_addrs):
                        break
                    nxt_a = fn_rec.insn_addrs[hi_idx + step]
                    if nxt_a not in seen_c:
                        seen_c.add(nxt_a)
                        cand_addrs.append(nxt_a)
                    nxt_ins = static_prog.insns_by_addr.get(nxt_a)
                    if nxt_ins is not None:
                        nm = (nxt_ins.mnemonic or "").lower()
                        if nm == "call" or nm in cls._CMP_MNEMS or nm.startswith("j") or nm in ("ret", "retn"):
                            break

        cand_addrs.sort()
        cands = [(a, static_prog.insns_by_addr.get(a)) for a in cand_addrs]
        cands = [(a, ins) for a, ins in cands if ins is not None]
        if not cands:
            return sorted_addrs[-1]

        is_cond = bool(cls._C_COND_RE.search(c_text))
        is_call = bool(cls._C_CALL_RE.search(c_text))
        is_ret = bool(re.search(r"\breturn\b", c_text))

        # 1. Riga di confronto / condizione (if, while, ==, !=, <, >): centra su `cmp`/`test` (non sulla `mov` sopra!)
        if is_cond:
            for a, ins in cands:
                if (ins.mnemonic or "").lower() in cls._CMP_MNEMS:
                    return a
            # Se il confronto è sul valore di ritorno di una call nella stessa if (es. `if (strcmp(...) == 0)`):
            if is_call:
                for a, ins in cands:
                    if (ins.mnemonic or "").lower() == "call":
                        return a
            for a, ins in cands:
                if (ins.mnemonic or "").lower().startswith("j"):
                    return a

        # 2. Riga di chiamata a funzione (es. `puts("hi")`): centra sulla `call` (non sulla `lea rdi` sopra!)
        if is_call:
            for a, ins in cands:
                if (ins.mnemonic or "").lower() == "call":
                    return a

        # 3. Riga di return: centra su `ret` se presente nella finestra della riga
        if is_ret:
            for a, ins in cands:
                if (ins.mnemonic or "").lower() in ("ret", "retn") and a in sorted_addrs:
                    return a

        # 4. Default: preferisci l'ultima istruzione della riga C (es. store/ALU invece del caricamento registro iniziale)
        return sorted_addrs[-1]
