import glob
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

GHIDRA_EXPORT_SCRIPT = r"""
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompInterface;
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

        DecompInterface decomp = new DecompInterface();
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

                DecompileResults res = decomp.decompileFunction(f, 20, monitor);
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

    CACHE_SCHEMA = 2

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
    def cache_path_for_binary(cls, binary_path: str, cache_dir: str | Path) -> tuple[Path, str]:
        sha = cls.compute_binary_sha256(binary_path)
        return Path(cache_dir) / f"ghidra_cache_{sha[:16]}.json", sha

    @classmethod
    def load_cached(cls, binary_path: str, cache_dir: str | Path | None) -> list[dict] | None:
        if not cache_dir or not binary_path or not os.path.isfile(binary_path):
            return None
        try:
            cpath, sha = cls.cache_path_for_binary(binary_path, cache_dir)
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
    def save_cache(cls, binary_path: str, cache_dir: str | Path | None, functions: list[dict]) -> Path | None:
        if not cache_dir or not binary_path or not os.path.isfile(binary_path):
            return None
        try:
            cdir = Path(cache_dir)
            cdir.mkdir(parents=True, exist_ok=True)
            cpath, sha = cls.cache_path_for_binary(binary_path, cdir)
            tmp_path = cpath.with_suffix(".json.tmp")
            payload = {
                "schema": cls.CACHE_SCHEMA,
                "sha256": sha,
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
            candidates.append(Path(custom_dir) / "support" / "analyzeHeadless")
            candidates.append(Path(custom_dir))

        env_home = os.environ.get("GHIDRA_HOME")
        if env_home:
            candidates.append(Path(env_home) / "support" / "analyzeHeadless")

        in_path = shutil.which("analyzeHeadless")
        if in_path:
            candidates.append(Path(in_path))

        for pattern in (
            "/opt/ghidra*/support/analyzeHeadless",
            "/usr/share/ghidra*/support/analyzeHeadless",
            str(Path.home() / "ghidra*/support/analyzeHeadless"),
            str(Path.home() / "Scaricati/ghidra*/support/analyzeHeadless"),
            str(Path.home() / "Downloads/ghidra*/support/analyzeHeadless"),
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
    ) -> tuple[bool, list[dict] | str]:
        if cache_dir and not force_refresh:
            cached = cls.load_cached(binary_path, cache_dir)
            if cached is not None:
                return True, cached

        if not headless_bin or Path(headless_bin).name != "analyzeHeadless":
            bad_name = Path(headless_bin).name if headless_bin else "(vuoto)"
            return False, f"File non valido: serve 'support/analyzeHeadless', non '{bad_name}'."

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
            cmd = [
                headless_bin,
                proj_dir,
                "tmp_proj",
                "-import", os.path.abspath(binary_path),
                "-overwrite",
                "-scriptPath", script_dir,
                "-postScript", "ExportDecomp.java", out_json, pie_flag,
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
                cls.save_cache(binary_path, cache_dir, data)

            return True, data
        except subprocess.TimeoutExpired:
            return False, f"Timeout Ghidra superato ({timeout}s)."
        except Exception as exc:
            return False, f"Errore Ghidra: {exc}"
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
