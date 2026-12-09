from __future__ import annotations

import glob
import os
import queue
import shlex
import shutil
import signal
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ProtonRuntime:
    kind: str            # "proton" | "wine"
    name: str            # es. "Proton - Experimental" | "GE-Proton9-20" | "System Wine"
    winedbg_bin: str     # percorso eseguibile winedbg
    wine_bin: str        # percorso eseguibile wine / wine64
    root_dir: str        # cartella radice Proton o bin dir Wine
    lib_dirs: tuple[str, ...] = ()


class ProtonRunner:
    """
    Layer di traduzione Windows -> Linux tramite Valve Proton (o Wine di sistema).
    Avvia l'eseguibile Windows (.exe) sospeso tramite `winedbg --gdb --no-start --port <PORT>`
    in un WINEPREFIX isolato, esponendo un GDB Remote Server locale a cui Kitsune si collega.
    """

    def __init__(self) -> None:
        self.proc: subprocess.Popen | None = None
        self.port: int | None = None
        self.runtime: ProtonRuntime | None = None
        self._alive: bool = False

    @classmethod
    def _inspect_candidate_path(cls, raw_path: str | Path) -> ProtonRuntime | None:
        p = Path(raw_path).expanduser()
        if not p.exists():
            return None

        # Se l'utente ha selezionato direttamente un eseguibile (winedbg, wine, wine64 o script proton)
        if p.is_file():
            if p.name == "proton":
                return cls._inspect_candidate_path(p.parent)
            if p.name in ("winedbg", "wine", "wine64") and os.access(p, os.X_OK):
                bin_dir = p.parent
                wdbg = bin_dir / "winedbg"
                wine = bin_dir / "wine64" if (bin_dir / "wine64").is_file() else (bin_dir / "wine")
                if not wdbg.is_file() or not os.access(wdbg, os.X_OK):
                    return None
                # Verifica se fa parte di una struttura Proton (<root>/files/bin/winedbg)
                is_proton = bin_dir.parent.name in ("files", "dist")
                root_dir = bin_dir.parent.parent if is_proton else bin_dir
                lib_dirs = tuple(
                    str(d) for d in (bin_dir.parent / "lib64", bin_dir.parent / "lib") if d.is_dir()
                )
                return ProtonRuntime(
                    kind="proton" if is_proton else "wine",
                    name=root_dir.name if is_proton else "System Wine",
                    winedbg_bin=str(wdbg),
                    wine_bin=str(wine if wine.is_file() else wdbg),
                    root_dir=str(root_dir),
                    lib_dirs=lib_dirs,
                )
            return None

        # Cartella Proton (<dir>/files/bin/winedbg o <dir>/dist/bin/winedbg) oppure bin dir Wine
        for sub in ("files/bin", "dist/bin", "bin", "."):
            bdir = (p / sub).resolve()
            wdbg = bdir / "winedbg"
            if wdbg.is_file() and os.access(wdbg, os.X_OK):
                wine = bdir / "wine64" if (bdir / "wine64").is_file() else (bdir / "wine")
                is_proton = sub in ("files/bin", "dist/bin") or (p / "proton").is_file()
                lib_base = bdir.parent
                lib_dirs = tuple(
                    str(d) for d in (lib_base / "lib64", lib_base / "lib") if d.is_dir()
                )
                return ProtonRuntime(
                    kind="proton" if is_proton else "wine",
                    name=p.name if is_proton else "System Wine",
                    winedbg_bin=str(wdbg),
                    wine_bin=str(wine if wine.is_file() else wdbg),
                    root_dir=str(p.resolve()),
                    lib_dirs=lib_dirs,
                )
        return None

    @classmethod
    def list_runtimes(cls, custom_path: str | None = None) -> list[ProtonRuntime]:
        """Elenca tutti i runtime Proton (Steam / GE-Proton / Flatpak) e Wine disponibili, dando priorità a Proton."""
        found: list[ProtonRuntime] = []
        seen_bins: set[str] = set()

        def _add(cand: str | Path | None) -> None:
            if not cand:
                return
            rt = cls._inspect_candidate_path(cand)
            if rt is None:
                return
            key = os.path.realpath(rt.winedbg_bin)
            if key not in seen_bins:
                seen_bins.add(key)
                found.append(rt)

        # 1. Eventuale percorso personalizzato scelto dall'utente
        if custom_path:
            _add(custom_path)

        # 2. Valve Proton / GE-Proton (Steam nativo, Flatpak, variabili ambiente) con priorità su Wine di sistema
        env_p = os.environ.get("PROTON_PATH") or os.environ.get("STEAM_COMPAT_CLIENT_INSTALL_PATH")
        if env_p:
            _add(env_p)

        home = Path.home()
        proton_globs = (
            str(home / ".steam/root/steamapps/common/Proton*"),
            str(home / ".local/share/Steam/steamapps/common/Proton*"),
            str(home / ".steam/steam/steamapps/common/Proton*"),
            str(home / ".steam/root/compatibilitytools.d/*"),
            str(home / ".local/share/Steam/compatibilitytools.d/*"),
            str(home / ".steam/steam/compatibilitytools.d/*"),
            str(home / ".var/app/com.valvesoftware.Steam/.local/share/Steam/steamapps/common/Proton*"),
            str(home / ".var/app/com.valvesoftware.Steam/.local/share/Steam/compatibilitytools.d/*"),
            "/usr/share/steam/compatibilitytools.d/*",
            "/opt/proton*",
        )
        proton_cands: list[str] = []
        for pat in proton_globs:
            proton_cands.extend(glob.glob(pat))

        # Ordina mettendo "Experimental" e le versioni più recenti (es. Proton 11, 10, 9) in cima
        def _sort_key(p: str) -> tuple[int, str]:
            name = Path(p).name.lower()
            is_exp = 1 if "experimental" in name else 0
            return (is_exp, name)

        for match in sorted(proton_cands, key=_sort_key, reverse=True):
            _add(match)

        # 3. Fallback a Wine di sistema (/usr/bin/winedbg)
        sys_wdbg = shutil.which("winedbg")
        if sys_wdbg:
            _add(sys_wdbg)

        return found

    @classmethod
    def find_runtime(cls, custom_path: str | None = None) -> ProtonRuntime | None:
        """Restituisce il miglior runtime disponibile (priorità: custom -> Steam Proton -> System Wine)."""
        rts = cls.list_runtimes(custom_path)
        return rts[0] if rts else None

    @staticmethod
    def build_env(runtime: ProtonRuntime, prefix_dir: str | Path) -> dict[str, str]:
        env = dict(os.environ)
        pfx = Path(prefix_dir).resolve()
        pfx.mkdir(parents=True, exist_ok=True)
        env["WINEPREFIX"] = str(pfx)
        env["WINEDEBUG"] = "-all"
        env["LC_ALL"] = "C"
        env["LANG"] = "C"

        bin_dir = str(Path(runtime.winedbg_bin).parent)
        old_path = env.get("PATH", "")
        env["PATH"] = f"{bin_dir}:{old_path}" if old_path else bin_dir

        if runtime.lib_dirs:
            old_ld = env.get("LD_LIBRARY_PATH", "")
            joined = ":".join(runtime.lib_dirs)
            env["LD_LIBRARY_PATH"] = f"{joined}:{old_ld}" if old_ld else joined

        return env

    @staticmethod
    def _pick_free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    @staticmethod
    def _is_port_listening_proc(port: int) -> bool:
        """
        Controlla passivamente in /proc/net/tcp e /proc/net/tcp6 se `port` è in stato LISTEN (0A),
        SENZA aprire connessioni TCP (fondamentale perché `winedbg --gdb` accetta una sola connessione!).
        """
        port_hex = f":{port:04X}"
        for proc_file in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(proc_file, "r", encoding="utf-8") as f:
                    next(f, None)  # salta intestazione
                    for line in f:
                        parts = line.split()
                        if len(parts) >= 4 and parts[1].endswith(port_hex) and parts[3] == "0A":
                            return True
            except OSError:
                continue
        return False

    @classmethod
    def _wait_for_port(cls, port: int, proc: subprocess.Popen, timeout: float = 25.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return False
            if cls._is_port_listening_proc(port):
                # Breve margine di assestamento prima che GDB esegua target remote
                time.sleep(0.15)
                return True
            time.sleep(0.12)
        return False

    def start_gdb_server(
        self,
        binary_path: str,
        runtime: ProtonRuntime,
        prefix_dir: str | Path,
        args: str = "",
        prog_io_queue: queue.Queue | None = None,
        timeout: float = 25.0,
    ) -> tuple[bool, int | str]:
        self.stop()
        try:
            port = self._pick_free_port()
            env = self.build_env(runtime, prefix_dir)
            extra_args = shlex.split(args) if args.strip() else []
            cmd = [
                runtime.winedbg_bin,
                "--gdb",
                "--no-start",
                "--port",
                str(port),
                os.path.abspath(binary_path),
                *extra_args,
            ]
            self.proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
                start_new_session=True,
            )
            self.port = port
            self.runtime = runtime
            self._alive = True

            if prog_io_queue is not None and self.proc.stdout is not None:
                threading.Thread(
                    target=self._stream_output,
                    args=(self.proc.stdout, prog_io_queue),
                    daemon=True,
                    name="Proton-IO-Reader",
                ).start()

            if not self._wait_for_port(port, self.proc, timeout=timeout):
                rc = self.proc.poll()
                self.stop()
                return False, (
                    f"{runtime.name} (winedbg --gdb) non ha aperto la porta {port} entro {timeout:.0f}s "
                    f"(exit code: {rc})."
                )
            return True, port
        except Exception as exc:
            self.stop()
            return False, f"Errore avvio Proton/Wine ({runtime.name}): {exc}"

    def _stream_output(self, stream, out_q: queue.Queue) -> None:
        try:
            while self._alive:
                chunk = stream.readline()
                if not chunk:
                    break
                out_q.put(chunk.decode("utf-8", errors="replace"))
        except Exception:
            pass

    def send_stdin(self, text: str) -> None:
        if self._alive and self.proc and self.proc.stdin:
            try:
                self.proc.stdin.write((text + "\n").encode("utf-8"))
                self.proc.stdin.flush()
            except OSError:
                pass

    def stop(self) -> None:
        self._alive = False
        if self.proc is not None:
            for s in (self.proc.stdin, self.proc.stdout):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                self.proc.wait(timeout=1.5)
            except Exception:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                    self.proc.wait(timeout=1.0)
                except Exception:
                    pass
            self.proc = None
        self.port = None
