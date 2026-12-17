import errno
import os
import pty
import queue
import select
import shutil
import signal
import subprocess
import threading
from pathlib import Path

from other_tools.proton_engine import ProtonRunner, ProtonRuntime


class GdbController:
    """
    Gestisce GDB e un terminale virtuale (PTY) dedicato al programma analizzato.
    Un unico thread I/O legge entrambi i flussi tramite select() senza mai bloccare la GUI.
    """

    M_EOF_SENTINEL = "===GUI_GDB_EOF==="

    def __init__(self, gdb_queue: queue.Queue, prog_io_queue: queue.Queue):
        self.proc = None
        self.gdb_queue = gdb_queue
        self.prog_io_queue = prog_io_queue
        self.pty_master = None
        self.pty_slave = None
        self.pty_name = None
        self.lock = threading.Lock()
        self.alive = False
        self.proton_runner: ProtonRunner | None = None
        self.is_remote_proton: bool = False

    def start_session(self, binary_path: str, extra_lib_dirs: list[str] | None = None) -> tuple[bool, str]:
        if shutil.which("gdb") is None:
            return False, "GDB non trovato. Installa con: sudo dnf install gdb"

        self.stop_session()
        try:
            self.pty_master, self.pty_slave = pty.openpty()
            self.pty_name = os.ttyname(self.pty_slave)

            env = dict(os.environ)
            env["LC_ALL"] = "C"
            env["LANG"] = "C"

            # Pipe binarie non bufferizzate per compatibilità totale con select()
            self.proc = subprocess.Popen(
                ["gdb", "-q", "-nx", "-iex", "set debuginfod enabled off", binary_path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                env=env,
            )
            self.alive = True
            threading.Thread(target=self._io_loop, daemon=True, name="GDB-PTY-Reader").start()

            init_cmds = [
                "set pagination off",
                "set confirm off",
                "set style enabled off",
                "set disassembly-flavor intel",
                "set print pretty on",
                f"set inferior-tty {self.pty_name}",
            ]
            clean_dirs = [d for d in (extra_lib_dirs or []) if d and os.path.isdir(d)]
            if clean_dirs:
                joined = ":".join(clean_dirs)
                # Imposta LD_LIBRARY_PATH SOLO sul programma debuggato (non su GDB stesso, evitando crash con libc custom!)
                init_cmds.append(f"set environment LD_LIBRARY_PATH {joined}")
                init_cmds.append(f"set solib-search-path {joined}")

            for cmd in init_cmds:
                self.send_raw(cmd)

            lib_note = f" | LD_LIBRARY_PATH={len(clean_dirs)} dir" if clean_dirs else ""
            return True, f"GDB avviato su {Path(binary_path).name} (TTY programma: {self.pty_name}{lib_note})"
        except Exception as exc:
            self.stop_session()
            return False, f"Impossibile avviare GDB: {exc}"

    def start_proton_session(
        self,
        binary_path: str,
        runtime: ProtonRuntime,
        prefix_dir: str | Path,
        is_64bit: bool = True,
        args: str = "",
    ) -> tuple[bool, str]:
        """Avvia un eseguibile Windows PE sotto Proton/Wine (winedbg --gdb) e collega GDB via target remote."""
        if shutil.which("gdb") is None:
            return False, "GDB non trovato. Installa con: sudo dnf install gdb"

        self.stop_session()
        runner = ProtonRunner()
        ok_srv, port_or_err = runner.start_gdb_server(
            binary_path=binary_path,
            runtime=runtime,
            prefix_dir=prefix_dir,
            args=args,
            prog_io_queue=self.prog_io_queue,
        )
        if not ok_srv:
            return False, str(port_or_err)

        port = int(port_or_err)
        self.proton_runner = runner
        self.is_remote_proton = True

        try:
            env = dict(os.environ)
            env["LC_ALL"] = "C"
            env["LANG"] = "C"

            self.proc = subprocess.Popen(
                ["gdb", "-q", "-nx", "-iex", "set debuginfod enabled off"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                env=env,
            )
            self.alive = True
            threading.Thread(target=self._io_loop, daemon=True, name="GDB-Proton-Reader").start()

            arch = "i386:x86-64" if is_64bit else "i386"
            abs_bin = os.path.abspath(binary_path)
            for cmd in (
                "set pagination off",
                "set confirm off",
                "set style enabled off",
                "set disassembly-flavor intel",
                "set print pretty on",
                "set breakpoint pending on",
                "set breakpoint always-inserted off",
                "set auto-solib-add on",
                "set remote hardware-breakpoint-limit 4",
                "set remote hardware-watchpoint-limit 4",
                f"set architecture {arch}",
                f'file "{abs_bin}"',
                f"target remote 127.0.0.1:{port}",
            ):
                self.send_raw(cmd)

            return True, (
                f"GDB collegato via {runtime.name} (winedbg --gdb 127.0.0.1:{port}) "
                f"su {Path(binary_path).name}"
            )
        except Exception as exc:
            self.stop_session()
            return False, f"Impossibile collegare GDB a Proton/Wine: {exc}"

    def start_remote_session(
        self,
        binary_path: str,
        host_port: str,
        is_64bit: bool = True,
    ) -> tuple[bool, str]:
        """Collega GDB direttamente a un server remoto (es. Windows gdbserver.exe, VM o QEMU) senza Wine."""
        if shutil.which("gdb") is None:
            return False, "GDB non trovato. Installa con: sudo dnf install gdb"
        target = (host_port or "").strip()
        if not target or ":" not in target:
            return False, "Specifica un target nel formato host:porta (es. 192.168.1.50:1234)."

        self.stop_session()
        self.proton_runner = None
        self.is_remote_proton = True

        try:
            env = dict(os.environ)
            env["LC_ALL"] = "C"
            env["LANG"] = "C"
            self.proc = subprocess.Popen(
                ["gdb", "-q", "-nx", "-iex", "set debuginfod enabled off"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                env=env,
            )
            self.alive = True
            threading.Thread(target=self._io_loop, daemon=True, name="GDB-Remote-Reader").start()

            arch = "i386:x86-64" if is_64bit else "i386"
            abs_bin = os.path.abspath(binary_path)
            for cmd in (
                "set pagination off",
                "set confirm off",
                "set style enabled off",
                "set disassembly-flavor intel",
                "set print pretty on",
                "set breakpoint pending on",
                "set breakpoint always-inserted off",
                "set auto-solib-add on",
                "set remote hardware-breakpoint-limit 4",
                "set remote hardware-watchpoint-limit 4",
                f"set architecture {arch}",
                f'file "{abs_bin}"',
                f"target remote {target}",
            ):
                self.send_raw(cmd)
            return True, f"GDB collegato in remoto a {target} su {Path(binary_path).name}"
        except Exception as exc:
            self.stop_session()
            return False, f"Impossibile collegare GDB a {target}: {exc}"

    def _io_loop(self):
        gdb_fd = self.proc.stdout.fileno()
        gdb_buf = b""

        while self.alive and self.proc:
            watch_fds = [gdb_fd]
            if self.pty_master is not None:
                watch_fds.append(self.pty_master)

            try:
                readable, _, _ = select.select(watch_fds, [], [], 0.05)
            except (OSError, ValueError):
                break

            for fd in readable:
                if fd == gdb_fd:
                    try:
                        chunk = os.read(gdb_fd, 4096)
                    except OSError:
                        chunk = b""
                    if not chunk:
                        was_alive = self.alive
                        self.alive = False
                        if was_alive:
                            if gdb_buf:
                                self.gdb_queue.put(gdb_buf.decode("utf-8", errors="replace") + "\n")
                            self.gdb_queue.put(f"{self.M_EOF_SENTINEL}\n")
                        break
                    gdb_buf += chunk
                    while b"\n" in gdb_buf:
                        line_bytes, gdb_buf = gdb_buf.split(b"\n", 1)
                        self.gdb_queue.put(line_bytes.decode("utf-8", errors="replace") + "\n")

                elif fd == self.pty_master:
                    try:
                        p_chunk = os.read(self.pty_master, 4096)
                        if p_chunk:
                            self.prog_io_queue.put(p_chunk.decode("utf-8", errors="replace"))
                    except OSError as exc:
                        if exc.errno != errno.EIO:
                            pass

    def send_raw(self, command: str):
        # Sanifica eventuali caratteri nulli accidentali
        clean_cmd = command.replace("\x00", "")
        with self.lock:
            if self.alive and self.proc and self.proc.stdin:
                try:
                    self.proc.stdin.write((clean_cmd + "\n").encode("utf-8"))
                    self.proc.stdin.flush()
                except (BrokenPipeError, OSError) as exc:
                    self.alive = False
                    self.gdb_queue.put(f"[ERRORE INVIO GDB] {exc}\n")
                    self.gdb_queue.put(f"{self.M_EOF_SENTINEL}\n")

    def send_python_json(self, marker_start: str, marker_end: str, py_body: str):
        """Invia uno script Python strutturato a GDB con output JSON incorniciato."""
        from .mi_parser import GdbMIParser

        cmd = GdbMIParser.build_python_json_command(marker_start, marker_end, py_body)
        self.send_raw(cmd)

    def interrupt(self) -> bool:
        """Invia SIGINT a GDB per mettere in pausa un programma in esecuzione (es. bloccato in libc o loop)."""
        with self.lock:
            if self.alive and self.proc and self.proc.poll() is None:
                try:
                    os.kill(self.proc.pid, signal.SIGINT)
                    return True
                except OSError:
                    return False
        return False

    def send_program_input(self, text: str):
        """Invia input direttamente allo STDIN del programma debuggato tramite il suo PTY o Proton/Wine."""
        with self.lock:
            if self.is_remote_proton and self.proton_runner is not None:
                self.proton_runner.send_stdin(text)
                return
            if self.alive and self.pty_master is not None:
                try:
                    os.write(self.pty_master, (text + "\n").encode("utf-8"))
                except OSError as exc:
                    self.prog_io_queue.put(f"\n[ERRORE STDIN] {exc}\n")

    def stop_session(self):
        self.alive = False
        self.is_remote_proton = False
        if self.proton_runner is not None:
            try:
                self.proton_runner.stop()
            except Exception:
                pass
            self.proton_runner = None
        if self.proc:
            for stream in (self.proc.stdin, self.proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                self.proc.terminate()
                self.proc.wait(timeout=1)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=1)
                except Exception:
                    pass
            self.proc = None

        for attr in ("pty_master", "pty_slave"):
            fd = getattr(self, attr)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, attr, None)