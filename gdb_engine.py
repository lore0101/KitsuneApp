import errno
import os
import pty
import queue
import select
import shutil
import subprocess
import threading
from pathlib import Path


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

    def start_session(self, binary_path: str) -> tuple[bool, str]:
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

            for cmd in (
                "set pagination off",
                "set confirm off",
                "set style enabled off",
                "set disassembly-flavor intel",
                "set print pretty on",
                f"set inferior-tty {self.pty_name}",
            ):
                self.send_raw(cmd)

            return True, f"GDB avviato su {Path(binary_path).name} (TTY programma: {self.pty_name})"
        except Exception as exc:
            self.stop_session()
            return False, f"Impossibile avviare GDB: {exc}"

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

    def send_program_input(self, text: str):
        """Invia input direttamente allo STDIN del programma debuggato tramite il suo PTY."""
        with self.lock:
            if self.alive and self.pty_master is not None:
                try:
                    os.write(self.pty_master, (text + "\n").encode("utf-8"))
                except OSError as exc:
                    self.prog_io_queue.put(f"\n[ERRORE STDIN] {exc}\n")

    def stop_session(self):
        self.alive = False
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