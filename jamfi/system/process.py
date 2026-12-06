"""Safe subprocess helpers with process-group isolation and bounded teardown."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import time
from collections.abc import Sequence
from threading import Event


class CommandError(RuntimeError):
    def __init__(self, cmd: Sequence[str], returncode: int, stderr: str = "") -> None:
        self.cmd = list(cmd)
        self.returncode = returncode
        self.stderr = stderr.strip()
        super().__init__(f"Command {' '.join(cmd)!r} exited with {returncode}: {self.stderr or 'no stderr'}")


def run_cmd(
    cmd: Sequence[str],
    *,
    timeout: float = 15.0,
    check: bool = False,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a short-lived command, capturing output with a hard timeout."""
    try:
        proc = subprocess.run(
            list(cmd),
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise CommandError(cmd, 127, f"{cmd[0]}: command not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise CommandError(cmd, 124, f"timed out after {timeout}s") from exc
    if check and proc.returncode != 0:
        raise CommandError(cmd, proc.returncode, proc.stderr or proc.stdout)
    return proc


def popen_group(
    cmd: Sequence[str],
    *,
    stdout: int | None = subprocess.DEVNULL,
    stderr: int | None = subprocess.DEVNULL,
) -> subprocess.Popen[bytes]:
    """Start a long-lived tool in its own session/process group so teardown never orphans children."""
    return subprocess.Popen(
        list(cmd),
        stdout=stdout,
        stderr=stderr,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )


def terminate_group(
    proc: subprocess.Popen[bytes] | None,
    *,
    sig: int = signal.SIGINT,
    grace: float = 1.5,
) -> None:
    """Signal a process group gracefully (SIGINT → SIGTERM → SIGKILL) within bounded time."""
    if proc is None or proc.poll() is not None:
        return
    try:
        pgid = os.getpgid(proc.pid)
    except ProcessLookupError:
        return

    def _send(signal_num: int) -> None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pgid, signal_num)

    _send(sig)
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.05)
    _send(signal.SIGTERM)
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        _send(signal.SIGKILL)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=1.0)


def interruptible_sleep(seconds: float, stop_event: Event | None = None, quantum: float = 0.2) -> bool:
    """Sleep in short slices so Ctrl+C/stop events abort immediately. Returns True if stopped early."""
    deadline = time.monotonic() + max(0.0, seconds)
    while time.monotonic() < deadline:
        if stop_event is not None and stop_event.is_set():
            return True
        time.sleep(min(quantum, max(0.0, deadline - time.monotonic())))
    return False
