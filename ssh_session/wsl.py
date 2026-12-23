"""WSL: a YubiKey that stays plugged in to Windows.

WSL sees no USB device, but it can run Windows programs. Two of them stand in
for the USB access:

  ykman.exe           (YubiKey Manager) lists the YubiKeys Windows sees.
  ssh-sk-helper.exe   (Windows OpenSSH) signs. ssh-keygen hands every FIDO
                      operation to a helper program, SSH_SK_HELPER names it,
                      and Linux and Windows OpenSSH speak the same protocol.

Windows asks for the PIN and the touch in its own dialog. ssh-keygen would ask
for the PIN in the terminal first and pass it on; a real signing made that way
failed (Windows OpenSSH 9.5, 2026-12-23) and one with no PIN passed on worked,
so ssh-keygen is given an empty answer and the PIN goes to Windows alone.

A YubiKey attached to WSL with usbipd is a hidraw device there; then Linux's
own tools reach it and nothing here applies.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

PROC_VERSION = Path("/proc/version")
HIDRAW = Path("/sys/class/hidraw")
YUBICO = "00001050"  # the USB vendor, as HID_ID in a device's uevent spells it
# An OpenSSH installed on purpose before the one that comes with Windows.
HELPERS = (Path("/mnt/c/Program Files/OpenSSH/ssh-sk-helper.exe"),
           Path("/mnt/c/Windows/System32/OpenSSH/ssh-sk-helper.exe"))
YKMAN = Path("/mnt/c/Program Files/Yubico/YubiKey Manager/ykman.exe")


def is_wsl() -> bool:
    try:
        return "microsoft" in PROC_VERSION.read_text().lower()
    except OSError:
        return False


def attached() -> bool:
    """Whether a YubiKey is attached to WSL itself (usbipd)."""
    for uevent in HIDRAW.glob("*/device/uevent"):
        try:
            if YUBICO in uevent.read_text().upper():
                return True
        except OSError:
            continue
    return False


def uses_windows() -> bool:
    """Whether a YubiKey is to be reached through Windows: in WSL, with none attached by usbipd."""
    return is_wsl() and not attached()


def helper() -> str | None:
    """Windows' FIDO helper: the one SSH_SK_HELPER already names, else the first installed."""
    return os.environ.get("SSH_SK_HELPER") or next((str(p) for p in HELPERS if p.exists()), None)


def ykman() -> str | None:
    return shutil.which("ykman.exe") or (str(YKMAN) if YKMAN.exists() else None)


def missing() -> str:
    """What this WSL lacks to reach a YubiKey through Windows, "" when nothing (or not WSL)."""
    if not uses_windows():
        return ""
    if not ykman():
        return f"WSL finds a YubiKey through Windows' YubiKey Manager, and there is no ykman.exe on PATH or at {YKMAN}"
    if not helper():
        return f"WSL signs through Windows' OpenSSH, and there is no ssh-sk-helper.exe ({' or '.join(map(str, HELPERS))})"
    return ""


def signs_through_windows(ca: Path) -> bool:
    """Whether signing with CA goes to Windows: only a key on a YubiKey does, not a software CA."""
    if not uses_windows() or not helper():
        return False
    pub = ca.with_name(ca.name + ".pub")
    return not pub.exists() or pub.read_text().startswith("sk-")


def signing_env(ca: Path) -> dict[str, str] | None:
    """The environment for the ssh-keygen that signs with CA; None leaves it as it is."""
    if not signs_through_windows(ca):
        return None
    # `true` prints nothing: the empty PIN that makes Windows ask for it.
    return {**os.environ, "SSH_SK_HELPER": helper() or "", "SSH_ASKPASS": shutil.which("true") or "/bin/true",
            "SSH_ASKPASS_REQUIRE": "force"}
