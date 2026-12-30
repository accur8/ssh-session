"""How this machine reaches a YubiKey: the one place that knows one kind of
machine from another. Everything else asks this_machine().

  Machine  the YubiKey is on this machine's own USB, for ykman and ssh-keygen
           to reach directly (macOS, Linux).
  Wsl      the YubiKey stays plugged in to Windows, and Windows' programs reach it.

A machine that needs something else is another subclass here, chosen in
this_machine().
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


class Machine:
    """A machine whose own tools reach the YubiKey."""

    def ykman(self) -> str | None:
        """The program that lists YubiKeys, or None when this machine lacks it."""
        return "ykman"

    def plugged_serials(self) -> list[str]:
        """The serials of the YubiKeys plugged in."""
        ykman = self.ykman()
        if ykman is None:
            return []
        try:
            r = subprocess.run([ykman, "list", "--serials"], capture_output=True, text=True)
        except OSError:
            return []
        return r.stdout.split() if r.returncode == 0 else []

    def no_yubikey(self) -> str:
        """Why no YubiKey is there to sign."""
        return "no YubiKey is plugged in"

    def signing_env(self, ca: Path) -> dict[str, str] | None:
        """The environment for the ssh-keygen that signs with CA; None is this process's own."""
        return None

    def signing_steps(self, ca: Path, several: int | None = None) -> str:
        """What the person does now for a signature with CA. SEVERAL is the
        number of certificates when one ssh-keygen run signs for named hosts."""
        if several is None:
            return "enter the YubiKey PIN, then touch it"
        return f"enter the YubiKey PIN once, then touch it {'once' if several == 1 else f'{several} times'}"


class Wsl(Machine):
    """WSL sees no USB device, but it can run Windows programs. Two of them
    stand in for the USB access:

      ykman.exe          (YubiKey Manager) lists the YubiKeys Windows sees.
      ssh-sk-helper.exe  (Windows OpenSSH) signs. ssh-keygen hands every FIDO
                         operation to a helper program, SSH_SK_HELPER names
                         it, and Linux and Windows OpenSSH speak the same
                         protocol.

    Windows asks for the PIN and the touch in its own dialog. ssh-keygen would
    ask for the PIN in the terminal first and pass it on; a real signing made
    that way failed (Windows OpenSSH 9.5, 2026-12-23) and one with no PIN passed
    on worked, so ssh-keygen is given an empty answer and the PIN goes to
    Windows alone."""

    YKMAN = Path("/mnt/c/Program Files/Yubico/YubiKey Manager/ykman.exe")
    # An OpenSSH installed on purpose before the one that comes with Windows.
    HELPERS = (Path("/mnt/c/Program Files/OpenSSH/ssh-sk-helper.exe"),
               Path("/mnt/c/Windows/System32/OpenSSH/ssh-sk-helper.exe"))

    def ykman(self) -> str | None:
        return shutil.which("ykman.exe") or (str(self.YKMAN) if self.YKMAN.exists() else None)

    def helper(self) -> str | None:
        """Windows' FIDO helper: the one SSH_SK_HELPER already names, else the first installed."""
        return os.environ.get("SSH_SK_HELPER") or next((str(p) for p in self.HELPERS if p.exists()), None)

    def plugged_serials(self) -> list[str]:
        # A YubiKey that Windows sees but nothing here can sign with is no signer.
        return super().plugged_serials() if self.helper() else []

    def no_yubikey(self) -> str:
        why = super().no_yubikey()
        if not self.ykman():
            return (f"{why} (WSL finds a YubiKey through Windows' YubiKey Manager, "
                    f"and there is no ykman.exe on PATH or at {self.YKMAN})")
        if not self.helper():
            return (f"{why} (WSL signs through Windows' OpenSSH, "
                    f"and there is no ssh-sk-helper.exe: {' or '.join(map(str, self.HELPERS))})")
        return why

    def _windows_signs(self, ca: Path) -> bool:
        """Only a key on a YubiKey goes to Windows, not a software CA."""
        pub = ca.with_name(ca.name + ".pub")
        return self.helper() is not None and (not pub.exists() or pub.read_text().startswith("sk-"))

    def signing_env(self, ca: Path) -> dict[str, str] | None:
        if not self._windows_signs(ca):
            return super().signing_env(ca)
        # `true` prints nothing: the empty PIN that makes Windows ask for it.
        return {**os.environ, "SSH_SK_HELPER": self.helper() or "",
                "SSH_ASKPASS": shutil.which("true") or "/bin/true", "SSH_ASKPASS_REQUIRE": "force"}

    def signing_steps(self, ca: Path, several: int | None = None) -> str:
        if not self._windows_signs(ca):
            return super().signing_steps(ca, several)
        each = " (one dialog per machine)" if (several or 1) > 1 else ""
        return f"enter the YubiKey PIN in the Windows dialog, then touch it{each}"


PROC_VERSION = Path("/proc/version")
HIDRAW = Path("/sys/class/hidraw")
YUBICO = "00001050"  # the USB vendor, as HID_ID in a device's uevent spells it


def is_wsl() -> bool:
    try:
        return "microsoft" in PROC_VERSION.read_text().lower()
    except OSError:
        return False


def yubikey_attached() -> bool:
    """Whether a YubiKey is attached to WSL itself (usbipd), where Linux's own tools reach it."""
    for uevent in HIDRAW.glob("*/device/uevent"):
        try:
            if YUBICO in uevent.read_text().upper():
                return True
        except OSError:
            continue
    return False


def this_machine() -> Machine:
    return Wsl() if is_wsl() and not yubikey_attached() else Machine()
