"""How each kind of machine reaches a YubiKey. For WSL, with stand-ins for the
Windows programs: the real dialog, PIN and touch are not tested here."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from ssh_session import machine
from ssh_session import session as s
from ssh_session.machine import Machine, Wsl, this_machine

SK = "sk-ssh-ed25519@openssh.com"


def script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


def ca(tmp_path: Path, kind: str) -> Path:
    (tmp_path / "ca").write_text("handle")
    (tmp_path / "ca.pub").write_text(f"{kind} AAAA ada-yubikey-111\n")
    return tmp_path / "ca"


# --- any machine -------------------------------------------------------------

def test_a_plain_machine_uses_its_own_tools(monkeypatch, tmp_path):
    ran = []
    monkeypatch.setattr(machine.subprocess, "run",
                        lambda cmd, **kw: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, "222\n", ""))
    m = this_machine()
    assert type(m) is Machine
    assert m.plugged_serials() == ["222"] and ran == [["ykman", "list", "--serials"]]
    assert m.no_yubikey() == "no YubiKey is plugged in"
    assert m.signing_env(ca(tmp_path, SK)) is None


def test_the_steps_count_the_touches(tmp_path):
    m = Machine()
    assert m.signing_steps(tmp_path / "ca") == "enter the YubiKey PIN, then touch it"
    assert m.signing_steps(tmp_path / "ca", 1) == "enter the YubiKey PIN once, then touch it once"
    assert m.signing_steps(tmp_path / "ca", 3) == "enter the YubiKey PIN once, then touch it 3 times"


def test_a_machine_without_ykman_finds_no_yubikey(monkeypatch):
    monkeypatch.setattr(Machine, "ykman", lambda self: "/nonexistent/ykman")
    assert Machine().plugged_serials() == []


# --- WSL ---------------------------------------------------------------------

@pytest.fixture
def windows(tmp_path, monkeypatch):
    """WSL, with a ykman.exe that sees YubiKey 111 and an ssh-sk-helper.exe."""
    monkeypatch.setattr(machine, "is_wsl", lambda: True)
    monkeypatch.setattr(machine, "HIDRAW", tmp_path / "hidraw")
    monkeypatch.setattr(Wsl, "YKMAN", script(tmp_path / "ykman.exe", "printf '111\\r\\n'\n"))
    monkeypatch.setattr(Wsl, "HELPERS", (tmp_path / "absent.exe", script(tmp_path / "helper.exe", "exit 1\n")))
    monkeypatch.setattr(machine.shutil, "which", lambda name: None if name.endswith(".exe") else f"/usr/bin/{name}")
    for name in ("SSH_SK_HELPER", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def attach(tmp_path: Path, hid_id: str) -> None:
    d = tmp_path / "hidraw" / "hidraw0" / "device"
    d.mkdir(parents=True)
    (d / "uevent").write_text(f"DRIVER=hid-generic\nHID_ID={hid_id}\n")


def test_the_yubikeys_are_the_ones_windows_sees(windows):
    assert this_machine().plugged_serials() == ["111"]


def test_signing_goes_to_windows_with_no_pin_asked_in_the_terminal(windows):
    m = this_machine()
    env = m.signing_env(ca(windows, SK))
    assert env["SSH_SK_HELPER"] == str(windows / "helper.exe")
    assert env["SSH_ASKPASS_REQUIRE"] == "force" and env["SSH_ASKPASS"].endswith("/true")
    assert m.signing_steps(windows / "ca") == "enter the YubiKey PIN in the Windows dialog, then touch it"
    assert m.signing_steps(windows / "ca", 1) == m.signing_steps(windows / "ca")
    assert "one dialog per machine" in m.signing_steps(windows / "ca", 2)


def test_the_signing_run_gets_that_environment(windows, monkeypatch):
    seen = {}
    monkeypatch.setattr(s, "_run", lambda cmd, **kw: seen.update(kw))
    s.sign(ca(windows, SK), windows / "k.pub", "id", "ada-dev", 1)
    assert seen["env"]["SSH_SK_HELPER"] == str(windows / "helper.exe")


def test_a_helper_named_by_the_user_wins(windows, monkeypatch):
    monkeypatch.setenv("SSH_SK_HELPER", "/mine.exe")
    assert this_machine().signing_env(ca(windows, SK))["SSH_SK_HELPER"] == "/mine.exe"


def test_a_software_ca_signs_as_anywhere(windows):
    m = this_machine()
    assert m.signing_env(ca(windows, "ssh-ed25519")) is None
    assert m.signing_steps(windows / "ca", 2) == Machine().signing_steps(windows / "ca", 2)


def test_a_yubikey_attached_with_usbipd_is_used_directly(windows):
    attach(windows, "0003:00001050:00000407")
    assert type(this_machine()) is Machine


def test_another_attached_device_changes_nothing(windows):
    attach(windows, "0003:0000046D:0000C52B")
    assert type(this_machine()) is Wsl


def test_what_is_missing_is_named(windows, monkeypatch):
    m = this_machine()
    assert m.no_yubikey() == "no YubiKey is plugged in"
    monkeypatch.setattr(Wsl, "HELPERS", (windows / "absent.exe",))
    assert "ssh-sk-helper.exe" in m.no_yubikey() and m.plugged_serials() == []
    monkeypatch.setattr(Wsl, "YKMAN", windows / "absent.exe")
    assert "ykman.exe" in m.no_yubikey()
