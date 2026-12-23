"""A YubiKey reached through Windows from WSL, with stand-ins for the Windows
programs. The real dialog, PIN and touch are not tested here."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from ssh_session import session as s
from ssh_session import wsl


def script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


@pytest.fixture
def windows(tmp_path, monkeypatch):
    """WSL, with a ykman.exe that sees YubiKey 111 and an ssh-sk-helper.exe."""
    monkeypatch.setattr(wsl, "is_wsl", lambda: True)
    monkeypatch.setattr(wsl, "HIDRAW", tmp_path / "hidraw")
    monkeypatch.setattr(wsl, "YKMAN", script(tmp_path / "ykman.exe", "printf '111\\r\\n'\n"))
    monkeypatch.setattr(wsl, "HELPERS", (tmp_path / "absent.exe", script(tmp_path / "helper.exe", "exit 1\n")))
    monkeypatch.setattr(wsl.shutil, "which", lambda name: None if name.endswith(".exe") else f"/usr/bin/{name}")
    for name in ("SSH_SK_HELPER", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def ca(tmp_path: Path, kind: str) -> Path:
    (tmp_path / "ca").write_text("handle")
    (tmp_path / "ca.pub").write_text(f"{kind} AAAA ada-yubikey-111\n")
    return tmp_path / "ca"


def attach(tmp_path: Path, hid_id: str) -> None:
    d = tmp_path / "hidraw" / "hidraw0" / "device"
    d.mkdir(parents=True)
    (d / "uevent").write_text(f"DRIVER=hid-generic\nHID_ID={hid_id}\n")


def test_the_yubikeys_are_the_ones_windows_sees(windows):
    assert s.plugged_serials() == ["111"]


def test_signing_goes_to_windows_with_no_pin_asked_in_the_terminal(windows):
    env = wsl.signing_env(ca(windows, "sk-ssh-ed25519@openssh.com"))
    assert env["SSH_SK_HELPER"] == str(windows / "helper.exe")
    assert env["SSH_ASKPASS_REQUIRE"] == "force" and env["SSH_ASKPASS"].endswith("/true")
    assert "Windows dialog" in s._ask(windows / "ca")
    assert "one dialog per machine" in s._ask(windows / "ca", "touch it 2 times")


def test_the_signing_run_gets_that_environment(windows, monkeypatch):
    seen = {}
    monkeypatch.setattr(s, "_run", lambda cmd, **kw: seen.update(kw))
    s.sign(ca(windows, "sk-ssh-ed25519@openssh.com"), windows / "k.pub", "id", "ada-dev", 1)
    assert seen["env"]["SSH_SK_HELPER"] == str(windows / "helper.exe")


def test_a_helper_named_by_the_user_wins(windows, monkeypatch):
    monkeypatch.setenv("SSH_SK_HELPER", "/mine.exe")
    assert wsl.signing_env(ca(windows, "sk-ssh-ed25519@openssh.com"))["SSH_SK_HELPER"] == "/mine.exe"


def test_a_software_ca_signs_as_anywhere(windows):
    assert wsl.signing_env(ca(windows, "ssh-ed25519")) is None
    assert s._ask(windows / "ca") == "enter the YubiKey PIN, then touch it"


def test_a_yubikey_attached_with_usbipd_is_used_directly(windows):
    attach(windows, "0003:00001050:00000407")
    assert not wsl.uses_windows() and wsl.missing() == ""
    assert wsl.signing_env(ca(windows, "sk-ssh-ed25519@openssh.com")) is None


def test_another_attached_device_changes_nothing(windows):
    attach(windows, "0003:0000046D:0000C52B")
    assert wsl.uses_windows()


def test_what_is_missing_is_named(windows, monkeypatch):
    assert wsl.missing() == "" and s.no_yubikey() == "no YubiKey is plugged in"
    monkeypatch.setattr(wsl, "HELPERS", (windows / "absent.exe",))
    assert "ssh-sk-helper.exe" in s.no_yubikey() and s.plugged_serials() == []
    monkeypatch.setattr(wsl, "YKMAN", windows / "absent.exe")
    assert "ykman.exe" in s.no_yubikey()


def test_outside_wsl_nothing_changes(windows, monkeypatch):
    monkeypatch.setattr(wsl, "is_wsl", lambda: False)
    ran = []
    s.plugged_serials(lambda cmd, **kw: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, "222\n", ""))
    assert ran == [["ykman", "list", "--serials"]] and wsl.missing() == ""
    assert wsl.signing_env(ca(windows, "sk-ssh-ed25519@openssh.com")) is None
