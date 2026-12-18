"""The git-hosting key: a passphrase-protected ed25519 key file for gitea and
github (and commit signing), unlocked into the ssh-agent for the day by
the same ssh-session run that gets the session certificate, whichever signer
that run used.

Why a file and not the YubiKey: pushes fire from inside scripts all day, and a
hardware touch belongs to deliberate acts. Why it is still
not the old static key: it reaches gitea and github only, never a fleet host,
and its passphrase is 256 random bits the user never types, held in the login
Keychain. Outside the agent's window the file is inert.

`ssh-add -t` is the expiry: when the session dies, the git key goes with it.

A machine reached with --host (one nobody sits at, whose login Keychain stays
locked over ssh) keeps its key file, and the signing machine keeps its
passphrase: `ssh-session gitkey adopt HOST` copies the passphrase over once,
and every `ssh-session --host HOST` then sends it over the ssh connection to
ssh-add on HOST. The private key never leaves HOST; the passphrase is never
written to disk on either machine.
"""
from __future__ import annotations

import base64
import os
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Protocol

DEFAULT_KEY = Path.home() / ".ssh" / "id_ed25519_git"
SERVICE = "accur8-gitkey"


class GitKeyError(Exception):
    pass


class SecretStore(Protocol):
    def get(self, account: str) -> str | None: ...
    def set(self, account: str, secret: str) -> None: ...


# macOS keeps the login Keychain locked to an ssh session; security(1) then
# says "User interaction is not allowed".
LOCKED_HINT = ("\n  over ssh the login Keychain is locked: run "
               "`security unlock-keychain ~/Library/Keychains/login.keychain-db` (it asks for this Mac's "
               "login password), then run this again; or run it in a Terminal on the Mac itself")


def locked(r: subprocess.CompletedProcess) -> bool:
    return "User interaction is not allowed" in (r.stderr or "")


class KeychainStore:
    """The macOS login Keychain, through the security(1) tool."""

    def get(self, account: str) -> str | None:
        r = self._security(["find-generic-password", "-s", SERVICE, "-a", account, "-w"])
        if r.returncode != 0 and locked(r):
            raise GitKeyError(f"the Keychain is locked to this session.{LOCKED_HINT}")
        return r.stdout.strip() if r.returncode == 0 else None

    def set(self, account: str, secret: str) -> None:
        r = self._security(["add-generic-password", "-U", "-s", SERVICE, "-a", account,
                            "-l", "accur8 git key passphrase", "-w", secret])
        if r.returncode != 0:
            raise GitKeyError(f"the Keychain refused the passphrase: {r.stderr.strip()}{LOCKED_HINT if locked(r) else ''}")

    @staticmethod
    def _security(args: list[str]) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(["security", *args], capture_output=True, text=True)
        except FileNotFoundError as e:
            raise GitKeyError("the git key's passphrase is kept in the macOS login Keychain, "
                              "which this machine does not have") from e


class DictStore:
    """In-memory store for tests."""

    def __init__(self) -> None:
        self.d: dict[str, str] = {}

    def get(self, account: str) -> str | None:
        return self.d.get(account)

    def set(self, account: str, secret: str) -> None:
        self.d[account] = secret


def new_passphrase() -> str:
    return base64.b32encode(secrets.token_bytes(32)).decode().rstrip("=")


def account_for(key: Path) -> str:
    return f"passphrase:{key.resolve()}"


def enroll(key: Path, store: SecretStore, comment: str = "git") -> Path:
    """Generate the key with a fresh random passphrase stored in STORE. Returns
    the public key path. Refuses to overwrite."""
    if key.exists():
        raise GitKeyError(f"{key} exists; refusing to overwrite")
    key.parent.mkdir(parents=True, exist_ok=True)
    pw = new_passphrase()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-C", comment, "-N", pw, "-f", str(key)],
                   check=True, capture_output=True)
    key.chmod(0o600)
    try:
        store.set(account_for(key), pw)
    except GitKeyError:
        # A key whose passphrase was never kept can never be loaded: leave none behind.
        key.unlink(missing_ok=True)
        key.with_suffix(".pub").unlink(missing_ok=True)
        raise
    return key.with_suffix(".pub")


def _askpass_script(state_dir: Path) -> Path:
    """A tiny helper ssh-add calls for the passphrase; it prints the value of an
    environment variable, so the passphrase itself is never written to disk. It
    answers once per load (the ASKED file): ssh-add asks again after a wrong
    passphrase, forever."""
    state_dir.mkdir(parents=True, exist_ok=True)
    state_dir.chmod(0o700)
    p = state_dir / "gitkey-askpass"
    body = ('#!/bin/sh\n[ -e "$SSH_SESSION_GITKEY_ASKED" ] && exit 1\ntouch "$SSH_SESSION_GITKEY_ASKED"\n'
            'printf "%s" "$SSH_SESSION_GITKEY_PASSPHRASE"\n')
    if not p.exists() or p.read_text() != body:
        p.write_text(body)
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return p


def load(key: Path, hours: int, store: SecretStore, state_dir: Path) -> None:
    """Add the key to the agent for HOURS, supplying its passphrase from STORE."""
    if not key.exists():
        raise GitKeyError(f"no git key at {key}; run ssh-session gitkey enroll")
    pw = store.get(account_for(key))
    if pw is None:
        raise GitKeyError(f"no passphrase for {key} in the Keychain; run ssh-session gitkey enroll on this machine")
    env = dict(os.environ)
    env.update({
        "SSH_ASKPASS": str(_askpass_script(state_dir)),
        "SSH_ASKPASS_REQUIRE": "force",
        "DISPLAY": env.get("DISPLAY", ":0"),
        "SSH_SESSION_GITKEY_PASSPHRASE": pw,
    })
    with tempfile.TemporaryDirectory(prefix="gitkey.", dir=state_dir) as d:
        env["SSH_SESSION_GITKEY_ASKED"] = str(Path(d) / "asked")
        r = subprocess.run(["ssh-add", "-q", "-t", f"{hours}H", str(key)], env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise GitKeyError(f"ssh-add failed: {r.stderr.strip()}")


def loaded(key: Path) -> bool:
    """Is this key's public half in the agent right now?"""
    pub = key.with_suffix(".pub")
    if not pub.exists():
        return False
    want = " ".join(pub.read_text().split()[:2])
    r = subprocess.run(["ssh-add", "-L"], capture_output=True, text=True)
    return r.returncode == 0 and any(" ".join(l.split()[:2]) == want for l in r.stdout.splitlines())


# On a --host target, relative to the account's home.
REMOTE_KEY = ".ssh/id_ed25519_git"


def remote_account(ident: str) -> str:
    """The Keychain account, on the signing machine, holding the passphrase of
    IDENT's (user@host, as the target names itself) git key."""
    return f"passphrase:{ident}:{REMOTE_KEY}"


# Runs on the target under bash, passed through the login shell (often fish) in
# single quotes, so this text holds no single quote and no backslash. Only an
# account that opted in to pushed sessions (the marker) takes the git key. The
# passphrase arrives on stdin and reaches ssh-add through the environment; the
# askpass helper holds no secret (ssh-add drops the newline printenv adds) and
# answers once: ssh-add asks again after a wrong passphrase, forever.
REMOTE_LOAD_SCRIPT = """set -eu
hours=$1
export SSH_AUTH_SOCK="$HOME/.ssh/agent.sock"
key="$HOME/.ssh/id_ed25519_git"
echo "$(id -un)@$(hostname | cut -d. -f1)"
if [ ! -f "$HOME/.config/ssh-session/agent-target" ]; then echo NOTARGET; exit 0; fi
rc=0; ssh-add -l >/dev/null 2>&1 </dev/null || rc=$?
if [ "$rc" -ge 2 ]; then echo NOAGENT; exit 0; fi
if [ ! -f "$key" ]; then echo NOKEY; exit 0; fi
echo READY
pw=""; IFS= read -r pw || true
if [ -z "$pw" ]; then exit 0; fi
d=$(mktemp -d "$HOME/.ssh/.gitkey-load.XXXXXX")
cleanup() { rm -rf "$d"; }
trap cleanup EXIT
cat > "$d/askpass" <<EOF
#!/bin/sh
[ -e "$d/asked" ] && exit 1
touch "$d/asked"
exec printenv SSH_SESSION_GITKEY_PASSPHRASE
EOF
chmod 700 "$d/askpass"
SSH_SESSION_GITKEY_PASSPHRASE="$pw" SSH_ASKPASS="$d/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY="${DISPLAY:-:0}" ssh-add -q -t "${hours}H" "$key" </dev/null
echo LOADED
"""


def load_remote(host: str, remote_user: str, hours: int, store: SecretStore) -> str | None:
    """Load HOST's git key into HOST's agent for HOURS, with the passphrase this
    machine holds for it. Returns the line to report, or None when HOST's
    account did not opt in to pushed sessions. A refused load is a GitKeyError."""
    from .session import NO_FORWARDING
    command = " ".join(["bash -c", shlex.quote(REMOTE_LOAD_SCRIPT), "ssh-session", str(hours)])
    with tempfile.TemporaryFile() as err:
        p = subprocess.Popen(["ssh", *NO_FORWARDING, f"{remote_user}@{host}", command],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        assert p.stdin is not None and p.stdout is not None

        def detail() -> str:
            p.wait()
            err.seek(0)
            return err.read().decode(errors="replace").strip() or f"ssh exit {p.returncode}"
        try:
            ident = p.stdout.readline().decode().strip()
            state = p.stdout.readline().decode().strip()
            if state != "READY":
                p.stdin.close()
                if state == "NOTARGET":
                    return None
                if state == "NOAGENT":
                    return f"git key: not loaded on {host}: no ssh-agent answers on ~/.ssh/agent.sock there"
                if state == "NOKEY":
                    return f"git key: none on {host} (~/{REMOTE_KEY}); not loaded"
                raise GitKeyError(f"could not reach {host} to load its git key: {detail()}")
            pw = store.get(remote_account(ident))
            if pw is None:
                p.stdin.close()
                return (f"git key: not loaded on {host}: this machine holds no passphrase for {ident}'s git key; "
                        f"run ssh-session gitkey adopt {host}")
            try:
                p.stdin.write((pw + "\n").encode())
                p.stdin.close()
            except BrokenPipeError:
                raise GitKeyError(f"the connection to {host} ended before its git key was loaded: {detail()}") from None
            out = p.stdout.read().decode()
            if p.wait() != 0 or "LOADED" not in out.split():
                raise GitKeyError(f"ssh-add on {host} did not load its git key: {detail()}")
            return f"git key loaded into {host}'s agent for {hours}h"
        finally:
            if p.poll() is None:
                p.kill()
            p.wait()


# Runs on HOST (a Mac) through `ssh -t`, so `security unlock-keychain` can ask
# for HOST's login password on the terminal when HOST's Keychain is locked.
# Same quoting rule as REMOTE_LOAD_SCRIPT. The account is the one enroll used
# on HOST: the key's resolved path.
REMOTE_ADOPT_SCRIPT = """set -u
key="$HOME/.ssh/id_ed25519_git"
if [ ! -f "$key" ]; then echo "no git key at $key" >&2; exit 3; fi
acct="passphrase:$(cd "$HOME/.ssh" && pwd -P)/id_ed25519_git"
get() { security find-generic-password -s accur8-gitkey -a "$acct" -w 2>/dev/null; }
pw=$(get) || { security unlock-keychain "$HOME/Library/Keychains/login.keychain-db" && pw=$(get); } || {
  echo "no passphrase for $key in the Keychain here" >&2; exit 3; }
echo "@@ident $(id -un)@$(hostname | cut -d. -f1)"
echo "@@passphrase $pw"
"""


def adopt(host: str, remote_user: str, store: SecretStore) -> str:
    """Copy HOST's git-key passphrase from HOST's login Keychain into STORE, once.
    Everything HOST prints but the two marked lines (the unlock prompt) reaches
    the terminal; the passphrase is never printed. Returns HOST's identity."""
    from .session import NO_FORWARDING
    opts = [o for o in NO_FORWARDING if o != "-T"]
    command = " ".join(["bash -c", shlex.quote(REMOTE_ADOPT_SCRIPT)])
    p = subprocess.Popen(["ssh", "-t", *opts, f"{remote_user}@{host}", command], stdout=subprocess.PIPE)
    assert p.stdout is not None
    got: dict[str, str] = {}
    buf = b""

    def show(b: bytes) -> None:
        sys.stdout.buffer.write(b)
        sys.stdout.buffer.flush()
    while chunk := p.stdout.read1(4096):
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            text = line.decode(errors="replace").rstrip("\r")
            if text.startswith("@@") and " " in text:
                k, v = text[2:].split(" ", 1)
                got[k] = v
            else:
                show(line + b"\n")
        if buf and not buf.startswith(b"@"):
            show(buf)  # a prompt waiting for input, without its newline yet
            buf = b""
    if p.wait() != 0 or "ident" not in got or not got.get("passphrase"):
        raise GitKeyError(f"could not read {host}'s git-key passphrase (ssh exit {p.returncode})")
    store.set(remote_account(got["ident"]), got["passphrase"])
    return got["ident"]
