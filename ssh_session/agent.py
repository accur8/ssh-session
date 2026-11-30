"""Which ssh-agent the keys go into: the one ssh itself will use.

ssh-add fills the agent SSH_AUTH_SOCK names. ssh uses the agent its configuration names: an
IdentityAgent line in ~/.ssh/config wins over SSH_AUTH_SOCK. On a machine whose configuration says
IdentityAgent, a shell that inherited another SSH_AUTH_SOCK (a shell started before the machine's
agent was up, an agent the desktop session started) made ssh-session report "session loaded" while
ssh found an empty agent: logins were refused and git asked for the git key's passphrase.

So before anything is loaded or listed, every ssh-session run asks ssh which agent ssh will use and
points SSH_AUTH_SOCK at that agent for the run. An agent ssh is configured to use that does not
answer is an error, said before the YubiKey is asked for anything.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import MutableMapping

# No such host: ssh -G answers with what the configuration says for every host.
PROBE_HOST = "ssh-session-agent-probe"


class AgentError(Exception):
    pass


def ssh_agent_socket() -> Path | None:
    """The agent socket ssh's own configuration names (IdentityAgent), or None when ssh goes by
    SSH_AUTH_SOCK, uses no agent, or cannot be asked."""
    try:
        r = subprocess.run(["ssh", "-G", PROBE_HOST], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    for line in r.stdout.splitlines():
        key, _, value = line.partition(" ")
        if key.lower() == "identityagent":
            value = value.strip()
            if not value or value in ("none", "SSH_AUTH_SOCK") or value.startswith("$"):
                return None
            return Path(value).expanduser()
    return None


def answers(sock: Path) -> bool:
    """Does an ssh-agent answer on SOCK? ssh-add -l exits 0 with keys, 1 with none, 2 with no agent."""
    try:
        r = subprocess.run(["ssh-add", "-l"], env={**os.environ, "SSH_AUTH_SOCK": str(sock)},
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode in (0, 1)


def _same(a: str, b: Path) -> bool:
    try:
        return Path(a).resolve() == b.resolve()
    except OSError:
        return False


def use_ssh_agent(environ: MutableMapping[str, str] | None = None) -> str | None:
    """Point SSH_AUTH_SOCK at the agent ssh is configured to use. Answers a line to tell the user
    when that is not the agent the shell named, else None. Raises AgentError when ssh is configured
    to use an agent that does not answer."""
    environ = os.environ if environ is None else environ
    sock = ssh_agent_socket()
    if sock is None:
        return None
    if not answers(sock):
        raise AgentError(f"ssh is configured to use the agent on {sock} (IdentityAgent), and no ssh-agent answers there: "
                         "start that agent, then run this again")
    inherited = environ.get("SSH_AUTH_SOCK", "")
    environ["SSH_AUTH_SOCK"] = str(sock)
    if inherited and not _same(inherited, sock):
        return (f"using the agent ssh uses, {sock} (IdentityAgent); this shell's SSH_AUTH_SOCK names another, {inherited}")
    return None
