"""No test reaches the agent of the machine it runs on: ssh is not asked which agent it uses, so
each test's own SSH_AUTH_SOCK stands. tests/test_agent.py tests the asking itself."""
from __future__ import annotations

import pytest

from ssh_session import agent
from ssh_session import gitkey
from ssh_session import machine


@pytest.fixture(autouse=True)
def no_machine_agent(monkeypatch, request):
    if request.module.__name__.endswith("test_agent"):
        return
    monkeypatch.setattr(agent, "ssh_agent_socket", lambda: None)


@pytest.fixture(autouse=True)
def no_wsl(monkeypatch):
    """The tests answer the same when run in WSL. tests/test_machine.py turns it on, with stand-ins."""
    monkeypatch.setattr(machine, "is_wsl", lambda: False)


@pytest.fixture(autouse=True)
def no_remote_git_key(monkeypatch, request):
    """The command-line tests never log in to a --host to load its git key: the
    calls are recorded instead. tests/test_session.py tests the loading itself."""
    calls: list[tuple] = []
    if request.module.__name__.endswith("test_accountca_and_cli"):
        monkeypatch.setattr(gitkey, "load_remote", lambda *a: calls.append(a) or None)
    return calls
