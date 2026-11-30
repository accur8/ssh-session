"""No test reaches the agent of the machine it runs on: ssh is not asked which agent it uses, so
each test's own SSH_AUTH_SOCK stands. tests/test_agent.py tests the asking itself."""
from __future__ import annotations

import pytest

from ssh_session import agent


@pytest.fixture(autouse=True)
def no_machine_agent(monkeypatch, request):
    if request.module.__name__.endswith("test_agent"):
        return
    monkeypatch.setattr(agent, "ssh_agent_socket", lambda: None)
