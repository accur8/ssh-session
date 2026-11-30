"""The agent the keys go into is the one ssh is configured to use, whatever SSH_AUTH_SOCK the shell
inherited; an agent ssh is configured to use that does not answer stops the run."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from ssh_session import agent, cli


def ssh_says(monkeypatch, stdout: str, returncode: int = 0):
    def run(cmd, **kw):
        assert cmd[:2] == ["ssh", "-G"]
        return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr="")
    monkeypatch.setattr(agent.subprocess, "run", run)


def test_the_identityagent_ssh_names_is_the_socket(monkeypatch):
    ssh_says(monkeypatch, "hostname x\nidentityagent /home/t/.ssh/agent.sock\nport 22\n")
    assert agent.ssh_agent_socket() == Path("/home/t/.ssh/agent.sock")


@pytest.mark.parametrize("stdout", ["hostname x\n", "identityagent SSH_AUTH_SOCK\n", "identityagent none\n", "identityagent $OTHER\n"])
def test_without_an_identityagent_path_ssh_goes_by_the_environment(monkeypatch, stdout):
    ssh_says(monkeypatch, stdout)
    assert agent.ssh_agent_socket() is None


def test_ssh_that_cannot_be_asked_changes_nothing(monkeypatch):
    ssh_says(monkeypatch, "", returncode=255)
    env = {"SSH_AUTH_SOCK": "/inherited"}
    assert agent.use_ssh_agent(env) is None and env == {"SSH_AUTH_SOCK": "/inherited"}


def test_the_run_goes_to_the_agent_ssh_uses_and_says_so(monkeypatch, tmp_path):
    sock = tmp_path / "agent.sock"
    monkeypatch.setattr(agent, "ssh_agent_socket", lambda: sock)
    monkeypatch.setattr(agent, "answers", lambda s: True)
    env = {"SSH_AUTH_SOCK": "/var/run/launchd/Listeners"}
    note = agent.use_ssh_agent(env)
    assert env["SSH_AUTH_SOCK"] == str(sock)
    assert str(sock) in note and "/var/run/launchd/Listeners" in note


def test_a_shell_already_on_that_agent_hears_nothing(monkeypatch, tmp_path):
    sock = tmp_path / "agent.sock"
    monkeypatch.setattr(agent, "ssh_agent_socket", lambda: sock)
    monkeypatch.setattr(agent, "answers", lambda s: True)
    env = {"SSH_AUTH_SOCK": str(sock)}
    assert agent.use_ssh_agent(env) is None and env["SSH_AUTH_SOCK"] == str(sock)


def test_an_agent_that_does_not_answer_is_an_error_and_changes_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "ssh_agent_socket", lambda: tmp_path / "dead.sock")
    env = {"SSH_AUTH_SOCK": "/inherited"}
    with pytest.raises(agent.AgentError, match="no ssh-agent answers"):
        agent.use_ssh_agent(env)
    assert env == {"SSH_AUTH_SOCK": "/inherited"}


def test_nothing_answers_on_a_path_that_is_no_socket(tmp_path):
    assert agent.answers(tmp_path / "nothing") is False


def test_the_command_stops_before_signing_when_the_agent_is_down(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "ssh_agent_socket", lambda: tmp_path / "dead.sock")
    monkeypatch.setattr(cli, "yubikey_ca", lambda ca: pytest.fail("reached the signer"))
    r = CliRunner().invoke(cli.main, [])
    assert r.exit_code == 1 and "no ssh-agent answers" in r.output
