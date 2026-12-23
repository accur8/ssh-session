"""ssh-session: one command for the day's ssh session.

\b
    ssh-session                  today's session certificate and the git key, into the agent
    ssh-session --role root      a root session (YubiKey)
    ssh-session status           what the agent holds, and until when
    ssh-session gitkey load      the git key alone into the agent (no YubiKey)
    ssh-session gitkey enroll    make this machine's git key, once
    ssh-session gitkey adopt H   hold H's git-key passphrase here, once, so --host H loads H's git key
    ssh-session --host H         a session for another machine: into its agent if it opted in, else a certificate file (YubiKey)
    ssh-session --host local --host H1 --host H2
                                 one role for several machines (local = this one): one PIN, a touch each
    ssh-session tools            the managed checkouts: clone, fast-forward, install

Who signs is decided by what is present. An enrolled YubiKey plugged in signs a
fresh key pair with the admin CA on it (PIN and touch); the private half is on
disk only until ssh-add. Otherwise the account CA service certifies your own
key (~/.ssh/id_ed25519, id_ecdsa or id_rsa, the first that exists). Either way
the git key is loaded for the same hours. With the git key loaded, every run
then brings the managed checkouts up to date: the internal tools in private
repositories, each cloned once under ~/code/accur8 and connected by its own
install script (ssh-session tools). A --host machine that opted in to pushed
sessions gets its own git key loaded into its agent too, with the passphrase
this machine holds for it (ssh-session gitkey adopt).
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import click
from click.core import ParameterSource

from . import accountca
from . import agent
from . import gitkey as gk
from . import session as s
from . import tools as t
from .machine import this_machine

STATE_DIR = Path.home() / ".local" / "state" / "ssh-session"
HELP = {"help_option_names": ["-h", "--help"]}


def yubikey_ca(ca: Path | None) -> Path | None:
    """The admin CA handle to sign with, or None when no enrolled YubiKey is
    plugged in. Two enrolled keys plugged in at once is an error."""
    if ca:
        return ca
    handles, serials = s.ca_handles(), this_machine().plugged_serials()
    if not [n for n in serials if n in handles]:
        return None
    return s.choose_ca(handles, serials)


def no_handle(serials: list[str]) -> str:
    """Why a plugged-in YubiKey does not sign here: this machine has no admin
    CA handle naming it. The handle is the file the enrolment wrote; a second
    machine needs its own copy, or ssh-keygen -K from the YubiKey."""
    return (f"YubiKey {', '.join(serials)} is plugged in, but this machine has no admin CA handle for it "
            f"(~/.ssh/id_ed25519_sk_accur8*.pub whose comment names yubikey-{serials[0]}); copy the handle "
            f"files from a machine that has them, or this is not an admin YubiKey")


def signer_line() -> str:
    """Who would sign a session started now."""
    handles, serials = s.ca_handles(), this_machine().plugged_serials()
    enrolled = [n for n in serials if n in handles]
    if enrolled:
        return f"signer:  the admin CA on YubiKey {', '.join(enrolled)}"
    if serials:
        return (f"signer:  the account CA service ({accountca.SERVICE}); {no_handle(serials)}")
    return f"signer:  the account CA service ({accountca.SERVICE}); {this_machine().no_yubikey()}"


def load_git_key(hours: int, no_git: bool) -> None:
    if no_git or not gk.DEFAULT_KEY.exists():
        return
    gk.load(gk.DEFAULT_KEY, hours, gk.KeychainStore(), STATE_DIR)
    click.echo(f"git key loaded for {hours}h")


def load_remote_git_key(host: str, remote_user: str, hours: int, no_git: bool) -> None:
    """HOST's own git key into HOST's agent; a host that did not opt in is passed over quietly."""
    if no_git:
        return
    line = gk.load_remote(host, remote_user, hours, gk.KeychainStore())
    if line:
        click.echo(line)


def sync_tools(no_tools: bool) -> None:
    """The managed checkouts, once git access is there. Reports and never fails the session."""
    if no_tools or not gk.loaded(gk.DEFAULT_KEY):
        return
    t.sync(echo=click.echo)


@click.group(invoke_without_command=True, context_settings=HELP, help=__doc__)
@click.option("--role", "roles", multiple=True, type=click.Choice(list(s.ROLES)),
              help="YubiKey: which role certificate to mint: dev (default), prod, root. Repeatable; root is never implied.")
@click.option("--hours", type=int, default=None,
              help="Lifetime in hours (default 4 with a YubiKey, 2 for --host or several hosts, 12 from the account CA).")
@click.option("--strict", is_flag=True, help="YubiKey: the one role only; by default a certificate also carries the roles below it.")
@click.option("--ca", type=click.Path(path_type=Path), default=None,
              help="YubiKey: the admin CA handle (default: the one whose YubiKey is plugged in).")
@click.option("--host", "hosts", multiple=True, help="YubiKey: mint for another machine: into its agent if ~/.config/ssh-session/agent-target exists there, else its own key pair gets the certificate as a file. Repeatable, with 'local' for this machine: one ssh-keygen run signs them all (one PIN, a touch each).")
@click.option("--user", "remote_user", default=os.environ.get("USER", "unknown"), show_default="you", help="Account on --host.")
@click.option("--key", default=".ssh/id_accur8", show_default=True, help="Key path on --host, relative to the account's home. Given explicitly, always the certificate-file path.")
@click.option("--no-git", is_flag=True, help="Do not load the git key into the agent alongside the session.")
@click.option("--no-tools", is_flag=True, help="Do not bring the managed checkouts up to date after loading the git key.")
@click.pass_context
def main(ctx, roles, hours, strict, ca, hosts, remote_user, key, no_git, no_tools):
    # Before anything is loaded or listed, and for every subcommand: the agent ssh itself will use.
    try:
        note = agent.use_ssh_agent()
    except agent.AgentError as e:
        click.echo(f"ssh-session: {e}", err=True)
        sys.exit(1)
    if note:
        click.echo(note, err=True)
    if ctx.invoked_subcommand is not None:
        return
    try:
        ca = yubikey_ca(ca)
        if ca is None:
            if roles or strict or hosts:
                serials = this_machine().plugged_serials()
                why = no_handle(serials) if serials else this_machine().no_yubikey()
                raise s.SessionError(f"--role, --strict and --host need the admin CA on a YubiKey: {why}")
            h = hours or accountca.DEFAULT_HOURS
            try:
                accountca.mint(hours=h)
            except s.SessionError as e:
                serials = this_machine().plugged_serials()
                raise s.SessionError(f"{e}\n  {no_handle(serials)}" if serials else str(e)) from e
            load_git_key(h, no_git)
            sync_tools(no_tools)
            return
        roles = list(roles) or ["dev"]
        user = os.environ.get("USER", "unknown")
        explicit_key = ctx.get_parameter_source("key") != ParameterSource.DEFAULT
        if len(hosts) > 1:
            if len(roles) != 1:
                raise s.SessionError("one --role for several hosts (one ssh-keygen run signs them all)")
            failed = s.mint_several(hosts, remote_user, roles[0], key=key if explicit_key else None, hours=hours or 2,
                                    strict=strict, ca=ca, user=user, state_dir=STATE_DIR)
            if s.LOCAL in hosts:
                load_git_key(hours or 2, no_git)
                sync_tools(no_tools)
            for h in hosts:
                if h != s.LOCAL and h not in failed:
                    try:
                        load_remote_git_key(h, remote_user, hours or 2, no_git)
                    except gk.GitKeyError as e:
                        click.echo(f"ssh-session: {h}: {e}", err=True)
                        failed.append(h)
            if failed:
                raise s.SessionError(f"no session on {', '.join(failed)}; the others have theirs")
            return
        host = hosts[0] if hosts and hosts[0] != s.LOCAL else None
        if host:
            if len(roles) != 1:
                raise s.SessionError("one --role per remote machine (its certificate is one file)")
            # an explicit --key asks for that key file, so only the default looks for the marker
            if not explicit_key and s.target_takes_agent(host, remote_user):
                s.mint_remote_agent(host, remote_user, roles[0], hours=hours or 2, strict=strict, ca=ca, user=user, state_dir=STATE_DIR)
                load_remote_git_key(host, remote_user, hours or 2, no_git)
                return
            s.mint_remote(host, remote_user, key, roles[0], hours=hours or 2, strict=strict, ca=ca, user=user, state_dir=STATE_DIR)
            return
        h = hours or 4
        s.mint_local(roles, hours=h, strict=strict, ca=ca, user=user, state_dir=STATE_DIR)
        load_git_key(h, no_git)
        sync_tools(no_tools)
    except (s.SessionError, gk.GitKeyError) as e:
        click.echo(f"ssh-session: {e}", err=True)
        sys.exit(1)


@main.command(context_settings=HELP)
def status():
    """What the agent holds: each session certificate with its principals and
    time left, whether the git key is loaded, and who would sign a session
    started now."""
    try:
        for line in s.status_lines(s.agent_certificates()):
            click.echo(line)
    except s.SessionError as e:
        click.echo(f"ssh-session: {e}", err=True)
        sys.exit(1)
    click.echo(f"git key: {'loaded' if gk.loaded(gk.DEFAULT_KEY) else 'not loaded'}")
    click.echo(signer_line())


@main.group(context_settings=HELP)
def gitkey():
    """The git key: a passphrase-protected key file for gitea and github, loaded
    into the agent by every ssh-session run. Its passphrase is random, kept in
    the login Keychain, and never typed."""


@gitkey.command(context_settings=HELP)
@click.option("--comment", default=f"{os.environ.get('USER', 'user')} git", show_default=True)
def enroll(comment):
    """Make this machine's git key, once. Prints the public key to add to gitea and github."""
    try:
        pub = gk.enroll(gk.DEFAULT_KEY, gk.KeychainStore(), comment)
    except (gk.GitKeyError, subprocess.CalledProcessError) as e:
        click.echo(f"ssh-session: {e}", err=True)
        sys.exit(1)
    click.echo(f"git key made at {gk.DEFAULT_KEY}; add this public key to gitea and github:")
    click.echo(pub.read_text().strip())


@gitkey.command(context_settings=HELP)
@click.option("--hours", type=int, default=4, show_default=True)
def load(hours):
    """Load the git key alone into the agent for HOURS: its passphrase comes
    from the Keychain, so there is no PIN and no touch. Every ssh-session run
    does this already; this is for when only the git key has lapsed."""
    try:
        gk.load(gk.DEFAULT_KEY, hours, gk.KeychainStore(), STATE_DIR)
    except gk.GitKeyError as e:
        click.echo(f"ssh-session: {e}", err=True)
        sys.exit(1)
    click.echo(f"git key loaded for {hours}h")


@gitkey.command(context_settings=HELP)
@click.argument("host")
@click.option("--user", "remote_user", default=os.environ.get("USER", "unknown"), show_default="you", help="Account on HOST.")
def adopt(host, remote_user):
    """Hold HOST's git-key passphrase on this machine, once, so every
    ssh-session --host HOST loads HOST's git key into HOST's agent. HOST is a
    Mac with a git key (ssh-session gitkey enroll there): the passphrase is read
    from HOST's login Keychain over ssh, which asks for HOST's login password
    when that Keychain is locked, and kept in this machine's Keychain. The key
    file stays on HOST."""
    try:
        ident = gk.adopt(host, remote_user, gk.KeychainStore())
    except gk.GitKeyError as e:
        click.echo(f"ssh-session: {e}", err=True)
        sys.exit(1)
    click.echo(f"this machine now holds the passphrase for {ident}'s git key; ssh-session --host {host} loads it there")


@main.command(context_settings=HELP)
def tools():
    """The managed checkouts: each internal tool in a private repository is cloned
    once under ~/code/accur8 (SSH_SESSION_CODE_ROOT), fast-forwarded when it is
    clean and on its default branch (left alone otherwise), and connected by its
    own install script. Every ssh-session run that loads the git key does this;
    this is the same pass on its own. Needs git access (the git key loaded)."""
    if not gk.loaded(gk.DEFAULT_KEY):
        click.echo("ssh-session: the git key is not in the agent: run ssh-session (or ssh-session gitkey load) first", err=True)
        sys.exit(1)
    if not t.sync(echo=click.echo):
        sys.exit(1)
