"""Installs, uses and removes the real login service of the current user.

For CI and disposable machines only: it uses the default state directory, and
stops if that already has sessions.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def daemons():
    """Command lines of the running daemons."""
    command = ["ps", "-axww", "-o", "command="]
    if os.name == "nt":
        command = ["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Process).CommandLine"]
    lines = subprocess.run(command, capture_output=True, text=True, check=True).stdout.splitlines()
    # On Windows, conhost runs the daemon and has the same arguments.
    return [line for line in lines if " serve " in line and "--listen 127.0.0.1:0" in line and "conhost" not in line]


def show_logs(state):
    commands = [["journalctl", "--user", "-u", "galleton", "-n", "50"], ["launchctl", "print", f"gui/{getattr(os, 'getuid', int)()}/local.galleton"],
                ["schtasks", "/Query", "/TN", "Galleton", "/V", "/FO", "LIST"]]
    for command in commands:
        try:
            print("$", *command, "\n", subprocess.run(command, capture_output=True, text=True).stdout, flush=True)
        except FileNotFoundError:
            pass  # A tool of another system.
    log = state / "daemon.log"
    print(log, "\n", log.read_text() if log.exists() else "missing", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="galleton-service-") as temp:
        program = str(Path(temp) / ("galleton.exe" if os.name == "nt" else "galleton"))
        subprocess.run(["go", "build", "-o", program, "./cmd/galleton"], cwd=ROOT, check=True)

        def galleton(*args, **kwargs):
            done = subprocess.run([program, *args], capture_output=True, text=True, **kwargs)
            print("$ galleton", *args, "\n" + done.stdout + done.stderr, flush=True)
            assert done.returncode == 0, f"exit status {done.returncode}"
            return done.stdout

        state = Path(json.loads(galleton("up"))["dir"])
        assert '"id"' not in galleton("list"), "this machine has real sessions; not touching them"
        provider = {"name": "shop", "kind": "static", "origins": ["https://shop.example.com"]}
        galleton("register", "-", input=json.dumps(provider))
        login = {"provider": "shop", "cookie_origin": "https://shop.example.com", "cookie_header": "sid=1"}
        galleton("connect", "me", input=json.dumps(login))
        assert ["--idle-timeout" in line for line in daemons()] == [True]
        try:
            galleton("service", "install")
            assert ["--idle-timeout" in line for line in daemons()] == [False], daemons()
            galleton("service", "install")  # Repeating it is safe.
            assert '"me"' in galleton("list"), "the session is gone"

            # A program that needs the daemon starts it through the service.
            galleton("shutdown")
            galleton("up")
            assert ["--idle-timeout" in line for line in daemons()] == [False], daemons()
            galleton("service", "status")
        except BaseException:
            show_logs(state)
            raise
        finally:
            galleton("service", "remove")
        assert not daemons(), daemons()
        galleton("up")
        assert '"me"' in galleton("list"), "removing the service lost the session"
        galleton("forget", "me")
        galleton("shutdown")
    print("The login service works here.")


if __name__ == "__main__":
    main()
