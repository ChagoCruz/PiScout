"""Connect, disconnect, and forget Wi-Fi networks through NetworkManager."""

import os
import pty
import select
import shutil
import subprocess
import termios
import time


WIFI_INTERFACE = "wlan0"
CONNECT_TIMEOUT = 55


def _nmcli_path():
    path = shutil.which("nmcli")
    if not path:
        raise RuntimeError("NetworkManager (nmcli) is not installed")
    return path


def _run_interactive(command, password=None, timeout=CONNECT_TIMEOUT):
    """Run nmcli in a private pseudo-terminal so secrets stay off argv."""
    master_fd, slave_fd = pty.openpty()

    try:
        attributes = termios.tcgetattr(slave_fd)
        attributes[3] &= ~termios.ECHO
        termios.tcsetattr(slave_fd, termios.TCSANOW, attributes)

        environment = os.environ.copy()
        environment["LC_ALL"] = "C"
        environment["TERM"] = "dumb"

        process = subprocess.Popen(
            command,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            env=environment,
        )
        os.close(slave_fd)
        slave_fd = None

        output = bytearray()
        password_sent = False
        deadline = time.monotonic() + timeout

        while True:
            if time.monotonic() >= deadline:
                process.kill()
                process.wait()
                raise RuntimeError("Wi-Fi operation timed out")

            ready, _, _ = select.select([master_fd], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    chunk = b""

                if chunk:
                    output.extend(chunk)
                    prompt = output[-512:].decode(
                        "utf-8", errors="replace"
                    ).lower()

                    if (
                        not password_sent
                        and any(word in prompt for word in (
                            "password", "psk", "secret"
                        ))
                    ):
                        if password is None:
                            process.kill()
                            process.wait()
                            raise RuntimeError(
                                "This network requires a password"
                            )
                        os.write(
                            master_fd,
                            password.encode("utf-8") + b"\n",
                        )
                        password_sent = True

            if process.poll() is not None:
                ready, _, _ = select.select([master_fd], [], [], 0.1)
                if ready:
                    try:
                        output.extend(os.read(master_fd, 4096))
                    except OSError:
                        pass
                break

        message = output.decode("utf-8", errors="replace").strip()
        if process.returncode != 0:
            detail = next(
                (
                    line.strip()
                    for line in reversed(message.splitlines())
                    if line.strip()
                ),
                "nmcli failed",
            )
            raise RuntimeError(detail[:120])

        return message

    finally:
        if slave_fd is not None:
            os.close(slave_fd)
        os.close(master_fd)


def connect_to_wifi(ssid, password=None):
    """Connect wlan0 to a named open or password-protected Wi-Fi network."""
    if not ssid or ssid == "<Hidden>":
        raise RuntimeError("Hidden networks need an SSID entry")

    command = [
        "sudo", "-n", _nmcli_path(),
        "--wait", "45", "--ask",
        "device", "wifi", "connect", ssid,
        "ifname", WIFI_INTERFACE,
    ]
    return _run_interactive(command, password=password)


def disconnect_wifi():
    """Disconnect wlan0 while leaving its saved connection profile intact."""
    command = [
        "sudo", "-n", _nmcli_path(),
        "device", "disconnect", WIFI_INTERFACE,
    ]
    return _run_interactive(command, timeout=20)


def _run_nmcli_readonly(arguments):
    """Run an unprivileged nmcli query and return its standard output."""
    command = [_nmcli_path(), "--escape", "no", *arguments]
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=20,
        env={**os.environ, "LC_ALL": "C"},
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or "Could not read saved Wi-Fi profiles"
        raise RuntimeError(detail[:120])
    return result.stdout


def forget_wifi_network(ssid):
    """Delete saved NetworkManager Wi-Fi profiles matching an SSID."""
    if not ssid or ssid == "<Hidden>":
        raise RuntimeError("A visible Wi-Fi network must be selected")

    profile_rows = _run_nmcli_readonly([
        "--terse", "--fields", "UUID,TYPE", "connection", "show",
    ])

    matching_uuids = []
    for row in profile_rows.splitlines():
        profile_uuid, separator, profile_type = row.partition(":")
        if not separator or profile_type not in (
            "802-11-wireless", "wifi"
        ):
            continue

        profile_ssid = _run_nmcli_readonly([
            "--get-values", "802-11-wireless.ssid",
            "connection", "show", "uuid", profile_uuid,
        ]).rstrip("\n")

        if profile_ssid == ssid:
            matching_uuids.append(profile_uuid)

    if not matching_uuids:
        raise RuntimeError("No saved profile exists for this network")

    for profile_uuid in matching_uuids:
        command = [
            "sudo", "-n", _nmcli_path(),
            "connection", "delete", "uuid", profile_uuid,
        ]
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=20,
            env={**os.environ, "LC_ALL": "C"},
        )
        if result.returncode != 0:
            detail = result.stderr.strip() or "Could not forget this network"
            raise RuntimeError(detail[:120])

    return f"Forgot {ssid}"