#!/usr/bin/env python3

import socket
import string
import subprocess
import textwrap
import time

import board
import adafruit_ssd1306
from digitalio import DigitalInOut, Direction, Pull
from PIL import Image, ImageDraw, ImageFont

from wifi_scanner import scan_networks
from wifi_connection import connect_to_wifi, disconnect_wifi, forget_wifi_network
from nmap_scanner import discover_hosts, scan_tcp_ports
from nvd_client import NVDLookupError, lookup_cves_for_cpe
from scan_history import (
    create_scan_session,
    get_host_dashboard,
    get_hosts_with_open_ports,
    get_networks_with_results,
    save_port_cve_matches,
    save_port_scan,
)
from network_tools import (
    ping_gateway,
    ping_internet,
    dns_lookup,
    get_network_info,
)


# ============================================================
# CONFIGURATION
# ============================================================

WIDTH = 128
HEIGHT = 64
REFRESH_SECONDS = 3

MENU = [
    "WiFi Dashboard",
    "Network Scanner",
    "Network Tools",
    "Nmap Scanner",
    "Scan Results",
]

WIFI_PASSWORD_CHARS = (
    string.ascii_lowercase
    + string.ascii_uppercase
    + string.digits
    + string.punctuation
    + " "
)
WIFI_PASSWORD_MAX_LENGTH = 64

TOOLS = [
    "Gateway Ping",
    "Internet Ping",
    "DNS Lookup",
    "Network Info",
]

HOST_MENU = [
    "Scan TCP Ports",
    "Host Information",
]

PINS = {
    "UP": board.D17,
    "DOWN": board.D22,
    "LEFT": board.D27,
    "RIGHT": board.D23,
    "CENTER": board.D4,
    "A": board.D5,
    "B": board.D6,
}


# ============================================================
# OLED INITIALIZATION
# ============================================================

i2c = board.I2C()

oled = adafruit_ssd1306.SSD1306_I2C(
    WIDTH,
    HEIGHT,
    i2c,
    addr=0x3C
)

font = ImageFont.load_default()

buttons = {}

for name, pin in PINS.items():
    button = DigitalInOut(pin)
    button.direction = Direction.INPUT
    button.pull = Pull.UP
    buttons[name] = button


# ============================================================
# APPLICATION STATE
# ============================================================

screen = "menu"

selected = 0
tool_selected = 0

networks = []
network_selected = 0
scan_error = None
selected_wifi_ssid = ""
password_buffer = ""
password_char_index = 0
wifi_result_title = "WiFi"
wifi_result_lines = []
wifi_result_return_screen = "menu"
disconnect_return_screen = "dashboard"
forget_return_screen = "details"
forget_selected_ssid = ""

tool_result = []

hosts = []
host_selected = 0
host_subnet = ""
host_error = None

host_menu_selected = 0

port_scan_result = None
port_scan_error = None
port_selected = 0
nvd_results = []
nvd_error = None
nvd_from_cache = False
nvd_cpe = None
nvd_selected = 0
scan_session_id = None

saved_networks = []
saved_network_selected = 0
saved_hosts = []
saved_host_selected = 0
saved_host = None
saved_port_selected = 0
saved_cve_selected = 0

last_refresh = 0


# ============================================================
# DISPLAY HELPERS
# ============================================================

def display(lines):
    """Draw up to six lines of text on the OLED."""

    image = Image.new("1", (WIDTH, HEIGHT))
    draw = ImageDraw.Draw(image)

    for index, line in enumerate(lines[:6]):
        draw.text(
            (0, index * 10),
            str(line)[:21],
            font=font,
            fill=255
        )

    oled.image(image)
    oled.show()


def show_message(title, message):
    display([
        title,
        "--------------------",
        str(message)[:21],
    ])


def get_visible_items(items, current, count=4):
    """Return a scrollable portion of a list."""

    start = max(0, current - count + 1)

    if current < count:
        start = 0

    return start, items[start:start + count]


def format_result(value):
    """Convert tool output into OLED-friendly lines."""

    if value is None:
        return ["No result"]

    if isinstance(value, dict):
        lines = []
        for key, item in value.items():
            lines.append(f"{key}: {item}")
        return lines or ["No result"]

    if isinstance(value, (list, tuple)):
        lines = []
        for item in value:
            lines.extend(str(item).splitlines())
        return lines or ["No result"]

    if isinstance(value, bool):
        return ["Success" if value else "Failed"]

    return str(value).splitlines() or ["No result"]


# ============================================================
# MAIN MENU
# ============================================================

def show_menu():
    lines = [
        "PiScout v0.9",
        "--------------------"
    ]

    start, visible = get_visible_items(MENU, selected, count=4)

    for index, item in enumerate(visible, start):
        prefix = ">" if index == selected else " "
        lines.append(f"{prefix}{item}")

    display(lines)


# ============================================================
# WIFI DASHBOARD
# ============================================================

def get_wifi_info():
    ssid = "Not connected"
    ip = "Unknown"
    signal = "Unknown"

    try:
        result = subprocess.run(
            ["iwgetid", "-r"],
            capture_output=True,
            text=True,
            timeout=5
        )

        if result.stdout.strip():
            ssid = result.stdout.strip()

    except Exception:
        pass

    try:
        result = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", "wlan0"],
            capture_output=True,
            text=True,
            timeout=5
        )

        for part in result.stdout.split():
            if "/" in part and part.count(".") == 3:
                ip = part.split("/")[0]
                break

    except Exception:
        pass

    try:
        result = subprocess.run(
            ["iw", "dev", "wlan0", "link"],
            capture_output=True,
            text=True,
            timeout=5
        )

        for line in result.stdout.splitlines():
            if "signal:" in line:
                signal = line.split("signal:", 1)[1].strip()
                break

    except Exception:
        pass

    return ssid, ip, signal


def show_dashboard():
    ssid, ip, signal = get_wifi_info()
    disconnect_action = (
        "B: Disconnect"
        if ssid != "Not connected"
        else "B: Scan Networks"
    )

    display([
        "WiFi Dashboard",
        f"SSID: {ssid[:15]}",
        f"IP: {ip}",
        f"Signal: {signal[:13]}",
        disconnect_action,
        "Left: Back"
    ])


# ============================================================
# WIFI NETWORK SCANNER
# ============================================================

def perform_wifi_scan():
    global networks, network_selected, scan_error

    show_message("WiFi Scanner", "Scanning...")

    try:
        result = scan_networks()
        networks = list(result or [])
        network_selected = 0
        scan_error = None

    except Exception as error:
        networks = []
        scan_error = str(error)
        print(f"WiFi scan error: {error}")


def wifi_field(network, key, default="Unknown"):
    if isinstance(network, dict):
        return network.get(key, default)
    return default


def show_network_list():
    if scan_error:
        display([
            "WiFi Scan Error",
            "--------------------",
            scan_error[:21],
            "B: Retry",
            "Left: Back"
        ])
        return

    if not networks:
        display([
            "WiFi Networks",
            "--------------------",
            "No networks found",
            "B: Rescan",
            "Left: Back"
        ])
        return

    start, visible = get_visible_items(
        networks, network_selected
    )

    lines = [
        f"WiFi Networks: {len(networks)}",
        "--------------------"
    ]

    for index, network in enumerate(visible, start):
        name = wifi_field(network, "ssid", "Hidden")
        name = str(name or "Hidden")

        prefix = ">" if index == network_selected else " "
        lines.append(f"{prefix}{name[:19]}")

    display(lines)


def show_network_details():
    if not networks:
        return

    network = networks[network_selected]

    ssid = wifi_field(network, "ssid", "Hidden")
    signal = wifi_field(network, "signal", "Unknown")
    channel = wifi_field(network, "channel", "Unknown")
    security = wifi_field(network, "security", "Unknown")

    display([
        "WiFi Details",
        f"SSID: {str(ssid)[:15]}",
        f"Signal: {signal}",
        f"Channel: {channel}",
        f"Sec: {str(security)[:16]}",
        "C: Join  B: Forget",
    ])

def show_forget_confirmation():
    display([
        "Forget saved WiFi?",
        f"SSID: {forget_selected_ssid[:15]}",
        "Saved key removed",
        "May drop SSH link",
        "Center: Forget",
        "A: Cancel",
    ])


def show_wifi_password_entry():
    ssid = str(selected_wifi_ssid)[:21]
    mask = "*" * min(len(password_buffer), 12)
    if len(password_buffer) > 12:
        mask += "+"

    display([
        "Join WiFi (A:back)",
        f"SSID: {ssid}",
        f"Key: {mask}",
        f"Char: {WIFI_PASSWORD_CHARS[password_char_index]}",
        "Up/Dn choose R:add",
        "L:del B:clear C:join",
    ])


def show_wifi_result():
    display([
        wifi_result_title[:21],
        "--------------------",
        *wifi_result_lines[:3],
        "Left: Back",
    ])


def show_disconnect_confirmation():
    ssid, _, _ = get_wifi_info()
    if ssid == "Not connected":
        display([
            "WiFi already",
            "disconnected",
            "Left: Back",
        ])
        return

    display([
        "Leave WiFi?",
        "--------------------",
        f"SSID: {ssid[:15]}",
        "Center: Disconnect",
        "A: Cancel",
    ])


def perform_wifi_connect(ssid, password=None):
    global screen, wifi_result_title
    global wifi_result_lines, wifi_result_return_screen

    show_message("WiFi", "Connecting...")
    wifi_result_return_screen = "details"

    try:
        connect_to_wifi(ssid, password)
        connected_ssid, ip, _ = get_wifi_info()
        wifi_result_title = "Connected"
        wifi_result_lines = [
            f"SSID: {connected_ssid[:15]}",
            f"IP: {ip[:16]}",
        ]
    except Exception as error:
        wifi_result_title = "Connect failed"
        message = str(error)
        wifi_result_lines = [
            message[index:index + 21]
            for index in range(0, len(message), 21)
        ][:3] or ["Unknown error"]
        print(f"WiFi connect error: {error}")

    screen = "wifi_result"


def perform_wifi_disconnect():
    global screen, wifi_result_title
    global wifi_result_lines, wifi_result_return_screen

    show_message("WiFi", "Disconnecting...")
    wifi_result_return_screen = "dashboard"

    try:
        disconnect_wifi()
        wifi_result_title = "Disconnected"
        wifi_result_lines = ["Left the WiFi network"]
    except Exception as error:
        wifi_result_title = "Disconnect failed"
        message = str(error)
        wifi_result_lines = [
            message[index:index + 21]
            for index in range(0, len(message), 21)
        ][:3] or ["Unknown error"]
        print(f"WiFi disconnect error: {error}")

    screen = "wifi_result"

def perform_wifi_forget(ssid):
    global screen, wifi_result_title
    global wifi_result_lines, wifi_result_return_screen

    show_message("WiFi", "Forgetting network...")
    wifi_result_return_screen = "details"

    try:
        forget_wifi_network(ssid)
        wifi_result_title = "Network forgotten"
        wifi_result_lines = [
            f"SSID: {ssid[:15]}",
            "Saved profile removed",
            "Center: enter new key",
        ]
    except Exception as error:
        wifi_result_title = "Forget failed"
        message = str(error)
        wifi_result_lines = [
            message[index:index + 21]
            for index in range(0, len(message), 21)
        ][:3] or ["Unknown error"]
        print(f"WiFi forget error: {error}")

    screen = "wifi_result"


# ============================================================
# NETWORK TOOLS
# ============================================================

def show_tools_menu():
    lines = [
        "Network Tools",
        "--------------------"
    ]

    for index, item in enumerate(TOOLS):
        prefix = ">" if index == tool_selected else " "
        lines.append(f"{prefix}{item}")

    display(lines)


def execute_tool():
    global tool_result

    show_message("Network Tools", "Running...")

    try:
        if tool_selected == 0:
            result = ping_gateway()

        elif tool_selected == 1:
            result = ping_internet()

        elif tool_selected == 2:
            result = dns_lookup()

        elif tool_selected == 3:
            result = get_network_info()

        else:
            result = "Unknown tool"

        tool_result = format_result(result)

    except Exception as error:
        tool_result = [f"Error: {error}"]
        print(f"Network tool error: {error}")


def show_tool_result():
    display([
        TOOLS[tool_selected][:21],
        "--------------------",
        *tool_result[:3],
        "B: Retry"
    ])


# ============================================================
# NMAP HOST DISCOVERY
# ============================================================

def perform_host_discovery():
    global hosts, host_selected, host_subnet, host_error, scan_session_id

    display([
        "Nmap Scanner",
        "--------------------",
        "Discovering hosts...",
        "Please wait"
    ])

    try:
        host_subnet, hosts = discover_hosts()
        hosts = list(hosts or [])
        host_selected = 0
        host_error = None
        ssid = get_wifi_info()[0]
        scan_session_id = create_scan_session(ssid, host_subnet, hosts)

    except Exception as error:
        hosts = []
        scan_session_id = None
        host_error = str(error)
        print(f"Host discovery error: {error}")


def get_host_name(host):
    return str(
        host.get("name")
        or host.get("hostname")
        or host.get("ip")
        or "Unknown"
    )


def show_hosts():
    if host_error:
        display([
            "Nmap Error",
            "--------------------",
            host_error[:21],
            "",
            "B: Retry",
            "Left: Back"
        ])
        return

    if not hosts:
        display([
            "Nmap Scanner",
            "--------------------",
            "No hosts found",
            "",
            "B: Rescan",
            "Left: Back"
        ])
        return

    start, visible = get_visible_items(
        hosts, host_selected
    )

    lines = [
        f"Hosts: {len(hosts)}",
        "--------------------"
    ]

    for index, host in enumerate(visible, start):
        prefix = ">" if index == host_selected else " "
        name = get_host_name(host)

        lines.append(f"{prefix}{name[:19]}")

    display(lines)


# ============================================================
# HOST ACTION MENU
# ============================================================

def show_host_menu():
    if not hosts:
        return

    host = hosts[host_selected]

    lines = [
        get_host_name(host)[:21],
        host["ip"]
    ]

    for index, item in enumerate(HOST_MENU):
        prefix = ">" if index == host_menu_selected else " "
        lines.append(f"{prefix}{item}")

    lines.append("Left: Back")

    display(lines)


def show_host_details():
    if not hosts:
        return

    host = hosts[host_selected]

    display([
        "Host Information",
        "--------------------",
        f"Name: {get_host_name(host)[:15]}",
        f"IP: {host['ip']}",
        f"Status: {host.get('status', 'Unknown')}",
        f"MAC: {host.get('mac', 'Unknown')[:16]}"
    ])


# ============================================================
# TCP PORT SCANNING
# ============================================================

def perform_port_scan():
    global port_scan_result, port_scan_error, port_selected

    if not hosts:
        return

    host = hosts[host_selected]

    display([
        "TCP Port Scanner",
        "--------------------",
        host["ip"],
        "Scanning ports...",
        "Please wait"
    ])

    try:
        port_scan_result = scan_tcp_ports(host["ip"])
        port_scan_error = None
        port_selected = 0
        try:
            save_port_scan(scan_session_id, host, port_scan_result)
        except Exception as storage_error:
            print(f"Could not save port scan history: {storage_error}")

        print(
            f"TCP scan complete: {host['ip']} - "
            f"{port_scan_result['open']} open, "
            f"{port_scan_result['closed']} closed, "
            f"{port_scan_result['filtered']} filtered"
        )

    except Exception as error:
        port_scan_result = None
        port_scan_error = str(error)
        print(f"TCP port scan error: {error}")


def get_open_ports():
    if not port_scan_result:
        return []

    return [
        port
        for port in port_scan_result["ports"]
        if port["state"] == "open"
    ]


def show_port_results():
    if port_scan_error:
        display([
            "Port Scan Error",
            "--------------------",
            port_scan_error[:21],
            "",
            "B: Retry",
            "Left: Back"
        ])
        return

    if not port_scan_result:
        display([
            "TCP Port Scanner",
            "--------------------",
            "No scan results",
            "",
            "B: Retry",
            "Left: Back"
        ])
        return

    open_ports = get_open_ports()

    if not open_ports:
        display([
            "TCP Scan Results",
            "--------------------",
            "No open TCP ports",
            f"Closed: {port_scan_result['closed']}",
            f"Filtered: {port_scan_result['filtered']}",
            "B: Retry"
        ])
        return

    start, visible = get_visible_items(
        open_ports, port_selected, count=2
    )

    lines = [
        f"Open: {port_scan_result['open']}",
        (
            f"C:{port_scan_result['closed']} "
            f"F:{port_scan_result['filtered']}"
        ),
        "--------------------"
    ]

    for index, port in enumerate(visible, start):
        prefix = ">" if index == port_selected else " "
        software = port.get("product") or port["service"]
        version = port.get("version") or ""

        lines.append(
            f"{prefix}{port['port']} {software} {version}"
        )

    lines.append("C: NVD  B: Scan")

    display(lines)


def perform_nvd_lookup():
    global nvd_results, nvd_error, nvd_from_cache, nvd_cpe, nvd_selected

    open_ports = get_open_ports()
    if not open_ports or port_selected >= len(open_ports):
        return

    port = open_ports[port_selected]
    nvd_cpe = port.get("cpe")
    nvd_results = []
    nvd_error = None
    nvd_from_cache = False
    nvd_selected = 0

    display([
        "NVD CVE Lookup",
        "--------------------",
        "Checking Nmap CPE...",
        "Please wait",
    ])

    try:
        nvd_results, nvd_from_cache = lookup_cves_for_cpe(nvd_cpe)
        if port_scan_result and port_selected < len(open_ports):
            selected_port = open_ports[port_selected]
            host_ip = (
                hosts[host_selected].get("ip", "")
                if host_selected < len(hosts) else ""
            )
            try:
                save_port_cve_matches(
                    scan_session_id,
                    host_ip,
                    selected_port.get("port"),
                    selected_port.get("protocol", "tcp"),
                    nvd_cpe,
                    nvd_results,
                )
            except Exception as storage_error:
                print(f"Could not save CVE match history: {storage_error}")
    except NVDLookupError as error:
        nvd_error = str(error)
    except Exception as error:
        nvd_error = "Lookup failed: " + str(error)


def show_nvd_results():
    if nvd_error:
        display([
            "NVD Lookup",
            "--------------------",
            nvd_error[:21],
            "",
            "C: Try again",
            "Left: Back",
        ])
        return

    if not nvd_results:
        display([
            "NVD CVE Lookup",
            "--------------------",
            "No matching CVEs",
            "for this CPE.",
            "This is not proof",
            "of no risk. Left:Back",
        ])
        return

    record = nvd_results[nvd_selected]
    source = "cached" if nvd_from_cache else "NVD"
    lines = [
        f"{source} {nvd_selected + 1}/{len(nvd_results)}",
        record["cve_id"],
        f"{record['severity']} "
        f"{record['cvss_score'] if record['cvss_score'] is not None else 'N/A'}"
        + (f" v{record['cvss_version']}" if record["cvss_version"] else ""),
    ]
    lines.extend(textwrap.wrap(record["description"], width=21)[:2])
    lines.append("Up/Down browse Left")
    display(lines)


# ============================================================
# SAVED SCAN RESULTS
# ============================================================

def refresh_saved_networks():
    global saved_networks, saved_network_selected
    saved_networks = get_networks_with_results()
    saved_network_selected = 0


def open_saved_network():
    global saved_hosts, saved_host_selected, saved_port_selected
    global saved_cve_selected, saved_host

    if not saved_networks:
        return
    network = saved_networks[saved_network_selected]
    saved_hosts = get_hosts_with_open_ports(network["session_id"])
    saved_host_selected = 0
    saved_port_selected = 0
    saved_cve_selected = 0
    saved_host = None


def open_saved_host():
    global saved_host, saved_port_selected, saved_cve_selected

    if not saved_hosts or not saved_networks:
        return
    network = saved_networks[saved_network_selected]
    selected_host = saved_hosts[saved_host_selected]
    saved_host = get_host_dashboard(
        network["session_id"], selected_host["host_id"]
    )
    saved_port_selected = 0
    saved_cve_selected = 0


def get_saved_host_name(host):
    return str(host.get("name") or host.get("hostname") or host.get("ip"))


def show_saved_networks():
    if not saved_networks:
        display([
            "Scan Results",
            "--------------------",
            "No saved open-port",
            "results yet.",
            "Scan a host first.",
            "B: Refresh",
        ])
        return

    start, visible = get_visible_items(
        saved_networks, saved_network_selected, count=4
    )
    lines = ["Saved Scan Networks", "--------------------"]
    for index, network in enumerate(visible, start):
        prefix = ">" if index == saved_network_selected else " "
        label = network["ssid"]
        lines.append(
            f"{prefix}{label[:12]} {network['host_count']} hosts"
        )
    display(lines)


def show_saved_hosts():
    if not saved_networks:
        display(["Scan Results", "No saved network", "Left: Back"])
        return

    network = saved_networks[saved_network_selected]
    start, visible = get_visible_items(
        saved_hosts, saved_host_selected, count=2
    )
    lines = [
        network["ssid"][:21],
        network["subnet"][:21],
        "--------------------",
    ]
    for index, host in enumerate(visible, start):
        prefix = ">" if index == saved_host_selected else " "
        lines.append(
            f"{prefix}{get_saved_host_name(host)[:13]} "
            f"{host['open_port_count']}p {host['cve_count']}c"
        )
    lines.append("C: Open  L: Networks")
    display(lines)


def show_saved_host_dashboard():
    if not saved_host:
        display(["Saved host", "No data", "Left: Back"])
        return

    ports = saved_host["ports"]
    if not ports:
        display([
            get_saved_host_name(saved_host)[:21],
            f"IP: {saved_host['ip']}",
            f"MAC: {saved_host.get('mac') or 'Unknown'}"[:21],
            "No saved open ports",
            "Left: Back",
        ])
        return

    port = ports[saved_port_selected]
    software = port.get("product") or port.get("service") or "unknown"
    version = port.get("version") or ""
    lines = [
        get_saved_host_name(saved_host)[:21],
        f"IP: {saved_host['ip']}",
        f"MAC: {saved_host.get('mac') or 'Unknown'}"[:21],
        f"Port {saved_port_selected + 1}/{len(ports)} "
        f"{port['port']}/{port['protocol']}",
        f"{software} {version}"[:21],
        f"C:CVEs {len(port['cves'])}  L:Back",
    ]
    display(lines)


def show_saved_port_cves():
    if not saved_host or not saved_host["ports"]:
        display(["Saved CVEs", "No saved port", "Left: Back"])
        return

    port = saved_host["ports"][saved_port_selected]
    cves = port["cves"]
    if not cves:
        display([
            f"Port {port['port']} {port['service']}"[:21],
            "No saved CVE matches",
            "for this port.",
            "Run an NVD lookup",
            "from Port Scan Results.",
            "Left: Back",
        ])
        return

    cve = cves[saved_cve_selected]
    score = cve.get("cvss_score")
    lines = [
        f"CVE {saved_cve_selected + 1}/{len(cves)}",
        cve["cve_id"],
        f"{cve.get('severity') or 'UNSCORED'} "
        f"{score if score is not None else 'N/A'}"
        + (f" v{cve['cvss_version']}" if cve.get("cvss_version") else ""),
    ]
    lines.extend(textwrap.wrap(cve.get("description", ""), width=21)[:2])
    lines.append("Up/Down browse Left")
    display(lines)


# ============================================================
# SCREEN ROUTING
# ============================================================

def redraw():
    if screen == "menu":
        show_menu()

    elif screen == "dashboard":
        show_dashboard()

    elif screen == "scanner":
        show_network_list()

    elif screen == "details":
        show_network_details()

    elif screen == "password":
        show_wifi_password_entry()

    elif screen == "wifi_result":
        show_wifi_result()

    elif screen == "disconnect_confirm":
        show_disconnect_confirmation()

    elif screen == "tools":
        show_tools_menu()

    elif screen == "tool_result":
        show_tool_result()

    elif screen == "hosts":
        show_hosts()

    elif screen == "host_menu":
        show_host_menu()

    elif screen == "host_details":
        show_host_details()

    elif screen == "ports":
        show_port_results()

    elif screen == "cves":
        show_nvd_results()

    elif screen == "saved_networks":
        show_saved_networks()

    elif screen == "saved_hosts":
        show_saved_hosts()

    elif screen == "saved_host":
        show_saved_host_dashboard()

    elif screen == "saved_cves":
        show_saved_port_cves()

    elif screen == "forget_confirm":
        show_forget_confirmation()


# ============================================================
# JOYSTICK / BUTTON NAVIGATION
# ============================================================

def handle_button(name):
    global screen
    global selected, tool_selected
    global network_selected, host_selected
    global host_menu_selected, port_selected
    global nvd_selected
    global saved_network_selected, saved_host_selected
    global saved_port_selected, saved_cve_selected
    global last_refresh
    global selected_wifi_ssid, password_buffer, password_char_index
    global wifi_result_title, wifi_result_lines
    global wifi_result_return_screen
    global disconnect_return_screen
    global forget_return_screen, forget_selected_ssid

    # A cancels password entry, or returns to the main menu elsewhere.
    if name == "A":
        if screen == "password":
            password_buffer = ""
            screen = "details"
        elif screen == "disconnect_confirm":
            screen = disconnect_return_screen
        elif screen == "forget_confirm":
            screen = forget_return_screen
        else:
            screen = "menu"
        redraw()
        return

    # MAIN MENU
    if screen == "menu":
        if name == "UP":
            selected = (selected - 1) % len(MENU)

        elif name == "DOWN":
            selected = (selected + 1) % len(MENU)

        elif name in ("CENTER", "RIGHT"):
            if selected == 0:
                screen = "dashboard"
                last_refresh = time.monotonic()

            elif selected == 1:
                screen = "scanner"
                perform_wifi_scan()

            elif selected == 2:
                screen = "tools"

            elif selected == 3:
                screen = "hosts"
                perform_host_discovery()

            elif selected == 4:
                refresh_saved_networks()
                screen = "saved_networks"

    # WIFI DASHBOARD
    elif screen == "dashboard":
        if name == "LEFT":
            screen = "menu"

        elif name == "B":
            if get_wifi_info()[0] == "Not connected":
                screen = "scanner"
                perform_wifi_scan()
            else:
                disconnect_return_screen = "dashboard"
                screen = "disconnect_confirm"

    # WIFI SCANNER
    elif screen == "scanner":
        if name == "UP" and networks:
            network_selected = (
                network_selected - 1
            ) % len(networks)

        elif name == "DOWN" and networks:
            network_selected = (
                network_selected + 1
            ) % len(networks)

        elif name in ("CENTER", "RIGHT") and networks:
            screen = "details"

        elif name == "B":
            perform_wifi_scan()

        elif name == "LEFT":
            screen = "menu"

    # WIFI DETAILS
    elif screen == "details":
        if name == "LEFT":
            screen = "scanner"

        elif name in ("CENTER", "RIGHT") and networks:
            network = networks[network_selected]
            ssid = str(wifi_field(network, "ssid", ""))
            security = str(wifi_field(network, "security", "Unknown"))

            if not ssid or ssid == "<Hidden>":
                wifi_result_title = "Cannot connect"
                wifi_result_lines = ["Hidden SSID unsupported"]
                wifi_result_return_screen = "details"
                screen = "wifi_result"

            elif security.lower() == "open":
                perform_wifi_connect(ssid)

            else:
                selected_wifi_ssid = ssid
                password_buffer = ""
                password_char_index = 0
                screen = "password"

        elif name == "B":
            if networks:
                forget_selected_ssid = str(
                    wifi_field(networks[network_selected], "ssid", "")
                )
                forget_return_screen = "details"
                screen = "forget_confirm"

    # PASSWORD ENTRY. Use the joystick to select and append one character at a time.
    elif screen == "password":
        if name == "UP":
            password_char_index = (
                password_char_index - 1
            ) % len(WIFI_PASSWORD_CHARS)

        elif name == "DOWN":
            password_char_index = (
                password_char_index + 1
            ) % len(WIFI_PASSWORD_CHARS)

        elif name == "RIGHT" and len(password_buffer) < WIFI_PASSWORD_MAX_LENGTH:
            password_buffer += WIFI_PASSWORD_CHARS[password_char_index]

        elif name == "LEFT" and password_buffer:
            password_buffer = password_buffer[:-1]

        elif name == "B":
            password_buffer = ""

        elif name == "CENTER":
            perform_wifi_connect(
                selected_wifi_ssid,
                password_buffer,
            )

    # Confirm before disconnecting the current Wi-Fi connection.
    elif screen == "disconnect_confirm":
        if name in ("CENTER", "RIGHT"):
            if get_wifi_info()[0] == "Not connected":
                screen = disconnect_return_screen
            else:
                perform_wifi_disconnect()

        elif name == "LEFT":
            screen = disconnect_return_screen

    elif screen == "forget_confirm":
        if name in ("CENTER", "RIGHT"):
            perform_wifi_forget(forget_selected_ssid)

        elif name == "LEFT":
            screen = forget_return_screen

    elif screen == "wifi_result":
        if name == "LEFT":
            screen = wifi_result_return_screen

    # NETWORK TOOLS
    elif screen == "tools":
        if name == "UP":
            tool_selected = (
                tool_selected - 1
            ) % len(TOOLS)

        elif name == "DOWN":
            tool_selected = (
                tool_selected + 1
            ) % len(TOOLS)

        elif name in ("CENTER", "RIGHT"):
            screen = "tool_result"
            execute_tool()

        elif name == "LEFT":
            screen = "menu"

    # NETWORK TOOL RESULTS
    elif screen == "tool_result":
        if name == "LEFT":
            screen = "tools"

        elif name == "B":
            execute_tool()

    # DISCOVERED HOSTS
    elif screen == "hosts":
        if name == "UP" and hosts:
            host_selected = (
                host_selected - 1
            ) % len(hosts)

        elif name == "DOWN" and hosts:
            host_selected = (
                host_selected + 1
            ) % len(hosts)

        elif name in ("CENTER", "RIGHT") and hosts:
            host_menu_selected = 0
            screen = "host_menu"

        elif name == "B":
            perform_host_discovery()

        elif name == "LEFT":
            screen = "menu"

    # HOST ACTION MENU
    elif screen == "host_menu":
        if name == "UP":
            host_menu_selected = (
                host_menu_selected - 1
            ) % len(HOST_MENU)

        elif name == "DOWN":
            host_menu_selected = (
                host_menu_selected + 1
            ) % len(HOST_MENU)

        elif name in ("CENTER", "RIGHT"):
            if host_menu_selected == 0:
                screen = "ports"
                perform_port_scan()

            elif host_menu_selected == 1:
                screen = "host_details"

        elif name == "LEFT":
            screen = "hosts"

    # HOST INFORMATION
    elif screen == "host_details":
        if name == "LEFT":
            screen = "host_menu"

    # TCP PORT SCAN RESULTS
    elif screen == "ports":
        open_ports = get_open_ports()

        if name == "UP" and open_ports:
            port_selected = (
                port_selected - 1
            ) % len(open_ports)

        elif name == "DOWN" and open_ports:
            port_selected = (
                port_selected + 1
            ) % len(open_ports)

        elif name == "B":
            perform_port_scan()

        elif name in ("CENTER", "RIGHT") and open_ports:
            perform_nvd_lookup()
            screen = "cves"

        elif name == "LEFT":
            screen = "host_menu"

    # NVD LOOKUP RESULTS
    elif screen == "cves":
        if name == "UP" and nvd_results:
            nvd_selected = (nvd_selected - 1) % len(nvd_results)

        elif name == "DOWN" and nvd_results:
            nvd_selected = (nvd_selected + 1) % len(nvd_results)

        elif name in ("CENTER", "RIGHT") and nvd_error:
            perform_nvd_lookup()

        elif name == "LEFT":
            screen = "ports"

    # SAVED NETWORK SCAN RESULTS
    elif screen == "saved_networks":
        if name == "UP" and saved_networks:
            saved_network_selected = (
                saved_network_selected - 1
            ) % len(saved_networks)

        elif name == "DOWN" and saved_networks:
            saved_network_selected = (
                saved_network_selected + 1
            ) % len(saved_networks)

        elif name in ("CENTER", "RIGHT") and saved_networks:
            open_saved_network()
            screen = "saved_hosts"

        elif name == "B":
            refresh_saved_networks()

        elif name == "LEFT":
            screen = "menu"

    # HOSTS WITH SAVED OPEN PORTS
    elif screen == "saved_hosts":
        if name == "UP" and saved_hosts:
            saved_host_selected = (
                saved_host_selected - 1
            ) % len(saved_hosts)

        elif name == "DOWN" and saved_hosts:
            saved_host_selected = (
                saved_host_selected + 1
            ) % len(saved_hosts)

        elif name in ("CENTER", "RIGHT") and saved_hosts:
            open_saved_host()
            screen = "saved_host"

        elif name == "LEFT":
            screen = "saved_networks"

    # SAVED HOST PORT DASHBOARD
    elif screen == "saved_host":
        saved_ports = saved_host.get("ports", []) if saved_host else []

        if name == "UP" and saved_ports:
            saved_port_selected = (
                saved_port_selected - 1
            ) % len(saved_ports)

        elif name == "DOWN" and saved_ports:
            saved_port_selected = (
                saved_port_selected + 1
            ) % len(saved_ports)

        elif name in ("CENTER", "RIGHT") and saved_ports:
            saved_cve_selected = 0
            screen = "saved_cves"

        elif name == "LEFT":
            screen = "saved_hosts"

    # CVE RECORDS SAVED FOR A PORT
    elif screen == "saved_cves":
        selected_cves = []
        if saved_host and saved_host.get("ports"):
            selected_cves = saved_host["ports"][saved_port_selected]["cves"]

        if name == "UP" and selected_cves:
            saved_cve_selected = (
                saved_cve_selected - 1
            ) % len(selected_cves)

        elif name == "DOWN" and selected_cves:
            saved_cve_selected = (
                saved_cve_selected + 1
            ) % len(selected_cves)

        elif name == "LEFT":
            screen = "saved_host"

    redraw()


# ============================================================
# MAIN APPLICATION LOOP
# ============================================================

def main():
    global last_refresh

    print("Starting PiScout v0.9")

    previous_states = {
        name: False for name in buttons
    }

    redraw()
    last_refresh = time.monotonic()

    try:
        while True:
            for name, button in buttons.items():
                pressed = not button.value

                if pressed and not previous_states[name]:
                    handle_button(name)

                previous_states[name] = pressed

            # Automatically refresh the WiFi dashboard.
            if screen == "dashboard":
                now = time.monotonic()

                if now - last_refresh >= REFRESH_SECONDS:
                    show_dashboard()
                    last_refresh = now

            time.sleep(0.05)

    except KeyboardInterrupt:
        print("Stopping PiScout")

    finally:
        oled.fill(0)
        oled.show()

        for button in buttons.values():
            button.deinit()


if __name__ == "__main__":
    main()
