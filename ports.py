# ================================
# Network Port Monitoring Script
# ================================

import psutil
import socket
import json


# Common high-risk / high-interest ports
HIGH_INTEREST_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389]


# --------------------------------
# Get service name from port
# --------------------------------
def resolve_service(port_number):
    try:
        return socket.getservbyport(port_number)
    except OSError:
        return "Unknown"


# --------------------------------
# Determine exposure risk level
# --------------------------------
def determine_risk(ip_address):
    if ip_address.startswith("127.") or ip_address == "::1":
        return "Local-only"
    elif ip_address in ("0.0.0.0", "::"):
        return "Exposed"
    return "Unknown"


# --------------------------------
# Collect listening ports
# --------------------------------
def get_listening_ports():
    connections = psutil.net_connections(kind="inet")
    collected_data = []

    for connection in connections:
        if connection.status != "LISTEN":
            continue

        port_number = connection.laddr.port
        ip_address = connection.laddr.ip
        protocol_type = "TCP" if connection.type == socket.SOCK_STREAM else "UDP"

        try:
            process_name = psutil.Process(connection.pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, TypeError):
            process_name = "N/A"

        port_info = {
            "port": port_number,
            "protocol": protocol_type,
            "address": ip_address,
            "pid": connection.pid,
            "process": process_name,
            "service": resolve_service(port_number),
            "risk": determine_risk(ip_address),
            "high_interest": port_number in HIGH_INTEREST_PORTS
        }

        collected_data.append(port_info)

    return sorted(collected_data, key=lambda item: (item["protocol"], item["port"]))


# --------------------------------
# Display results in table format
# --------------------------------
def display_table(port_data):
    header = f"{'Proto':<5} {'Port':<6} {'Address':<15} {'PID':<6} {'Process':<20} {'Risk':<12} {'Service'}"
    print(header)
    print("-" * 90)

    for entry in port_data:
        print(
            f"{entry['protocol']:<5} "
            f"{entry['port']:<6} "
            f"{entry['address']:<15} "
            f"{entry['pid']:<6} "
            f"{entry['process']:<20} "
            f"{entry['risk']:<12} "
            f"{entry['service']}"
        )


# --------------------------------
# Save results to file
# --------------------------------
def export_to_json(port_data):
    filename = "Adimike_Valerian_2024924076_report.txt"
    with open(filename, "w") as file:
        json.dump(port_data, file, indent=4)


# --------------------------------
# Get top 5 security attention ports
# --------------------------------
def get_top_security_ports(port_data):
    flagged_ports = [item for item in port_data if item["high_interest"]]
    return flagged_ports[:5]


# --------------------------------
# Main execution
# --------------------------------
if __name__ == "__main__":
    listening_ports = get_listening_ports()

    display_table(listening_ports)
    export_to_json(listening_ports)

    print("\nTop 5 Ports by Security Attention:")
    for item in get_top_security_ports(listening_ports):
        print(f"Port {item['port']} ({item['service']}) - {item['risk']}")