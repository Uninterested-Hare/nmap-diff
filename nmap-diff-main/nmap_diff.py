import argparse
import json
import xml.etree.ElementTree as ET
from pathlib import Path

HIGH_ATTENTION_PORTS = {"22", "445", "3389", "5900", "9090"}


def format_service(service_info: dict) -> str:
    parts = [
        p
        for p in (
            service_info.get("name"),
            service_info.get("product"),
            service_info.get("version"),
        )
        if p
    ]
    return " ".join(parts) if parts else "unknown"


def ip_sort_key(ip_str: str) -> tuple:
    try:
        return tuple(int(part) for part in ip_str.split("."))
    except ValueError:
        return (999, 999, 999, 999)


def parse_nmap_xml(xml_path: Path) -> dict:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    hosts = {}

    for host_elem in root.findall("host"):
        status_elem = host_elem.find("status")
        if status_elem is not None and status_elem.get("state") != "up":
            continue

        addr_elem = host_elem.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            addr_elem = host_elem.find("address")
        if addr_elem is None:
            continue

        ip = addr_elem.get("addr", "").strip()
        hostname_elem = host_elem.find("hostnames/hostname")
        hostname = hostname_elem.get("name", "") if hostname_elem is not None else ""

        open_ports = {}
        ports_elem = host_elem.find("ports")
        if ports_elem is not None:
            for port_elem in ports_elem.findall("port"):
                state_elem = port_elem.find("state")
                if state_elem is None or state_elem.get("state") != "open":
                    continue

                proto = port_elem.get("protocol", "tcp")
                port_id = port_elem.get("portid", "")
                key = f"{proto}/{port_id}"

                svc_elem = port_elem.find("service")
                open_ports[key] = {
                    "port": port_id,
                    "protocol": proto,
                    "name": svc_elem.get("name", "") if svc_elem is not None else "",
                    "product": svc_elem.get("product", "") if svc_elem is not None else "",
                    "version": svc_elem.get("version", "") if svc_elem is not None else "",
                }

        hosts[ip] = {
            "ip": ip,
            "hostname": hostname,
            "ports": open_ports,
        }

    return hosts


def build_diff_data(baseline: dict, current: dict) -> dict:
    base_ips = set(baseline.keys())
    curr_ips = set(current.keys())

    added_ips = sorted(curr_ips - base_ips, key=ip_sort_key)
    removed_ips = sorted(base_ips - curr_ips, key=ip_sort_key)
    common_ips = sorted(base_ips & curr_ips, key=ip_sort_key)

    added_hosts = []
    risk_flags = []

    for ip in added_ips:
        h = current[ip]
        ports_list = [
            {"port_key": k, "service": format_service(v), **v}
            for k, v in h["ports"].items()
        ]
        added_hosts.append(
            {
                "ip": ip,
                "hostname": h["hostname"],
                "open_ports": ports_list,
            }
        )
        risk_flags.append(f"New host discovered: {ip}" + (f" ({h['hostname']})" if h["hostname"] else ""))
        for p in ports_list:
            if p["port"] in HIGH_ATTENTION_PORTS:
                risk_flags.append(
                    f"High-attention port on new host {ip}: {p['port_key']} ({p['service']})"
                )

    removed_hosts = [
        {
            "ip": ip,
            "hostname": baseline[ip]["hostname"],
        }
        for ip in removed_ips
    ]

    port_changes = []
    for ip in common_ips:
        b_ports = baseline[ip]["ports"]
        c_ports = current[ip]["ports"]
        host_label = f"{ip} ({current[ip]['hostname']})" if current[ip]["hostname"] else ip

        for p_key in sorted(set(c_ports.keys()) - set(b_ports.keys())):
            svc_str = format_service(c_ports[p_key])
            port_changes.append(
                {
                    "type": "opened",
                    "ip": ip,
                    "hostname": current[ip]["hostname"],
                    "port_key": p_key,
                    "service": svc_str,
                }
            )
            if c_ports[p_key]["port"] in HIGH_ATTENTION_PORTS:
                risk_flags.append(f"New high-attention port opened on {host_label}: {p_key} ({svc_str})")

        for p_key in sorted(set(b_ports.keys()) - set(c_ports.keys())):
            svc_str = format_service(b_ports[p_key])
            port_changes.append(
                {
                    "type": "closed",
                    "ip": ip,
                    "hostname": current[ip]["hostname"],
                    "port_key": p_key,
                    "service": svc_str,
                }
            )

        for p_key in sorted(set(b_ports.keys()) & set(c_ports.keys())):
            b_svc = format_service(b_ports[p_key])
            c_svc = format_service(c_ports[p_key])
            if b_svc != c_svc:
                port_changes.append(
                    {
                        "type": "service_changed",
                        "ip": ip,
                        "hostname": current[ip]["hostname"],
                        "port_key": p_key,
                        "previous_service": b_svc,
                        "current_service": c_svc,
                    }
                )
                if c_ports[p_key]["port"] in HIGH_ATTENTION_PORTS:
                    risk_flags.append(
                        f"Service change on high-attention port {host_label} {p_key}: {b_svc} -> {c_svc}"
                    )

    return {
        "summary": {
            "added_hosts": len(added_hosts),
            "removed_hosts": len(removed_hosts),
            "port_changes": len(port_changes),
            "risk_flags": len(risk_flags),
        },
        "risk_flags": risk_flags,
        "added_hosts": added_hosts,
        "removed_hosts": removed_hosts,
        "port_changes": port_changes,
    }


def format_markdown(diff: dict) -> str:
    summary = diff["summary"]
    lines = [
        "# Subnet Scan Diff Report",
        "",
        "## Summary",
        f"- Added hosts: {summary['added_hosts']}",
        f"- Removed hosts: {summary['removed_hosts']}",
        f"- Port/service changes: {summary['port_changes']}",
        f"- Risk / attention flags: {summary['risk_flags']}",
        "",
        "## Risk & Attention Flags",
    ]

    if diff["risk_flags"]:
        for flag in diff["risk_flags"]:
            lines.append(f"- [FLAG] {flag}")
    else:
        lines.append("- None")

    lines.extend(["", "## Added Hosts"])
    if diff["added_hosts"]:
        for h in diff["added_hosts"]:
            hn = f" ({h['hostname']})" if h["hostname"] else ""
            if h["open_ports"]:
                ports_str = ", ".join(f"{p['port_key']} ({p['service']})" for p in h["open_ports"])
            else:
                ports_str = "none"
            lines.append(f"- {h['ip']}{hn} - open ports: {ports_str}")
    else:
        lines.append("- None")

    lines.extend(["", "## Removed Hosts"])
    if diff["removed_hosts"]:
        for h in diff["removed_hosts"]:
            hn = f" ({h['hostname']})" if h["hostname"] else ""
            lines.append(f"- {h['ip']}{hn}")
    else:
        lines.append("- None")

    lines.extend(["", "## Port & Service Changes"])
    if diff["port_changes"]:
        for item in diff["port_changes"]:
            hn = f" ({item['hostname']})" if item["hostname"] else ""
            host_label = f"{item['ip']}{hn}"
            if item["type"] == "opened":
                lines.append(f"- [OPENED] {host_label} {item['port_key']} ({item['service']})")
            elif item["type"] == "closed":
                lines.append(f"- [CLOSED] {host_label} {item['port_key']} ({item['service']})")
            elif item["type"] == "service_changed":
                lines.append(
                    f"- [CHANGED] {host_label} {item['port_key']}: {item['previous_service']} -> {item['current_service']}"
                )
    else:
        lines.append("- None")

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare two Nmap XML scan files and report changes.")
    parser.add_argument("--baseline", required=True, type=Path, help="Path to baseline Nmap XML file")
    parser.add_argument("--current", required=True, type=Path, help="Path to current Nmap XML file")
    parser.add_argument("--format", choices=["md", "json"], default="md", help="Output format: md or json")
    parser.add_argument("--output", type=Path, help="Optional output file path")
    args = parser.parse_args()

    baseline_data = parse_nmap_xml(args.baseline)
    current_data = parse_nmap_xml(args.current)
    diff = build_diff_data(baseline_data, current_data)

    if args.format == "json":
        rendered = json.dumps(diff, indent=2) + "\n"
    else:
        rendered = format_markdown(diff)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
