#!/usr/bin/env python3
"""
scanner.py - Simple, threaded TCP port scanner.

Usage examples:
  python3 scanner.py -t example.com -p 1-1024 -w 200
  python3 scanner.py -t 192.168.1.10 -p 22,80,443
"""

import socket
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Tuple

# small mapping of common ports -> service names (non-exhaustive)
COMMON_SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    3306: "mysql",
    3389: "rdp",
    5900: "vnc",
    8080: "http-proxy",
}

def parse_ports(port_arg: str) -> List[int]:
    """Parse port argument like '22,80,443' or '1-1024' or mix '22,80,1000-1010'."""
    ports = set()
    parts = port_arg.split(",")
    for p in parts:
        p = p.strip()
        if "-" in p:
            start, end = p.split("-", 1)
            start = int(start); end = int(end)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(p))
    # keep ports in sorted order and valid 1-65535
    return sorted([p for p in ports if 1 <= p <= 65535])

def scan_port(host: str, port: int, timeout: float) -> Tuple[int, bool]:
    """Return (port, is_open)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            res = s.connect_ex((host, port))
            return (port, res == 0)
        except socket.timeout:
            return (port, False)
        except Exception:
            return (port, False)

def scan(host: str, ports: List[int], timeout: float = 1.0, workers: int = 100) -> List[int]:
    """Scan ports and return list of open ports."""
    open_ports = []
    with ThreadPoolExecutor(max_workers=workers) as exe:
        futures = {exe.submit(scan_port, host, p, timeout): p for p in ports}
        for fut in as_completed(futures):
            p = futures[fut]
            try:
                port, is_open = fut.result()
                if is_open:
                    open_ports.append(port)
                    svc = COMMON_SERVICES.get(port, "")
                    if svc:
                        print(f"[+] {port}/tcp OPEN  ({svc})")
                    else:
                        print(f"[+] {port}/tcp OPEN")
                # optional: uncomment for closed/filtered output:
                # else:
                #     print(f"[-] {p}/tcp closed/filtered")
            except Exception as e:
                # continue scanning even if one thread errors
                print(f"[!] error scanning port {p}: {e}")
    return sorted(open_ports)

def main():
    parser = argparse.ArgumentParser(description="Simple threaded TCP port scanner")
    parser.add_argument("-t", "--target", required=True, help="Target hostname or IP")
    parser.add_argument("-p", "--ports", required=True,
                        help="Ports to scan. Examples: '22,80,443' or '1-1024' or mix '22,80,1000-1010'")
    parser.add_argument("-T", "--timeout", type=float, default=1.0, help="Socket timeout in seconds (default 1.0)")
    parser.add_argument("-w", "--workers", type=int, default=100, help="Number of concurrent threads (default 100)")
    args = parser.parse_args()

    # Resolve target
    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"Could not resolve target: {args.target}")
        return

    ports = parse_ports(args.ports)
    print(f"Scanning {args.target} ({ip}) — {len(ports)} ports with timeout={args.timeout}s, workers={args.workers}")
    open_ports = scan(ip, ports, timeout=args.timeout, workers=args.workers)
    if open_ports:
        print("\nScan complete. Open ports:")
        for p in open_ports:
            svc = COMMON_SERVICES.get(p, "")
            print(f"  - {p}/tcp{f' ({svc})' if svc else ''}")
    else:
        print("\nScan complete. No open ports found (or they are filtered).")

if __name__ == "__main__":
    main()
