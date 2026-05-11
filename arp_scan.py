import sys
import ipaddress
from scapy.all import ARP, Ether, srp


def scan_network(cidr):
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        print("Invalid network")
        return

    print("\nIP Address\t\tMAC Address")
    print("-" * 40)

    active_hosts = 0

    for ip in network.hosts():
        arp_request = ARP(pdst=str(ip))
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = broadcast / arp_request

        answered, _ = srp(packet, timeout=1, verbose=False)

        if answered:
            mac = answered[0][1].hwsrc
            print(f"{ip}\t{mac}")
            active_hosts += 1

    print("-" * 40)
    print(f"Total active hosts: {active_hosts}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 arp_scan.py <network/CIDR>")
        sys.exit(1)

    scan_network(sys.argv[1])