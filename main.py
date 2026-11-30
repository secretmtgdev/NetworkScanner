import logging
import sys

# find the local subnet
import psutil
import socket 
import ipaddress
from ipaddress import ip_address

# ARP works at layer 2 forcing active devices to reply with IP and MAC addresses
# IP [GLOBAL] -> device's logical location for routing
# MAC [LOCAL] -> physical network interface on local network
# ARP maps IP address to mac address to devliver data to appropriate device
import scapy.all as scapy

# more robust than scapy's _get_manuf
from mac_vendor_lookup import MacLookup

from concurrent.futures import ThreadPoolExecutor

# check certain device names over multicast DNS
# resolves local hostnames to IP addresses w/out DNS server
import time
from zeroconf import Zeroconf, ServiceBrowser, ServiceListener

import re

SERVICE_TYPES = [
    "_airplay._tcp.local.", "_raop._tcp.local.", "_companion-link._tcp.local.",
    "_googlecast._tcp.local.", "_homekit._tcp.local.", "_hap._tcp.local.",
    "_ipp._tcp.local.", "_printer._tcp.local.", "_smb._tcp.local.",
    "_device-info._tcp.local.", "_spotify-connect._tcp.local.",
    "_workstation._tcp.local.", "_ssh._tcp.local.", "_http._tcp.local.",
]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# ssdp -> simple service discovery protocol lets devices find and advertise services on local network
# Doesn't need a central server or manual setup
def ssdp_scan(timeout=3):
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode()
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    sock.sendto(msg, ("239.255.255.250", 1900))
    found = {}
    end = time.time() + timeout
    while time.time() < end:
        try:
            # receive network packet up to 65507 bytes with address but no port
            data, (ip, _) = sock.recvfrom(65507)
        except socket.timeout:
            break
        
        # extracts the server header
        match = re.search(r"^server:\s*(.+)$", data.decode(errors="ignore"), re.IGNORECASE | re.MULTILINE)

        if match:
            found.setdefault(ip, set()).add(match.group(1).strip())
    sock.close()
    return found

class Collector(ServiceListener):
    def __init__(self):
        self.found = {}

    def add_service(self, zc, type_, name):
        info = zc.get_service_info(type_, name, timeout=2000)
        if not info:
            return
        label = f"{type_.split('.')[0]}: {name.replace('.' + type_, '')}"
        for ip in info.parsed_addresses():
            self.found.setdefault(ip, set()).add(label)

    def update_service(self, zc, type_, name):
        pass

    def remove_service(self, zc, type_, name):
        pass

def mdns_scan(duration=5):
    zc = Zeroconf()
    collector = Collector()
    browsers = [ServiceBrowser(zc, t, collector) for t in SERVICE_TYPES]
    time.sleep(duration)
    zc.close()
    return collector.found

# Got many unkowns from MACs
# Cause is machines using fake MACs over the network as a privacy
def is_randomized_mac(mac):
    # isolates the U/L (universal/local) bit
    # False -> universally administered, True -> locally administered
    return bool(int(mac.split(":")[0], 16) & 0b10)

# Gets the DHCP client aka {personalName}-{device}.{connection}
def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None

# Gets the manufacturer (apple/microsoft)
def get_vendor(mac):
    try:
        return MacLookup().lookup(mac)
    except Exception:
        return None

def get_local_subnet():
    # create a new socket configured for UDP via IPv4
    # UDP doesn't guarantee delivery of packet (datagram)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        # goes through IPv4 Google DNS to find resolver
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]

    for interface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET and addr.address == local_ip:
                # address mask -> 32bit dividing IPv4 address
                # used for splitting info on local network and specific device on network
                network = ipaddress.IPv4Network(
                    f"{local_ip}/{addr.netmask}", strict=False
                )

                '''
                network breakdown of xx.yy.zzz.a/b
                xx = Network porition
                    network id = xx.0.0.0.0
                yy.zzz.a = host portion 
                    host = device/network interface on network to send/receive data
                b = number of bits on a mask of each section
                '''
                return str(network)
    return None

def snif_network(ip_range):
    # bbroadcast a message on local network to find MAC address
    arp_request = scapy.ARP(pdst=ip_range)

    # data frame used to pick up MAC and IP adderesses
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")

    packet = broadcast / arp_request
    answered_list = scapy.srp(packet, timeout=2, verbose=False)[0]
    devices = [
        {"ip": received.psrc, "mac": received.hwsrc} for _, received in answered_list
    ]

    # Reverse DNS lookup (ip -> friendly name)
    # Cause = missing pointer records, blocking behavior on servers
    with ThreadPoolExecutor(max_workers=20) as pool:
        hostnames = list(pool.map(get_hostname, [d["ip"] for d in devices]))

    for device, hostname in zip(devices, hostnames):
        device["hostname"] = hostname or "unkonwn"
        device["vendor"] = get_vendor(device["mac"]) or "unknown"

    return devices

def print_devices(devices):
    devices.sort(key=lambda d: ip_address(d["ip"]))
    print(f"{'IP':<16}{'MAC':<19}{'Name':<28}{'Vendor':<24}Clues")
    for d in devices:
        print(f"{d['ip']:<16}{d['mac']:<19}{d['hostname'][:26]:<28}{d['vendor'][:22]:<24}{d['clues']}")

def scan_network():
    subnet = get_local_subnet()
    logger.info(f"Subnet: {subnet}")
    devices = snif_network(subnet)

    mdns = mdns_scan()
    ssdp = ssdp_scan()
    for device in devices:
        ip = device["ip"]
        clues = []
        if is_randomized_mac(device["mac"]):
            clues.append("randomized MAC, likely phone/tablet/laptop")

        clues.extend(sorted(mdns.get(ip, [])))
        clues.extend(sorted(ssdp.get(ip, [])))
        device["clues"] = clues

    print_devices(devices)

def main() -> int:
    scan_network()
    return 1

if __name__ == "__main__":
    logger.info("Starting application...")
    sys.exit(main())