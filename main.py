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

# imports from the application layer (7)
from scapy.layers.dhcp import DHCP, BOOTP
from scapy.layers.dns import DNS

# data link (layer 2) between physical devices across network
from scapy.layers.l2 import Ether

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

TXT_KEYS = ("model", "rpmd", "md", "fn", "ty")

PROBES = {
    62078: "iOS (lockdownd)",
    445: "Windows/SMB",
    22: "SSH",
    5353: "mDNS host"
}

KNOWN_FINGERPRINTS = {
    (1, 121, 3, 6, 15, 108, 114, 119, 162, 252): "iOS",
}

OPTION_NAMES = {
    1: "subnet",
    3: "router",
    6: "dns",
    15: "domain",
    108: "ipv6-only",
    114: "captive-portal",
    119: "search-domains",
    121: "classless-routes",
    252: "wpad"
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

dhcp_messages = {}

class Collector(ServiceListener):
    def __init__(self):
        self.pending = set()

    def add_service(self, zc, type_, name):
        self.pending.add((type_, name))

    def update_service(self, zc, type_, name):
        self.pending.add((type_, name))

    def remove_service(self, zc, type_, name):
        pass

# ssdp -> simple service discovery protocol lets devices find and advertise services on local network
# Doesn't need a central server or manual setup
def ssdp_scan(timeout=3):
    logger.info("Running an ssdp scan")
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

def mdns_scan(duration=5):
    logger.info("Running an mdns scan")
    zc = Zeroconf()
    collector = Collector()
    browsers = [ServiceBrowser(zc, t, collector) for t in SERVICE_TYPES]
    time.sleep(duration)
    found = {}
    for type_, name in list(collector.pending):
        info = zc.get_service_info(type_, name, timeout=2000)
        if not info:
            continue

        label = f"{type_.split('.')[0]}: {name.replace('.' + type_, '')}"
        props = {}
        for k, v in (info.properties or {}).items():
            key = k.decode(errors="ignore").lower()
            if key in TXT_KEYS and v:
                props[key] = v.decode(errors="ignore")

        for ip in info.parsed_addresses():
            entry = found.setdefault(ip, {"labels": set(), "props": {}})
            entry["labels"].add(label)
            entry["props"].update(props)
    zc.close()
    return found

# Got many unkowns from MACs
# Cause is machines using fake MACs over the network as a privacy
def is_randomized_mac(mac):
    # isolates the U/L (universal/local) bit
    # False -> universally administered, True -> locally administered
    return bool(int(mac.split(":")[0], 16) & 0b10)

# Gets the DHCP client aka {personalName}-{device}.{connection}
def get_hostname(ip):
    logger.info("Getting hostname")
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None

# Gets the manufacturer (apple/microsoft)
def get_vendor(mac):
    logger.info("Getting vendor")
    try:
        return MacLookup().lookup(mac)
    except Exception:
        return None

def get_local_subnet():
    logger.info("Getting subnet")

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
    logger.info(f"Sniffing network: {ip_range}")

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
    print(f"{'IP':<16}{'MAC':<19}{'Name':<28}{'OS guess':<28}{'Vendor':<24}Clues")
    for d in devices:
        name = (d.get("hostname") or "unknown")[:26]
        os = (d.get("os") or "unknown")[:26]
        vendor = (d.get("vendor") or "unknown")[:22]
        clues = "; ".join(d.get("clues", []) + d.get("hits", []))
        print(f"{d['ip']:<16}{d['mac']:<19}{name:<28}{os:<28}{vendor:<24}{clues}")

def sniff_packet(packet):
    logger.info(f"Sniffing packet: {packet}")
    if packet.haslayer(DHCP):
        options_ = {option[0]: option[1] for option in packet[DHCP].options if isinstance(option, tuple)}
        if options_.get("message-type") in (1, 3):
            mac = packet[Ether].src
            dhcp_entry = dhcp_messages.setdefault(mac, {})
            if "hostname" in options_:
                dhcp_entry["hostname"] = options_["hostname"].decode(errors="ignore")
            if "vendor_class_id" in options_:
                dhcp_entry["vendor_class"] = options_["vendor_class_id"].decode(errors="ignore")
            if "param_req_list" in options_:
                dhcp_entry["fingerprint"] = map_fingerprints(options_["param_req_list"])
            print(mac, dhcp_entry)
        elif packet.haslayer(DNS) and packet[DNS].ancount:
            dns = packet[DNS]
            for i in range(dns.ancount):
                resource_record = dns.an[i]
                print(packet[Ether].src, resource_record.rrname.decode(errors="ignore"))

'''
DCHP ports:
    67 -> server
    68 -> client
mDNS ports:
    5353 -> multicast
'''
def sniff_packets():
    logger.info("Sniffing packets...")
    scapy.sniff(filter="udp port 67 or udp port 68 or udp port 53535", prn=sniff_packet, store=False)

def guess_os_from_ttl(ip):
    reply = scapy.sr1(scapy.IP(dst=ip)/scapy.ICMP(), timeout=1, verbose=False)
    if reply is None:
        return None
    ttl = reply.ttl
    return "64-family" if ttl <= 64 else "Windows-like" if ttl <= 128 else "network device"

def probe_ports(ip, timeout=0.5):
    logger.info(f"Probing ports on {ip}")
    hits = []
    for port, label in PROBES.items():
        with socket.socket() as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                hits.append(label)
    return hits

def map_fingerprints(fp):
    label = KNOWN_FINGERPRINTS.get(tuple(fp))
    if label:
        return label
    return "unknown: " + ",".join(OPTION_NAMES.get(o, str(o)) for o in fp)

def scan_network():
    logger.info("Scanning the network")
    subnet = get_local_subnet()
    devices = snif_network(subnet)

    mdns = mdns_scan()
    ssdp = ssdp_scan()
    for device in devices:
        ip = device["ip"]
        clues = []
        if is_randomized_mac(device["mac"]):
            clues.append("randomized MAC, likely phone/tablet/laptop")

        entry = mdns.get(ip)
        if entry:
            clues.extend(sorted(entry["labels"]))
            clues.extend(f"{k}={v}" for k, v in sorted(entry["props"].items()))
        clues.extend(sorted(ssdp.get(ip, [])))
        device["clues"] = clues
        device["os"] = guess_os_from_ttl(ip) or "unkown"
        device["hits"] = probe_ports(ip)
    print_devices(devices)

def main() -> int:
    scan_network()
    sniff_packets()
    return 1

if __name__ == "__main__":
    logger.info("Starting application...")
    sys.exit(main())