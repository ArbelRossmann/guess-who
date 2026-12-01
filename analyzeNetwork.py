from mac_vendor_lookup import MacLookup
from scapy.all import *


class AnalyzeNetwork:
    DEFAULT_VALUE = "Unknown"
    BLOCKED_MAC = set(["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"])
    BLOCKED_IP = set(["255.255.255.255", "127.0.0.1"])
    POSSIBLE_OS = ("Windows", "MacOS", "Linux")

    def __init__(self, pcap_path) -> None:
        """
        pcap_path (string): path to a pcap file
        """
        self.path = pcap_path
        self.packets = []
        self.devices = []
        self.devices_by_ip = {}
        self.devices_by_mac = {}
        self.analyze()

    def get_ips(self) -> list[str]:
        """
        returns a list of ip addresses (strings) that appear in
        the pcap
        """
        return [device["IP"] for device in self.devices]

    def get_macs(self) -> list[str]:
        """
        returns a list of MAC addresses (strings) that appear in
        the pcap
        """
        return [device["MAC"] for device in self.devices]

    def get_info_by_mac(self, mac) -> dict[str]:
        """
        returns a dict with all information about the device with
        given MAC address
        """
        return self.devices_by_mac[mac]

    def get_info_by_ip(self, ip) -> dict[str]:
        """
        returns a dict with all information about the device with
        given IP address
        """
        return self.devices_by_ip[ip]

    def get_info(self) -> list[dict[str]]:
        """
        returns a list of dicts with information about every
        device in the pcap
        """
        return self.devices

    def analyze(self) -> None:
        """
        performs the analysis on the packets. internal function
        """
        self.packets = rdpcap(self.path)
        for packet in self.packets:
            self.analyze_packet(packet)

    def analyze_packet(self, packet):
        self.create_if_missing_mac(packet[Ether].src)
        self.create_if_missing_mac(packet[Ether].dst)
        if ARP in packet:
            self.create_if_missing_mac(packet[ARP].hwsrc)
            self.devices_by_mac[packet[ARP].hwsrc]["IP"] = packet[ARP].psrc
            self.devices_by_ip[packet[ARP].psrc] = self.devices_by_mac[
                packet[ARP].hwsrc
            ]
            if packet[ARP].op == 2 and packet[ARP].hwdst not in self.BLOCKED_MAC:
                self.create_if_missing_mac(packet[ARP].hwdst)
                self.devices_by_mac[packet[ARP].hwdst]["IP"] = packet[ARP].pdst
                self.devices_by_ip[packet[ARP].pdst] = self.devices_by_mac[
                    packet[ARP].hwdst
                ]
        if IP in packet:
            self.create_if_missing_ip(packet[IP].src)
            self.create_if_missing_ip(packet[IP].dst)
        if ICMP in packet:
            if packet[IP].flags == "DF":
                self.devices_by_ip[packet[IP].src]["OS"] = "Linux"
            if Raw in packet:
                if packet[Raw].load == b"abcdefghijklmnopqrstuvwabcdefghi":
                    self.devices_by_ip[packet[IP].src]["OS"] = "Windows"
                elif packet[Raw].load[15] == b"\x0f":
                    self.devices_by_ip[packet[IP].src]["OS"] = "MacOS"
                else:
                    self.devices_by_ip[packet[IP].src]["OS"] = "Linux"
        if TCP in packet and Raw in packet and b"HTTP" in packet[Raw].load:
            if b"Server" in packet[Raw].load:
                self.devices_by_ip[packet[IP].src]["ROLE"] = "Server"
                self.devices_by_ip[packet[IP].dst]["ROLE"] = "Client"
            if b"User-Agent" in packet[Raw].load:
                if b"Windows" in packet[Raw].load:
                    self.devices_by_ip[packet[IP].src]["OS"] = "Windows"
                if b"Linux" in packet[Raw].load:
                    self.devices_by_ip[packet[IP].src]["OS"] = "Linux"
                if b"Macintosh" in packet[Raw].load:
                    self.devices_by_ip[packet[IP].src]["OS"] = "MacOS"
                self.devices_by_ip[packet[IP].src]["ROLE"] = "Client"
                if b"Chrome" in packet[Raw].load:
                    self.devices_by_ip[packet[IP].src]["BROWSER"] = "Chrome"
                elif b"Safari" in packet[Raw].load:
                    self.devices_by_ip[packet[IP].src]["BROWSER"] = "Safari"
                if b"Firefox" in packet[Raw].load:
                    self.devices_by_ip[packet[IP].src]["BROWSER"] = "Firefox"

    def create_if_missing_mac(self, device_mac):
        if not device_mac in self.BLOCKED_MAC and device_mac not in self.devices_by_mac:
            self.devices_by_mac[device_mac] = self.create_device(mac=device_mac)

    def create_if_missing_ip(self, device_ip):
        if not device_ip in self.BLOCKED_IP and device_ip not in self.devices_by_ip:
            self.devices_by_ip[device_ip] = self.create_device(ip=device_ip)

    def get_vendor(self, mac: str) -> str:
        if mac == "ff:ff:ff:ff:ff:ff" or self.DEFAULT_VALUE:
            return self.DEFAULT_VALUE
        return MacLookup().lookup(mac)

    def create_device(
        self,
        mac=DEFAULT_VALUE,
        ip=DEFAULT_VALUE,
        os=POSSIBLE_OS,
        browser=DEFAULT_VALUE,
        role=DEFAULT_VALUE,
    ) -> dict[str]:
        device = {
            "MAC": mac,
            "IP": ip,
            "VENDOR": self.get_vendor(mac),
            "OS": os,
            "BROWSER": browser,
            "ROLE": role,
        }
        self.devices.append(device)
        return device

    def __repr__(self) -> str:
        return f"AnalyzeNetwork(pcap_path={self.path})"

    def __str__(self) -> str:
        return f"Network analyzer ({self.path})"


if __name__ == "__main__":
    analyzer = AnalyzeNetwork(
        "C:\\Users\\arbel\\Arazim\\Five\\Q@\\guess who\\project\\pcap\\pcap-03.pcapng"
    )
    print(analyzer.get_info())
