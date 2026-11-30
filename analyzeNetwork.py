from mac_vendor_lookup import MacLookup
from scapy.all import *


class AnalyzeNetwork:
    DEFAULT_VALUE = "Unknown"
    BLOCKED_MAC = set(["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"])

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
            if packet[ARP].op == 2 and packet[ARP].hwdst not in self.BLOCKED_MAC:
                self.create_if_missing_mac(packet[ARP].hwdst)
                self.devices_by_mac[packet[ARP].hwdst]["IP"] = packet[ARP].pdst

    def create_if_missing_mac(self, device_mac):
        if not device_mac in self.BLOCKED_MAC and device_mac not in self.devices_by_mac:
            self.devices_by_mac[device_mac] = self.create_device(mac=device_mac)

    def get_vendor(self, mac: str) -> str:
        if mac == ETHER_BROADCAST:
            return self.DEFAULT_VALUE
        return MacLookup().lookup(mac)

    def create_device(self, mac=DEFAULT_VALUE, ip=DEFAULT_VALUE) -> dict[str]:
        device = {
            "MAC": mac,
            "IP": ip,
            "VENDOR": self.get_vendor(mac),
        }
        self.devices.append(device)
        return device

    def __repr__(self) -> str:
        return f"AnalyzeNetwork(pcap_path={self.path})"

    def __str__(self) -> str:
        return f"Network analyzer ({self.path})"


if __name__ == "__main__":
    analyzer = AnalyzeNetwork(
        "C:\\Users\\arbel\\Arazim\\Five\\Q@\\guess who\\guess who\\pcap-00.pcapng"
    )
    print(analyzer.get_info())
