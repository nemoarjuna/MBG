"""Stage 1 Tests: Hotspot Auto-Detection & ARP/Neighbor Device Discovery."""

from engine.hotspot import (
    HotspotMonitor,
    InterfaceCandidate,
    MIB_IPNET_TYPE_DYNAMIC,
    MIB_IPNET_TYPE_INVALID,
    NeighborEntry,
    detect_hotspot_interface,
    parse_net_neighbor_lines,
)


def test_detect_hotspot_by_ics_scope_ip():
    candidates = [
        InterfaceCandidate(
            name="Wi-Fi",
            description="Intel Wi-Fi 6 AX201",
            index=8,
            ipv4="10.9.9.81",
            netmask="255.255.252.0",
            prefix_len=22,
            mac="AA:11:22:33:44:55",
            is_up=True,
        ),
        InterfaceCandidate(
            name="Local Area Connection* 12",
            description="Microsoft Wi-Fi Direct Virtual Adapter #2",
            index=24,
            ipv4="192.168.137.1",
            netmask="255.255.255.0",
            prefix_len=24,
            mac="FA:28:9D:9D:AB:5C",
            is_up=True,
        ),
    ]
    info = detect_hotspot_interface(candidates=candidates, ics_scope_ip="192.168.137.1")
    assert info.active is True
    assert info.interface_index == 24
    assert info.interface_name == "Local Area Connection* 12"
    assert info.gateway_ip == "192.168.137.1"
    assert info.subnet_cidr == "192.168.137.0/24"


def test_detect_hotspot_when_inactive():
    candidates = [
        InterfaceCandidate(
            name="Wi-Fi",
            description="Intel Wi-Fi 6",
            index=8,
            ipv4="192.168.1.10",
            netmask="255.255.255.0",
            prefix_len=24,
            mac="AA:11:22:33:44:55",
            is_up=True,
        ),
        InterfaceCandidate(
            name="Local Area Connection* 10",
            description="Microsoft Wi-Fi Direct Virtual Adapter",
            index=19,
            ipv4="169.254.10.20",
            netmask="255.255.0.0",
            prefix_len=16,
            mac="FA:28:9D:9D:AB:5C",
            is_up=False,
        ),
    ]
    info = detect_hotspot_interface(candidates=candidates, ics_scope_ip="192.168.137.1")
    assert info.active is False


def test_hotspot_monitor_tracks_ip_change_by_mac():
    candidates = [
        InterfaceCandidate(
            name="Local Area Connection* 10",
            description="Microsoft Wi-Fi Direct Virtual Adapter",
            index=24,
            ipv4="192.168.137.1",
            netmask="255.255.255.0",
            prefix_len=24,
            mac="FA:28:9D:9D:AB:5C",
            is_up=True,
        )
    ]
    neighbors_state = [
        NeighborEntry(24, "192.168.137.45", "12:34:56:78:9A:BC", MIB_IPNET_TYPE_DYNAMIC),
        NeighborEntry(24, "192.168.137.255", "FF:FF:FF:FF:FF:FF", MIB_IPNET_TYPE_DYNAMIC),
        NeighborEntry(24, "192.168.137.1", "FA:28:9D:9D:AB:5C", MIB_IPNET_TYPE_DYNAMIC),
        NeighborEntry(8, "10.9.8.1", "04:F4:1C:F3:B6:C5", MIB_IPNET_TYPE_DYNAMIC),
        NeighborEntry(24, "192.168.137.99", "00:11:22:33:44:55", MIB_IPNET_TYPE_INVALID),
    ]
    monitor = HotspotMonitor(
        interface_provider=lambda: candidates,
        neighbor_provider=lambda: neighbors_state,
        scope_ip_provider=lambda: "192.168.137.1",
        hostname_resolver=lambda ip: "Galaxy-S24" if ip == "192.168.137.45" else "",
    )
    hotspot, devices = monitor.refresh()
    assert hotspot.active is True
    assert len(devices) == 1
    assert devices[0].mac == "12:34:56:78:9A:BC"
    assert devices[0].ip == "192.168.137.45"
    assert devices[0].online is True

    # Simulate DHCP IP change for same MAC
    neighbors_state[0] = NeighborEntry(24, "192.168.137.88", "12:34:56:78:9A:BC", MIB_IPNET_TYPE_DYNAMIC)
    _, devices2 = monitor.refresh()
    assert len(devices2) == 1
    assert devices2[0].mac == "12:34:56:78:9A:BC"
    assert devices2[0].ip == "192.168.137.88"
    assert "192.168.137.45" in devices2[0].previous_ips
    assert monitor.get_mac_for_ip("192.168.137.88") == "12:34:56:78:9A:BC"
    monitor.shutdown()


def test_parse_arp_a_fallback():
    sample = """
Interface: 192.168.137.1 --- 0x18
  Internet Address      Physical Address      Type
  192.168.137.50        aa-bb-cc-dd-ee-ff     dynamic
  192.168.137.255       ff-ff-ff-ff-ff-ff     static
"""
    entries = parse_net_neighbor_lines(sample)
    assert len(entries) == 1
    assert entries[0].interface_index == 24
    assert entries[0].ip == "192.168.137.50"
    assert entries[0].mac == "AA:BB:CC:DD:EE:FF"
