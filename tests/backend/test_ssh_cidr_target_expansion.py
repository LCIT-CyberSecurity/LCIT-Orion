import ipaddress
from types import SimpleNamespace

from orion_app.services.planner import _ssh_target_addresses


def test_ssh_cidr_expansion_skips_ipv4_network_and_broadcast_addresses():
    target = SimpleNamespace(kind="cidr", value="192.168.1.0/24")

    addresses = _ssh_target_addresses(target)

    assert len(addresses) == 254
    assert addresses[0] == "192.168.1.1"
    assert addresses[-1] == "192.168.1.254"
    network = ipaddress.ip_network(target.value, strict=False)
    assert str(network.network_address) not in addresses
    assert str(network.broadcast_address) not in addresses


def test_ssh_point_to_point_and_single_address_cidrs_keep_their_hosts():
    assert _ssh_target_addresses(SimpleNamespace(kind="cidr", value="192.168.1.4/31")) == [
        "192.168.1.4",
        "192.168.1.5",
    ]
    assert _ssh_target_addresses(SimpleNamespace(kind="cidr", value="192.168.1.4/32")) == [
        "192.168.1.4",
    ]


def test_ssh_single_target_is_preserved():
    assert _ssh_target_addresses(SimpleNamespace(kind="ip", value="192.0.2.10")) == ["192.0.2.10"]
