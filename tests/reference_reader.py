"""Verify a generated ISP dataset with the independent MaxMind Python readers."""

import argparse
from collections import Counter
from pathlib import Path

import maxminddb


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("generation", type=Path)
    args = parser.parse_args()
    generated = args.generation / "STREAMERA-Network-ISP.mmdb"
    counts = Counter()
    with (
        maxminddb.open_database(generated, maxminddb.Mode.MMAP) as records,
        maxminddb.open_database(generated, maxminddb.Mode.MMAP_EXT) as isp,
        maxminddb.open_database(
            args.generation / "GeoLite2-ASN.mmdb", maxminddb.Mode.MMAP_EXT
        ) as asn,
    ):
        assert isp.metadata().database_type == "STREAMERA-Network-ISP-v1"
        for network, row in records:
            left, right = network.network_address, network.broadcast_address
            assert isp.get(left) == isp.get(right) == row, network
            assert asn.get(left)["autonomous_system_number"] == row["asn"], network
            assert asn.get(right)["autonomous_system_number"] == row["asn"], network
            counts[network.version] += 1
    assert counts[4] and counts[6], counts
    print(f"Independent reader verified {counts[4]} IPv4 and {counts[6]} IPv6 prefixes.")


if __name__ == "__main__":
    main()
