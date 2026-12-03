"""Build public Happ routing assets from a verified V2Fly snapshot and local lists."""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
UPSTREAM = "https://github.com/v2fly/domain-list-community/releases/download"
API = "https://api.github.com/repos/v2fly/domain-list-community/releases/latest"
RELEASES = "https://github.com/Valltron/happ-routing-rules/releases/download"
ORDER = ("block", "direct", "proxy")
HAPP_GEOIP = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
TYPES = {"keyword": 0, "regexp": 1, "domain": 2, "full": 3}
MAX_SOURCE = 16 * 1024 * 1024
LOCAL_NAMES = {"localhost", "local", "lan"}
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def fetch(url, limit, authenticated=False):
    headers = {"User-Agent": "valltron-happ-routing-rules"}
    if authenticated and (token := os.getenv("GH_TOKEN")):
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"oversized download: {url}")
    return data


def latest_source():
    release = json.loads(fetch(API, 512_000, authenticated=True))
    asset, = [item for item in release["assets"] if item["name"] == "dlc.dat"]
    return {"tag": release["tag_name"], "sha256": asset["digest"].removeprefix("sha256:")}


def read_varint(data, pos):
    value = 0
    for shift in range(0, 70, 7):
        if pos == len(data):
            break
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError("invalid protobuf varint")


def fields(data):
    pos = 0
    while pos < len(data):
        tag, pos = read_varint(data, pos)
        number, wire = divmod(tag, 8)
        if wire == 0:
            value, pos = read_varint(data, pos)
        elif wire == 2:
            size, pos = read_varint(data, pos)
            end = pos + size
            if end > len(data):
                raise ValueError("truncated protobuf field")
            value, pos = data[pos:end], end
        else:
            raise ValueError(f"unsupported protobuf wire type: {wire}")
        yield number, value


def varint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def message_field(number, data):
    return varint(number * 8 + 2) + varint(len(data)) + data


def int_field(number, value):
    return varint(number * 8) + varint(value)


def read_source(lock, local_file=None):
    tag, digest = lock["tag"], lock["sha256"]
    if not re.fullmatch(r"[0-9]{14}", tag) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid upstream tag or SHA-256 in sources.json")
    if local_file and local_file.stat().st_size > MAX_SOURCE:
        raise ValueError("oversized local source")
    data = local_file.read_bytes() if local_file else fetch(f"{UPSTREAM}/{tag}/dlc.dat", MAX_SOURCE)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("V2Fly dlc.dat SHA-256 mismatch")
    return data


def read_groups(data, selected):
    groups = {}
    skipped_zones = {}
    for number, payload in fields(data):
        if number != 1:
            continue
        fields_in_group = list(fields(payload))
        name, = [value.decode().lower() for key, value in fields_in_group if key == 1]
        if name not in selected:
            continue
        if name in groups:
            raise ValueError(f"duplicate upstream group: {name}")
        groups[name] = []
        for key, value in fields_in_group:
            if key != 2:
                continue
            entry = dict(fields(value))
            kind = next((kind for kind, code in TYPES.items() if code == entry.get(1, 0)), None)
            if not kind:
                raise ValueError(f"unknown matcher type in {name}")
            raw = entry[2].decode()
            if kind == "domain" and "." not in raw.rstrip(".") and raw not in LOCAL_NAMES:
                # Public and brand TLDs cover more than the selected services.
                skipped_zones.setdefault(name, set()).add(raw)
                continue
            groups[name].append(normalize(kind, raw))
        if not groups[name]:
            raise ValueError(f"empty upstream group: {name}")
    missing = selected - groups.keys()
    if missing:
        raise ValueError(f"missing upstream groups: {', '.join(sorted(missing))}")
    return groups, {name: sorted(zones) for name, zones in sorted(skipped_zones.items())}


def normalize(kind, raw):
    if kind == "regexp":
        re.compile(raw)
        return kind, raw
    if kind == "keyword":
        if not re.fullmatch(r"[a-zA-Z0-9.-]+", raw):
            raise ValueError(f"invalid keyword: {raw}")
        return kind, raw.lower()
    host = raw.rstrip(".").encode("idna").decode("ascii").lower()
    if len(host) > 253 or not all(LABEL.fullmatch(part) for part in host.split(".")):
        raise ValueError(f"invalid domain: {raw}")
    if host not in LOCAL_NAMES and ("." not in host or host.rsplit(".", 1)[1].isdigit()):
        raise ValueError(f"expected domain, got {raw}")
    return kind, host


def lines(path):
    for index, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        value = line.split("#", 1)[0].strip()
        if value:
            yield index, value


def manual_rules(lane):
    path = ROOT / "rules" / f"{lane}.txt"
    for index, value in lines(path):
        try:
            kind, separator, raw = value.partition(":")
            if not separator:
                kind, raw = "domain", kind
            if kind not in {"domain", "full"}:
                raise ValueError("local lists accept domain: or full:")
            if lane == "direct" and kind == "domain" and raw == "ru":
                yield kind, raw
                yield "regexp", r"(?i)(^|\.)ru\.$"
            else:
                rule = normalize(kind, raw)
                yield rule
                if lane == "block":
                    match, host = rule
                    anchor = r"(^|\.)" if match == "domain" else "^"
                    yield "regexp", "(?i)" + anchor + re.escape(host) + r"\.$"
        except ValueError as exc:
            raise ValueError(f"{path.name}:{index}: {exc}") from exc


def suffixes(host):
    labels = host.split(".")
    return (".".join(labels[index:]) for index in range(len(labels)))


def covers(rules, rule):
    if rule in rules:
        return True
    kind, host = rule
    return kind in {"domain", "full"} and any(("domain", tail) in rules for tail in suffixes(host))


def compact_rules(entries, higher):
    unique = set(entries)
    compact = set()
    for rule in sorted(unique, key=lambda r: (r[0] != "domain", r[1].count("."), r)):
        if not covers(higher, rule) and not covers(compact, rule):
            compact.add(rule)
    return compact, {
        "input": len(entries),
        "duplicates": len(entries) - len(unique),
        "shadowed": sum(covers(higher, rule) for rule in unique),
        "redundant": sum(not covers(higher, rule) for rule in unique) - len(compact),
        "retained": len(compact),
    }


def networks(lane, higher):
    path = ROOT / "rules" / f"{lane}.cidr"
    entries = []
    if path.exists():
        for index, value in lines(path):
            try:
                network = ipaddress.ip_network(value)
                if network.prefixlen == 0:
                    raise ValueError("default routes cannot be in a rule list")
                entries.append(network)
            except ValueError as exc:
                raise ValueError(f"{path.name}:{index}: {exc}") from exc
    uncovered = [
        net for net in entries
        if not any(net.version == prior.version and net.subnet_of(prior) for prior in higher)
    ]
    return [
        net for version in (4, 6)
        for net in ipaddress.collapse_addresses(net for net in uncovered if net.version == version)
    ]


def site_matches(rule, host):
    kind, value = rule
    if kind == "regexp":
        return re.search(value, host) is not None
    if kind == "keyword":
        return value in host
    return host == value or (kind == "domain" and host.endswith("." + value))


def verify_routes(sites, ips):
    checks = 0
    for index, row in lines(ROOT / "rules" / "tests.tsv"):
        expected, target = row.split()
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            host = normalize("full", target)[1] + ("." if target.endswith(".") else "")
            matched = next(
                (lane for lane in ORDER if any(site_matches(rule, host) for rule in sites[lane])),
                None,
            )
        else:
            matched = next((lane for lane in ORDER if any(address in net for net in ips[lane])), None)
        actual = matched or "default-proxy"
        if actual != expected:
            raise ValueError(f"tests.tsv:{index}: {target} expected {expected}, got {actual}")
        checks += 1
    if not checks:
        raise ValueError("no routing assertions")
    return checks


def encoded_site(lane, entries):
    group = message_field(1, f"VALLTRON-{lane.upper()}".encode())
    for kind, value in sorted(entries):
        domain = int_field(1, TYPES[kind]) + message_field(2, value.encode())
        group += message_field(2, domain)
    return message_field(1, group)


def encoded_ip(lane, entries):
    group = message_field(1, f"VALLTRON-{lane.upper()}".encode())
    for net in entries:
        cidr = message_field(1, net.network_address.packed) + int_field(2, net.prefixlen)
        group += message_field(2, cidr)
    return message_field(1, group)


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def build(config, lock, source_file, out, release, timestamp):
    selected = {name for lane in ORDER for name in config["groups"][lane]}
    upstream, skipped_zones = read_groups(read_source(lock, source_file), selected)
    sites, ips, counts, seen_sites, seen_ips = {}, {}, {}, set(), []
    for lane in ORDER:
        raw = list(manual_rules(lane))
        raw.extend(entry for name in config["groups"][lane] for entry in upstream[name])
        sites[lane], counts[lane] = compact_rules(raw, seen_sites)
        ips[lane] = networks(lane, seen_ips)
        seen_sites.update(sites[lane])
        seen_ips.extend(ips[lane])
        counts[lane]["cidrs"] = len(ips[lane])
    checks = verify_routes(sites, ips)

    out.mkdir(parents=True, exist_ok=True)
    (out / "geosite.dat").write_bytes(b"".join(encoded_site(lane, sites[lane]) for lane in ORDER if sites[lane]))
    (out / "geoip.dat").write_bytes(b"".join(encoded_ip(lane, ips[lane]) for lane in ORDER if ips[lane]))
    profile = {
        "Name": "Valltron Routing",
        "GlobalProxy": "true",
        "RouteOrder": "-".join(ORDER),
        "DomainStrategy": "IPIfNonMatch",
        "FakeDNS": "false",
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "https://8.8.8.8/dns-query",
        "RemoteDNSIP": "8.8.8.8",
        "DomesticDNSType": "DoH",
        "DomesticDNSDomain": "https://77.88.8.8/dns-query",
        "DomesticDNSIP": "77.88.8.8",
        # Happ rejected the compact custom GeoIP file; its profile uses literal CIDRs.
        "Geoipurl": HAPP_GEOIP,
        "Geositeurl": f"{RELEASES}/{release}/geosite.dat",
        "LastUpdated": str(timestamp),
    }
    xray_rules = []
    for lane in ORDER:
        group = f"valltron-{lane}"
        profile[f"{lane.title()}Sites"] = [f"geosite:{group}"] if sites[lane] else []
        profile[f"{lane.title()}Ip"] = [str(net) for net in ips[lane]]
        # Also exercise the compact standalone GeoIP artifact in the Xray check.
        xray_ip = [f"geoip:{group}"] if ips[lane] else []
        for items, key in ((profile[f"{lane.title()}Sites"], "domain"), (xray_ip, "ip")):
            if items:
                xray_rules.append({"type": "field", "outboundTag": lane, key: items})
        normalized = sorted(f"{kind}:{value}" for kind, value in sites[lane])
        normalized.extend(str(net) for net in ips[lane])
        (out / f"{lane}.txt").write_text("\n".join(normalized) + "\n", encoding="utf-8", newline="\n")
    write_json(out / "happ.json", profile)
    payload = base64.b64encode(json.dumps(profile, separators=(",", ":")).encode()).decode()
    (out / "happ-import.txt").write_text(f"happ://routing/add/{payload}\n", encoding="ascii", newline="\n")
    write_json(out / "xray-test.json", {
        "outbounds": [
            {"tag": lane, "protocol": "blackhole" if lane == "block" else "freedom"}
            for lane in ("proxy", "direct", "block")
        ],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": xray_rules},
    })
    cross_overlaps = {
        f"{higher}-{lower}": sum(covers(sites[lower], entry) for entry in sites[higher])
        for index, higher in enumerate(ORDER) for lower in ORDER[index + 1:]
    }
    write_json(out / "report.json", {
        "upstream": lock,
        "excluded_whole_zones": skipped_zones,
        "rules": counts,
        "higher_priority_domain_exceptions": cross_overlaps,
        "routing_checks": checks,
    })
    (out / "NOTICE").write_bytes((ROOT / "NOTICE").read_bytes())
    (out / "LICENSE").write_bytes((ROOT / "LICENSE").read_bytes())
    names = ("geoip.dat", "geosite.dat", "happ.json", "happ-import.txt", "direct.txt",
             "proxy.txt", "block.txt", "report.json", "LICENSE", "NOTICE")
    (out / "SHA256SUMS").write_text(
        "".join(f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n" for name in names),
        encoding="ascii", newline="\n",
    )
    print(json.dumps({"upstream": lock["tag"], "rules": counts, "checks": checks}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("dist"))
    parser.add_argument("--source-file", type=Path, help="use a downloaded, SHA-256 verified dlc.dat")
    parser.add_argument("--release", default="v0.1.0")
    parser.add_argument("--review-upstream", action="store_true", help="build and compare the latest source")
    args = parser.parse_args()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.release):
        parser.error("expected a release tag like v0.1.0")
    timestamp = int(os.getenv("SOURCE_DATE_EPOCH", "0"))
    config = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
    lock = config["v2fly"]
    build(config, lock, args.source_file, args.out, args.release, timestamp)
    if args.review_upstream:
        candidate = latest_source()
        if candidate == lock:
            print("V2Fly: pinned version is current.")
            return
        candidate_dir = args.out / "candidate"
        build(config, candidate, None, candidate_dir, args.release, timestamp)
        write_json(candidate_dir / "sources.json", {**config, "v2fly": candidate})
        for lane in ORDER:
            old = set((args.out / f"{lane}.txt").read_text(encoding="utf-8").splitlines())
            new = set((candidate_dir / f"{lane}.txt").read_text(encoding="utf-8").splitlines())
            changes = [f"- {rule}" for rule in sorted(old - new)] + [f"+ {rule}" for rule in sorted(new - old)]
            (candidate_dir / f"{lane}.diff").write_text("\n".join(changes) + "\n", encoding="utf-8", newline="\n")
            print(f"{lane}: +{len(new - old)} -{len(old - new)}")


if __name__ == "__main__":
    main()
