import argparse
import random
import sys
import time
from datetime import datetime
from typing import List, Tuple, Optional, Set

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.exception

ROOT_SERVERS_V4 = [
    "198.41.0.4",
    "170.247.170.2",
    "192.33.4.12",
    "199.7.91.13",
    "192.203.230.10",
    "192.5.5.241",
    "192.112.36.4",
    "198.97.190.53",
    "192.36.148.17",
    "192.58.128.30",
    "193.0.14.129",
    "199.7.83.42",
    "202.12.27.33",
]

DEFAULT_TIMEOUT = 2.0
DEFAULT_RETRIES_PER_NS = 1
MAX_DEPTH = 64

class ResolveError(Exception):
    pass

def make_query(cname: dns.name.Name, rdtype: dns.rdatatype.RdataType) -> dns.message.Message:
    msg = dns.message.make_query(cname, rdtype, use_edns=True)
    msg.flags &= ~dns.flags.RD
    return msg

def send_query(msg: dns.message.Message, server_ip: str, timeout: float) -> dns.message.Message:
    try:
        resp = dns.query.udp(msg, server_ip, timeout=timeout, ignore_unexpected=True)
        if resp.flags & dns.flags.TC:
            resp = dns.query.tcp(msg, server_ip, timeout=timeout)
        return resp
    except dns.exception.Timeout as e:
        raise ResolveError(f"timeout contacting {server_ip}") from e
    except Exception as e:
        raise ResolveError(f"failed contacting {server_ip}: {e}") from e

def extract_ipv4_glue(resp: dns.message.Message) -> List[str]:
    ips: List[str] = []
    for rrset in resp.additional:
        if rrset.rdtype == dns.rdatatype.A:
            for rdata in rrset:
                ips.append(rdata.address)
    return ips

def extract_ns_names(resp: dns.message.Message) -> List[dns.name.Name]:
    ns_names: List[dns.name.Name] = []
    for rrset in resp.authority:
        if rrset.rdtype == dns.rdatatype.NS:
            for rdata in rrset:
                ns_names.append(rdata.target)
    return ns_names

def extract_soa(resp: dns.message.Message) -> bool:
    for rrset in resp.authority:
        if rrset.rdtype == dns.rdatatype.SOA:
            return True
    return False

def first_cname_target(answer: List[dns.rrset.RRset], cname: dns.name.Name) -> Optional[dns.name.Name]:
    for rrset in answer:
        if rrset.rdtype == dns.rdatatype.CNAME and rrset.name == cname:
            return rrset[0].target
    return None

def collect_a_records(answer: List[dns.rrset.RRset], name: dns.name.Name) -> Tuple[List[Tuple[str, int]], bool]:
    results: List[Tuple[str, int]] = []
    found = False
    for rrset in answer:
        if rrset.rdtype == dns.rdatatype.A and rrset.name == name:
            found = True
            ttl = rrset.ttl
            for rdata in rrset:
                results.append((rdata.address, ttl))
    return results, found

def resolve_ns_name_to_ips(ns_name: dns.name.Name, timeout: float, retries_per_ns: int) -> List[str]:
    return resolve_iterative(ns_name, dns.rdatatype.A, timeout=timeout, retries_per_ns=retries_per_ns, allow_cname=True, return_all_as_ips=True)[0]

def choose_next_nameservers(resp: dns.message.Message, timeout: float, retries_per_ns: int) -> List[str]:
    ips = extract_ipv4_glue(resp)
    if ips:
        return ips

    ns_names = extract_ns_names(resp)
    next_ips: List[str] = []
    for nsn in ns_names:
        try:
            next_ips.extend(resolve_ns_name_to_ips(nsn, timeout, retries_per_ns))
        except ResolveError:
            continue
    seen: Set[str] = set()
    unique = [ip for ip in next_ips if not (ip in seen or seen.add(ip))]
    return unique

def resolve_iterative(cname: dns.name.Name, rdtype: dns.rdatatype.RdataType, timeout: float, retries_per_ns: int, allow_cname: bool, return_all_as_ips: bool = False) -> Tuple[List[str], List[Tuple[str, int]], List[Tuple[str, str]]]:
    current_ns_ips: List[str] = list(ROOT_SERVERS_V4)
    random.shuffle(current_ns_ips)
    visited: Set[Tuple[str, str, int]] = set()
    cname_chain: List[Tuple[str, str]] = []
    name_in_progress = cname
    for depth in range(MAX_DEPTH):
        ns_cycle = list(current_ns_ips)
        if not ns_cycle:
            raise ResolveError("no nameservers available at this step")
        answered = False
        for ns_ip in ns_cycle:
            key = (ns_ip, name_in_progress.to_text(), int(rdtype))
            if key in visited:
                continue
            visited.add(key)
            msg = make_query(name_in_progress, rdtype)
            last_err = None
            for attempt in range(retries_per_ns):
                try:
                    resp = send_query(msg, ns_ip, timeout)
                    break
                except ResolveError as e:
                    last_err = e
            else:
                continue
            rcode = resp.rcode()
            if rcode == dns.rcode.NXDOMAIN:
                raise ResolveError(f"NXDOMAIN for {name_in_progress.to_text()}")
            if resp.answer:
                a_records, found = collect_a_records(resp.answer, name_in_progress)
                if found:
                    ips = [ip for ip, _ttl in a_records]
                    return (ips if return_all_as_ips else ips,
                            a_records,
                            cname_chain)
                cn_tgt = first_cname_target(resp.answer, name_in_progress)
                if cn_tgt is not None:
                    if not allow_cname:
                        raise ResolveError("encountered CNAME but CNAME following disabled")
                    cname_chain.append((name_in_progress.to_text(), cn_tgt.to_text()))
                    name_in_progress = cn_tgt
                    current_ns_ips = list(ROOT_SERVERS_V4)
                    random.shuffle(current_ns_ips)
                    answered = True
                    break
            next_ns_ips = choose_next_nameservers(resp, timeout, retries_per_ns)
            if next_ns_ips:
                current_ns_ips = next_ns_ips
                answered = True
                break
            if extract_soa(resp):
                raise ResolveError(f"NODATA for {name_in_progress.to_text()}")
        if answered:
            continue
        raise ResolveError("stuck without progress (no answer, no referral)")
    raise ResolveError("maximum resolution depth exceeded (possible loop)")

def format_question(name_text: str) -> str:
    return (
        "\n\t\t\tQUESTION SECTION:\n"
        f"{name_text:<40}\tIN\tA\n"
    )

def format_answer(name_text: str, a_records: List[Tuple[str, int]]) -> str:
    if not a_records:
        return "\n\t\t\tANSWER SECTION:\n"
    lines = ["\n\t\t\tANSWER SECTION:"]
    for ip, ttl in a_records:
        lines.append(f"{name_text:<24}\t{ttl}\tIN\tA\t{ip}")
    return "\n".join(lines) + "\n"

def main():
    parser = argparse.ArgumentParser(description="mydig: an iterative DNS resolver (A records).")
    parser.add_argument("name", help="domain name to resolve (e.g., www.cnn.com)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help=f"per-try timeout in seconds (default {DEFAULT_TIMEOUT})")
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES_PER_NS,
                        help=f"retries per nameserver (default {DEFAULT_RETRIES_PER_NS})")
    args = parser.parse_args()
    cname_text = args.name if args.name.endswith(".") else args.name + "."
    try:
        cname = dns.name.from_text(cname_text)
    except Exception:
        print(f"ERROR: invalid domain name '{args.name}'", file=sys.stderr)
        sys.exit(2)

    started = time.perf_counter()
    try:
        ips, a_records, cname_chain = resolve_iterative(
            cname=cname,
            rdtype=dns.rdatatype.A,
            timeout=args.timeout,
            retries_per_ns=args.retries,
            allow_cname=True,
        )
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        now = datetime.now().strftime("%a %b %d %H:%M:%S %Y")

        out = format_question(cname.to_text())

        out += "\n\t\t\tANSWER SECTION:\n"
        for alias, cname_tgt in cname_chain:
            out += f"{alias:<24}\t0\tIN\tCNAME\t{cname_tgt}\n"
        if a_records:
            for ip, ttl in a_records:
                out += f"{cname.to_text():<24}\t{ttl}\tIN\tA\t{ip}\n"

        out += f"\nQuery time: {elapsed_ms} msec\n"
        out += f"WHEN: {now}\n"

        print(out, end="")
        sys.exit(0)

    except ResolveError as e:
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        now = datetime.now().strftime("%a %b %d %H:%M:%S %Y")
        print(f"ERROR: {e}", file=sys.stderr)
        print(f"Query time: {elapsed_ms} msec", file=sys.stderr)
        print(f"WHEN: {now}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()