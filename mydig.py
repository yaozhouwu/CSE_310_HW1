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
DEFAULT_RETRIES_PER_NS = 2
MAX_DEPTH = 64

class ResolveError(Exception):
    pass

def make_query(name: dns.name.Name, rdtype: dns.rdatatype.RdataType) -> dns.message.Message:
    msg = dns.message.make_query(name, rdtype, use_edns=True)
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

def first_cname_target_and_ttl(answer: List[dns.rrset.RRset], name: dns.name.Name) -> Optional[Tuple[dns.name.Name, int]]:
    for rrset in answer:
        if rrset.rdtype == dns.rdatatype.CNAME and rrset.name == name:
            return rrset[0].target, rrset.ttl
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
    ips, _a_records, _cchain, _final_owner = resolve_iterative(
        ns_name,
        dns.rdatatype.A,
        timeout=timeout,
        retries_per_ns=retries_per_ns,
        allow_cname=True,
    )
    return ips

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
    return [ip for ip in next_ips if not (ip in seen or seen.add(ip))]

def resolve_iterative(name: dns.name.Name, rdtype: dns.rdatatype.RdataType, timeout: float, retries_per_ns: int, allow_cname: bool,) -> Tuple[List[str], List[Tuple[str, int]], List[Tuple[str, str, int]], str]:
    current_ns_ips: List[str] = list(ROOT_SERVERS_V4)
    random.shuffle(current_ns_ips)
    visited: Set[Tuple[str, str, int]] = set()
    cname_chain: List[Tuple[str, str, int]] = []
    name_in_progress = name

    for _depth in range(MAX_DEPTH):
        ns_cycle = list(current_ns_ips)
        if not ns_cycle:
            raise ResolveError("no nameservers available at this step")
        progressed = False
        for ns_ip in ns_cycle:
            key = (ns_ip, name_in_progress.to_text(), int(rdtype))
            if key in visited:
                continue
            visited.add(key)
            msg = make_query(name_in_progress, rdtype)
            resp = None
            for _attempt in range(retries_per_ns):
                try:
                    resp = send_query(msg, ns_ip, timeout)
                    break
                except ResolveError:
                    resp = None
            if resp is None:
                continue
            rcode = resp.rcode()
            if rcode == dns.rcode.NXDOMAIN:
                raise ResolveError(f"NXDOMAIN for {name_in_progress.to_text()}")
            if rcode in (dns.rcode.SERVFAIL, dns.rcode.REFUSED, dns.rcode.FORMERR):
                continue
            if resp.answer:
                a_records, found = collect_a_records(resp.answer, name_in_progress)
                if found:
                    ips = [ip for ip, _ttl in a_records]
                    final_owner = name_in_progress.to_text()
                    return ips, a_records, cname_chain, final_owner

                cn = first_cname_target_and_ttl(resp.answer, name_in_progress)
                if cn is not None:
                    if not allow_cname:
                        raise ResolveError("encountered CNAME but CNAME following disabled")
                    cn_tgt, cn_ttl = cn
                    cname_chain.append((name_in_progress.to_text(), cn_tgt.to_text(), cn_ttl))
                    name_in_progress = cn_tgt
                    current_ns_ips = list(ROOT_SERVERS_V4)
                    random.shuffle(current_ns_ips)
                    progressed = True
                    break

            next_ns_ips = choose_next_nameservers(resp, timeout, retries_per_ns)
            if next_ns_ips:
                current_ns_ips = next_ns_ips
                progressed = True
                break

            if extract_soa(resp):
                raise ResolveError(f"NODATA for {name_in_progress.to_text()}")

        if progressed:
            continue
        raise ResolveError("stuck without progress (no answer, no referral)")

    raise ResolveError("maximum resolution depth exceeded (possible loop)")

def format_question(name_text: str) -> str:
    return (
        "QUESTION SECTION:\n"
        f"{name_text:<44}\tIN\tA\n\n"
    )

def main():
    parser = argparse.ArgumentParser(description="mydig: an iterative DNS resolver (A records).")
    parser.add_argument("name", help="domain name to resolve (e.g., www.cnn.com)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES_PER_NS)
    args = parser.parse_args()

    cname_text = args.name if args.name.endswith(".") else args.name + "."
    try:
        cname = dns.name.from_text(cname_text)
    except Exception:
        print(f"ERROR: invalid domain name '{args.name}'", file=sys.stderr)
        sys.exit(2)

    started = time.perf_counter()
    try:
        ips, a_records, cname_chain, final_owner = resolve_iterative(
            name=cname,
            rdtype=dns.rdatatype.A,
            timeout=args.timeout,
            retries_per_ns=args.retries,
            allow_cname=True,
        )
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        now = datetime.now().strftime("%a %b %d %H:%M:%S %Y")

        out = []
        out.append(format_question(cname.to_text()))
        out.append("ANSWER SECTION:\n")
        for alias, cname_tgt, ttl in cname_chain:
            out.append(f"{alias:<24}\t{ttl}\tIN\tCNAME\t{cname_tgt}\n")
        for ip, ttl in a_records:
            out.append(f"{final_owner:<24}\t{ttl}\tIN\tA\t{ip}\n")
        out.append(f"\nQuery time: {elapsed_ms} msec\n")
        out.append(f"WHEN: {now}\n")

        sys.stdout.write("".join(out))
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