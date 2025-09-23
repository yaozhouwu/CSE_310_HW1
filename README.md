# mydig – An Iterative DNS Resolver (Python)

**Goal:** Resolve an A record for a domain name by iteratively querying DNS—from the root, to TLD, to the authoritative server—without using a recursive resolver.

## Features

- Starts from built-in **root server IPv4 hints**
- Sends **non-recursive** queries (RD=0)
- Follows **referrals** using NS in Authority and glue in Additional
- Resolves **CNAME chains to completion**
- **UDP → TCP fallback** on truncation (TC)
- Robust **error handling** (timeouts, NXDOMAIN, NODATA, stuck-without-progress)
- `dig`-like output:
  - QUESTION SECTION
  - ANSWER SECTION (A records; shows CNAME chain if encountered)
  - Query time (ms)
  - WHEN (local timestamp)

## Requirements

- Python 3.8+
- [dnspython](https://www.dnspython.org/)

Install:

```bash
pip install dnspython