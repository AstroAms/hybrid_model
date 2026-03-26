import socket
import struct
import math
import time
import json
import urllib.request
import urllib.error
import ipaddress
from ml_model.predict import predict_domain

# ─────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────
DNS_SERVERS              = ["8.8.8.8", "1.1.1.1"]
SUSPICIOUS_TTL_THRESHOLD = 30       # seconds
DGA_LENGTH_THRESHOLD     = 10
DGA_DIGIT_RATIO          = 0.3
ENTROPY_THRESHOLD        = 3.5
FAST_FLUX_IP_COUNT       = 4        # distinct IPs before fast-flux warning
CNAME_CHAIN_MAX          = 5        # hops before flagging
VT_MALICIOUS_THRESHOLD   = 3        # VT engines that must flag before alerting
VIRUSTOTAL_API_KEY       = "b5512f37587507c569da92b974e78c8f215d91074d18e09890d396b95afbc407"   # ← paste your key here

# Known CDN / large cloud providers — skip IP-mismatch alerts for these
CDN_DOMAINS = {
    "google.com", "googleapis.com", "gstatic.com", "googlevideo.com",
    "cloudflare.com", "akamai.com", "akamaiedge.net", "fastly.com",
    "amazon.com", "amazonaws.com", "awsglobalaccelerator.com",
    "microsoft.com", "azure.com", "office.com", "live.com",
    "apple.com", "icloud.com", "facebook.com", "fbcdn.net",
    "twitter.com", "twimg.com", "netflix.com", "nflxvideo.net",
    "youtube.com", "ytimg.com", "linkedin.com",
}

# TLDs commonly abused for free/throwaway nameservers
SHADY_NS_TLDS = {".xyz", ".pw", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq"}

# ─────────────────────────────────────────────
#  DOMAIN UTILITIES
# ─────────────────────────────────────────────
def get_apex_domain(domain):
    """Return registrable apex domain: sub.example.com → example.com"""
    parts = domain.rstrip('.').split('.')
    return '.'.join(parts[-2:]) if len(parts) > 2 else domain

def is_cdn_domain(domain):
    return get_apex_domain(domain) in CDN_DOMAINS

def is_private_ip(ip_str):
    """True for RFC-1918, loopback, link-local, etc."""
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False

def ip_slash16(ip):
    """Return the /16 prefix string, e.g. '142.251'"""
    return '.'.join(ip.split('.')[:2])

def ip_slash24(ip):
    """Return the /24 prefix string, e.g. '142.251.221'"""
    return '.'.join(ip.split('.')[:3])

# ─────────────────────────────────────────────
#  RAW DNS HELPERS
# ─────────────────────────────────────────────
DNS_QUERY_TYPES = {
    "A":     b'\x00\x01',
    "AAAA":  b'\x00\x1c',
    "CNAME": b'\x00\x05',
    "NS":    b'\x00\x02',
    "MX":    b'\x00\x0f',
    "TXT":   b'\x00\x10',
}

def _build_question(domain, qtype="A"):
    question = b''
    for part in domain.rstrip('.').split('.'):
        encoded = part.encode()
        question += bytes([len(encoded)]) + encoded
    question += b'\x00' + DNS_QUERY_TYPES[qtype] + b'\x00\x01'
    return question

def _send_raw_query(domain, server, qtype="A", timeout=2):
    """Return (raw_response_bytes, question_bytes) or (None, None)."""
    try:
        query_id = b'\xaa\xbb'
        header   = query_id + b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
        question = _build_question(domain, qtype)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(header + question, (server, 53))
        response, _ = sock.recvfrom(1024)
        sock.close()
        return response, question
    except Exception:
        return None, None

def parse_name(response, offset):
    """
    Follow DNS name (with compression pointer support).
    Returns (name_string, new_offset_after_name).
    """
    labels   = []
    jumped   = False
    end_off  = offset
    max_iter = 20

    for _ in range(max_iter):
        if offset >= len(response):
            break
        length = response[offset]
        if length == 0:
            if not jumped:
                end_off = offset + 1
            break
        elif (length & 0xC0) == 0xC0:          # compression pointer
            if offset + 1 >= len(response):
                break
            ptr = ((length & 0x3F) << 8) | response[offset + 1]
            if not jumped:
                end_off = offset + 2
            jumped = True
            offset = ptr
        else:
            offset += 1
            labels.append(response[offset:offset + length].decode(errors='replace'))
            offset += length
            if not jumped:
                end_off = offset

    return '.'.join(labels), end_off

def _iter_answers(response, question, qtype_int):
    """
    Generator that yields (rtype, ttl, rdata_bytes) for each answer RR.
    Handles name compression correctly.
    """
    if not response or len(response) < 12:
        return
    ancount = struct.unpack('!H', response[6:8])[0]
    if ancount == 0:
        return

    offset = 12 + len(question)   # skip header + question section
    for _ in range(ancount):
        if offset >= len(response):
            break
        _, offset = parse_name(response, offset)
        if offset + 10 > len(response):
            break
        rtype  = struct.unpack('!H', response[offset:offset+2])[0]
        offset += 4                                         # skip type + class
        ttl    = struct.unpack('!I', response[offset:offset+4])[0]
        offset += 4
        rdlen  = struct.unpack('!H', response[offset:offset+2])[0]
        offset += 2
        rdata  = response[offset:offset + rdlen]
        offset += rdlen
        yield rtype, ttl, rdata, offset - rdlen   # offset-rdlen = rdata start

def query_a(domain, server, timeout=2):
    """Return list of (ip_str, ttl) for all A records."""
    response, question = _send_raw_query(domain, server, "A", timeout)
    records = []
    for rtype, ttl, rdata, _ in _iter_answers(response, question, 1):
        if rtype == 1 and len(rdata) == 4:
            ip = '.'.join(str(b) for b in rdata)
            records.append((ip, ttl))
    return records

def query_ns(domain, server, timeout=2):
    """Return list of nameserver hostnames for the domain."""
    response, question = _send_raw_query(domain, server, "NS", timeout)
    ns_list = []
    if not response:
        return ns_list
    ancount = struct.unpack('!H', response[6:8])[0]
    if ancount == 0:
        return ns_list

    offset = 12 + len(question)
    for _ in range(ancount):
        if offset >= len(response):
            break
        _, offset = parse_name(response, offset)
        if offset + 10 > len(response):
            break
        rtype  = struct.unpack('!H', response[offset:offset+2])[0]
        offset += 4
        ttl    = struct.unpack('!I', response[offset:offset+4])[0]
        offset += 4
        rdlen  = struct.unpack('!H', response[offset:offset+2])[0]
        offset += 2
        if rtype == 2:
            ns_name, _ = parse_name(response, offset)
            ns_list.append(ns_name)
        offset += rdlen
    return ns_list

def query_cname_chain(domain, server, timeout=2, depth=0):
    """Recursively follow CNAME chain; return list of targets."""
    if depth > CNAME_CHAIN_MAX + 2:
        return ["<max-depth-exceeded>"]
    response, question = _send_raw_query(domain, server, "CNAME", timeout)
    if not response:
        return []
    ancount = struct.unpack('!H', response[6:8])[0]
    if ancount == 0:
        return []

    offset = 12 + len(question)
    chain  = []
    for _ in range(ancount):
        if offset >= len(response):
            break
        _, offset = parse_name(response, offset)
        if offset + 10 > len(response):
            break
        rtype  = struct.unpack('!H', response[offset:offset+2])[0]
        offset += 4
        offset += 4   # skip ttl
        rdlen  = struct.unpack('!H', response[offset:offset+2])[0]
        offset += 2
        if rtype == 5:
            target, _ = parse_name(response, offset)
            chain.append(target)
            chain.extend(query_cname_chain(target, server, timeout, depth + 1))
        offset += rdlen
    return chain

# ─────────────────────────────────────────────
#  HEURISTICS
# ─────────────────────────────────────────────
def calculate_entropy(s):
    if not s:
        return 0.0
    probs = [float(s.count(c)) / len(s) for c in set(s)]
    return -sum(p * math.log(p, 2) for p in probs)

def is_dga_domain(domain):
    """Heuristic: high entropy or high digit ratio in the first label."""
    label = domain.split('.')[0]
    if len(label) < DGA_LENGTH_THRESHOLD:
        return False
    digit_count = sum(1 for c in label if c.isdigit())
    ratio       = digit_count / len(label)
    entropy     = calculate_entropy(label)
    return ratio >= DGA_DIGIT_RATIO or entropy > ENTROPY_THRESHOLD

# ─────────────────────────────────────────────
#  VIRUSTOTAL API
# ─────────────────────────────────────────────
def vt_lookup(domain):
    """
    Query VirusTotal v3 domain report.
    Returns dict: malicious, suspicious, harmless, undetected,
                  categories, tags, reputation, error
    """
    if VIRUSTOTAL_API_KEY == "YOUR_VT_API_KEY_HERE":
        return {"error": "API key not configured"}

    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    req = urllib.request.Request(
        url,
        headers={"x-apikey": VIRUSTOTAL_API_KEY, "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())

        attrs      = data["data"]["attributes"]
        stats      = attrs["last_analysis_stats"]
        categories = attrs.get("categories", {})
        tags       = attrs.get("tags", [])
        reputation = attrs.get("reputation", 0)

        return {
            "malicious":  stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless":   stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "categories": list(set(categories.values())),
            "tags":       tags,
            "reputation": reputation,
            "error":      None,
        }
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP {e.code}"}
    except Exception as e:
        return {"error": str(e)}

# ─────────────────────────────────────────────
#  VULNERABILITY CHECKS
# ─────────────────────────────────────────────

def check_ip_mismatch_and_fast_flux(domain, all_records):
    """
    - Fast-flux: many distinct IPs across resolvers
    - IP mismatch: different /16 blocks from different resolvers
    CDN domains are skipped for mismatch (they legitimately return different IPs).
    """
    alerts  = []
    all_ips = {ip for recs in all_records.values() for ip, _ in recs}

    # Fast-flux: raw IP count threshold
    if len(all_ips) >= FAST_FLUX_IP_COUNT:
        alerts.append(
            f"[ALERT] Fast-Flux suspected: {len(all_ips)} distinct IPs → {all_ips}"
        )

    # IP mismatch: only meaningful if IPs are in completely different /16 blocks
    # AND the domain is not a known CDN
    if not is_cdn_domain(domain):
        per_server = {s: {ip_slash16(ip) for ip, _ in recs}
                      for s, recs in all_records.items() if recs}
        if len(per_server) > 1:
            values = list(per_server.values())
            if values[0] != values[1]:
                readable = {s: [ip for ip, _ in all_records[s]]
                            for s in per_server}
                alerts.append(
                    f"[ALERT] IP Mismatch / Possible Poisoning: {readable}"
                )
    return alerts

def check_low_ttl(all_records):
    """Warn on suspiciously short TTLs."""
    alerts = []
    seen   = set()
    for server, recs in all_records.items():
        for ip, ttl in recs:
            key = (server, ip)
            if key not in seen and ttl < SUSPICIOUS_TTL_THRESHOLD:
                alerts.append(
                    f"[ALERT] Low TTL ({ttl}s) for {ip} from {server}"
                )
                seen.add(key)
    return alerts

def check_dns_rebinding(all_records):
    """Alert if any response contains a private/loopback IP."""
    alerts = []
    for recs in all_records.values():
        for ip, _ in recs:
            if is_private_ip(ip):
                alerts.append(
                    f"[ALERT] DNS Rebinding: public domain resolved to private IP {ip}"
                )
    return alerts

def check_fast_flux_ttl(all_records):
    """Secondary fast-flux signal: multiple IPs AND all TTLs are very short."""
    all_ips = [ip for recs in all_records.values() for ip, _ in recs]
    all_ttl = [ttl for recs in all_records.values() for _, ttl in recs]
    if len(set(all_ips)) >= 2 and all_ttl and max(all_ttl) < SUSPICIOUS_TTL_THRESHOLD:
        return [f"[ALERT] Fast-Flux (TTL+multi-IP): {len(set(all_ips))} IPs all with TTL < {SUSPICIOUS_TTL_THRESHOLD}s"]
    return []

def check_cname_hijack(domain, server):
    """Flag dangling CNAMEs (subdomain takeover) or unusually long chains."""
    alerts = []
    try:
        chain = query_cname_chain(domain, server)
        if not chain:
            return alerts
        if len(chain) > CNAME_CHAIN_MAX:
            preview = ' → '.join(chain[:6]) + ('...' if len(chain) > 6 else '')
            alerts.append(
                f"[ALERT] Long CNAME chain ({len(chain)} hops): {preview}"
            )
        # Dangling: final target doesn't resolve
        final = chain[-1]
        if not query_a(final, server):
            alerts.append(
                f"[ALERT] Dangling CNAME: '{final}' does not resolve "
                f"(subdomain takeover risk)"
            )
    except Exception:
        pass
    return alerts

def check_ns_anomalies(domain, server):
    """
    Query NS on the APEX domain (not subdomain).
    Flag missing NS or NS on shady TLDs.
    """
    alerts  = []
    apex    = get_apex_domain(domain)
    try:
        ns_list = query_ns(apex, server)
        if not ns_list:
            alerts.append(
                f"[WARN]  No NS records found for {apex} (resolution may be spoofed)"
            )
        for ns in ns_list:
            if any(ns.lower().endswith(t) for t in SHADY_NS_TLDS):
                alerts.append(f"[ALERT] Suspicious nameserver TLD: {ns}")
    except Exception:
        pass
    return alerts

def check_dnssec(domain):
    """
    Lightweight DNSSEC check via Google DNS-over-HTTPS.
    Checks apex domain for DNSKEY record.
    """
    alerts = []
    apex   = get_apex_domain(domain)
    try:
        url = f"https://dns.google/resolve?name={apex}&type=DNSKEY"
        req = urllib.request.Request(
            url, headers={"Accept": "application/dns-json"}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
        answers = data.get("Answer", [])
        if not any(r.get("type") == 48 for r in answers):
            alerts.append(
                f"[WARN]  No DNSKEY record for {apex} — DNSSEC not configured"
            )
    except Exception:
        pass   # silently skip if DoH is unreachable
    return alerts

# ─────────────────────────────────────────────
#  MAIN ANALYSIS
# ─────────────────────────────────────────────
def analyze(domain, use_virustotal=True):
    """
    Full security analysis of a single domain.
    Returns a structured result dict.
    """
    print(f"\n{'═'*55}")
    print(f"  Analyzing: {domain}")
    print(f"{'═'*55}")

    alerts  = []
    records = {}   # {server: [(ip, ttl), ...]}

    # ── Gather A records from all resolvers ──────────────
    for server in DNS_SERVERS:
        recs = query_a(domain, server)
        if recs:
            records[server] = recs

    # ── Run all checks ────────────────────────────────────
    alerts += check_ip_mismatch_and_fast_flux(domain, records)
    alerts += check_low_ttl(records)
    alerts += check_fast_flux_ttl(records)
    alerts += check_dns_rebinding(records)

    if is_dga_domain(domain):
        label   = domain.split('.')[0]
        entropy = calculate_entropy(label)
        alerts.append(
            f"[ALERT] High-entropy / DGA pattern detected "
            f"(label='{label}', entropy={entropy:.2f})"
        )

    primary = DNS_SERVERS[0]
    alerts += check_cname_hijack(domain, primary)
    alerts += check_ns_anomalies(domain, primary)
    alerts += check_dnssec(domain)

    # ── VirusTotal ────────────────────────────────────────
    vt_result = {}
    if use_virustotal:
        print("  [*] Querying VirusTotal…")
        vt_result = vt_lookup(domain)

        if vt_result.get("error"):
            print(f"  [VT] Skipped: {vt_result['error']}")
        else:
            mal  = vt_result.get("malicious",  0)
            sus  = vt_result.get("suspicious", 0)
            rep  = vt_result.get("reputation", 0)
            cats = vt_result.get("categories", [])
            tags = vt_result.get("tags",       [])

            if mal >= VT_MALICIOUS_THRESHOLD:
                alerts.append(
                    f"[ALERT] VirusTotal: {mal} engines flagged as MALICIOUS"
                )
            elif sus > 0:
                alerts.append(
                    f"[WARN]  VirusTotal: {sus} engines flagged as suspicious"
                )
            if rep < -10:
                alerts.append(
                    f"[WARN]  VirusTotal reputation score: {rep}"
                )
            if cats:
                print(f"  [VT] Categories : {', '.join(cats)}")
            if tags:
                print(f"  [VT] Tags        : {', '.join(tags)}")
            print(
                f"  [VT] Detections  : {mal} malicious / "
                f"{sus} suspicious / {vt_result.get('harmless', 0)} harmless"
            )
    # ── ML HYBRID MODEL ─────────────────────────
    ml_result = predict_domain(domain)

    print("\n  🤖 ML Analysis:")
    print(f"     BERT Score    : {ml_result.get('bert_score')}")
    print(f"     Feature Score : {ml_result.get('feature_score')}")
    print(f"     Final Score   : {ml_result.get('final_score')}")

    # ── Print per-domain result ───────────────────────────
    unique_ips = list({ip for recs in records.values() for ip, _ in recs})

    if not unique_ips:
        status = "UNKNOWN"
        print("  ?? No DNS resolution found")
    ml_score = ml_result.get("final_score", 0)

    if not unique_ips:
        status = "UNKNOWN"

    elif vt_result.get("malicious", 0) >= VT_MALICIOUS_THRESHOLD:
        status = "MALICIOUS"

    elif ml_score > 0.8:
        status = "MALICIOUS"

    elif ml_score > 0.6 or alerts:
        status = "SUSPICIOUS"

    else:
        status = "CLEAN"

    return {
        "domain":       domain,
        "status":       status,
        "alerts":       alerts,
        "resolved_ips": unique_ips,
        "raw_records":  {s: list(recs) for s, recs in records.items()},
        "virustotal":   vt_result,
        "ml_analysis": ml_result,
    }

# ─────────────────────────────────────────────
#  BATCH RUNNER
# ─────────────────────────────────────────────
def run_batch(domains, use_virustotal=True):
    """Analyze a list of domains and print a final summary table."""
    results = []
    for domain in domains:
        results.append(analyze(domain, use_virustotal=use_virustotal))
        time.sleep(0.5)

    print(f"\n{'═'*55}")
    print("  BATCH SUMMARY")
    print(f"{'═'*55}")
    icons = {"CLEAN": "✓ ", "SUSPICIOUS": "!!", "UNKNOWN": "? "}
    for r in results:
        icon = icons.get(r["status"], "-")
        print(f"  [{icon}] {r['status']:<12}  {r['domain']}")
    print(f"{'═'*55}\n")
    return results

# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    test_domains = [
        "google.com",               # CDN — should be CLEAN despite multiple IPs
        "jk9enwhansl2.org",         # DGA pattern
        "low-ttl-test.com",         # Hypothetical / likely UNKNOWN
        "malware.wicar.org",        # Known test malware domain (safe to query)
    ]
    run_batch(test_domains, use_virustotal=True)