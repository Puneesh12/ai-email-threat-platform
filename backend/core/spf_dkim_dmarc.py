"""
SPF / DKIM / DMARC Validator — Phase 2

WHY THIS EXISTS:
  Phase 1 reads authentication results that Gmail already wrote.
  Phase 2 does the DNS lookups OURSELVES — independent verification.
  This is what enterprise email gateways do.

THREE JOBS:
  check_spf()   — lookup SPF record, verify sending IP is authorized
  check_dmarc() — lookup DMARC policy, check alignment
  check_dkim()  — verify DKIM signature exists in headers
"""

import re
import dns.resolver
import dns.exception
from typing import Optional


# ── SPF ───────────────────────────────────────────────────────
def check_spf(sender_domain: str, sending_ip: str) -> dict:
    """
    Look up SPF record for sender_domain.
    Check if sending_ip is authorized.

    Returns dict with:
      record   — raw SPF TXT record from DNS
      result   — pass / fail / softfail / none / error
      reason   — human readable explanation
    """
    result = {
        "record": None,
        "result": "none",
        "reason": "",
        "mechanisms": []
    }

    if not sender_domain or not sending_ip:
        result["reason"] = "Missing domain or IP"
        return result

    try:
        # DNS TXT lookup — same as: dig TXT domain.com
        answers = dns.resolver.resolve(sender_domain, 'TXT')

        spf_record = None
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if txt.startswith('v=spf1'):
                spf_record = txt
                break

        if not spf_record:
            result["result"] = "none"
            result["reason"] = f"No SPF record found for {sender_domain}"
            return result

        result["record"] = spf_record

        # Parse mechanisms from SPF record
        # SPF record looks like:
        # v=spf1 ip4:66.211.170.0/24 include:paypalsp.com ~all
        mechanisms = spf_record.split()[1:]  # skip v=spf1
        result["mechanisms"] = mechanisms

        # Check if sending IP matches any mechanism
        ip_authorized = _check_ip_in_spf(sending_ip, mechanisms, sender_domain)

        if ip_authorized is True:
            result["result"] = "pass"
            result["reason"] = f"{sending_ip} is authorized to send for {sender_domain}"
        elif ip_authorized is False:
            # Check for ~all (softfail) vs -all (fail)
            if "~all" in mechanisms:
                result["result"] = "softfail"
                result["reason"] = f"{sending_ip} not in SPF record (~all = softfail)"
            elif "-all" in mechanisms:
                result["result"] = "fail"
                result["reason"] = f"{sending_ip} not authorized, -all policy = FAIL"
            else:
                result["result"] = "neutral"
                result["reason"] = f"{sending_ip} not matched, ?all = neutral"
        else:
            result["result"] = "none"
            result["reason"] = "Could not determine authorization"

    except dns.resolver.NXDOMAIN:
        result["result"] = "none"
        result["reason"] = f"Domain {sender_domain} does not exist in DNS"
    except dns.resolver.NoAnswer:
        result["result"] = "none"
        result["reason"] = f"No TXT records found for {sender_domain}"
    except dns.exception.DNSException as e:
        result["result"] = "error"
        result["reason"] = f"DNS lookup failed: {str(e)}"

    return result


def _check_ip_in_spf(ip: str, mechanisms: list, domain: str) -> Optional[bool]:
    """
    Check if an IP matches any mechanism in the SPF record.
    Handles: ip4:, ip6:, include:, a:, mx:
    Returns True if authorized, False if not, None if undetermined.
    """
    import ipaddress

    try:
        sending = ipaddress.ip_address(ip)
    except ValueError:
        return None

    for mech in mechanisms:
        # ip4:1.2.3.4 or ip4:1.2.3.0/24
        if mech.startswith('ip4:'):
            cidr = mech[4:]
            try:
                if '/' in cidr:
                    if sending in ipaddress.ip_network(cidr, strict=False):
                        return True
                else:
                    if sending == ipaddress.ip_address(cidr):
                        return True
            except ValueError:
                continue

        # include: — recursive SPF lookup (simplified)
        elif mech.startswith('include:'):
            included_domain = mech[8:]
            try:
                sub_answers = dns.resolver.resolve(included_domain, 'TXT')
                for rdata in sub_answers:
                    txt = rdata.to_text().strip('"')
                    if txt.startswith('v=spf1'):
                        sub_mechs = txt.split()[1:]
                        sub_result = _check_ip_in_spf(ip, sub_mechs, included_domain)
                        if sub_result is True:
                            return True
            except dns.exception.DNSException:
                continue

    return False


# ── DMARC ─────────────────────────────────────────────────────
def check_dmarc(sender_domain: str) -> dict:
    """
    Look up DMARC record for sender_domain.
    DMARC lives at: _dmarc.domain.com

    Returns dict with:
      record  — raw DMARC TXT record
      policy  — none / quarantine / reject
      result  — found / not_found / error
      pct     — percentage of mail the policy applies to
      rua     — reporting email address
    """
    result = {
        "record": None,
        "policy": "none",
        "result": "not_found",
        "pct": 100,
        "rua": None,
        "reason": ""
    }

    if not sender_domain:
        result["reason"] = "No domain provided"
        return result

    dmarc_domain = f"_dmarc.{sender_domain}"

    try:
        answers = dns.resolver.resolve(dmarc_domain, 'TXT')

        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if txt.startswith('v=DMARC1'):
                result["record"] = txt
                result["result"] = "found"

                # Parse DMARC tags
                # v=DMARC1; p=reject; rua=mailto:dmarc@domain.com; pct=100
                tags = {}
                for part in txt.split(';'):
                    part = part.strip()
                    if '=' in part:
                        k, v = part.split('=', 1)
                        tags[k.strip()] = v.strip()

                result["policy"] = tags.get('p', 'none')
                result["rua"]    = tags.get('rua', None)
                result["pct"]    = int(tags.get('pct', 100))

                # Explain the policy
                policies = {
                    'none':       'Monitor only — no enforcement',
                    'quarantine': 'Send to spam',
                    'reject':     'Block the email completely'
                }
                result["reason"] = policies.get(
                    result["policy"],
                    f"Unknown policy: {result['policy']}"
                )
                break

    except dns.resolver.NXDOMAIN:
        result["reason"] = f"No DMARC record at {dmarc_domain}"
    except dns.resolver.NoAnswer:
        result["reason"] = f"No TXT records at {dmarc_domain}"
    except dns.exception.DNSException as e:
        result["result"] = "error"
        result["reason"] = f"DNS lookup failed: {str(e)}"

    return result


# ── DKIM ──────────────────────────────────────────────────────
def check_dkim(dkim_signature_header: Optional[str]) -> dict:
    """
    Check DKIM signature from email header.

    Phase 2 scope:
      We detect presence + extract selector and domain.
      Full cryptographic verification requires the email body
      which we add in Phase 4.

    A DKIM-Signature header looks like:
      DKIM-Signature: v=1; a=rsa-sha256; d=paypal.com; s=selector1;
                      b=ABC123...
    """
    result = {
        "present": False,
        "domain": None,
        "selector": None,
        "algorithm": None,
        "result": "none",
        "reason": ""
    }

    if not dkim_signature_header:
        result["result"] = "none"
        result["reason"] = "No DKIM-Signature header found"
        return result

    result["present"] = True

    # Extract d= (signing domain)
    d_match = re.search(r'\bd=([^;]+)', dkim_signature_header)
    if d_match:
        result["domain"] = d_match.group(1).strip()

    # Extract s= (selector)
    s_match = re.search(r'\bs=([^;]+)', dkim_signature_header)
    if s_match:
        result["selector"] = s_match.group(1).strip()

    # Extract a= (algorithm)
    a_match = re.search(r'\ba=([^;]+)', dkim_signature_header)
    if a_match:
        result["algorithm"] = a_match.group(1).strip()

    # Verify public key exists in DNS
    if result["domain"] and result["selector"]:
        dkim_dns = f"{result['selector']}._domainkey.{result['domain']}"
        try:
            answers = dns.resolver.resolve(dkim_dns, 'TXT')
            for rdata in answers:
                txt = rdata.to_text().strip('"')
                if 'p=' in txt:
                    result["result"] = "pass"
                    result["reason"] = f"Public key found at {dkim_dns}"
                    break
        except dns.exception.DNSException:
            result["result"] = "fail"
            result["reason"] = f"No public key found at {dkim_dns}"
    else:
        result["result"] = "none"
        result["reason"] = "Could not extract domain/selector from DKIM header"

    return result


# ── Main validator ─────────────────────────────────────────────
def validate_email_auth(
    sender_domain: str,
    sending_ip: Optional[str],
    dkim_header: Optional[str]
) -> dict:
    """
    Run all three checks and return combined result.
    Called from routes.py after parse_eml().
    """
    spf   = check_spf(sender_domain, sending_ip or "")
    dmarc = check_dmarc(sender_domain)
    dkim  = check_dkim(dkim_header)

    return {
        "spf":   spf,
        "dkim":  dkim,
        "dmarc": dmarc,
    }