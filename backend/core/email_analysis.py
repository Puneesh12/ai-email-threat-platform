from core.eml_parser import parse_eml          # your Phase 1 parser
from core.spf_dkim_dmarc import validate_email_auth
import re


def extract_domain_from_email(email_address: str) -> str:
    """
    'security@paypa1.com' -> 'paypa1.com'
    Why we need this: SPF/DMARC lookups are DNS queries against
    the DOMAIN, not the full email address.
    """
    if not email_address or '@' not in email_address:
        return ""
    return email_address.split('@')[-1].strip('>').strip()


def extract_sending_ip(received_chain: list) -> str:
    """
    Pulls the sending IP from the FIRST (most recent/outermost)
    Received header — this is the IP that connected to the
    RECEIVING server, which is what SPF checks against.

    NOTE: In multi-hop chains, the correct IP to check is the
    one from the LAST server in the chain that YOU trust (usually
    your own mail gateway), not necessarily received_chain[0].
    For now we take the first hop — we'll refine this in Phase 4
    when we do full Received-chain forensics.
    """
    ip_pattern = r'\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?'
    for header in received_chain:
        match = re.search(ip_pattern, header)
        if match:
            return match.group(1)
    return ""


def analyze_email(raw_bytes: bytes) -> dict:
    """
    Full Phase 1 + Phase 2 pipeline.
    This is what routes.py will call.
    """
    parsed = parse_eml(raw_bytes)  # from Phase 1

    sender_domain = extract_domain_from_email(parsed.get("from", ""))
    sending_ip = extract_sending_ip(parsed.get("received_chain", []))
    dkim_header = parsed.get("dkim_signature")  # make sure Phase 1 captures this raw header

    auth_results = validate_email_auth(
        sender_domain=sender_domain,
        sending_ip=sending_ip,
        dkim_header=dkim_header
    )

    return {
        **parsed,
        "sender_domain": sender_domain,
        "sending_ip": sending_ip,
        "authentication": auth_results
    }