"""
Email Parser — Phase 1 Core Engine

WHAT THIS DOES:
  Raw EML bytes → structured EmailAnalysisResult

THREE JOBS:
  1. parse_received_hop()  — extract IP/host from one Received header
  2. detect_flags()        — find red flags (spoofing, BEC indicators)
  3. parse_eml()           — main entry point, ties everything together

WHY WE USE Python's built-in `email` module:
  Emails are NOT simple text files. They can have:
    - Base64 encoded subjects:  =?UTF-8?B?VXJnZW50...?=
    - Multiple charsets in one email
    - Multipart MIME with nested parts
    - Malformed headers attackers craft to confuse parsers
  Python's email.parser.BytesParser handles all RFC 5322 complexity.
  Never try to parse email with raw string splits — you WILL miss things.
"""

import re
import email
from email.parser import BytesParser
from email.policy import default as email_policy
from typing import Optional

from backend.models.email_analysis import (
    EmailAnalysisResult,
    EmailHeaders,
    ReceivedHop,
)


# ─────────────────────────────────────────────────────────────
#  STEP 1 — RECEIVED HEADER PARSER
# ─────────────────────────────────────────────────────────────
#
# A raw Received header looks like this:
#
#   Received: from mail.attacker.ru (mail.attacker.ru [45.33.32.156])
#           by mx.google.com with ESMTPS id abc123
#           for <victim@gmail.com>; Mon, 15 Jan 2024 09:00:00 -0800
#
# We use regex because headers are semi-structured text.
# Each regex targets one specific piece of information.

# Matches IPv4 address inside square brackets: [45.33.32.156]
_RE_IP = re.compile(r'\[(\d{1,3}(?:\.\d{1,3}){3})\]')

# Matches hostname after "from " keyword
_RE_FROM_HOST = re.compile(r'from\s+(\S+)', re.IGNORECASE)

# Matches hostname after "by " keyword
_RE_BY_HOST = re.compile(r'\bby\s+(\S+)', re.IGNORECASE)


def parse_received_hop(raw: str) -> ReceivedHop:
    """
    Parse ONE raw Received header string into structured fields.

    ATTACKER AWARENESS:
      from_host is attacker-controlled — they can write anything.
      from_ip   is more reliable — it's what the receiving server saw.
      Always trust the IP over the hostname for origin analysis.
    """
    hop = ReceivedHop(raw=raw)

    ip_match = _RE_IP.search(raw)
    if ip_match:
        hop.from_ip = ip_match.group(1)

    from_match = _RE_FROM_HOST.search(raw)
    if from_match:
        hop.from_host = from_match.group(1)

    by_match = _RE_BY_HOST.search(raw)
    if by_match:
        hop.by_host = by_match.group(1)

    # Timestamp lives after the semicolon
    if ';' in raw:
        hop.timestamp = raw.split(';', 1)[1].strip()

    return hop


# ─────────────────────────────────────────────────────────────
#  STEP 2 — RED FLAG DETECTOR
# ─────────────────────────────────────────────────────────────
#
# These are the same checks a SOC analyst runs manually.
# We automate them so every email gets checked consistently.

def _extract_address(header_value: Optional[str]) -> Optional[str]:
    """
    Pull the raw email address from a header value.

    Handles both formats:
      "PayPal Security" <security@paypal.com>  →  security@paypal.com
      security@paypal.com                      →  security@paypal.com
    """
    if not header_value:
        return None
    match = re.search(r'<([^>]+)>', header_value)
    if match:
        return match.group(1).lower().strip()
    return header_value.lower().strip()


def _extract_domain(email_addr: Optional[str]) -> Optional[str]:
    """Pull domain from email address: user@domain.com → domain.com"""
    if email_addr and '@' in email_addr:
        return email_addr.split('@')[-1]
    return None


def detect_flags(headers: EmailHeaders) -> list[str]:
    """
    Automated red flag detection on parsed headers.

    IMPORTANT FOR YOUR LEARNING:
      These flags are INDICATORS, not proof.
      A flag means "investigate this" — not "this is definitely malicious".
      Legitimate mailing list software sometimes trips these too.
      Context + multiple flags = higher confidence.
    """
    flags = []

    from_addr    = _extract_address(headers.from_header)
    rp_addr      = _extract_address(headers.return_path)
    reply_to_addr = _extract_address(headers.reply_to)

    from_domain = _extract_domain(from_addr)
    rp_domain   = _extract_domain(rp_addr)

    # ── FLAG 1: From domain ≠ Return-Path domain ──────────────────────────
    # Legitimate email: both domains match (paypal.com = paypal.com)
    # Phishing email:   From: paypal.com, Return-Path: attacker.ru  ← MISMATCH
    # WHY: SPF checks Return-Path, not From. Attacker controls Return-Path
    #      to pass SPF on their own domain while From looks like PayPal.
    if from_domain and rp_domain and from_domain != rp_domain:
        flags.append("from_return_path_mismatch")

    # ── FLAG 2: Reply-To hijack ───────────────────────────────────────────
    # BEC attack pattern: CEO email looks legit, but Reply-To = attacker.
    # Employee replies to "CEO" and attacker receives it.
    # Detection: Reply-To domain differs from From domain.
    if from_addr and reply_to_addr and from_addr != reply_to_addr:
        reply_to_domain = _extract_domain(reply_to_addr)
        if reply_to_domain != from_domain:
            flags.append("reply_to_hijack")

    # ── FLAG 3: No Received headers ───────────────────────────────────────
    # Every legitimate MTA adds a Received header. No Received = hand-crafted
    # email injected directly, bypassing normal mail flow.
    if not headers.received_chain:
        flags.append("no_received_headers")

    # ── FLAG 4: Missing Message-ID ────────────────────────────────────────
    # Every legitimate MTA adds a unique Message-ID. Missing = suspicious.
    # Attackers sometimes omit it to avoid tracking/correlation.
    if not headers.message_id:
        flags.append("missing_message_id")

    # ── FLAG 5: X-Originating-IP mismatch ────────────────────────────────
    # Some email clients add X-Originating-IP to show sender's IP.
    # Attackers sometimes forge this header to mislead investigators.
    # We compare it to the actual first-hop IP from the Received chain.
    if headers.x_originating_ip and headers.received_chain:
        actual_origin_ip = headers.received_chain[-1].from_ip  # bottom hop = origin
        if actual_origin_ip and headers.x_originating_ip != actual_origin_ip:
            flags.append("x_originating_ip_mismatch")

    # ── FLAG 6: Auth failures in Authentication-Results ──────────────────
    # The receiving mail server (Gmail, etc.) writes auth results here.
    # We check for explicit failures — Phase 2 will do deep validation.
    if headers.authentication_results:
        auth = headers.authentication_results.lower()
        if 'spf=fail' in auth or 'spf=softfail' in auth:
            flags.append("spf_fail")
        if 'dkim=fail' in auth or 'dkim=none' in auth:
            flags.append("dkim_fail_or_missing")
        if 'dmarc=fail' in auth:
            flags.append("dmarc_fail")

    return flags


# ─────────────────────────────────────────────────────────────
#  STEP 3 — MAIN PARSER
# ─────────────────────────────────────────────────────────────

def parse_eml(raw_bytes: bytes, filename: str) -> EmailAnalysisResult:
    """
    Main entry point. Raw EML bytes → full EmailAnalysisResult.

    FLOW:
      raw bytes
        → BytesParser (handles MIME, encoding, multipart)
        → extract all headers into dict
        → parse Received chain (list of ReceivedHop)
        → detect flags
        → return EmailAnalysisResult

    WHY BytesParser AND NOT read().decode():
      Email headers can have 5 different encodings in the same file.
      BytesParser handles all of them internally per RFC 5322.
      If you decode bytes to string first, you will corrupt encoded subjects.
    """

    # Parse the raw bytes — Python handles all MIME complexity
    msg = BytesParser(policy=email_policy).parsebytes(raw_bytes)

    # ── Build full headers dict ──────────────────────────────────────────
    # msg.items() gives ALL headers including duplicates.
    # Some headers repeat (Received, X-*) — store those as lists.
    all_headers: dict = {}
    for key, value in msg.items():
        k = key.lower()
        if k in all_headers:
            existing = all_headers[k]
            if isinstance(existing, list):
                existing.append(value)
            else:
                all_headers[k] = [existing, value]
        else:
            all_headers[k] = value

    # ── Parse Received chain ─────────────────────────────────────────────
    # get_all() returns ALL Received headers in document order (top to bottom).
    # TOP    = last hop  = closest to recipient  = most trustworthy
    # BOTTOM = first hop = closest to sender     = origin we investigate
    received_raw   = msg.get_all('received') or []
    received_chain = [parse_received_hop(r) for r in received_raw]

    # ── Build structured headers object ─────────────────────────────────
    # msg.get() returns the decoded value (handles base64, quoted-printable)
    headers = EmailHeaders(
        from_header             = msg.get('from'),
        return_path             = msg.get('return-path'),
        reply_to                = msg.get('reply-to'),
        to                      = msg.get('to'),
        cc                      = msg.get('cc'),
        subject                 = msg.get('subject'),
        date                    = msg.get('date'),
        message_id              = msg.get('message-id'),
        received_chain          = received_chain,
        x_originating_ip        = msg.get('x-originating-ip'),
        authentication_results  = msg.get('authentication-results'),
        received_spf            = msg.get('received-spf'),
        dkim_signature          = msg.get('dkim-signature'),
        all_headers             = all_headers,
    )

    flags = detect_flags(headers)

    return EmailAnalysisResult(
        filename        = filename,
        file_size_bytes = len(raw_bytes),
        headers         = headers,
        flags           = flags,
    )
