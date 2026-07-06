"""
Data Models — the shape of every piece of data in this platform.

WHY PYDANTIC MODELS:
  Think of these as contracts. When the parser returns data,
  FastAPI checks it matches these shapes exactly.
  If a field is wrong type or missing — it fails loudly, not silently.
  This prevents corrupt data from reaching your frontend.

THESE GROW WITH EVERY PHASE:
  Phase 1  → headers, received chain, flags  (building now)
  Phase 2  → spf_result, dkim_result, dmarc_result
  Phase 5  → threat_intel (VirusTotal scores, AbuseIPDB)
  Phase 6  → ai_verdict, confidence_score, mitre_techniques
"""

from pydantic import BaseModel
from typing import Optional


class ReceivedHop(BaseModel):
    """
    One hop in the email's Received header chain.

    Every mail server that touches an email MUST add a Received header.
    Reading them bottom-to-top = tracing the real path the email traveled.

    Example raw Received header:
      Received: from mail.attacker.ru (mail.attacker.ru [45.33.32.156])
                by mx.google.com with ESMTPS
                for <victim@gmail.com>; Mon, 15 Jan 2024 09:00:00 -0800

    We extract:
      from_host  = mail.attacker.ru   (attacker controlled — can lie)
      from_ip    = 45.33.32.156       (harder to fake — this is the real origin)
      by_host    = mx.google.com      (receiving server — trustworthy)
      timestamp  = Mon, 15 Jan 2024...
    """
    raw: str
    from_host:  Optional[str] = None
    from_ip:    Optional[str] = None
    by_host:    Optional[str] = None
    timestamp:  Optional[str] = None


class EmailHeaders(BaseModel):
    """
    All structured headers from a parsed email.

    KEY INVESTIGATION FIELDS:
      from_header   — what the user SEES in their email client (spoofable)
      return_path   — where bounces go = envelope sender = SPF checks this
      reply_to      — where REPLIES go (BEC abuses this to redirect replies)
      received_chain— full hop list, bottom = origin, top = inbox
      message_id    — unique ID per email, useful for campaign correlation

    SPOOFING ATTACK PATTERN:
      Attacker sets:
        From: "PayPal" <security@paypal.com>   ← user sees this
        Return-Path: bounce@attacker.ru         ← SPF checks this
        Reply-To: collect@attacker.com          ← replies go here
      Result: user sees a legit PayPal email,
              SPF fails on attacker.ru,
              any reply goes to attacker.
    """
    # Core fields
    from_header:  Optional[str] = None
    return_path:  Optional[str] = None
    reply_to:     Optional[str] = None
    to:           Optional[str] = None
    cc:           Optional[str] = None
    subject:      Optional[str] = None
    date:         Optional[str] = None
    message_id:   Optional[str] = None

    # Routing — the most forensically valuable headers
    received_chain:     list[ReceivedHop] = []
    x_originating_ip:  Optional[str] = None

    # Authentication headers (Phase 2 will parse these deeply)
    authentication_results: Optional[str] = None
    received_spf:           Optional[str] = None
    dkim_signature:         Optional[str] = None

    # Full header dump for manual inspection in the UI
    all_headers: dict = {}


class EmailAnalysisResult(BaseModel):
    """
    The complete result returned by POST /api/v1/analyze.
    This is what the frontend dashboard receives and renders.

    flags — list of red flag strings detected during parsing
    Example flags:
      "from_return_path_mismatch"  → spoofing indicator
      "reply_to_hijack"            → BEC redirection indicator
      "no_received_headers"        → hand-crafted email
      "missing_message_id"         → bypassed legitimate MTA
    """
    filename:       str
    file_size_bytes: int
    headers:        EmailHeaders
    flags:          list[str] = []

    # Phase 2+ (placeholders — filled as we build)
    spf_result:        Optional[str] = None
    dkim_result:       Optional[str] = None
    dmarc_result:      Optional[str] = None
    threat_intel:      Optional[dict] = None
    ai_verdict:        Optional[str] = None
    confidence_score:  Optional[float] = None
    mitre_techniques:  list[str] = []
