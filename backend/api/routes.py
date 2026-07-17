"""
API Routes — what URLs the platform exposes.

CURRENT ROUTES (Phase 1):
  GET  /api/v1/health    → confirm API is running
  POST /api/v1/analyze   → upload EML, get full analysis JSON

PHASE 2 ROUTES:
  POST /api/v1/auth-check → validate SPF/DKIM/DMARC

PHASE 3 ROUTES (NEW):
  POST /api/v1/extract-iocs → extract URLs, IPs, hashes, emails

FUTURE ROUTES (added per phase):
  POST /api/v1/ioc/lookup      → Phase 5: VirusTotal/AbuseIPDB enrichment
  POST /api/v1/ai/investigate  → Phase 6: Groq AI triage
  GET  /api/v1/reports/{id}    → Phase 8: generated PDF report

HOW FASTAPI ROUTING WORKS:
  @router.post("/analyze") decorates a function.
  When a POST hits /api/v1/analyze, FastAPI calls that function.
  `response_model=EmailAnalysisResult` tells FastAPI to validate
  the return value against our Pydantic model before sending it.
  If the data doesn't match — FastAPI raises a 500, not silent corruption.
"""

from fastapi import APIRouter, UploadFile, File, HTTPException
from pydantic import BaseModel
from typing import Optional
from backend.core.email_parser import parse_eml
from backend.core.spf_dkim_dmarc import validate_email_auth
from backend.core.ioc_extractor import IOCExtractor
from backend.models.email_analysis import EmailAnalysisResult
from backend.models.ioc import IOCExtraction, IOCDetail, IOCSummary

router = APIRouter()


# ── PHASE 2: Email Authentication Models ──────────────────────────────────
class SPFResult(BaseModel):
    """SPF (Sender Policy Framework) validation result."""
    record: Optional[str] = None
    result: str  # pass, fail, softfail, none, error
    reason: str
    mechanisms: list[str] = []


class DKIMResult(BaseModel):
    """DKIM (DomainKeys Identified Mail) validation result."""
    present: bool = False
    domain: Optional[str] = None
    selector: Optional[str] = None
    algorithm: Optional[str] = None
    result: str  # pass, fail, none
    reason: str


class DMARCResult(BaseModel):
    """DMARC (Domain-based Message Authentication, Reporting & Conformance) result."""
    record: Optional[str] = None
    policy: str  # none, quarantine, reject
    result: str  # found, not_found, error
    pct: int = 100
    rua: Optional[str] = None
    reason: str


class AuthCheckRequest(BaseModel):
    """Request body for /api/v1/auth-check endpoint."""
    sender_domain: str
    sending_ip: str
    dkim_signature: Optional[str] = None


class AuthCheckResponse(BaseModel):
    """Response from /api/v1/auth-check endpoint."""
    spf: SPFResult
    dkim: DKIMResult
    dmarc: DMARCResult
    summary: str  # Overall verdict (pass/fail)


@router.get("/health")
async def health():
    """Confirm the API is live. Frontend polls this on load."""
    return {
        "status": "online",
        "phase": "1 — EML Parser"
    }


@router.post("/analyze", response_model=EmailAnalysisResult)
async def analyze_email(file: UploadFile = File(...)):
    """
    Core endpoint — upload an EML, get full structured analysis back.

    WHAT HAPPENS HERE STEP BY STEP:
      1. FastAPI receives multipart/form-data upload
      2. We validate file extension (.eml only for now)
      3. Read raw bytes — never decode to string (encoding issues)
      4. Size check — prevent DoS via massive file upload
      5. Pass bytes to parse_eml() — returns EmailAnalysisResult
      6. Run auth checks (Phase 2) — SPF/DKIM/DMARC validation
      7. FastAPI auto-serializes to JSON, validates against model

    WHY `async def` AND `await file.read()`:
      FastAPI is async. Reading the uploaded file is I/O — it can block.
      Using await lets FastAPI handle other requests while file reads.
      This matters when you have multiple analysts using the platform.

    SECURITY NOTES (production hardening — Phase 8):
      - Attachments should be scanned in an isolated sandbox
      - File content should be verified, not just extension
      - Rate limiting should be added per analyst session
    """

    # Validate file extension
    filename = file.filename or ""
    if not filename.lower().endswith(".eml"):
        raise HTTPException(
            status_code=400,
            detail="Only .eml files accepted. Save your email as .eml and upload."
        )

    # Read raw bytes — do NOT call .decode() here
    raw_bytes = await file.read()

    if len(raw_bytes) == 0:
        raise HTTPException(status_code=400, detail="File is empty.")

    # 25MB limit — prevents memory exhaustion
    if len(raw_bytes) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File too large. Max 25MB.")

    result = parse_eml(raw_bytes, filename=filename)
    
    # ── PHASE 2: Run authentication checks ──────────────────────────────
    if result.headers.received_chain:
        origin_ip = result.headers.received_chain[-1].from_ip
        from_addr = result.headers.from_header or ""
        
        # Extract domain from From: header
        from_domain = None
        if '@' in from_addr:
            # Handle both "Name <email@domain>" and "email@domain" formats
            email_part = from_addr.split('<')[-1].rstrip('>')
            from_domain = email_part.split('@')[-1]
        
        if from_domain and origin_ip:
            try:
                auth_result = validate_email_auth(
                    from_domain,
                    origin_ip,
                    result.headers.dkim_signature
                )
                
                # Store results in the response
                result.spf_result = auth_result['spf']['result']
                result.dkim_result = auth_result['dkim']['result']
                result.dmarc_result = auth_result['dmarc']['result']
            except Exception as e:
                # If auth check fails, continue without it
                # Log error for debugging
                pass
    
    return result


@router.post("/auth-check", response_model=AuthCheckResponse)
async def auth_check(request: AuthCheckRequest):
    """
    Check SPF/DKIM/DMARC authentication for an email.
    
    USAGE:
      POST /api/v1/auth-check
      {
        "sender_domain": "gmail.com",
        "sending_ip": "142.250.185.229",
        "dkim_signature": "v=1; a=rsa-sha256; d=gmail.com; ..."
      }
    
    RETURNS:
      SPF result: passed authentication or not
      DKIM result: signature verified or not
      DMARC result: policy and alignment
      Summary: overall verdict
    
    WHY THIS ENDPOINT:
      Allows standalone authentication checks without full email parsing.
      Useful for header analysis, threat intelligence workflows.
    """
    result = validate_email_auth(
        request.sender_domain,
        request.sending_ip,
        request.dkim_signature
    )
    
    # Build human-readable summary
    spf_ok = result['spf']['result'] in ['pass', 'neutral']
    dkim_ok = result['dkim']['result'] == 'pass'
    
    if spf_ok or dkim_ok:
        summary = "✓ Email passed authentication (SPF or DKIM)"
    else:
        summary = "✗ Email FAILED authentication (SPF and DKIM both failed)"
    
    return AuthCheckResponse(
        spf=SPFResult(**result['spf']),
        dkim=DKIMResult(**result['dkim']),
        dmarc=DMARCResult(**result['dmarc']),
        summary=summary
    )


# ── PHASE 3: IOC Extraction ────────────────────────────────────────────────

class IOCExtractionRequest(BaseModel):
    """Request body for IOC extraction."""
    content: str = None
    email_subject: str = ""
    email_body: str = ""
    email_headers: str = ""
    
    class Config:
        json_schema_extra = {
            "example": {
                "email_subject": "Urgent: Verify Your Account",
                "email_body": "Click here: https://phishing.com/login\nC2: 8.8.8.8",
                "email_headers": "From: attacker@evil.com\nReply-To: malware@domain.com"
            }
        }


@router.post("/extract-iocs", response_model=IOCExtraction)
async def extract_iocs(request: IOCExtractionRequest):
    """
    Extract Indicators of Compromise (IOCs) from email content.
    
    PHASE 3: IOC EXTRACTION
    
    Extracts the following indicators:
      • URLs (http/https with protocols, ports, paths)
      • IP addresses (IPv4 and IPv6, public only)
      • Email addresses (normalized to lowercase)
      • File hashes (MD5, SHA1, SHA256)
      • Domain names (including subdomains)
    
    USAGE:
      POST /api/v1/extract-iocs
      {
        "email_subject": "Invoice from vendor",
        "email_body": "Download: http://malware.com/invoice.exe\nSHA256: abc123...",
        "email_headers": "From: vendor@evil.com"
      }
    
    RETURNS:
      {
        "summary": { "urls_count": 1, "domains_count": 1, ... },
        "details": { "urls": [...], "domains": [...], ... }
      }
    
    FILTERING:
      • Private IPs (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) are FILTERED
      • Local domains (.local, .internal, .test) are FILTERED
      • Invalid email domains (.test, .local, .invalid) are FILTERED
      
    WHY THIS ENDPOINT:
      1. Extracts actionable indicators for threat intelligence
      2. Prepares data for Phase 5 (VirusTotal, URLScan lookups)
      3. Can be used standalone or as part of full /analyze workflow
      4. Enables rapid triage of phishing/malware campaigns
    """
    # Combine all content for extraction
    combined_content = "\n".join([
        request.email_subject or "",
        request.email_body or "",
        request.email_headers or "",
        request.content or ""
    ])
    
    if not combined_content.strip():
        raise HTTPException(
            status_code=400,
            detail="No content provided. Include email_subject, email_body, or email_headers."
        )
    
    # Extract IOCs
    extractor = IOCExtractor()
    extracted = extractor.extract_all(combined_content)
    
    # Build summary
    summary = IOCSummary(
        urls_count=len(extracted['urls']),
        domains_count=len(extracted['domains']),
        ips_v4_count=len(extracted['ips_v4']),
        ips_v6_count=len(extracted['ips_v6']),
        emails_count=len(extracted['emails']),
        md5_count=len(extracted['md5']),
        sha1_count=len(extracted['sha1']),
        sha256_count=len(extracted['sha256']),
        total_iocs=sum(len(iocs) for iocs in extracted.values())
    )
    
    # Build details
    details = IOCDetail(
        urls=sorted(list(extracted['urls'])),
        domains=sorted(list(extracted['domains'])),
        ips_v4=sorted(list(extracted['ips_v4'])),
        ips_v6=sorted(list(extracted['ips_v6'])),
        emails=sorted(list(extracted['emails'])),
        md5=sorted(list(extracted['md5'])),
        sha1=sorted(list(extracted['sha1'])),
        sha256=sorted(list(extracted['sha256']))
    )
    
    return IOCExtraction(summary=summary, details=details)
