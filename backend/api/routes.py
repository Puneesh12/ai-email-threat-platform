"""
API Routes — what URLs the platform exposes.

CURRENT ROUTES (Phase 1):
  GET  /api/v1/health    → confirm API is running
  POST /api/v1/analyze   → upload EML, get full analysis JSON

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
from backend.core.email_parser import parse_eml
from backend.models.email_analysis import EmailAnalysisResult

router = APIRouter()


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
      6. FastAPI auto-serializes to JSON, validates against model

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
    return result
