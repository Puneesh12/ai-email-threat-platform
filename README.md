# EmailShield AI — Email Threat Investigation Platform

AI-powered platform for email forensics, phishing detection, and threat intelligence.

## Stack
| Layer | Technology |
|-------|-----------|
| Backend | FastAPI (Python) |
| Email Parsing | Python stdlib `email` |
| Threat Intel | VirusTotal, AbuseIPDB, URLScan (Phase 5) |
| AI Engine | Groq/Llama-3 (Phase 6) |
| Frontend | HTML + CSS + Vanilla JS |

## Quickstart
```bash
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --reload
```
Open: http://localhost:8000

API docs: http://localhost:8000/docs

## Run tests
```bash
pytest tests/ -v
```

## Build phases
- [x] Phase 1 — EML parser + header analysis + red flag detection
- [ ] Phase 2 — SPF / DKIM / DMARC validation
- [ ] Phase 3 — URL + IOC extraction
- [ ] Phase 4 — Full forensics engine
- [ ] Phase 5 — Threat intelligence enrichment
- [ ] Phase 6 — AI investigation engine (Groq)
- [ ] Phase 7 — Report generation
- [ ] Phase 8 — BEC detection + campaign tracking
