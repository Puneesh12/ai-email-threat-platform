from pathlib import Path
from backend.core.email_parser import parse_eml

SAMPLES = Path(__file__).parent / "samples"

def load(f): return (SAMPLES / f).read_bytes()

class TestPhishingPaypal:
    def setup_method(self):
        self.r = parse_eml(load("phishing_paypal.eml"), "phishing_paypal.eml")

    def test_filename(self):
        assert self.r.filename == "phishing_paypal.eml"

    def test_from_header(self):
        assert "paypa1.com" in self.r.headers.from_header

    def test_return_path(self):
        assert "suspicious-relay.ru" in self.r.headers.return_path

    def test_reply_to(self):
        assert "protonmail.com" in self.r.headers.reply_to

    def test_subject_decoded(self):
        assert self.r.headers.subject is not None

    def test_received_chain(self):
        assert len(self.r.headers.received_chain) == 2

    def test_origin_ip(self):
        assert self.r.headers.received_chain[0].from_ip == "45.33.32.156"

    def test_flag_from_return_path_mismatch(self):
        assert "from_return_path_mismatch" in self.r.flags

    def test_flag_reply_to_hijack(self):
        assert "reply_to_hijack" in self.r.flags

    def test_flag_spf_fail(self):
        assert "spf_fail" in self.r.flags

    def test_flag_dkim_missing(self):
        assert "dkim_fail_or_missing" in self.r.flags

    def test_flag_dmarc_fail(self):
        assert "dmarc_fail" in self.r.flags
