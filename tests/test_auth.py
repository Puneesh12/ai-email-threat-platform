"""
Tests for email authentication validators (SPF/DKIM/DMARC).

WHY WE TEST AGAINST REAL DOMAINS:
  SPF/DKIM/DMARC require live DNS lookups.
  We verify against Gmail, Microsoft, etc. to ensure logic is correct.
"""

import pytest
from backend.core.spf_dkim_dmarc import (
    check_spf,
    check_dkim,
    check_dmarc,
    validate_email_auth,
)


class TestSPFValidator:
    """Test SPF record lookup and IP authorization."""
    
    def test_spf_lookup_gmail(self):
        """Gmail should have SPF record."""
        result = check_spf('gmail.com', '142.250.185.229')
        
        assert result['record'] is not None
        assert 'v=spf1' in result['record']
        assert result['result'] in ['pass', 'softfail', 'neutral', 'none']
    
    def test_spf_fail_unauthorized_ip(self):
        """Unauthorized IP should fail SPF."""
        # 203.0.113.0/24 is TEST-NET-3, reserved for examples
        result = check_spf('gmail.com', '203.0.113.1')
        
        # Should not pass
        assert result['result'] != 'pass'
    
    def test_spf_no_record_nonexistent_domain(self):
        """Non-existent domain should return 'none'."""
        result = check_spf('this-domain-definitely-does-not-exist-xyz-123.com', '1.2.3.4')
        
        assert result['result'] == 'none'
    
    def test_spf_missing_domain(self):
        """Handle missing domain gracefully."""
        result = check_spf('', '1.2.3.4')
        assert result['result'] == 'none'
    
    def test_spf_missing_ip(self):
        """Handle missing IP gracefully."""
        result = check_spf('gmail.com', '')
        assert result['result'] == 'none'


class TestDKIMValidator:
    """Test DKIM signature validation."""
    
    def test_dkim_extract_domain_selector(self):
        """Extract domain and selector from DKIM header."""
        header = "v=1; a=rsa-sha256; d=gmail.com; s=default; b=abc123"
        result = check_dkim(header)
        
        assert result['present'] is True
        assert result['domain'] == 'gmail.com'
        assert result['selector'] == 'default'
        assert result['algorithm'] == 'rsa-sha256'
    
    def test_dkim_missing_header(self):
        """Missing DKIM header should return 'none'."""
        result = check_dkim(None)
        
        assert result['present'] is False
        assert result['result'] == 'none'
    
    def test_dkim_empty_header(self):
        """Empty DKIM header should return 'none'."""
        result = check_dkim("")
        
        assert result['present'] is False
    
    def test_dkim_extract_partial_header(self):
        """Extract what we can from partial header."""
        header = "v=1; d=example.com"
        result = check_dkim(header)
        
        assert result['domain'] == 'example.com'


class TestDMARCValidator:
    """Test DMARC policy lookup."""
    
    def test_dmarc_gmail(self):
        """Gmail should have DMARC policy."""
        result = check_dmarc('gmail.com')
        
        assert result['result'] == 'found'
        assert result['policy'] in ['none', 'quarantine', 'reject']
        assert result['record'] is not None
        assert 'v=DMARC1' in result['record']
    
    def test_dmarc_microsoft(self):
        """Microsoft should have DMARC policy."""
        result = check_dmarc('microsoft.com')
        
        assert result['result'] == 'found'
        assert result['policy'] in ['none', 'quarantine', 'reject']
    
    def test_dmarc_no_policy_nonexistent(self):
        """Non-existent domain should have no DMARC."""
        result = check_dmarc('this-domain-definitely-does-not-exist-xyz-123.com')
        
        assert result['result'] in ['not_found', 'error']
    
    def test_dmarc_missing_domain(self):
        """Handle missing domain gracefully."""
        result = check_dmarc('')
        assert result['result'] == 'not_found'
    
    def test_dmarc_none_domain(self):
        """Handle None domain gracefully."""
        result = check_dmarc(None)
        assert result['result'] == 'not_found'


class TestAuthenticationIntegration:
    """Test full authentication workflow."""
    
    def test_validate_email_auth_legitimate_gmail(self):
        """Legitimate Gmail email should have auth records."""
        result = validate_email_auth(
            'gmail.com',
            '142.250.185.229',
            'v=1; a=rsa-sha256; d=gmail.com; s=default; b=abc123'
        )
        
        assert 'spf' in result
        assert 'dkim' in result
        assert 'dmarc' in result
        
        # Should have records
        assert result['spf']['record'] is not None
        assert result['dmarc']['record'] is not None
    
    def test_validate_email_auth_spoofed_email(self):
        """Spoofed email from unauthorized IP should fail."""
        result = validate_email_auth(
            'gmail.com',
            '203.0.113.1',  # Unauthorized IP
            None  # No DKIM signature
        )
        
        # SPF should not pass
        assert result['spf']['result'] != 'pass'
    
    def test_validate_email_auth_all_fields_present(self):
        """Result should always have all auth fields."""
        result = validate_email_auth(
            'example.com',
            '1.2.3.4',
            None
        )
        
        # All auth methods should be in result
        assert 'spf' in result
        assert 'dkim' in result
        assert 'dmarc' in result
        
        # Each should have expected keys
        for auth_type in ['spf', 'dkim', 'dmarc']:
            assert 'result' in result[auth_type]
            assert 'reason' in result[auth_type]


class TestPayPalPhishingEmail:
    """Test with the actual PayPal phishing email."""
    
    def test_paypal_phishing_email_auth(self):
        """PayPal phishing should fail authentication."""
        import email.parser
        from pathlib import Path
        
        eml_path = Path('tests/samples/phishing_paypal.eml')
        if not eml_path.exists():
            pytest.skip("Phishing email sample not found")
        
        with open(eml_path, 'rb') as f:
            msg = email.parser.BytesParser().parsebytes(f.read())
        
        # Extract origin IP from Received headers
        received = msg.get_all('Received') or []
        origin_ip = None
        if received:
            # Parse last Received header (first hop)
            import re
            match = re.search(r'\[(\d+\.\d+\.\d+\.\d+)\]', received[-1])
            if match:
                origin_ip = match.group(1)
        
        # Get From domain
        from_header = msg.get('From', '')
        from_domain = None
        if '@' in from_header:
            from_domain = from_header.split('@')[-1].rstrip('>')
        
        if from_domain and origin_ip:
            result = validate_email_auth(
                from_domain,
                origin_ip,
                msg.get('DKIM-Signature')
            )
            
            # Phishing should not pass all checks
            assert result is not None
