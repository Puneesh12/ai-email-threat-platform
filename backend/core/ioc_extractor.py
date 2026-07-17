"""
Phase 3: IOC (Indicator of Compromise) Extraction Module

This module extracts various indicators from email content that can be used
for threat intelligence lookups and investigation.

IOCs extracted:
- URLs (domains, ports, protocols)
- IP addresses (IPv4, IPv6)
- Email addresses
- File hashes (MD5, SHA1, SHA256)
- Domain names
"""

import re
from typing import Set, Dict, List
from urllib.parse import urlparse
import ipaddress


class IOCExtractor:
    """Extract indicators of compromise from email content and attachments."""

    # Regex patterns for IOC detection
    URL_PATTERN = r'https?://[^\s\'"<>)}\]]*'
    EMAIL_PATTERN = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    IPV4_PATTERN = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    IPV6_PATTERN = r'(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|::(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}?'
    MD5_PATTERN = r'\b[a-fA-F0-9]{32}\b'
    SHA1_PATTERN = r'\b[a-fA-F0-9]{40}\b'
    SHA256_PATTERN = r'\b[a-fA-F0-9]{64}\b'
    DOMAIN_PATTERN = r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b'

    def __init__(self):
        """Initialize the IOC extractor."""
        self.extracted_iocs: Dict[str, Set[str]] = {
            'urls': set(),
            'domains': set(),
            'ips_v4': set(),
            'ips_v6': set(),
            'emails': set(),
            'md5': set(),
            'sha1': set(),
            'sha256': set(),
        }

    def extract_all(self, content: str) -> Dict[str, Set[str]]:
        """
        Extract all IOCs from content.

        Args:
            content: Email content (body + subject + headers)

        Returns:
            Dictionary with IOCs organized by type
        """
        self.extracted_iocs = {
            'urls': set(),
            'domains': set(),
            'ips_v4': set(),
            'ips_v6': set(),
            'emails': set(),
            'md5': set(),
            'sha1': set(),
            'sha256': set(),
        }

        # Extract IOCs in order of specificity (avoid false positives)
        self._extract_urls(content)
        self._extract_emails(content)
        self._extract_ips(content)
        self._extract_hashes(content)
        self._extract_domains(content)

        return self.extracted_iocs

    def _extract_urls(self, content: str) -> None:
        """Extract URLs from content."""
        urls = re.findall(self.URL_PATTERN, content, re.IGNORECASE)
        for url in urls:
            # Clean URL (remove trailing punctuation)
            url = url.rstrip('.,;:!?)]}')
            if self._is_valid_url(url):
                self.extracted_iocs['urls'].add(url)
                # Extract domain from URL
                try:
                    domain = urlparse(url).netloc
                    if domain:
                        self.extracted_iocs['domains'].add(domain.lower())
                except Exception:
                    pass

    def _extract_emails(self, content: str) -> None:
        """Extract email addresses from content."""
        emails = re.findall(self.EMAIL_PATTERN, content)
        for email in emails:
            email_lower = email.lower()
            # Filter out common false positives
            if not email_lower.endswith(('.test', '.local', '.invalid')):
                self.extracted_iocs['emails'].add(email_lower)

    def _extract_ips(self, content: str) -> None:
        """Extract IPv4 and IPv6 addresses."""
        # IPv4 extraction
        ipv4_matches = re.findall(self.IPV4_PATTERN, content)
        for ip in ipv4_matches:
            if self._is_valid_ipv4(ip):
                # Filter private IPs
                if not self._is_private_ip(ip):
                    self.extracted_iocs['ips_v4'].add(ip)

        # IPv6 extraction
        ipv6_matches = re.findall(self.IPV6_PATTERN, content)
        for ip in ipv6_matches:
            if self._is_valid_ipv6(ip):
                # Filter private IPs
                if not self._is_private_ip(ip):
                    self.extracted_iocs['ips_v6'].add(ip)

    def _extract_hashes(self, content: str) -> None:
        """Extract file hashes (MD5, SHA1, SHA256)."""
        # SHA256 (64 hex chars) - check first to avoid confusion
        sha256_matches = re.findall(self.SHA256_PATTERN, content, re.IGNORECASE)
        self.extracted_iocs['sha256'].update(h.lower() for h in sha256_matches)

        # SHA1 (40 hex chars)
        sha1_matches = re.findall(self.SHA1_PATTERN, content, re.IGNORECASE)
        self.extracted_iocs['sha1'].update(h.lower() for h in sha1_matches)

        # MD5 (32 hex chars)
        md5_matches = re.findall(self.MD5_PATTERN, content, re.IGNORECASE)
        self.extracted_iocs['md5'].update(h.lower() for h in md5_matches)

    def _extract_domains(self, content: str) -> None:
        """Extract domain names (not from URLs - already extracted)."""
        domains = re.findall(self.DOMAIN_PATTERN, content, re.IGNORECASE)
        for domain in domains:
            domain_lower = domain.lower()
            # Avoid duplicates already extracted from URLs
            # and common false positives
            if domain_lower not in self.extracted_iocs['domains']:
                if not domain_lower.endswith(('.local', '.internal', '.test')):
                    self.extracted_iocs['domains'].add(domain_lower)

    @staticmethod
    def _is_valid_url(url: str) -> bool:
        """Validate URL format."""
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc])
        except Exception:
            return False

    @staticmethod
    def _is_valid_ipv4(ip: str) -> bool:
        """Validate IPv4 address."""
        try:
            ipaddress.IPv4Address(ip)
            return True
        except (ipaddress.AddressValueError, ValueError):
            return False

    @staticmethod
    def _is_valid_ipv6(ip: str) -> bool:
        """Validate IPv6 address."""
        try:
            ipaddress.IPv6Address(ip)
            return True
        except (ipaddress.AddressValueError, ValueError):
            return False

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        """Check if IP is private (not routable on internet)."""
        try:
            addr = ipaddress.ip_address(ip)
            return addr.is_private or addr.is_loopback
        except (ipaddress.AddressValueError, ValueError):
            return False

    def get_summary(self) -> Dict[str, int]:
        """Get count of extracted IOCs by type."""
        return {
            ioc_type: len(iocs)
            for ioc_type, iocs in self.extracted_iocs.items()
        }
