"""
Phase 3: IOC Models for API responses and validation.
"""

from pydantic import BaseModel, Field
from typing import Set, Dict, List


class IOCSummary(BaseModel):
    """Summary of extracted IOCs."""
    urls_count: int = Field(default=0, description="Number of URLs extracted")
    domains_count: int = Field(default=0, description="Number of domains extracted")
    ips_v4_count: int = Field(default=0, description="Number of IPv4 addresses")
    ips_v6_count: int = Field(default=0, description="Number of IPv6 addresses")
    emails_count: int = Field(default=0, description="Number of email addresses")
    md5_count: int = Field(default=0, description="Number of MD5 hashes")
    sha1_count: int = Field(default=0, description="Number of SHA1 hashes")
    sha256_count: int = Field(default=0, description="Number of SHA256 hashes")
    total_iocs: int = Field(default=0, description="Total IOCs extracted")

    class Config:
        json_schema_extra = {
            "example": {
                "urls_count": 2,
                "domains_count": 3,
                "ips_v4_count": 1,
                "ips_v6_count": 0,
                "emails_count": 2,
                "md5_count": 0,
                "sha1_count": 0,
                "sha256_count": 1,
                "total_iocs": 9
            }
        }


class IOCDetail(BaseModel):
    """Detailed IOC extraction results."""
    urls: List[str] = Field(default=[], description="Extracted URLs")
    domains: List[str] = Field(default=[], description="Extracted domains")
    ips_v4: List[str] = Field(default=[], description="Extracted IPv4 addresses")
    ips_v6: List[str] = Field(default=[], description="Extracted IPv6 addresses")
    emails: List[str] = Field(default=[], description="Extracted email addresses")
    md5: List[str] = Field(default=[], description="Extracted MD5 hashes")
    sha1: List[str] = Field(default=[], description="Extracted SHA1 hashes")
    sha256: List[str] = Field(default=[], description="Extracted SHA256 hashes")

    class Config:
        json_schema_extra = {
            "example": {
                "urls": ["http://malware.example.com/payload"],
                "domains": ["malware.example.com", "c2.attacker.com"],
                "ips_v4": ["192.168.1.100"],
                "ips_v6": [],
                "emails": ["attacker@example.com"],
                "md5": [],
                "sha1": [],
                "sha256": ["a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"]
            }
        }


class IOCExtraction(BaseModel):
    """Complete IOC extraction with summary and details."""
    summary: IOCSummary
    details: IOCDetail

    class Config:
        json_schema_extra = {
            "example": {
                "summary": {
                    "urls_count": 2,
                    "domains_count": 3,
                    "ips_v4_count": 1,
                    "ips_v6_count": 0,
                    "emails_count": 2,
                    "md5_count": 0,
                    "sha1_count": 0,
                    "sha256_count": 1,
                    "total_iocs": 9
                },
                "details": {
                    "urls": ["http://malware.example.com/payload"],
                    "domains": ["malware.example.com"],
                    "ips_v4": ["192.168.1.100"],
                    "ips_v6": [],
                    "emails": ["attacker@example.com"],
                    "md5": [],
                    "sha1": [],
                    "sha256": ["a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"]
                }
            }
        }
