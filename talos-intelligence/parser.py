"""
Talos Intelligence Parser
Fetch and parse Cisco Talos zero-day reports and vulnerability feeds
"""

import feedparser
import requests
from bs4 import BeautifulSoup
import re
import json
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict
import time

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class TalosZeroDay:
    """Data class for Talos zero-day report"""
    cve: str
    title: str
    date_published: str
    url: str
    description: str
    severity: str
    exploited_in_wild: bool
    iocs: Dict[str, List[str]]
    ttps: List[str]
    affected_products: List[str]
    age_days: int

class TalosParser:
    """Parser for Cisco Talos Intelligence"""

    def __init__(self):
        self.blog_rss_url = "https://blog.talosintelligence.com/rss.xml"
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }

    def fetch_zero_day_reports(self, days: int = 30) -> List[TalosZeroDay]:
        """
        Fetch recent zero-day reports from Talos blog

        Args:
            days: Number of days to look back

        Returns:
            List of TalosZeroDay objects
        """
        logger.info(f"Fetching Talos zero-day reports from last {days} days")

        zero_days = []
        cutoff_date = datetime.utcnow() - timedelta(days=days)

        try:
            # Parse RSS feed
            feed = feedparser.parse(self.blog_rss_url)

            for entry in feed.entries:
                try:
                    # Check if it's a zero-day or vulnerability post
                    if not self._is_vulnerability_post(entry):
                        continue

                    # Parse publish date
                    published = datetime(*entry.published_parsed[:6])
                    if published < cutoff_date:
                        continue

                    # Extract full content
                    full_content = self._fetch_full_post(entry.link)

                    # Extract CVEs
                    cves = self._extract_cves(entry.title + " " + full_content)

                    if not cves:
                        continue

                    # For each CVE, create a zero-day report
                    for cve in cves:
                        zero_day = TalosZeroDay(
                            cve=cve,
                            title=entry.title,
                            date_published=published.isoformat(),
                            url=entry.link,
                            description=entry.get('summary', '')[:500],
                            severity=self._extract_severity(full_content),
                            exploited_in_wild=self._check_exploitation_status(full_content),
                            iocs=self._extract_iocs(full_content),
                            ttps=self._extract_ttps(full_content),
                            affected_products=self._extract_affected_products(full_content),
                            age_days=(datetime.utcnow() - published).days
                        )
                        zero_days.append(zero_day)
                        logger.info(f"Found zero-day: {cve} - {entry.title}")

                except Exception as e:
                    logger.error(f"Error parsing entry: {str(e)}")
                    continue

                # Rate limiting
                time.sleep(1)

            logger.info(f"Found {len(zero_days)} zero-day reports")
            return zero_days

        except Exception as e:
            logger.error(f"Error fetching Talos feed: {str(e)}")
            return []

    def _is_vulnerability_post(self, entry: Any) -> bool:
        """Check if post is about vulnerabilities or zero-days"""
        keywords = [
            "vulnerability", "zero-day", "zero day", "0-day", "0day",
            "cve-", "exploit", "critical", "disclosure"
        ]
        title_and_summary = (entry.title + " " + entry.get('summary', '')).lower()
        return any(keyword in title_and_summary for keyword in keywords)

    def _fetch_full_post(self, url: str) -> str:
        """Fetch full blog post content"""
        try:
            response = requests.get(url, headers=self.headers, timeout=10)
            response.raise_for_status()

            soup = BeautifulSoup(response.content, 'html.parser')

            # Find main content (adjust selector based on Talos blog structure)
            content = soup.find('article') or soup.find('div', class_='post-content')

            if content:
                return content.get_text()
            return ""

        except Exception as e:
            logger.error(f"Error fetching full post {url}: {str(e)}")
            return ""

    def _extract_cves(self, text: str) -> List[str]:
        """Extract CVE identifiers from text"""
        pattern = r'CVE-\d{4}-\d{4,7}'
        cves = re.findall(pattern, text, re.IGNORECASE)
        return list(set([cve.upper() for cve in cves]))

    def _extract_severity(self, text: str) -> str:
        """Extract severity level"""
        text_lower = text.lower()

        if "critical" in text_lower:
            return "critical"
        elif "high" in text_lower:
            return "high"
        elif "medium" in text_lower:
            return "medium"
        elif "low" in text_lower:
            return "low"

        return "unknown"

    def _check_exploitation_status(self, text: str) -> bool:
        """Check if vulnerability is exploited in the wild"""
        exploitation_indicators = [
            "exploited in the wild",
            "active exploitation",
            "actively exploited",
            "in-the-wild exploitation",
            "zero-day"
        ]
        text_lower = text.lower()
        return any(indicator in text_lower for indicator in exploitation_indicators)

    def _extract_iocs(self, text: str) -> Dict[str, List[str]]:
        """Extract Indicators of Compromise"""
        iocs = {
            "ips": [],
            "domains": [],
            "urls": [],
            "file_hashes": [],
            "email_addresses": []
        }

        # Extract IPs (IPv4)
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = re.findall(ip_pattern, text)
        # Filter out invalid IPs (e.g., version numbers)
        iocs["ips"] = [ip for ip in ips if self._is_valid_ip(ip)]

        # Extract domains
        domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
        domains = re.findall(domain_pattern, text)
        iocs["domains"] = list(set(domains))[:20]  # Limit to 20

        # Extract URLs
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        urls = re.findall(url_pattern, text)
        iocs["urls"] = list(set(urls))[:20]

        # Extract file hashes (MD5, SHA1, SHA256)
        hash_patterns = {
            "md5": r'\b[a-fA-F0-9]{32}\b',
            "sha1": r'\b[a-fA-F0-9]{40}\b',
            "sha256": r'\b[a-fA-F0-9]{64}\b'
        }

        hashes = []
        for hash_type, pattern in hash_patterns.items():
            matches = re.findall(pattern, text)
            hashes.extend(matches)
        iocs["file_hashes"] = list(set(hashes))

        # Extract email addresses
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        emails = re.findall(email_pattern, text)
        iocs["email_addresses"] = list(set(emails))

        return iocs

    def _is_valid_ip(self, ip: str) -> bool:
        """Validate IP address"""
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False

    def _extract_ttps(self, text: str) -> List[str]:
        """Extract MITRE ATT&CK techniques"""
        # Pattern for MITRE ATT&CK IDs (e.g., T1566, T1566.001)
        ttp_pattern = r'\bT\d{4}(?:\.\d{3})?\b'
        ttps = re.findall(ttp_pattern, text)
        return list(set(ttps))

    def _extract_affected_products(self, text: str) -> List[str]:
        """Extract affected products/vendors"""
        # Common product names
        products = []

        # Common vendors
        vendors = [
            "Microsoft", "Adobe", "Apple", "Google", "Oracle",
            "Cisco", "VMware", "Linux", "Windows", "Chrome",
            "Firefox", "Safari", "Edge", "Office", "Exchange"
        ]

        for vendor in vendors:
            if vendor.lower() in text.lower():
                # Try to extract full product name
                pattern = rf'{vendor}[\s\w]{{0,30}}'
                matches = re.findall(pattern, text, re.IGNORECASE)
                if matches:
                    products.extend(matches[:3])  # Take first 3 matches

        return list(set(products))[:10]  # Limit to 10

def main():
    """Test the parser"""
    parser = TalosParser()
    zero_days = parser.fetch_zero_day_reports(days=30)

    print(f"\nFound {len(zero_days)} zero-day reports:")
    for zd in zero_days[:5]:  # Show first 5
        print(f"\nCVE: {zd.cve}")
        print(f"Title: {zd.title}")
        print(f"Severity: {zd.severity}")
        print(f"Exploited in wild: {zd.exploited_in_wild}")
        print(f"Age: {zd.age_days} days")
        print(f"IoCs: {sum(len(v) for v in zd.iocs.values())} total")
        print(f"TTPs: {zd.ttps}")

if __name__ == "__main__":
    main()
