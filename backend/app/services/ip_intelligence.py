import ipaddress
from typing import Any, Dict, List, Optional

from app.models.threat_indicator import ThreatIndicator

KNOWN_BAD_IPS: Dict[str, Dict[str, Any]] = {
    "185.220.101.45": {
        "reputation_score": 94,
        "threat_categories": ["tor_exit_node", "ssh_bruteforce", "credential_stuffing"],
        "source": "AbuseIPDB / Tor Exit List",
        "geo": {
            "country": "Germany",
            "country_code": "DE",
            "city": "Frankfurt",
            "asn": "AS205100",
            "isp": "F3 Netze e.V.",
            "latitude": 50.1109,
            "longitude": 8.6821,
        },
    },
    "45.155.205.233": {
        "reputation_score": 91,
        "threat_categories": ["botnet", "scanner", "ssh_bruteforce"],
        "source": "AlienVault OTX",
        "geo": {
            "country": "Russia",
            "country_code": "RU",
            "city": "Moscow",
            "asn": "AS49505",
            "isp": "Selectel Ltd",
            "latitude": 55.7558,
            "longitude": 37.6173,
        },
    },
    "91.240.118.168": {
        "reputation_score": 89,
        "threat_categories": ["c2_server", "malware_distribution"],
        "source": "Spamhaus DROP",
        "geo": {
            "country": "Netherlands",
            "country_code": "NL",
            "city": "Amsterdam",
            "asn": "AS202425",
            "isp": "Hosteons",
            "latitude": 52.3676,
            "longitude": 4.9041,
        },
    },
    "194.26.135.84": {
        "reputation_score": 87,
        "threat_categories": ["port_scanner", "exploit_attempts"],
        "source": "Emerging Threats",
        "geo": {
            "country": "Romania",
            "country_code": "RO",
            "city": "Bucharest",
            "asn": "AS9009",
            "isp": "M247 Europe",
            "latitude": 44.4268,
            "longitude": 26.1025,
        },
    },
    "103.149.28.14": {
        "reputation_score": 85,
        "threat_categories": ["phishing", "credential_harvesting"],
        "source": "MISP Community Feed",
        "geo": {
            "country": "Singapore",
            "country_code": "SG",
            "city": "Singapore",
            "asn": "AS138915",
            "isp": "CloudNet Asia",
            "latitude": 1.3521,
            "longitude": 103.8198,
        },
    },
    "89.248.167.131": {
        "reputation_score": 82,
        "threat_categories": ["mass_scanner", "reconnaissance"],
        "source": "Shodan Threat Feed",
        "geo": {
            "country": "Netherlands",
            "country_code": "NL",
            "city": "Almere",
            "asn": "AS202422",
            "isp": "Recyber B.V.",
            "latitude": 52.3508,
            "longitude": 5.2647,
        },
    },
    "5.188.206.14": {
        "reputation_score": 88,
        "threat_categories": ["rdp_bruteforce", "ransomware_precursor"],
        "source": "SentinelX Threat Cloud",
        "geo": {
            "country": "Bulgaria",
            "country_code": "BG",
            "city": "Sofia",
            "asn": "AS49505",
            "isp": "PinSP",
            "latitude": 42.6977,
            "longitude": 23.3219,
        },
    },
    "203.0.113.99": {
        "reputation_score": 78,
        "threat_categories": ["suspicious_proxy", "anomalous_login"],
        "source": "SentinelX Threat Cloud",
        "geo": {
            "country": "Brazil",
            "country_code": "BR",
            "city": "Sao Paulo",
            "asn": "AS28573",
            "isp": "Claro Brasil",
            "latitude": -23.5505,
            "longitude": -46.6333,
        },
    },
    "198.51.100.42": {
        "reputation_score": 76,
        "threat_categories": ["c2_beacon", "exfiltration_relay"],
        "source": "AlienVault OTX",
        "geo": {
            "country": "Japan",
            "country_code": "JP",
            "city": "Tokyo",
            "asn": "AS2516",
            "isp": "KDDI Corp",
            "latitude": 35.6762,
            "longitude": 139.6503,
        },
    },
}

_FALLBACK_GEOS: List[Dict[str, Any]] = [
    {
        "country": "United States",
        "country_code": "US",
        "city": "Ashburn",
        "asn": "AS14618",
        "isp": "Amazon Web Services",
        "latitude": 39.0438,
        "longitude": -77.4874,
    },
    {
        "country": "United Kingdom",
        "country_code": "GB",
        "city": "London",
        "asn": "AS5089",
        "isp": "Virgin Media",
        "latitude": 51.5072,
        "longitude": -0.1276,
    },
    {
        "country": "Canada",
        "country_code": "CA",
        "city": "Toronto",
        "asn": "AS577",
        "isp": "Bell Canada",
        "latitude": 43.6532,
        "longitude": -79.3832,
    },
    {
        "country": "India",
        "country_code": "IN",
        "city": "Bengaluru",
        "asn": "AS24560",
        "isp": "Bharti Airtel",
        "latitude": 12.9716,
        "longitude": 77.5946,
    },
]


class IPIntelligenceService:
    """Mock IP reputation and geolocation enrichment service."""

    @staticmethod
    def _is_valid_ip(ip_str: str) -> bool:
        try:
            ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False

    @staticmethod
    def _is_private_or_internal(ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            return (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
            )
        except ValueError:
            return False

    def lookup_ip(
        self,
        ip: str,
        db_indicator: Optional[ThreatIndicator] = None,
    ) -> Dict[str, Any]:
        """Return reputation score (0=clean, 100=malicious), geolocation, and threat tags."""
        if not self._is_valid_ip(ip):
            raise ValueError(f"Invalid IP address format: {ip}")

        if self._is_private_or_internal(ip):
            return {
                "ip": ip,
                "is_private": True,
                "reputation_score": 5,
                "risk_level": "info",
                "is_malicious": False,
                "threat_categories": ["internal_network"],
                "sources": ["RFC1918 Private Network"],
                "geolocation": {
                    "country": "Internal",
                    "country_code": "INT",
                    "city": "Corporate LAN",
                    "asn": "PRIVATE",
                    "isp": "Internal Infrastructure",
                    "latitude": 0.0,
                    "longitude": 0.0,
                },
            }

        if ip in KNOWN_BAD_IPS:
            entry = KNOWN_BAD_IPS[ip]
            score = entry["reputation_score"]
            categories = list(entry["threat_categories"])
            sources = [entry["source"]]
            geo = dict(entry["geo"])
        else:
            octet_sum = sum(
                int(part) for part in ip.split(".") if part.isdigit()
            )
            geo = dict(_FALLBACK_GEOS[octet_sum % len(_FALLBACK_GEOS)])
            score = 10 + (octet_sum % 25)
            categories = ["clean"]
            sources = ["SentinelX Heuristic Baseline"]

        if db_indicator is not None:
            score = max(score, int(db_indicator.reputation_score))
            for tag in db_indicator.tags or []:
                if tag not in categories:
                    categories.append(tag)
            if db_indicator.source and db_indicator.source not in sources:
                sources.append(db_indicator.source)

        if score >= 80:
            risk_level = "critical"
        elif score >= 60:
            risk_level = "high"
        elif score >= 35:
            risk_level = "medium"
        else:
            risk_level = "low"

        return {
            "ip": ip,
            "is_private": False,
            "reputation_score": score,
            "risk_level": risk_level,
            "is_malicious": score >= 70,
            "threat_categories": categories,
            "sources": sources,
            "geolocation": geo,
        }


ip_intelligence_service = IPIntelligenceService()
