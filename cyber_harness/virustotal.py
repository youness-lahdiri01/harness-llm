"""Read aggregate results from an existing VirusTotal file report."""
import http.client
import json
import os
import re

from . import network
from .worker import UnavailableError


STAT_CATEGORIES = (
    "malicious", "suspicious", "harmless", "undetected",
    "timeout", "confirmed-timeout", "failure", "type-unsupported",
)


def key_configured():
    return bool(os.environ.get("VIRUSTOTAL_API_KEY", "").strip())


def lookup(policy, sha256):
    if not policy.virustotal_enabled:
        raise PermissionError("VirusTotal lookups require services.virustotal=true in the policy")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise ValueError("Expected a 64-character hexadecimal SHA-256 digest")
    key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not key:
        raise UnavailableError("Set VIRUSTOTAL_API_KEY to query VirusTotal")
    if not re.fullmatch(r"[!-~]{1,4096}", key):
        raise UnavailableError("VIRUSTOTAL_API_KEY contains invalid header characters or exceeds the size limit")
    digest = sha256.lower()
    policy.consume()
    address = policy.public_service_address("www.virustotal.com")
    try:
        response = network.exchange(f"https://www.virustotal.com/api/v3/files/{digest}", address,
                                    headers={"x-apikey": key, "Accept": "application/json"}, timeout=policy.timeout())
    except (OSError, http.client.HTTPException):
        raise UnavailableError("VirusTotal HTTPS request failed") from None
    code = response["status_code"]
    if code == 404:
        return {"sha256": digest, "found": False}
    if code in {401, 403}:
        raise UnavailableError(f"VirusTotal denied access (HTTP {code}). Check the API key and its permissions.")
    if code == 429:
        raise UnavailableError("VirusTotal quota or rate limit reached (HTTP 429)")
    if code != 200:
        raise ValueError(f"VirusTotal returned HTTP {code}")
    if response["body_truncated"]:
        raise ValueError("VirusTotal report exceeded the response size limit")

    payload = json.loads(response["body"])
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict) or data.get("type") != "file" or data.get("id") != digest:
        raise ValueError("VirusTotal returned an unexpected file identity")
    attributes = data.get("attributes")
    if not isinstance(attributes, dict):
        raise ValueError("VirusTotal returned invalid file attributes")
    stats = attributes.get("last_analysis_stats")
    if stats is not None:
        if not isinstance(stats, dict):
            raise ValueError("VirusTotal returned invalid analysis statistics")
        stats = {category: stats[category] for category in STAT_CATEGORIES if category in stats}
        if any(type(count) is not int or count < 0 for count in stats.values()):
            raise ValueError("VirusTotal returned an invalid engine count")
    date = attributes.get("last_analysis_date")
    if date is not None and (type(date) is not int or date < 0):
        raise ValueError("VirusTotal returned an invalid analysis date")
    return {"sha256": digest, "found": True, "last_analysis_stats": stats or None, "last_analysis_date": date}
