"""
Common utility functions.

Provides helper functions for date calculations, certificate validation,
and other common operations.
"""

import re
from datetime import datetime, timezone, timedelta
from typing import Optional, Union


def is_expiring_soon(
    expires_on: Optional[datetime],
    threshold_days: int = 10,
) -> bool:
    """
    Check if a certificate is expiring within the threshold.

    Args:
        expires_on: Certificate expiration datetime (should be timezone-aware)
        threshold_days: Number of days before expiration to consider "soon"

    Returns:
        True if certificate is expired or expiring within threshold
    """
    if expires_on is None:
        return False

    # Ensure timezone-aware
    if expires_on.tzinfo is None:
        expires_on = expires_on.replace(tzinfo=timezone.utc)

    now = datetime.now(timezone.utc)
    threshold = now + timedelta(days=threshold_days)

    return expires_on <= threshold


def format_days_remaining(
    expires_on: Optional[datetime],
) -> Union[int, str]:
    """
    Calculate days remaining until expiration.

    Args:
        expires_on: Certificate expiration datetime

    Returns:
        Number of days remaining (negative if expired), or "unknown"
    """
    if expires_on is None:
        return "unknown"

    # Ensure timezone-aware
    if expires_on.tzinfo is None:
        expires_on = expires_on.replace(tzinfo=timezone.utc)

    now = datetime.now(timezone.utc)
    delta = expires_on - now

    return delta.days


def is_letsencrypt_issuer(issuer: Optional[str]) -> bool:
    """
    Check if the certificate issuer is Let's Encrypt.

    Args:
        issuer: Certificate issuer organization name

    Returns:
        True if issuer appears to be Let's Encrypt
    """
    if issuer is None:
        return False

    issuer_lower = issuer.lower()

    # Known Let's Encrypt issuer patterns
    letsencrypt_patterns = [
        "let's encrypt",
        "letsencrypt",
        "lets encrypt",
        "isrg",  # Internet Security Research Group
        "r3",    # Let's Encrypt intermediate
        "r4",    # Let's Encrypt intermediate
        "e1",    # Let's Encrypt ECDSA intermediate
        "e2",    # Let's Encrypt ECDSA intermediate
    ]

    for pattern in letsencrypt_patterns:
        if pattern in issuer_lower:
            return True

    return False


def sanitize_cert_name(name: str) -> str:
    """
    Sanitize a certificate name for use in Key Vault.

    Azure Key Vault certificate names must:
    - Be 1-127 characters
    - Contain only alphanumeric characters and hyphens
    - Start with a letter
    - Not end with a hyphen

    Args:
        name: Original certificate name

    Returns:
        Sanitized certificate name
    """
    # Replace invalid characters with hyphens
    sanitized = re.sub(r"[^a-zA-Z0-9-]", "-", name)

    # Remove consecutive hyphens
    sanitized = re.sub(r"-+", "-", sanitized)

    # Ensure starts with letter
    if sanitized and not sanitized[0].isalpha():
        sanitized = "cert-" + sanitized

    # Remove trailing hyphens
    sanitized = sanitized.rstrip("-")

    # Truncate to max length
    sanitized = sanitized[:127]

    return sanitized


def format_expiration_status(
    expires_on: Optional[datetime],
    threshold_days: int = 10,
) -> str:
    """
    Format a human-readable expiration status.

    Args:
        expires_on: Certificate expiration datetime
        threshold_days: Days threshold for "expiring" status

    Returns:
        Formatted status string
    """
    if expires_on is None:
        return "Unknown expiration"

    days = format_days_remaining(expires_on)

    if isinstance(days, str):
        return "Unknown expiration"

    if days < 0:
        return f"EXPIRED ({abs(days)} days ago)"
    elif days == 0:
        return "EXPIRES TODAY"
    elif days <= threshold_days:
        return f"EXPIRING in {days} day{'s' if days != 1 else ''}"
    else:
        return f"Valid ({days} days remaining)"


def get_primary_domain(domains: list) -> Optional[str]:
    """
    Get the primary domain from a list of domains.

    The primary domain is the first non-wildcard domain,
    or the first domain if all are wildcards.

    Args:
        domains: List of domain names

    Returns:
        Primary domain or None if list is empty
    """
    if not domains:
        return None

    # Prefer non-wildcard domains
    for domain in domains:
        if not domain.startswith("*."):
            return domain

    # Fall back to first domain (removing wildcard prefix)
    return domains[0].replace("*.", "")
