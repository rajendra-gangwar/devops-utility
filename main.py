#!/usr/bin/env python3
"""
Azure Key Vault Certificate Renewal Automation - Main Entry Point.

This script orchestrates the renewal of Let's Encrypt certificates stored
in Azure Key Vaults. It supports both automatic mode (scanning all configured
vaults) and manual mode (renewing a specific certificate).

It also supports creating new certificates and uploading them to Key Vault.

Usage:
    # Automatic mode - scan all vaults and renew expiring certs
    python main.py --auto

    # Manual mode - renew a specific certificate
    python main.py --vault-name my-vault --certificate-name my-cert

    # Create a new certificate and upload to Key Vault
    python main.py --task create --san "example.com,www.example.com" \\
        --vault-url https://my-vault.vault.azure.net/ \\
        --subscription <subscription-id> --cert-name my-cert

    # Dry run (no actual changes)
    python main.py --auto --dry-run
"""

import argparse
import os
import sys
from typing import List, Dict, Optional
from dataclasses import dataclass
from enum import Enum

from utils.logger import setup_logger, get_logger
from utils.config_loader import load_config, Config, VaultConfig, ConfigurationError
from utils.keyvault import (
    KeyVaultClient,
    get_certificate_details,
    upload_certificate,
    CertificateInfo,
)
from utils.certbot import run_certbot_renewal, run_certbot_create, convert_to_pfx
from utils.helpers import (
    is_expiring_soon,
    is_letsencrypt_issuer,
    format_days_remaining,
    select_certificates,
    SelectionReason,
)


class RenewalStatus(Enum):
    """Status of a certificate renewal attempt."""
    RENEWED = "renewed"
    SKIPPED = "skipped"
    FAILED = "failed"
    IGNORED = "ignored"


def get_pfx_password(args_password: Optional[str] = None) -> Optional[str]:
    """
    Get PFX password from command-line argument, environment variable, or default to None.

    Priority:
    1. Command-line argument (--pfx-password)
    2. Environment variable (PFX_PASSWORD)
    3. None (empty password)

    Args:
        args_password: Password from command-line argument

    Returns:
        Password string or None for empty password
    """
    if args_password is not None:
        return args_password
    return os.environ.get("PFX_PASSWORD")


@dataclass
class RenewalResult:
    """Result of a certificate renewal attempt."""
    vault_name: str
    certificate_name: str
    status: RenewalStatus
    message: str
    domains: Optional[List[str]] = None


def parse_arguments() -> argparse.Namespace:
    """
    Parse command-line arguments.

    Returns:
        Parsed arguments namespace
    """
    parser = argparse.ArgumentParser(
        description="Azure Key Vault Certificate Renewal Automation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --auto                           # Scan all vaults, renew expiring certs
  %(prog)s --auto --dry-run                 # Test mode, no changes
  %(prog)s --vault-name kv --cert-name c1   # Renew specific certificate

  # Create a new certificate:
  %(prog)s --task create --san "example.com,www.example.com" \\
           --vault-url https://myvault.vault.azure.net/ \\
           --subscription <sub-id> --cert-name my-cert
        """,
    )

    # Task selection (create new cert or renew existing)
    parser.add_argument(
        "--task",
        type=str,
        choices=["create", "renew"],
        default=None,
        help="Task type: 'create' for new certificate, 'renew' for renewal (default: renew)",
    )

    # Create task options
    parser.add_argument(
        "--san",
        type=str,
        help="Create mode: comma-separated list of SANs (Subject Alternative Names)",
    )
    parser.add_argument(
        "--vault-url",
        type=str,
        help="Create mode: Key Vault URL (e.g., https://myvault.vault.azure.net/)",
    )
    parser.add_argument(
        "--subscription",
        type=str,
        help="Create mode: Azure subscription ID for the Key Vault",
    )

    # Mode selection for renewal task
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--auto",
        action="store_true",
        help="Automatic mode: scan all configured vaults for expiring certificates",
    )
    mode_group.add_argument(
        "--vault-name",
        type=str,
        help="Manual mode: specify the vault name containing the certificate",
    )

    # Manual mode options (shared with create mode for cert-name)
    parser.add_argument(
        "--certificate-name",
        "--cert-name",
        type=str,
        dest="certificate_name",
        help="Name of the certificate (for create or manual renew mode)",
    )

    # Common options
    parser.add_argument(
        "--config",
        type=str,
        default="config.yaml",
        help="Path to configuration file (default: config.yaml)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Test mode: don't make actual changes",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        help="Override expiration threshold (days)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose/debug logging",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "--aws-region",
        type=str,
        default=None,
        help="Override AWS region (default: eu-west-1 or AWS_DEFAULT_REGION env var)",
    )
    parser.add_argument(
        "--pfx-password",
        type=str,
        default=None,
        help="Password for PFX certificate (falls back to PFX_PASSWORD env var, then empty)",
    )

    args = parser.parse_args()

    # Validate arguments based on task/mode
    if args.task == "create":
        # Create mode validation
        if not args.san:
            parser.error("--task create requires --san")
        if not args.vault_url:
            parser.error("--task create requires --vault-url")
        if not args.subscription:
            parser.error("--task create requires --subscription")
        if not args.certificate_name:
            parser.error("--task create requires --cert-name")
    else:
        # Renew mode validation (default behavior)
        if not args.auto and not args.vault_name:
            parser.error("Either --auto or --vault-name is required for renewal mode")
        if args.vault_name and not args.certificate_name:
            parser.error("Manual mode requires --certificate-name")

    return args


def process_certificate(
    kv_client: KeyVaultClient,
    cert_info: CertificateInfo,
    vault_config: VaultConfig,
    config: Config,
    dry_run: bool = False,
    pfx_password: Optional[str] = None,
) -> RenewalResult:
    """
    Process a single certificate for potential renewal.

    Args:
        kv_client: Key Vault client instance
        cert_info: Certificate information
        vault_config: Vault configuration
        config: Global configuration
        dry_run: If True, don't make actual changes
        pfx_password: Password for PFX certificate

    Returns:
        RenewalResult with status and details
    """
    logger = get_logger()
    cert_name = cert_info.name
    vault_name = vault_config.name

    # Note: ignore_certificates and include_certificates filtering is handled
    # by select_certificates() in process_vault() before this function is called.

    # Check if issuer is Let's Encrypt
    if not is_letsencrypt_issuer(cert_info.issuer):
        logger.info(
            f"  [{cert_name}] Skipping - not Let's Encrypt "
            f"(issuer: {cert_info.issuer})"
        )
        return RenewalResult(
            vault_name=vault_name,
            certificate_name=cert_name,
            status=RenewalStatus.SKIPPED,
            message=f"Not a Let's Encrypt certificate (issuer: {cert_info.issuer})",
        )

    # Check expiration
    days_remaining = format_days_remaining(cert_info.expires_on)
    if not is_expiring_soon(cert_info.expires_on, config.settings.expiration_threshold_days):
        logger.debug(
            f"  [{cert_name}] OK - {days_remaining} days remaining"
        )
        return RenewalResult(
            vault_name=vault_name,
            certificate_name=cert_name,
            status=RenewalStatus.SKIPPED,
            message=f"Not expiring soon ({days_remaining} days remaining)",
        )

    # Certificate needs renewal
    logger.warning(
        f"  [{cert_name}] EXPIRING in {days_remaining} days - renewal needed"
    )

    if dry_run:
        logger.info(f"  [{cert_name}] DRY RUN - would renew certificate")
        return RenewalResult(
            vault_name=vault_name,
            certificate_name=cert_name,
            status=RenewalStatus.RENEWED,
            message="Dry run - would renew",
            domains=cert_info.domains,
        )

    try:
        # Find DNS zone info (auto-detect provider from domain)
        primary_domain = cert_info.domains[0] if cert_info.domains else ""
        dns_zone_info = config.dns_providers.find_zone_for_domain(primary_domain)

        if not dns_zone_info:
            raise ValueError(
                f"No DNS zone configured for domain '{primary_domain}'. "
                "Add the zone to dns_providers in config.yaml"
            )

        dns_provider = dns_zone_info["provider"]
        logger.info(
            f"  [{cert_name}] Using {dns_provider} for zone '{dns_zone_info['zone']}'"
        )

        # Run Certbot renewal
        logger.info(f"  [{cert_name}] Running Certbot renewal...")
        cert_paths = run_certbot_renewal(
            domains=cert_info.domains,
            dns_provider=dns_provider,
            email=config.settings.letsencrypt_email,
            config=config,
            dns_zone_info=dns_zone_info,
        )

        # Convert to PFX format
        logger.info(f"  [{cert_name}] Converting to PFX format...")
        pfx_data = convert_to_pfx(
            cert_path=cert_paths["cert"],
            key_path=cert_paths["privkey"],
            chain_path=cert_paths["chain"],
            password=pfx_password,
        )

        # Upload to Key Vault
        logger.info(f"  [{cert_name}] Uploading to Key Vault...")
        upload_certificate(
            client=kv_client,
            cert_name=cert_name,
            pfx_data=pfx_data,
            password=pfx_password,
        )

        logger.info(f"  [{cert_name}] Successfully renewed and uploaded")
        return RenewalResult(
            vault_name=vault_name,
            certificate_name=cert_name,
            status=RenewalStatus.RENEWED,
            message="Successfully renewed",
            domains=cert_info.domains,
        )

    except Exception as e:
        logger.error(f"  [{cert_name}] Renewal failed: {e}")
        return RenewalResult(
            vault_name=vault_name,
            certificate_name=cert_name,
            status=RenewalStatus.FAILED,
            message=str(e),
            domains=cert_info.domains,
        )


def _log_certificate_selection(
    vault_name: str,
    selection_result,
    include_list: List[str],
    ignore_list: List[str],
) -> None:
    """
    Log detailed certificate selection information.

    Args:
        vault_name: Name of the vault being processed
        selection_result: Result from select_certificates()
        include_list: Configured include_certificates list
        ignore_list: Configured ignore_certificates list
    """
    logger = get_logger()

    # Log discovery summary
    logger.info(f"  Found {selection_result.total_discovered} certificate(s)")

    # Log selection mode
    if include_list:
        logger.info(f"  Selection mode: include_certificates ({len(include_list)} configured)")
    else:
        logger.info("  Selection mode: all certificates (no include_certificates filter)")

    # Log selection results summary
    selected_count = len(selection_result.selected)
    ignored_count = len(selection_result.ignored)
    excluded_count = len(selection_result.excluded)

    logger.info(
        f"  Selection result: {selected_count} selected, "
        f"{ignored_count} ignored, {excluded_count} excluded"
    )

    # Log detailed per-certificate info at debug level
    for sel in selection_result.selections:
        if sel.reason == SelectionReason.IGNORED:
            logger.debug(f"    [{sel.name}] IGNORED - in ignore_certificates list")
        elif sel.reason == SelectionReason.NOT_IN_INCLUDE_LIST:
            logger.debug(f"    [{sel.name}] EXCLUDED - not in include_certificates list")
        elif sel.selected:
            logger.debug(f"    [{sel.name}] SELECTED - will be processed")

    # Log ignored certificates at info level if any
    if selection_result.ignored:
        logger.info(f"  Ignored certificates: {', '.join(selection_result.ignored)}")

    # Log excluded certificates at debug level if any
    if selection_result.excluded:
        logger.debug(f"  Excluded certificates (not in include_list): {', '.join(selection_result.excluded)}")


def process_vault(
    vault_config: VaultConfig,
    config: Config,
    dry_run: bool = False,
    pfx_password: Optional[str] = None,
) -> List[RenewalResult]:
    """
    Process certificates in a vault based on include/ignore configuration.

    Certificate selection rules (in order of precedence):
    1. ignore_certificates: ALWAYS takes precedence - these are NEVER processed
    2. include_certificates empty: Process ALL certificates (minus ignored)
    3. include_certificates specified: ONLY process these (minus ignored)

    Args:
        vault_config: Vault configuration with include/ignore lists
        config: Global configuration
        dry_run: If True, don't make actual changes
        pfx_password: Password for PFX certificate

    Returns:
        List of RenewalResult for each certificate
    """
    logger = get_logger()
    results = []

    logger.info(f"\nProcessing vault: {vault_config.name}")
    logger.info(f"  URL: {vault_config.url}")

    try:
        # Connect to Key Vault
        kv_client = KeyVaultClient(vault_config.url)

        # List all certificates from vault
        all_certificates = kv_client.list_certificates()

        # Apply certificate selection logic
        selection = select_certificates(
            all_certificates=all_certificates,
            include_list=vault_config.include_certificates,
            ignore_list=vault_config.ignore_certificates,
        )

        # Log selection details
        _log_certificate_selection(
            vault_name=vault_config.name,
            selection_result=selection,
            include_list=vault_config.include_certificates,
            ignore_list=vault_config.ignore_certificates,
        )

        # Add IGNORED results for certificates in ignore list
        for ignored_name in selection.ignored:
            results.append(RenewalResult(
                vault_name=vault_config.name,
                certificate_name=ignored_name,
                status=RenewalStatus.IGNORED,
                message="Certificate in ignore_certificates list",
            ))

        # Process only selected certificates
        for cert_info in selection.selected:
            result = process_certificate(
                kv_client=kv_client,
                cert_info=cert_info,
                vault_config=vault_config,
                config=config,
                dry_run=dry_run,
                pfx_password=pfx_password,
            )
            results.append(result)

            # Stop on error if not continuing on error
            if result.status == RenewalStatus.FAILED and not config.settings.continue_on_error:
                logger.error("Stopping due to error (continue_on_error=false)")
                break

    except Exception as e:
        logger.error(f"  Failed to process vault: {e}")
        results.append(RenewalResult(
            vault_name=vault_config.name,
            certificate_name="*",
            status=RenewalStatus.FAILED,
            message=f"Vault processing failed: {e}",
        ))

    return results


def process_single_certificate(
    vault_name: str,
    certificate_name: str,
    config: Config,
    dry_run: bool = False,
    pfx_password: Optional[str] = None,
) -> RenewalResult:
    """
    Process a single certificate in manual mode.

    Args:
        vault_name: Name of the Key Vault
        certificate_name: Name of the certificate
        config: Global configuration
        dry_run: If True, don't make actual changes
        pfx_password: Password for PFX certificate

    Returns:
        RenewalResult with status and details
    """
    logger = get_logger()

    # Find vault in config or create temporary config
    vault_config = None
    for vc in config.vaults:
        if vc.name == vault_name:
            vault_config = vc
            break

    if not vault_config:
        # Create temporary vault config
        vault_config = VaultConfig(
            name=vault_name,
            url=f"https://{vault_name}.vault.azure.net/",
            ignore_certificates=[],
        )

    logger.info(f"\nManual renewal for: {vault_name}/{certificate_name}")

    try:
        # Connect to Key Vault
        kv_client = KeyVaultClient(vault_config.url)

        # Get certificate details
        cert_info = get_certificate_details(kv_client, certificate_name)

        if not cert_info:
            return RenewalResult(
                vault_name=vault_name,
                certificate_name=certificate_name,
                status=RenewalStatus.FAILED,
                message="Certificate not found",
            )

        return process_certificate(
            kv_client=kv_client,
            cert_info=cert_info,
            vault_config=vault_config,
            config=config,
            dry_run=dry_run,
            pfx_password=pfx_password,
        )

    except Exception as e:
        logger.error(f"Failed to process certificate: {e}")
        return RenewalResult(
            vault_name=vault_name,
            certificate_name=certificate_name,
            status=RenewalStatus.FAILED,
            message=str(e),
        )


def create_certificate(
    domains: List[str],
    cert_name: str,
    vault_url: str,
    subscription_id: str,
    config: Config,
    dry_run: bool = False,
    pfx_password: Optional[str] = None,
) -> RenewalResult:
    """
    Create a new certificate and upload to Key Vault.

    Args:
        domains: List of domain names (SANs) for the certificate
        cert_name: Name for the certificate in Key Vault
        vault_url: URL of the target Key Vault
        subscription_id: Azure subscription ID for the Key Vault
        config: Global configuration
        dry_run: If True, don't make actual changes
        pfx_password: Password for PFX certificate

    Returns:
        RenewalResult with status and details
    """
    logger = get_logger()
    vault_name = vault_url.split("//")[1].split(".")[0]

    logger.info(f"\nCreating new certificate: {cert_name}")
    logger.info(f"  Domains: {', '.join(domains)}")
    logger.info(f"  Vault: {vault_name}")

    if dry_run:
        logger.info(f"  DRY RUN - would create certificate and upload to Key Vault")
        return RenewalResult(
            vault_name=vault_name,
            certificate_name=cert_name,
            status=RenewalStatus.RENEWED,
            message="Dry run - would create certificate",
            domains=domains,
        )

    try:
        # Find DNS zone info for the primary domain
        primary_domain = domains[0]
        dns_zone_info = config.dns_providers.find_zone_for_domain(primary_domain)

        if not dns_zone_info:
            raise ValueError(
                f"No DNS zone configured for domain '{primary_domain}'. "
                "Add the zone to dns_providers in config.yaml"
            )

        dns_provider = dns_zone_info["provider"]
        logger.info(f"  Using {dns_provider} for zone '{dns_zone_info['zone']}'")

        # Run Certbot to create new certificate
        logger.info(f"  Running Certbot to create certificate...")
        cert_paths = run_certbot_create(
            domains=domains,
            dns_provider=dns_provider,
            email=config.settings.letsencrypt_email,
            config=config,
            dns_zone_info=dns_zone_info,
        )

        # Convert to PFX format
        logger.info(f"  Converting to PFX format...")
        pfx_data = convert_to_pfx(
            cert_path=cert_paths["cert"],
            key_path=cert_paths["privkey"],
            chain_path=cert_paths["chain"],
            password=pfx_password,
        )

        # Upload to Key Vault
        logger.info(f"  Uploading to Key Vault...")
        kv_client = KeyVaultClient(vault_url)
        upload_certificate(
            client=kv_client,
            cert_name=cert_name,
            pfx_data=pfx_data,
            password=pfx_password,
        )

        logger.info(f"  Successfully created and uploaded certificate: {cert_name}")
        return RenewalResult(
            vault_name=vault_name,
            certificate_name=cert_name,
            status=RenewalStatus.RENEWED,
            message="Successfully created",
            domains=domains,
        )

    except Exception as e:
        logger.error(f"  Certificate creation failed: {e}")
        return RenewalResult(
            vault_name=vault_name,
            certificate_name=cert_name,
            status=RenewalStatus.FAILED,
            message=str(e),
            domains=domains,
        )


def print_summary(results: List[RenewalResult]) -> Dict[str, int]:
    """
    Print a summary of renewal results.

    Args:
        results: List of renewal results

    Returns:
        Dictionary with counts by status
    """
    logger = get_logger()

    # Count by status
    counts = {
        "renewed": 0,
        "skipped": 0,
        "failed": 0,
        "ignored": 0,
    }

    for result in results:
        counts[result.status.value] += 1

    # Print summary
    logger.info("\n" + "=" * 60)
    logger.info("RENEWAL SUMMARY")
    logger.info("=" * 60)
    logger.info(f"  Renewed:  {counts['renewed']}")
    logger.info(f"  Skipped:  {counts['skipped']}")
    logger.info(f"  Ignored:  {counts['ignored']}")
    logger.info(f"  Failed:   {counts['failed']}")
    logger.info(f"  Total:    {len(results)}")

    # Print details for renewed certificates
    renewed = [r for r in results if r.status == RenewalStatus.RENEWED]
    if renewed:
        logger.info("\nRenewed certificates:")
        for r in renewed:
            logger.info(f"  - {r.vault_name}/{r.certificate_name}")

    # Print details for failed certificates
    failed = [r for r in results if r.status == RenewalStatus.FAILED]
    if failed:
        logger.error("\nFailed certificates:")
        for r in failed:
            logger.error(f"  - {r.vault_name}/{r.certificate_name}: {r.message}")

    return counts


def main() -> int:
    """
    Main entry point.

    Returns:
        Exit code (0 for success, non-zero for failure)
    """
    # Parse arguments
    args = parse_arguments()

    # Setup logging
    logger = setup_logger(
        verbose=args.verbose,
        use_colors=not args.no_color,
    )

    logger.info("Azure Key Vault Certificate Renewal Automation")
    logger.info("=" * 50)

    if args.dry_run:
        logger.warning("DRY RUN MODE - No changes will be made")

    # Set AWS region from command line argument (highest priority)
    if args.aws_region:
        import os
        os.environ["AWS_DEFAULT_REGION"] = args.aws_region
        logger.info(f"AWS region set to: {args.aws_region}")

    try:
        # Load configuration
        config = load_config(args.config)

        # Apply command-line overrides
        if args.threshold:
            config.settings.expiration_threshold_days = args.threshold
            logger.info(f"Expiration threshold overridden to {args.threshold} days")

        if args.dry_run:
            config.settings.dry_run = True

        # Get PFX password (command-line > env var > empty)
        pfx_password = get_pfx_password(args.pfx_password)
        if pfx_password:
            logger.info("PFX password configured")

        # Process certificates
        results: List[RenewalResult] = []

        if args.task == "create":
            # Create mode - create new certificate and upload to Key Vault
            domains = [d.strip() for d in args.san.split(",")]
            result = create_certificate(
                domains=domains,
                cert_name=args.certificate_name,
                vault_url=args.vault_url,
                subscription_id=args.subscription,
                config=config,
                dry_run=args.dry_run,
                pfx_password=pfx_password,
            )
            results.append(result)
        elif args.auto:
            # Automatic mode - process all vaults
            logger.info(f"\nProcessing {len(config.vaults)} vault(s)...")

            for vault_config in config.vaults:
                vault_results = process_vault(
                    vault_config=vault_config,
                    config=config,
                    dry_run=args.dry_run,
                    pfx_password=pfx_password,
                )
                results.extend(vault_results)
        else:
            # Manual mode - process single certificate
            result = process_single_certificate(
                vault_name=args.vault_name,
                certificate_name=args.certificate_name,
                config=config,
                dry_run=args.dry_run,
                pfx_password=pfx_password,
            )
            results.append(result)

        # Print summary
        counts = print_summary(results)

        # Determine exit code
        if counts["failed"] > 0:
            return 1
        return 0

    except ConfigurationError as e:
        logger.error(f"Configuration error: {e}")
        return 2

    except Exception as e:
        logger.error(f"Fatal error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
