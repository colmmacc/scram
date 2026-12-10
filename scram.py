# Copyright 2025 Colm MacCárthaigh
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from typing import Dict, Set, List, Optional, Tuple
import atexit
import base64
import collections
import datetime
import gzip
import ipaddress
import os
import subprocess
import sys

import termcolor
import argparse
import fnmatch
import hashlib
import pathlib
import boto3
import json
import time
import urllib.request
import urllib.error
import urllib.parse
import uuid
import mimetypes
import tomllib

def usage() -> None:
    """Print usage instructions for the script."""
    print("Usage: scram.py [options] [additional_domains...]")
    print("\nThis script manages AWS infrastructure for hosting a static website.")
    print("\nModes:")
    print("    --register       Register new domains with Route 53")
    print("    --setup          Create/configure AWS infrastructure for the domains")
    print("    --destroy        Tear down the infrastructure SCRAM created")
    print("    (no mode)        Sync the current directory to S3 and verify")
    print("\nOptions:")
    print("    --verify-all     Verify all files, not just the ones that changed")
    print("    --spa            Single-page-app routing (403/404 -> /index.html, 200)")
    print("    --prune          Remove orphaned S3 objects (cache-safe, deferred)")
    print("    --prune-grace N  Seconds an orphan must be marked before deletion")
    print("    --destroy-zone   With --destroy, also delete the Route 53 hosted zone")
    print("    --config PATH    Config file to read (default: scram.toml)")
    print("    --plan           Show what would change without making any changes")
    print("    --status         Read-only report of deployed resources")
    print("    --diff           Show local/remote and configuration differences")
    print("    --stats          Summarize CloudFront access logs")
    print("    --history        List release deployments")
    print("    --rollback [ID]  Roll back to a release (default: previous)")
    print("    --preview        Deploy a temporary preview environment")
    print("    --preview-destroy  Tear down the preview environment")
    print("    --init-ci        Generate CI workflow and IAM policies")
    print("    --yes            Auto-approve confirmation prompts")
    print("    --quiet          Only print failures")
    print("    --json           Emit machine-readable JSON output")
    print("\nThe primary domain is automatically determined from the current directory name.")
    print("Additional domains may be given as arguments, in an 'aliases' file, or in scram.toml.")
    print("\nExample:")
    print("    $ mkdir example.com")
    print("    $ cd example.com")
    print("    $ scram.py --register www.example.com blog.example.com")
    print("    $ scram.py --setup www.example.com blog.example.com")
    print("\nNote: AWS credentials must be configured in your environment.")

# Output mode: 'human' (default colored text), 'quiet' (errors only), or
# 'json' (one JSON record per status line, collected and flushed at the end).
OUTPUT_MODE = 'human'

# Collected records when OUTPUT_MODE == 'json'.
_JSON_RECORDS: List[Dict] = []

# Map a status level to its colored short code for human output.
_LEVEL_CODES = {
    'pass': ('pass', 'green'),
    'fail': ('fail', 'red'),
    'progress': ('....', 'yellow'),
}


def _use_color() -> bool:
    """Color only when writing to a TTY and NO_COLOR is unset."""
    return sys.stdout.isatty() and os.environ.get('NO_COLOR') is None


def _emit(level: str, message: str) -> None:
    """Central output sink; respects OUTPUT_MODE.

    level is one of 'pass', 'fail', 'progress'. In JSON mode records are
    collected; in quiet mode only failures print; in human mode the original
    aligned, colored format is preserved.
    """
    if OUTPUT_MODE == 'json':
        _JSON_RECORDS.append({'level': level, 'message': message})
        return

    if OUTPUT_MODE == 'quiet' and level != 'fail':
        return

    label, color = _LEVEL_CODES.get(level, ('....', 'yellow'))
    code = termcolor.colored(label, color) if _use_color() else label
    print(f"{message:71s} [ {code:s} ]")


def flush_json() -> None:
    """Print collected JSON records as a single array (JSON mode only)."""
    if OUTPUT_MODE == 'json':
        print(json.dumps({'events': _JSON_RECORDS}, indent=2))


def status(message: str, code: str) -> None:
    """Backwards-compatible raw status line (human/quiet only).

    Prefer success()/failure()/progress(); this remains for any direct callers.
    """
    if OUTPUT_MODE == 'json':
        _JSON_RECORDS.append({'level': 'status', 'message': message})
        return
    if OUTPUT_MODE == 'quiet':
        return
    print(f"{message:71s} [ {code:s} ]")

def success(message: str) -> None:
    """Print a success message.
    
    Args:
        message: The message to display
    """
    _emit('pass', message)
    
def failure(message: str) -> None:
    """Print a failure message.
    
    Args:
        message: The message to display
    """
    _emit('fail', message)

def progress(message: str) -> None:
    """Print a progress message in yellow.
    
    Args:
        message: The progress message to display
    """
    _emit('progress', f"  {message}")

# When True, confirmation prompts are auto-approved (set by the --yes flag).
# Principle 1 (Safe): by default SCRAM pauses before overwriting live config.
ASSUME_YES = False

# When True (set by --plan), no mutating AWS calls are made. Each would-be
# change is reported via plan() instead. Read/describe/list calls still run so
# the plan reflects real current state.
DRY_RUN = False


def plan(message: str) -> None:
    """Report an action that would be taken in dry-run mode."""
    _emit('progress', f"  [plan] {message}")


def confirm(question: str) -> bool:
    """Ask the user to confirm a potentially destructive action.

    Returns True if the user approves (or if ASSUME_YES is set). This is the
    single choke point for Principle 1: anything that could overwrite or break
    a live resource must route through here before proceeding.
    """
    if ASSUME_YES:
        progress(f"    {question} (auto-approved via --yes)")
        return True

    # Never block automation on a prompt. JSON mode has no way to carry an
    # interactive question, and a non-TTY stdin cannot answer one.
    if OUTPUT_MODE == 'json':
        _emit('fail', f"{question} (cannot prompt in --json mode; re-run with --yes)")
        return False
    if not sys.stdin.isatty():
        _emit('fail', f"{question} (non-interactive; re-run with --yes)")
        return False

    while True:
        try:
            answer = input(f"{question} (yes/no): ").strip().lower()
        except EOFError:
            return False
        if answer in ('yes', 'y'):
            return True
        if answer in ('no', 'n'):
            return False
        print("Please enter 'yes' or 'no'")


def resolve_domains(primary: str, extra_domains: List[str]) -> Tuple[List[str], List[str], Dict[str, str]]:
    """Resolve the site's primary domain, aliases, and their hosted zones.

    The primary domain keeps its first position so it remains the identity of
    the site (bucket name, verification URL). Hosted-zone discovery is done
    separately in length order so a parent zone wins regardless of argument
    order.

    Wildcards map to the zone for their base name ("*.example.com" needs the
    "example.com" hosted zone).

    Args:
        primary: Site domain derived from the current directory name
        extra_domains: Alias domains from CLI, config, and the aliases file

    Returns:
        (domains, parent_domains, domains_to_parents)
    """
    domains: List[str] = []
    seen = set()

    for raw in [primary] + list(extra_domains):
        domain = str(raw).strip().lower().rstrip('.')
        if not domain or domain in seen:
            continue
        if any(ch.isspace() for ch in domain) or '/' in domain:
            raise ValueError(f"invalid domain name: {raw!r}")
        seen.add(domain)
        domains.append(domain)

    # Every domain needs a hosted zone. A wildcard needs the zone for its
    # base name. Reduce those zone candidates to their parent zones.
    zone_candidates = []
    seen_zones = set()
    for domain in domains:
        zone = domain[2:] if domain.startswith('*.') else domain
        if zone not in seen_zones:
            seen_zones.add(zone)
            zone_candidates.append(zone)

    parent_domains: List[str] = []
    zone_to_parent: Dict[str, str] = {}
    for zone in sorted(zone_candidates, key=len):
        parent = next(
            (candidate for candidate in parent_domains
             if zone.endswith('.' + candidate)),
            None,
        )
        if parent is None:
            parent_domains.append(zone)
            zone_to_parent[zone] = zone
        else:
            zone_to_parent[zone] = parent

    domains_to_parents = {}
    for domain in domains:
        zone = domain[2:] if domain.startswith('*.') else domain
        domains_to_parents[domain] = zone_to_parent[zone]

    return domains, parent_domains, domains_to_parents

# Register domains with Route 53
def route53_register(session: boto3.Session, domains: List[str]) -> None:
    """Register domains with Route 53.
    
    Args:
        session: AWS boto3 session
        domains: List of domains to register
    """
    if DRY_RUN:
        for domain in domains:
            plan(f"register domain {domain}")
        return

    # Registration needs contact details and billing confirmation, so it is
    # inherently interactive. Never leave a prompt in machine-readable output.
    if OUTPUT_MODE == 'json' or not sys.stdin.isatty():
        failure("Domain registration requires an interactive terminal")
        return

    route53_client = session.client('route53domains')
    
    # List existing domains
    try:
        existing_domains = route53_client.list_domains()
        if existing_domains['Domains']:

            # Get contact details from the most recent domain
            most_recent = existing_domains['Domains'][0]
            contact_details = route53_client.get_domain_detail(
                DomainName=most_recent['DomainName']
            )
            #print(contact_details)
            contact_info = contact_details['AdminContact']
            
            if contact_info:
                progress("    Found existing contact details:")
                progress(f"        Name: {contact_info.get('FirstName', '')} {contact_info.get('LastName', '')}")
                progress(f"        Organization: {contact_info.get('OrganizationName', '')}")
                progress(f"        Address: {contact_info.get('AddressLine1', '')}")
                progress(f"        City: {contact_info.get('City', '')}, {contact_info.get('State', '')} {contact_info.get('ZipCode', '')}")
                progress(f"        Country: {contact_info.get('CountryCode', '')}")
                progress(f"        Phone: {contact_info.get('PhoneNumber', '')}")
                progress(f"        Email: {contact_info.get('Email', '')}")
                progress("")
                
                while True:
                    response = input("Would you like to use these contact details? (yes/no): ").lower()
                    if response in ['yes', 'no']:
                        break
                    progress("    Please enter 'yes' or 'no'")
                
                if response == 'yes':
                    contact_template = {
                        'FirstName': contact_info.get('FirstName', ''),
                        'LastName': contact_info.get('LastName', ''),
                        'ContactType': 'PERSON',
                        'OrganizationName': contact_info.get('OrganizationName', ''),
                        'AddressLine1': contact_info.get('AddressLine1', ''),
                        'City': contact_info.get('City', ''),
                        'State': contact_info.get('State', ''),
                        'CountryCode': contact_info.get('CountryCode', ''),
                        'ZipCode': contact_info.get('ZipCode', ''),
                        'PhoneNumber': contact_info.get('PhoneNumber', ''),
                        'Email': contact_info.get('Email', '')
                    }
                else:
                    contact_template = None
            else:
                contact_template = None
        else:
            contact_template = None
    except Exception as e:
        progress(f"    Warning: Could not fetch existing domains: {str(e)}")
        contact_template = None
    
    # If no contact template was set, prompt for details
    if not contact_template:
        progress("    Please provide contact details for domain registration:")
        contact_template = {
            'FirstName': input("First Name: "),
            'LastName': input("Last Name: "),
            'ContactType': 'PERSON',
            'OrganizationName': input("Organization Name: "),
            'AddressLine1': input("Address Line 1: "),
            'City': input("City: "),
            'State': input("State/Province: "),
            'CountryCode': input("Country Code (e.g., US): "),
            'ZipCode': input("ZIP/Postal Code: "),
            'PhoneNumber': input("Phone Number (e.g., +1.1234567890): "),
            'Email': input("Email: ")
        }

    for domain in domains:
        try:
            # Check if domain is available
            availability = route53_client.check_domain_availability(DomainName=domain)
            
            if availability['Availability'] == 'AVAILABLE':
                # Register the domain using the contact template
                response = route53_client.register_domain(
                    DomainName=domain,
                    DurationInYears=1,
                    AutoRenew=True,
                    AdminContact=contact_template,
                    RegistrantContact=contact_template,
                    TechContact=contact_template,
                    PrivacyProtectAdminContact=True,
                    PrivacyProtectRegistrantContact=True,
                    PrivacyProtectTechContact=True
                )
                
                success(f"Domain registration {domain}")
                progress(f"    Operation ID: {response['OperationId']}")
                progress("    Note: Domain registration can take up to 3 days to complete.")
                
            elif availability['Availability'] == 'UNAVAILABLE':
                failure(f"Domain registration {domain}")
                progress(f"    Error: Domain {domain} is not available for registration")
            else:
                failure(f"Domain registration {domain}")
                progress(f"    Error: Domain {domain} availability check failed: {availability['Availability']}")
                
        except Exception as e:
            failure(f"Domain registration {domain}")
            progress(f"    Error: {str(e)}")

# Check for (and create) hosted zones in Route 53
def _create_hosted_zone(session: boto3.Session, route53_client, domain: str) -> Optional[Dict]:
    """Create a hosted zone for a domain and print its nameservers.

    SCRAM owns the hosted zone end-to-end (Principle 2: one-shot). When a zone
    does not exist we create it. For a domain registered elsewhere, the user
    must then point their registrar at the printed nameservers; SCRAM cannot do
    that step automatically.

    Returns the created zone dict (matching the shape list_hosted_zones_by_name
    returns), or None on failure.
    """
    if DRY_RUN:
        plan(f"create Route 53 hosted zone for {domain}")
        return None

    try:
        response = route53_client.create_hosted_zone(
            Name=domain,
            CallerReference=f'SCRAM-{domain}-{uuid.uuid4()}'
        )
        zone = response['HostedZone']
        success(f"Route53 zone {domain} created")

        # Surface the nameservers so the user can update their registrar.
        name_servers = response.get('DelegationSet', {}).get('NameServers', [])
        if name_servers:
            progress(f"    Point {domain}'s registrar at these nameservers:")
            for ns in name_servers:
                progress(f"        {ns}")
        _update_registrar_nameservers(session, domain, name_servers)
        return zone
    except Exception as e:
        failure(f"Route53 zone {domain} creation")
        progress(f"    Error: {str(e)}")
        return None


# Default budget for waiting on a Route 53 change to reach INSYNC.
ROUTE53_SYNC_MAX_ATTEMPTS = 60   # with 5s spacing, up to ~5 minutes
ROUTE53_SYNC_DELAY = 5           # seconds between polls


def _wait_for_route53_changes(route53_client, changes: List, 
                              max_attempts: Optional[int] = None,
                              delay: Optional[int] = None) -> bool:
    """Wait for several Route 53 changes to reach INSYNC concurrently.

    Rather than waiting on each change end-to-end before starting the next,
    this polls all of them together in one loop: every cycle it checks each
    still-pending change once, drops the ones that are INSYNC, then sleeps.
    The wall-clock cost is the slowest single change, not the sum of them.

    This is single-threaded on purpose: boto3 clients are not thread-safe, and
    a multiplexed poll loop gets the same benefit without that hazard.

    Args:
        route53_client: Route 53 client
        changes: list of (change_id, label) tuples. A None/empty change_id is
            treated as already in sync.
        max_attempts: poll cycles before giving up
        delay: seconds between cycles

    Returns:
        True if every change reached INSYNC, False if any timed out or errored.
    """
    # Resolve the budget from module globals at call time so config overrides
    # set in __main__ take effect (default-arg values would bind too early).
    if max_attempts is None:
        max_attempts = ROUTE53_SYNC_MAX_ATTEMPTS
    if delay is None:
        delay = ROUTE53_SYNC_DELAY

    # Normalize: drop no-op changes, strip the '/change/' prefix get_change
    # doesn't want, and track which labels are still pending.
    pending = {}
    for change_id, label in changes:
        if not change_id:
            continue
        pending[change_id.split('/')[-1]] = label

    if not pending:
        return True

    all_ok = True

    for attempt in range(1, max_attempts + 1):
        done = []
        for bare_id, label in list(pending.items()):
            try:
                resp = route53_client.get_change(Id=bare_id)
                if resp['ChangeInfo']['Status'] == 'INSYNC':
                    success(f"Route53 change in sync: {label}")
                    done.append(bare_id)
            except Exception as e:
                progress(f"    Error polling Route53 change for {label}: {str(e)}")
                done.append(bare_id)  # stop polling this one
                all_ok = False

        for bare_id in done:
            pending.pop(bare_id, None)

        if not pending:
            return all_ok

        if attempt < max_attempts:
            time.sleep(delay)

    # Anything still pending timed out.
    for label in pending.values():
        failure(f"Route53 change did not reach INSYNC: {label}")
    return False


def _wait_for_route53_change(route53_client, change_id: Optional[str], label: str,
                             max_attempts: Optional[int] = None,
                             delay: Optional[int] = None) -> bool:
    """Poll a single Route 53 change until it reaches INSYNC.

    Thin wrapper over _wait_for_route53_changes for the single-change case.
    Returns True once INSYNC (or if change_id is None), False on timeout/error.
    """
    return _wait_for_route53_changes(
        route53_client, [(change_id, label)], max_attempts=max_attempts, delay=delay
    )


def _update_registrar_nameservers(session: boto3.Session, domain: str,
                                   name_servers: List[str]) -> None:
    """Point a Route 53-registered domain at the new hosted zone.

    This only applies when the domain is registered in the same account; for
    external registrars the caller still has to update nameservers manually.
    Changing authoritative DNS can break the domain, so it requires
    confirmation.
    """
    if not name_servers:
        return

    if DRY_RUN:
        plan(f"update registrar nameservers for {domain}")
        return

    try:
        registrar = session.client('route53domains', region_name='us-east-1')
        details = registrar.get_domain_detail(DomainName=domain)
    except Exception:
        # Not registered in this account (or no permission); the caller will
        # use the printed nameservers at their registrar.
        return

    current = sorted(ns.get('Name', '').rstrip('.')
                     for ns in details.get('Nameservers', []))
    desired = sorted(ns.rstrip('.') for ns in name_servers)
    if current == desired:
        success(f"Registrar nameservers already in sync for {domain}")
        return

    progress(f"    Registrar nameservers for {domain}: {', '.join(current)}")
    if not confirm(
            f"Update registrar nameservers for {domain} to the new hosted zone?"):
        failure(f"Registrar nameservers for {domain} (not confirmed)")
        return

    try:
        registrar.update_domain_nameservers(
            DomainName=domain,
            Nameservers=[{'Name': ns} for ns in name_servers],
        )
        success(f"Registrar nameservers updated for {domain}")
    except Exception as e:
        failure(f"Registrar nameservers for {domain}")
        progress(f"    Error: {str(e)}")


def _find_hosted_zone(route53_client, domain: str) -> Optional[Dict]:
    """Find a hosted zone by exact name, following pagination."""
    kwargs = {'DNSName': domain}

    while True:
        response = route53_client.list_hosted_zones_by_name(**kwargs)
        for zone in response.get('HostedZones', []):
            if zone['Name'].rstrip('.') == domain:
                return zone

        if not response.get('IsTruncated'):
            return None

        kwargs = {
            'DNSName': response['NextDNSName'],
            'HostedZoneId': response['NextHostedZoneId'],
        }


def route53_zones(session: boto3.Session, domains: List[str]) -> Dict[str, Dict]:
    """Find or create hosted zones in Route 53 for each domain.

    Args:
        session: AWS boto3 session
        domains: List of domains to check

    Returns:
        Dictionary mapping domain names to their hosted zones
    """
    route53_client = session.client('route53')
    hosted_zones = {}

    for domain in domains:
        try:
            zone = _find_hosted_zone(route53_client, domain)
        except Exception as e:
            # A lookup failure is not evidence the zone is absent; do not try
            # to create a duplicate when the real problem is permissions.
            failure(f"Route53 zone {domain}")
            progress(f"    Error: {str(e)}")
            continue

        if zone:
            hosted_zones[domain] = zone
            success(f"Route53 zone {domain}")
            continue

        failure(f"Route53 zone {domain}")
        progress(f"    No hosted zone found for {domain}; creating one")
        created = _create_hosted_zone(session, route53_client, domain)
        if created is not None:
            hosted_zones[domain] = created

    return hosted_zones


def _list_certificate_summaries(acm_client, statuses: List[str]) -> List[Dict]:
    """List all matching ACM certificates, following pagination."""
    summaries = []
    next_token = None

    while True:
        kwargs = {'CertificateStatuses': statuses}
        if next_token:
            kwargs['NextToken'] = next_token
        response = acm_client.list_certificates(**kwargs)
        summaries.extend(response.get('CertificateSummaryList', []))
        next_token = response.get('NextToken')
        if not next_token:
            return summaries


def _validation_zone(hosted_zones: Dict[str, Dict],
                     domains_to_parents: Dict[str, str],
                     domain: str) -> Optional[Dict]:
    """Find the hosted zone that can hold a validation record for domain."""
    if domain in hosted_zones:
        return hosted_zones[domain]

    parent = domains_to_parents.get(domain)
    if parent and parent in hosted_zones:
        return hosted_zones[parent]

    if domain.startswith('*.'):
        base = domain[2:]
        if base in hosted_zones:
            return hosted_zones[base]
        parent = domains_to_parents.get(base)
        if parent and parent in hosted_zones:
            return hosted_zones[parent]

    # Fall back to the longest suffix match. This keeps validation working if
    # a caller only supplies the zone map and not domains_to_parents.
    for candidate in sorted(hosted_zones, key=len, reverse=True):
        if domain.endswith('.' + candidate):
            return hosted_zones[candidate]

    return None


def _describe_with_validation_records(acm_client, cert_arn: str,
                                      max_attempts: int = 30,
                                      delay: int = 2) -> Optional[Dict]:
    """Describe a certificate until ACM publishes its validation records."""
    details = None
    for attempt in range(1, max_attempts + 1):
        details = acm_client.describe_certificate(CertificateArn=cert_arn)['Certificate']
        if details.get('Status') in ('ISSUED', 'FAILED'):
            return details

        options = details.get('DomainValidationOptions', [])
        if options and all(option.get('ResourceRecord') for option in options):
            return details
        if options and all(option.get('ValidationStatus') == 'SUCCESS'
                           for option in options):
            return details

        if attempt < max_attempts:
            time.sleep(delay)

    return details


# Create an ACM certificate for all of the domains
def acm(session: boto3.Session, domains: List[str], hosted_zones: Dict[str, Dict],
        domains_to_parents: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Create or resume an ACM certificate covering all of the domains.

    Certificates are only reused directly when they are ISSUED and cover every
    requested name. A matching PENDING_VALIDATION certificate is resumed so
    SCRAM can finish its DNS validation instead of handing CloudFront a
    certificate that cannot serve traffic yet.

    Args:
        session: AWS boto3 session
        domains: List of domains to create certificate for
        hosted_zones: Dictionary of hosted zones keyed by zone name
        domains_to_parents: Mapping of domain -> hosted-zone domain

    Returns:
        Certificate ARN if successful, None otherwise
    """
    # CloudFront only accepts ACM certificates from us-east-1, regardless of
    # the session's default region. Pin the ACM client there so a non-us-east-1
    # default region doesn't create a cert CloudFront can't use.
    acm_client = session.client('acm', region_name='us-east-1')
    route53_client = session.client('route53')

    if domains_to_parents is None:
        domains_to_parents = {domain: domain for domain in domains}
        for domain in domains:
            if domain.startswith('*.'):
                base = domain[2:]
                if base in hosted_zones:
                    domains_to_parents[domain] = base

    # Find an existing certificate that covers every requested name. Issued
    # certificates are immediately reusable; a pending one must resume its
    # DNS validation rather than being handed to CloudFront unusable.
    issued_cert = None
    pending_cert = None

    for summary in _list_certificate_summaries(
            acm_client, ['ISSUED', 'PENDING_VALIDATION']):
        cert_details = acm_client.describe_certificate(
            CertificateArn=summary['CertificateArn']
        )['Certificate']

        cert_domains = {cert_details['DomainName']}
        cert_domains.update(cert_details.get('SubjectAlternativeNames', []))
        if not all(domain in cert_domains for domain in domains):
            continue

        if cert_details.get('Status') == 'ISSUED':
            issued_cert = cert_details
            break
        if cert_details.get('Status') == 'PENDING_VALIDATION' and pending_cert is None:
            pending_cert = cert_details

    if issued_cert:
        success("ACM Certificate found")
        return issued_cert['CertificateArn']

    if DRY_RUN:
        if pending_cert:
            plan(f"resume DNS validation for ACM certificate covering {', '.join(domains)}")
        else:
            plan(f"request ACM certificate for {', '.join(domains)} and add DNS validation records")
        return 'DRYRUN-CERT-ARN'

    if pending_cert:
        cert_arn = pending_cert['CertificateArn']
        success("ACM Certificate found (pending validation)")
    else:
        # No usable certificate exists: request one covering every domain.
        try:
            request_params = {
                'DomainName': domains[0],
                'ValidationMethod': 'DNS'
            }

            if len(domains) > 1:
                request_params['SubjectAlternativeNames'] = domains[1:]

            response = acm_client.request_certificate(**request_params)

            cert_arn = response['CertificateArn']
            success("ACM Certificate requested")
            progress(f"    Certificate ARN: {cert_arn}")

        except Exception as e:
            failure("ACM Certificate request")
            progress(f"    Error: {str(e)}")
            return None

    # DNS validation records are published asynchronously after
    # RequestCertificate, so wait for them before reading them.
    cert_details = _describe_with_validation_records(acm_client, cert_arn)
    if not cert_details:
        failure("ACM Certificate validation records")
        progress("    Error: ACM did not publish DNS validation records")
        return None

    cert_status = cert_details.get('Status')
    if cert_status == 'ISSUED':
        success("ACM Certificate issued")
        return cert_arn
    if cert_status == 'FAILED':
        failure("ACM Certificate validation")
        progress(f"    Error: {cert_details.get('FailureReason')}")
        return None

    validation_options = cert_details.get('DomainValidationOptions', [])
    if not validation_options:
        failure("ACM Certificate validation records")
        progress("    Error: certificate has no DNS validation options")
        return None

    # Add DNS validation records to Route 53. Options already reporting
    # SUCCESS do not need another write.
    failed_domains = []
    validation_change_ids = []
    for option in validation_options:
        if option.get('ValidationStatus') == 'SUCCESS':
            continue

        domain = option['DomainName']
        record = option.get('ResourceRecord')
        zone = _validation_zone(hosted_zones, domains_to_parents, domain)

        if not zone:
            failure(f"DNS validation record for {domain}")
            progress(f"    Error: No hosted zone found for {domain}")
            failed_domains.append(domain)
            continue
        if not record:
            failure(f"DNS validation record for {domain}")
            progress("    Error: ACM has not published the validation record yet")
            failed_domains.append(domain)
            continue

        try:
            change = route53_client.change_resource_record_sets(
                HostedZoneId=zone['Id'],
                ChangeBatch={
                    'Changes': [{
                        'Action': 'UPSERT',
                        'ResourceRecordSet': {
                            'Name': record['Name'],
                            'Type': record['Type'],
                            'TTL': 300,
                            'ResourceRecords': [{
                                'Value': record['Value']
                            }]
                        }
                    }]
                }
            )
            success(f"DNS validation record for {domain}")
            validation_change_ids.append(
                (domain, change.get('ChangeInfo', {}).get('Id'))
            )

        except Exception as e:
            failure(f"DNS validation record for {domain}")
            progress(f"    Error: {str(e)}")
            failed_domains.append(domain)

    # If any DNS records failed to create, abort
    if failed_domains:
        failure("ACM Certificate validation setup failed")
        progress(f"    Failed to create DNS records for: {', '.join(failed_domains)}")
        progress(f"    Certificate {cert_arn} left in PENDING_VALIDATION state")
        progress("    You can manually add DNS records or delete the certificate")
        return None

    # Wait for the validation records to propagate (INSYNC) before polling ACM.
    # ACM can't validate until the records are live, so confirming propagation
    # here turns a silent "ACM timed out" into a clear DNS-sync signal. All the
    # records are independent, so wait on them concurrently.
    _wait_for_route53_changes(
        route53_client,
        [(change_id, f"validation record for {domain}")
         for domain, change_id in validation_change_ids]
    )

    # Wait for certificate validation (after all DNS records are created)
    max_attempts = 300  # 10 minutes maximum
    attempts = 0

    while attempts < max_attempts:
        cert_details = acm_client.describe_certificate(CertificateArn=cert_arn)
        cert_status = cert_details['Certificate']['Status']

        if cert_status == 'ISSUED':
            success("ACM Certificate validation")
            return cert_arn
        elif cert_status == 'FAILED':
            failure("ACM Certificate validation")
            progress(f"    Error: {cert_details['Certificate']['FailureReason']}")
            return None

        # Check if all validation records are valid
        all_valid = True
        for option in cert_details['Certificate']['DomainValidationOptions']:
            if option['ValidationStatus'] != 'SUCCESS':
                all_valid = False
                break

        if all_valid and attempts % 15 == 0:
            progress("All validation records are valid, waiting for final issuance...")

        attempts += 1
        time.sleep(2)  # Wait 2 seconds between checks

    failure("ACM Certificate validation time out")
    return None

# Create S3 buckets
PUBLIC_ACCESS_BLOCK = {
    'BlockPublicAcls': True,
    'IgnorePublicAcls': True,
    'BlockPublicPolicy': True,
    'RestrictPublicBuckets': True,
}


def _ensure_bucket(s3_client, region: str, bucket: str) -> bool:
    """Ensure a single S3 bucket exists, creating it only if truly absent.

    Distinguishes "not found" (404 -> create) from "exists but access denied"
    (403 -> re-raise). A bare except here would have silently tried to create
    a bucket the caller actually lacks permission to read.

    Returns True if the bucket was created (or would be created in dry-run),
    False if it already existed.
    """
    from botocore.exceptions import ClientError

    try:
        s3_client.head_bucket(Bucket=bucket)
        success("S3 Bucket " + bucket)
        return False
    except ClientError as e:
        status_code = e.response.get('ResponseMetadata', {}).get('HTTPStatusCode')
        error_code = e.response.get('Error', {}).get('Code')

        # 403/401 means the bucket exists but we can't access it: do NOT try to
        # create it (that would fail confusingly or hit a different account).
        if status_code in (401, 403) or error_code in ('403', 'AccessDenied'):
            failure("S3 Bucket " + bucket)
            progress(f"    Error: bucket exists but access is denied: {bucket}")
            raise

        # Anything other than a clear 404 is unexpected; surface it.
        if status_code != 404 and error_code not in ('404', 'NoSuchBucket'):
            failure("S3 Bucket " + bucket)
            progress(f"    Error: {str(e)}")
            raise

    # Bucket genuinely does not exist: create it.
    failure("S3 Bucket " + bucket)
    if DRY_RUN:
        plan(f"create S3 bucket {bucket} in {region}")
        return True
    progress(f"    Creating S3 bucket {bucket}")
    if region == 'us-east-1':
        s3_client.create_bucket(Bucket=bucket)
    else:
        s3_client.create_bucket(
            Bucket=bucket,
            CreateBucketConfiguration={'LocationConstraint': region}
        )
    return True


def _lock_down_bucket(s3_client, bucket: str, confirm_existing: bool = False) -> bool:
    """Enforce an S3 Public Access Block so the bucket cannot be made public.

    This is applied whether the bucket was just created or already existed, so
    that protection does not depend on account-level defaults (Principle 3:
    the content bucket must never be publicly accessible). Applying the block
    is idempotent.

    When the bucket already existed and is not already fully locked down, the
    change could break a resource serving traffic, so it requires confirmation
    (Principle 1).

    Returns True if the block is in place, False if the user declined or the
    API call failed.
    """
    from botocore.exceptions import ClientError

    if DRY_RUN:
        plan(f"enforce S3 Public Access Block on {bucket}")
        return True

    if confirm_existing:
        current = None
        try:
            current = s3_client.get_public_access_block(
                Bucket=bucket
            )['PublicAccessBlockConfiguration']
        except ClientError as e:
            code = e.response.get('Error', {}).get('Code')
            if code not in ('NoSuchPublicAccessBlockConfiguration', 'NoSuchBucket'):
                failure("S3 Public Access Block " + bucket)
                progress(f"    Error: {str(e)}")
                return False

        if current and all(current.get(key) for key in PUBLIC_ACCESS_BLOCK):
            success("S3 Public Access Block " + bucket)
            return True

        if not confirm(
                f"Bucket {bucket} already exists. Enforce a full Public Access Block on it?"):
            failure("S3 Public Access Block " + bucket + " (not confirmed)")
            return False

    s3_client.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration=PUBLIC_ACCESS_BLOCK,
    )
    success("S3 Public Access Block " + bucket)
    return True


def s3_buckets(session: boto3.Session, bucket: str, log_bucket: str) -> bool:
    """Create S3 buckets for website content and logs.

    Args:
        session: AWS boto3 session
        bucket: Name of the main S3 bucket
        log_bucket: Name of the log S3 bucket

    Returns:
        True if both buckets are locked down, False if the user declined a
        change to an existing bucket.
    """
    s3_client = session.client('s3')
    region = session.region_name or 'us-east-1'

    bucket_created = _ensure_bucket(s3_client, region, bucket)
    if not _lock_down_bucket(s3_client, bucket,
                             confirm_existing=not bucket_created):
        return False

    log_created = _ensure_bucket(s3_client, region, log_bucket)
    if not _lock_down_bucket(s3_client, log_bucket,
                             confirm_existing=not log_created):
        return False

    return True


def _apply_bucket_policy_statement(s3_client, bucket: str, statement: Dict) -> bool:
    """Merge a single SCRAM policy statement into a bucket's existing policy.

    Principle 1 (Safe): we must not blow away policy statements SCRAM did not
    create. This reads the current policy, preserves every statement, and only
    replaces our own (matched by Sid). If a statement with our Sid exists but
    was NOT written by SCRAM, that's ambiguous, so we ask before overwriting.

    Returns True if the policy was applied, False if the user declined.
    """
    from botocore.exceptions import ClientError

    sid = statement['Sid']

    # Load the existing policy, if any.
    try:
        existing_doc = json.loads(s3_client.get_bucket_policy(Bucket=bucket)['Policy'])
        statements = existing_doc.get('Statement', [])
    except ClientError as e:
        code = e.response.get('Error', {}).get('Code')
        if code in ('NoSuchBucketPolicy', 'NoSuchBucket'):
            statements = []
        else:
            raise

    # Look for an existing statement with the same Sid.
    merged = []
    replaced = False
    for existing_stmt in statements:
        if existing_stmt.get('Sid') == sid:
            # A statement with our Sid exists. If its shape matches what SCRAM
            # manages (only Condition changes, e.g. a new distribution id), it
            # is ours to update. If it grants different permissions, ask
            # before replacing someone else's policy.
            managed_shape = {
                key: existing_stmt.get(key)
                for key in ('Effect', 'Principal', 'Action', 'Resource')
            }
            desired_shape = {
                key: statement.get(key)
                for key in ('Effect', 'Principal', 'Action', 'Resource')
            }
            if managed_shape != desired_shape:
                if not confirm(
                    f"Bucket {bucket} policy statement '{sid}' grants different "
                    f"permissions than SCRAM expects. Replace it?"
                ):
                    return False

            replaced = True
            merged.append(statement)  # replace with our fresh version
        else:
            merged.append(existing_stmt)  # preserve unrelated statements

    if not replaced:
        merged.append(statement)

    if DRY_RUN:
        plan(f"apply bucket policy statement '{sid}' to {bucket}")
        return True

    new_doc = {"Version": "2012-10-17", "Statement": merged}
    s3_client.put_bucket_policy(Bucket=bucket, Policy=json.dumps(new_doc))
    return True


def s3_policy(session: boto3.Session, bucket: str, log_bucket: str,distribution: str) -> None:
    """Set up S3 bucket policies for CloudFront and CloudWatch access.
    
    Args:
        session: AWS boto3 session
        bucket: Name of the main S3 bucket
        log_bucket: Name of the log S3 bucket
        distribution: CloudFront distribution ID
    """
    s3_client = session.client('s3')
    account_id = session.client('sts').get_caller_identity()['Account']

    content_statement = {
        "Sid": "SCRAM-AllowCloudFrontServicePrincipalReadOnly",
        "Effect": "Allow",
        "Principal": {
            "Service": "cloudfront.amazonaws.com"
        },
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {
            "StringEquals": {
                "AWS:SourceArn": f"arn:aws:cloudfront::{account_id}:distribution/{distribution}"
            }
        }
    }

    if _apply_bucket_policy_statement(s3_client, bucket, content_statement):
        success("S3 Bucket Policy " + bucket)
    else:
        failure("S3 Bucket Policy " + bucket + " (not confirmed)")

    # Allow CloudWatch Logs delivery to write CloudFront logs to the log bucket.
    log_statement = {
        "Sid": "SCRAM-AllowCloudWatchLogsWrite",
        "Effect": "Allow",
        "Principal": {
            "Service": "delivery.logs.amazonaws.com"
        },
        "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{log_bucket}/AWSLogs/aws-account-id={account_id}/CloudFront/*",
        "Condition": {
            "StringEquals": {
                "s3:x-amz-acl": "bucket-owner-full-control",
                "aws:SourceAccount": f"{account_id}"
            },
            "ArnLike": {
                "aws:SourceArn": f"arn:aws:logs:us-east-1:{account_id}:delivery-source:SCRAM-cloudfront-{distribution}"
            }
        }
    }

    if _apply_bucket_policy_statement(s3_client, log_bucket, log_statement):
        success("S3 Log Bucket Policy " + log_bucket)
    else:
        failure("S3 Log Bucket Policy " + log_bucket + " (not confirmed)")

    
def _iter_distributions(cloudfront_client):
    """Yield every CloudFront distribution, following pagination."""
    marker = None
    while True:
        kwargs = {}
        if marker:
            kwargs['Marker'] = marker
        response = cloudfront_client.list_distributions(**kwargs)
        listing = response.get('DistributionList', {})
        for item in listing.get('Items', []):
            yield item
        if not listing.get('IsTruncated'):
            return
        marker = listing.get('NextMarker')
        if not marker:
            return


def _iter_origin_access_controls(cloudfront_client):
    """Yield every Origin Access Control, following pagination."""
    marker = None
    while True:
        kwargs = {}
        if marker:
            kwargs['Marker'] = marker
        response = cloudfront_client.list_origin_access_controls(**kwargs)
        listing = response.get('OriginAccessControlList', {})
        for item in listing.get('Items', []):
            yield item
        if not listing.get('IsTruncated'):
            return
        marker = listing.get('NextMarker')
        if not marker:
            return


def _iter_response_headers_policies(cloudfront_client):
    """Yield every response headers policy, following pagination."""
    marker = None
    while True:
        kwargs = {}
        if marker:
            kwargs['Marker'] = marker
        response = cloudfront_client.list_response_headers_policies(**kwargs)
        listing = response.get('ResponseHeadersPolicyList', {})
        for item in listing.get('Items', []):
            yield item
        if not listing.get('IsTruncated'):
            return
        marker = listing.get('NextMarker')
        if not marker:
            return


def cloudfront_distribution(session: boto3.Session, domains: List[str]) -> Optional[str]:
    """Find an existing CloudFront distribution that covers all domains.

    ListDistribution entries already include aliases, so no per-distribution
    get_distribution call is needed. Following pagination matters: stopping at
    the first page could create a duplicate distribution for an existing alias.

    Args:
        session: AWS boto3 session
        domains: List of domains to check

    Returns:
        Distribution ID if found, None otherwise
    """
    cloudfront_client = session.client('cloudfront')

    for dist in _iter_distributions(cloudfront_client):
        aliases = dist.get('Aliases', {}).get('Items', [])
        if not aliases:
            continue
        dist_domains = {alias.lower() for alias in aliases}
        if all(domain in dist_domains for domain in domains):
            success(f"CloudFront Distribution found {dist['Id']}")
            return dist['Id']

    return None


def cloudfront_oac(session: boto3.Session, bucket: str) -> Optional[str]:
    """Find or create an Origin Access Control (OAC) for an S3 origin.

    OAC is the modern replacement for Origin Access Identity. It lets the
    distribution sign requests to a private S3 bucket; the bucket policy then
    grants access to the CloudFront service principal for this distribution.

    Args:
        session: AWS boto3 session
        bucket: Name of the S3 bucket the OAC is for

    Returns:
        The OAC id if found or created, None on failure.
    """
    cloudfront_client = session.client('cloudfront')
    oac_name = f'SCRAM-{bucket}'

    # Reuse an existing OAC with the same name if one is present
    try:
        for item in _iter_origin_access_controls(cloudfront_client):
            if item.get('Name') == oac_name:
                success(f"CloudFront OAC found {item['Id']}")
                return item['Id']
    except Exception as e:
        progress(f"    Warning: could not list OACs: {str(e)}")

    # Otherwise create a new one
    if DRY_RUN:
        plan(f"create CloudFront Origin Access Control {oac_name}")
        return 'DRYRUN-OAC'

    try:
        response = cloudfront_client.create_origin_access_control(
            OriginAccessControlConfig={
                'Name': oac_name,
                'Description': f'SCRAM OAC for {bucket}',
                'SigningProtocol': 'sigv4',
                'SigningBehavior': 'always',
                'OriginAccessControlOriginType': 's3'
            }
        )
        oac_id = response['OriginAccessControl']['Id']
        success(f"CloudFront OAC created {oac_id}")
        return oac_id
    except Exception as e:
        failure("CloudFront OAC creation")
        progress(f"    Error: {str(e)}")
        return None


def _custom_error_responses(spa: bool,
                            error_pages: Optional[Dict] = None) -> Dict:
    """Build the CloudFront CustomErrorResponses config.

    error_pages maps an HTTP error code to a path in the site, for example
    {404: '/404.html'}. SPA mode overrides 403/404 to serve /index.html with a
    200 so client-side routing works. SPA takes precedence for those two codes.
    """
    items_by_code = {}

    for raw_code, page in (error_pages or {}).items():
        code = int(raw_code)
        items_by_code[code] = {
            'ErrorCode': code,
            'ResponsePagePath': page,
            'ResponseCode': str(code),
            'ErrorCachingMinTTL': 10,
        }

    if spa:
        for code in (403, 404):
            items_by_code[code] = {
                'ErrorCode': code,
                'ResponsePagePath': '/index.html',
                'ResponseCode': '200',
                'ErrorCachingMinTTL': 10,
            }

    if not items_by_code:
        return {'Quantity': 0}

    items = [items_by_code[code] for code in sorted(items_by_code)]
    return {'Quantity': len(items), 'Items': items}


# Default security-header settings. HSTS is intentionally conservative: a short
# max-age that is easy to walk back, with includeSubDomains/preload off. These
# are overridable via config (Principle 3 extends to the HTTP responses served).
DEFAULT_SECURITY_HEADERS = {
    'hsts_max_age': 172800,          # 2 days
    'hsts_include_subdomains': False,
    'hsts_preload': False,
    'content_type_options': True,    # X-Content-Type-Options: nosniff
    'frame_options': 'DENY',         # X-Frame-Options; None to omit
    'referrer_policy': 'strict-origin-when-cross-origin',  # None to omit
}


def _security_headers_config(name: str, settings: Dict) -> Dict:
    """Build a CloudFront ResponseHeadersPolicyConfig from simple settings."""
    security = {
        'StrictTransportSecurity': {
            'Override': True,
            'AccessControlMaxAgeSec': int(settings.get('hsts_max_age', 0)),
            'IncludeSubdomains': bool(settings.get('hsts_include_subdomains', False)),
            'Preload': bool(settings.get('hsts_preload', False)),
        },
    }
    if settings.get('content_type_options', True):
        security['ContentTypeOptions'] = {'Override': True}
    if settings.get('frame_options'):
        security['FrameOptions'] = {
            'Override': True,
            'FrameOption': settings['frame_options'],
        }
    if settings.get('referrer_policy'):
        security['ReferrerPolicy'] = {
            'Override': True,
            'ReferrerPolicy': settings['referrer_policy'],
        }

    return {
        'Name': name,
        'Comment': 'SCRAM security headers',
        'SecurityHeadersConfig': security,
    }


def _load_redirects(path: pathlib.Path) -> List[Dict]:
    """Parse a _redirects file into redirect/rewrite rules.

    Each non-comment line is: <from> <to> [status]. Status defaults to 301.
    Status 200 is treated as an internal rewrite (the URI is changed without
    a browser redirect).
    """
    if not path.exists():
        return []

    rules = []
    try:
        lines = path.read_text().splitlines()
    except OSError as e:
        progress(f"    Warning: could not read {path}: {str(e)}")
        return []

    for line_number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split()
        if len(parts) < 2:
            progress(f"    Warning: {path}:{line_number}: expected '<from> <to> [status]'")
            continue

        source, target = parts[0], parts[1]
        if not source.startswith('/'):
            source = '/' + source

        status = 301
        if len(parts) >= 3:
            try:
                status = int(parts[2])
            except ValueError:
                progress(f"    Warning: {path}:{line_number}: invalid status")
                continue
        if status not in (200, 301, 302, 307, 308):
            progress(f"    Warning: {path}:{line_number}: unsupported status {status}")
            continue

        rules.append({'from': source, 'to': target, 'status': status})

    return rules


def _router_function_code(redirects: List[Dict], maintenance: bool,
                          basic_auth: Optional[Dict],
                          maintenance_html: str = '') -> Optional[str]:
    """Build the CloudFront Function source for redirects/auth/maintenance.

    Returns None when no viewer-request behavior is configured.
    """
    if not redirects and not maintenance and not basic_auth:
        return None

    redirect_map = {
        rule['from']: rule['to']
        for rule in redirects if rule['status'] != 200
    }
    rewrite_map = {
        rule['from']: rule['to']
        for rule in redirects if rule['status'] == 200
    }
    status_map = {
        rule['from']: rule['status']
        for rule in redirects if rule['status'] != 200
    }

    if maintenance:
        maintenance_response = {
            'statusCode': 503,
            'statusDescription': 'Service Unavailable',
            'headers': {
                'content-type': {'value': 'text/html; charset=utf-8'},
                'cache-control': {'value': 'no-store'},
            },
            'body': maintenance_html or (
                '<!doctype html><title>Down for maintenance</title>'
                '<h1>Down for maintenance</h1>'
            ),
        }
    else:
        maintenance_response = None

    if basic_auth:
        token = base64.b64encode(
            f"{basic_auth['username']}:{basic_auth['password']}".encode()
        ).decode()
    else:
        token = None

    # json.dumps produces valid JavaScript string/object literals. Values are
    # never interpolated into executable code.
    return f"""function handler(event) {{
    var request = event.request;
    var maintenance = {json.dumps(maintenance_response)};
    var expectedAuth = {json.dumps(token)};
    var redirects = {json.dumps(redirect_map, sort_keys=True)};
    var rewrites = {json.dumps(rewrite_map, sort_keys=True)};
    var statuses = {json.dumps(status_map, sort_keys=True)};

    if (maintenance !== null) {{
        return maintenance;
    }}

    if (expectedAuth !== null) {{
        var auth = request.headers.authorization;
        if (auth === undefined || auth.value !== 'Basic ' + expectedAuth) {{
            return {{
                statusCode: 401,
                statusDescription: 'Unauthorized',
                headers: {{
                    'www-authenticate': {{value: 'Basic realm="SCRAM"'}},
                    'content-type': {{value: 'text/plain; charset=utf-8'}},
                    'cache-control': {{value: 'no-store'}}
                }},
                body: 'Authentication required'
            }};
        }}
    }}

    if (redirects[request.uri] !== undefined) {{
        return {{
            statusCode: statuses[request.uri],
            headers: {{
                'location': {{value: redirects[request.uri]}},
                'cache-control': {{value: 'no-store'}}
            }}
        }};
    }}

    if (rewrites[request.uri] !== undefined) {{
        request.uri = rewrites[request.uri];
    }}

    return request;
}}
"""


def _router_function_name(bucket: str) -> str:
    """Return a stable, valid CloudFront Function name for a bucket."""
    digest = hashlib.sha256(bucket.encode()).hexdigest()[:8]
    safe = ''.join(c if c.isalnum() or c == '-' else '-' for c in bucket)[:32]
    return f'SCRAM-{safe}-{digest}-router'


def _function_associations(function_arn: Optional[str]) -> Dict:
    """Build the CloudFront FunctionAssociations config."""
    if not function_arn:
        return {'Quantity': 0}
    return {
        'Quantity': 1,
        'Items': [{
            'FunctionARN': function_arn,
            'EventType': 'viewer-request',
        }],
    }


def _find_router_function(session: boto3.Session,
                          bucket: str) -> Optional[str]:
    """Find the live SCRAM router function ARN for a bucket, if any."""
    name = _router_function_name(bucket)
    try:
        cloudfront_client = session.client('cloudfront')
        marker = None
        while True:
            kwargs = {}
            if marker:
                kwargs['Marker'] = marker
            response = cloudfront_client.list_functions(**kwargs)
            listing = response.get('FunctionList', {})
            for item in listing.get('Items', []):
                if item.get('Name') == name and \
                        item.get('FunctionMetadata', {}).get('Stage') == 'LIVE':
                    return item['FunctionMetadata']['FunctionARN']
            if not listing.get('IsTruncated'):
                return None
            marker = listing.get('NextMarker')
            if not marker:
                return None
    except Exception:
        return None


def _ensure_router_function(session: boto3.Session, bucket: str,
                            code: Optional[str]) -> Tuple[bool, Optional[str]]:
    """Create or update the router function.

    Returns (managed, arn). managed is False when a function is configured but
    could not be created/updated, so callers leave any existing association
    alone. When no function is configured, managed is True and arn is None so
    reconciliation can remove a stale association.
    """
    from botocore.exceptions import ClientError

    if not code:
        # Only manage/remove an association if it points at a function SCRAM
        # created. Never remove a function belonging to someone else.
        existing_arn = _find_router_function(session, bucket)
        if existing_arn:
            if DRY_RUN:
                plan(f"remove CloudFront router association for {bucket}")
            return True, None
        return False, None

    if DRY_RUN:
        plan(f"create/update CloudFront router function for {bucket}")
        return True, 'DRYRUN-FUNCTION-ARN'

    cloudfront_client = session.client('cloudfront')
    name = _router_function_name(bucket)
    config = {
        'Comment': f'SCRAM router for {bucket}',
        'Runtime': 'cloudfront-js-2.0',
    }
    code_bytes = code.encode()

    try:
        live = cloudfront_client.get_function(Name=name, Stage='LIVE')
        current = live.get('FunctionCode', b'')
        if isinstance(current, bytes):
            current = current.decode()
        if current == code:
            success(f"CloudFront router function found {name}")
            return True, live['FunctionSummary']['FunctionMetadata']['FunctionARN']

        development = cloudfront_client.describe_function(
            Name=name, Stage='DEVELOPMENT'
        )
        response = cloudfront_client.update_function(
            Name=name,
            IfMatch=development['ETag'],
            FunctionConfig=config,
            FunctionCode=code_bytes,
        )
        etag = response['ETag']
        action = 'updated'
    except ClientError as e:
        code_name = e.response.get('Error', {}).get('Code')
        if code_name not in ('NoSuchFunction', 'NoSuchResource', '404'):
            failure("CloudFront router function")
            progress(f"    Error: {str(e)}")
            return False, None
        try:
            response = cloudfront_client.create_function(
                Name=name,
                FunctionConfig=config,
                FunctionCode=code_bytes,
            )
            etag = response['ETag']
            action = 'created'
        except Exception as e:
            failure("CloudFront router function")
            progress(f"    Error: {str(e)}")
            return False, None
    except Exception as e:
        failure("CloudFront router function")
        progress(f"    Error: {str(e)}")
        return False, None

    try:
        published = cloudfront_client.publish_function(Name=name, IfMatch=etag)
        arn = published['FunctionSummary']['FunctionMetadata']['FunctionARN']
        success(f"CloudFront router function {action} {name}")
        return True, arn
    except Exception as e:
        failure("CloudFront router function publish")
        progress(f"    Error: {str(e)}")
        return False, None


def _waf_name(bucket: str, suffix: str) -> str:
    digest = hashlib.sha256(bucket.encode()).hexdigest()[:8]
    safe = ''.join(c if c.isalnum() or c == '-' else '-' for c in bucket)[:40]
    return f'SCRAM-{safe}-{digest}-{suffix}'


def _ensure_ip_set(waf_client, name: str, addresses: List[str],
                   version: str) -> Optional[str]:
    """Find or update an IP set, returning its ARN."""
    from botocore.exceptions import ClientError

    try:
        marker = None
        while True:
            kwargs = {'Scope': 'CLOUDFRONT', 'Limit': 100}
            if marker:
                kwargs['NextMarker'] = marker
            response = waf_client.list_ip_sets(**kwargs)
            for item in response.get('IPSets', []):
                if item['Name'] == name:
                    current = waf_client.get_ip_set(
                        Name=name, Scope='CLOUDFRONT', Id=item['Id']
                    )
                    ip_set = current['IPSet']
                    if set(ip_set.get('Addresses', [])) != set(addresses):
                        waf_client.update_ip_set(
                            Name=name,
                            Scope='CLOUDFRONT',
                            Id=item['Id'],
                            LockToken=current['LockToken'],
                            Addresses=addresses,
                        )
                        success(f"WAF IP set updated {name}")
                    else:
                        success(f"WAF IP set found {name}")
                    return ip_set['ARN']
            if not response.get('NextMarker'):
                break
            marker = response['NextMarker']
    except ClientError as e:
        failure("WAF IP set lookup")
        progress(f"    Error: {str(e)}")
        return None

    try:
        response = waf_client.create_ip_set(
            Name=name,
            Scope='CLOUDFRONT',
            Description='SCRAM IP allowlist',
            IPAddressVersion=version,
            Addresses=addresses,
        )
        success(f"WAF IP set created {name}")
        return response['Summary']['ARN']
    except Exception as e:
        failure("WAF IP set creation")
        progress(f"    Error: {str(e)}")
        return None


def _ensure_waf_web_acl(session: boto3.Session, bucket: str,
                        cidrs: List[str]) -> Tuple[bool, Optional[str]]:
    """Create or update a CloudFront-scoped WAF web ACL for an IP allowlist.

    Returns (managed, arn). managed is False when the WAF API failed, so the
    caller leaves any existing association alone.
    """
    if not cidrs:
        return True, None

    if DRY_RUN:
        plan(f"create/update WAF IP allowlist for {bucket}")
        return True, 'DRYRUN-WAF-ARN'

    try:
        waf_client = session.client('wafv2', region_name='us-east-1')
    except Exception as e:
        failure("WAF client")
        progress(f"    Error: {str(e)}")
        return False, None

    networks = [ipaddress.ip_network(cidr, strict=False) for cidr in cidrs]
    ipv4 = sorted({str(net) for net in networks if net.version == 4})
    ipv6 = sorted({str(net) for net in networks if net.version == 6})

    ip_set_arns = []
    for version, addresses, suffix in (
            ('IPV4', ipv4, 'ipv4'), ('IPV6', ipv6, 'ipv6')):
        if not addresses:
            continue
        arn = _ensure_ip_set(
            waf_client, _waf_name(bucket, f'allow-{suffix}'), addresses, version
        )
        if not arn:
            return False, None
        ip_set_arns.append(arn)

    rules = []
    for priority, arn in enumerate(ip_set_arns):
        rules.append({
            'Name': f'SCRAM-AllowIPs-{priority}',
            'Priority': priority,
            'Statement': {'IPSetReferenceStatement': {'ARN': arn}},
            'Action': {'Allow': {}},
            'VisibilityConfig': {
                'SampledRequestsEnabled': True,
                'CloudWatchMetricsEnabled': True,
                'MetricName': f'SCRAMAllowedIPs{priority}',
            },
        })

    name = _waf_name(bucket, 'webacl')
    visibility = {
        'SampledRequestsEnabled': True,
        'CloudWatchMetricsEnabled': True,
        'MetricName': 'SCRAMWebACL',
    }
    default_action = {'Block': {}}

    try:
        marker = None
        while True:
            kwargs = {'Scope': 'CLOUDFRONT', 'Limit': 100}
            if marker:
                kwargs['NextMarker'] = marker
            response = waf_client.list_web_acls(**kwargs)
            for item in response.get('WebACLs', []):
                if item['Name'] != name:
                    continue
                current = waf_client.get_web_acl(
                    Name=name, Scope='CLOUDFRONT', Id=item['Id']
                )
                waf_client.update_web_acl(
                    Name=name,
                    Scope='CLOUDFRONT',
                    Id=item['Id'],
                    LockToken=current['LockToken'],
                    DefaultAction=default_action,
                    Rules=rules,
                    VisibilityConfig=visibility,
                )
                success(f"WAF web ACL updated {name}")
                return True, item['ARN']
            if not response.get('NextMarker'):
                break
            marker = response['NextMarker']
    except Exception as e:
        failure("WAF web ACL lookup/update")
        progress(f"    Error: {str(e)}")
        return False, None

    try:
        response = waf_client.create_web_acl(
            Name=name,
            Scope='CLOUDFRONT',
            DefaultAction=default_action,
            Rules=rules,
            VisibilityConfig=visibility,
            Description='SCRAM IP allowlist',
        )
        success(f"WAF web ACL created {name}")
        return True, response['Summary']['ARN']
    except Exception as e:
        failure("WAF web ACL creation")
        progress(f"    Error: {str(e)}")
        return False, None


def cloudfront_response_headers_policy(session: boto3.Session, bucket: str,
                                       settings: Dict) -> Optional[str]:
    """Find, update, or create the ResponseHeadersPolicy for security headers.

    A policy created by an earlier SCRAM run is reconciled with the current
    settings so changing scram.toml doesn't silently do nothing. Unmanaged
    fields on the policy are preserved. Returns the policy id, or None if the
    API is unavailable (in which case the distribution is still created, just
    without the managed header policy).
    """
    cloudfront_client = session.client('cloudfront')
    policy_name = f'SCRAM-{bucket}'
    desired = _security_headers_config(policy_name, settings)
    desired_security = desired['SecurityHeadersConfig']

    try:
        for item in _iter_response_headers_policies(cloudfront_client):
            policy = item.get('ResponseHeadersPolicy', {})
            cfg = policy.get('ResponseHeadersPolicyConfig', {})
            if cfg.get('Name') != policy_name:
                continue

            policy_id = policy['Id']
            if cfg.get('SecurityHeadersConfig') == desired_security:
                success("CloudFront response headers policy found")
                return policy_id

            if DRY_RUN:
                plan(f"update CloudFront response headers policy {policy_name}")
                return policy_id

            if not confirm(f"Update CloudFront response headers policy {policy_name}?"):
                failure("CloudFront response headers policy (not confirmed)")
                return policy_id

            try:
                current = cloudfront_client.get_response_headers_policy_config(
                    Id=policy_id
                )
                merged = dict(current['ResponseHeadersPolicyConfig'])
                merged['SecurityHeadersConfig'] = desired_security
                merged['Comment'] = desired['Comment']
                cloudfront_client.update_response_headers_policy(
                    Id=policy_id,
                    IfMatch=current['ETag'],
                    ResponseHeadersPolicyConfig=merged,
                )
                success("CloudFront response headers policy updated")
            except Exception as e:
                failure("CloudFront response headers policy update")
                progress(f"    Error: {str(e)} (continuing with existing policy)")
            return policy_id
    except Exception as e:
        progress(f"    Warning: could not list response headers policies: {str(e)}")

    if DRY_RUN:
        plan(f"create CloudFront response headers policy {policy_name}")
        return 'DRYRUN-RHP'

    try:
        response = cloudfront_client.create_response_headers_policy(
            ResponseHeadersPolicyConfig=desired
        )
        policy_id = response['ResponseHeadersPolicy']['Id']
        success("CloudFront response headers policy created")
        return policy_id
    except Exception as e:
        failure("CloudFront response headers policy")
        progress(f"    Error: {str(e)} (continuing without a managed header policy)")
        return None


# Create a cloudfront distribution
def cloudfront(session: boto3.Session, domains: List[str], cert_arn: str,
               spa: bool = False, security_headers: Optional[Dict] = None,
               price_class: str = 'PriceClass_All',
               bucket: Optional[str] = None,
               compress: bool = False,
               error_pages: Optional[Dict] = None,
               router_code: Optional[str] = None,
               web_acl_id: Optional[str] = None,
               manage_waf: bool = False) -> Optional[str]:
    """Create a CloudFront distribution for the domains.
    
    Args:
        session: AWS boto3 session
        domains: List of domains to create distribution for
        cert_arn: ACM certificate ARN
        spa: If True, route 403/404 to /index.html with 200 (single-page app).
        security_headers: Settings dict for the response headers policy, or None
            to use DEFAULT_SECURITY_HEADERS.
        price_class: CloudFront price class (PriceClass_All/200/100).
        bucket: Content bucket name (defaults to the first domain).
        compress: Enable CloudFront gzip/brotli compression.
        error_pages: Map of HTTP error code to custom page path.
        router_code: CloudFront Function source for redirects/auth/
            maintenance, or None to remove it.
        web_acl_id: WAF web ACL ARN to associate, or None to remove.
        manage_waf: Whether WAF association is managed by this config.
        
    Returns:
        Distribution ID if successful, None otherwise
    """
    cloudfront_client = session.client('cloudfront')
    s3_bucket = bucket or domains[0]

    # Ensure the router function exists even when the distribution is reused,
    # so changing redirects/maintenance/auth in config takes effect.
    router_managed, router_arn = _ensure_router_function(
        session, s3_bucket, router_code
    )

    dist_id = cloudfront_distribution(session, domains)

    if dist_id:
        # Reused distributions still need their managed settings reconciled;
        # otherwise changing scram.toml after the first setup is a no-op.
        header_settings = (security_headers if security_headers is not None
                           else DEFAULT_SECURITY_HEADERS)
        headers_policy_id = cloudfront_response_headers_policy(
            session, bucket or domains[0], header_settings
        )
        cloudfront_reconcile(
            session, dist_id, price_class=price_class,
            spa=spa, headers_policy_id=headers_policy_id,
            compress=compress, error_pages=error_pages,
            router_function_arn=router_arn,
            manage_router=router_managed,
            web_acl_id=web_acl_id, manage_waf=manage_waf,
        )
        return dist_id
    

    # Create (or find) an Origin Access Control so CloudFront can read the
    # private S3 bucket. Required for the bucket policy to actually work.
    oac_id = cloudfront_oac(session, s3_bucket)
    if not oac_id:
        failure("CloudFront Distribution creation")
        progress("    Error: could not obtain an Origin Access Control")
        return None

    # Find or create a response headers policy for security headers.
    header_settings = security_headers if security_headers is not None else DEFAULT_SECURITY_HEADERS
    headers_policy_id = cloudfront_response_headers_policy(session, s3_bucket, header_settings)

    # Create distribution configuration
    distribution_config = {
        'CallerReference': str(uuid.uuid4()),  # Unique string
        'Aliases': {
            'Quantity': len(domains),
            'Items': domains
        },
        'DefaultRootObject': 'index.html',
        'Origins': {
            'Quantity': 1,
            'Items': [{
                'Id': f'S3-{s3_bucket}',
                'DomainName': f'{s3_bucket}.s3.amazonaws.com',
                'OriginAccessControlId': oac_id,
                'S3OriginConfig': {
                    # Must be empty when using OAC (OAI and OAC are mutually exclusive)
                    'OriginAccessIdentity': ''
                }
            }]
        },
        'DefaultCacheBehavior': {
            'TargetOriginId': f'S3-{s3_bucket}',
            'ForwardedValues': {
                'QueryString': False,
                'Cookies': {'Forward': 'none'}
            },
            'TrustedSigners': {
                'Enabled': False,
                'Quantity': 0
            },
            'ViewerProtocolPolicy': 'redirect-to-https',
            'MinTTL': 0,
            'DefaultTTL': 2592000,  # 30 days for CloudFront
            'MaxTTL': 31536000,  # 1 year
            'Compress': compress,
            **({'ResponseHeadersPolicyId': headers_policy_id} if headers_policy_id else {}),
            **({'FunctionAssociations': _function_associations(router_arn)}
               if router_managed else {})
        },
        'CacheBehaviors': {'Quantity': 0},
        'CustomErrorResponses': _custom_error_responses(spa, error_pages),
        'Comment': f'Distribution for {", ".join(domains)}',
        'Enabled': True,
        'PriceClass': price_class,
        'ViewerCertificate': {
            'ACMCertificateArn': cert_arn,
            'SSLSupportMethod': 'sni-only',
            'MinimumProtocolVersion': 'TLSv1.2_2021'
        },
        'HttpVersion': 'http2and3',
        'IsIPV6Enabled': True,
        **({'WebACLId': web_acl_id} if manage_waf and web_acl_id else {})
    }

    if DRY_RUN:
        plan(f"create CloudFront distribution for {', '.join(domains)}")
        return 'DRYRUN-DIST'

    try:
        # Create the distribution
        response = cloudfront_client.create_distribution(
            DistributionConfig=distribution_config
        )

        dist_id = response['Distribution']['Id']
        success(f"CloudFront Distribution {dist_id} created")

    except Exception as e:
        failure("CloudFront Distribution creation")
        progress(f"    Error: {str(e)}")
        return None
    
    # Wait for distribution to be fully deployed
    progress("Waiting for CloudFront distribution to be fully deployed...")
    
    max_attempts = 300  # 10 minutes maximum
    attempts = 0
        
    while attempts < max_attempts:
        dist_details = cloudfront_client.get_distribution(Id=dist_id)
        deployment_status = dist_details['Distribution']['Status']
            
        if deployment_status == 'Deployed':
            success("CloudFront distribution is fully deployed")
            return dist_id
            
        # Show progress every 30 seconds
        if attempts % 15 == 0:  # 15 attempts = 30 seconds (15 * 2 seconds)
            progress(f"    Still deploying... (attempt {attempts + 1}/{max_attempts})")
            
        attempts += 1
        time.sleep(2)  # Wait 2 seconds between checks
        
    failure("CloudFront distribution deployment timed out after 10 minutes")

    return dist_id

def cloudfront_reconcile(session: boto3.Session, dist_id: str,
                         price_class: Optional[str] = None,
                         spa: Optional[bool] = None,
                         headers_policy_id: Optional[str] = None,
                         compress: Optional[bool] = None,
                         error_pages: Optional[Dict] = None,
                         router_function_arn: Optional[str] = None,
                         manage_router: bool = False,
                         web_acl_id: Optional[str] = None,
                         manage_waf: bool = False) -> None:
    """Reconcile managed settings on an existing distribution.

    SCRAM reuses an existing distribution rather than recreating it, so config
    changed out-of-band (or in SCRAM's own defaults) can drift. This compares
    the fields SCRAM manages, confirms any change, and applies it in a single
    update_distribution call.

    Args:
        session: AWS boto3 session
        dist_id: Distribution to reconcile
        price_class: Desired CloudFront price class, or None to leave alone
        spa: Desired SPA mode, or None to leave custom error responses alone
        headers_policy_id: Desired response headers policy id, or None to
            leave the association alone
        compress: Desired compression setting, or None to leave it alone
        error_pages: Custom error page mapping, or None to leave it alone
        router_function_arn: Desired router function ARN, or None to remove
        manage_router: Whether the router association is managed here
        web_acl_id: Desired WAF web ACL ARN, or None to remove
        manage_waf: Whether the WAF association is managed here
    """
    if (price_class is None and spa is None and headers_policy_id is None
            and compress is None and error_pages is None
            and not manage_router and not manage_waf):
        return

    if DRY_RUN and dist_id.startswith('DRYRUN'):
        plan(f"reconcile CloudFront distribution {dist_id}")
        return

    cloudfront_client = session.client('cloudfront')
    try:
        current = cloudfront_client.get_distribution_config(Id=dist_id)
    except Exception as e:
        progress(f"    Could not read distribution config for drift check: {str(e)}")
        return

    config = current['DistributionConfig']
    etag = current['ETag']
    drift = []

    if price_class is not None and config.get('PriceClass') != price_class:
        drift.append(f"PriceClass {config.get('PriceClass')} -> {price_class}")
        config['PriceClass'] = price_class

    if headers_policy_id is not None:
        behavior = config.setdefault('DefaultCacheBehavior', {})
        current_policy = behavior.get('ResponseHeadersPolicyId')
        if current_policy != headers_policy_id:
            drift.append(
                f"ResponseHeadersPolicyId {current_policy} -> {headers_policy_id}"
            )
            behavior['ResponseHeadersPolicyId'] = headers_policy_id

    if spa is not None or error_pages is not None:
        desired_errors = _custom_error_responses(bool(spa), error_pages)
        if config.get('CustomErrorResponses') != desired_errors:
            drift.append("custom error responses")
            config['CustomErrorResponses'] = desired_errors

    if compress is not None:
        behavior = config.setdefault('DefaultCacheBehavior', {})
        current_compress = bool(behavior.get('Compress', False))
        if current_compress != compress:
            drift.append(f"compression {current_compress} -> {compress}")
            behavior['Compress'] = compress

    if manage_router:
        behavior = config.setdefault('DefaultCacheBehavior', {})
        desired_association = _function_associations(router_function_arn)
        current_association = behavior.get('FunctionAssociations', {'Quantity': 0})
        if current_association != desired_association:
            drift.append("router function association")
            behavior['FunctionAssociations'] = desired_association

    if manage_waf:
        current_waf = config.get('WebACLId', '')
        desired_waf = web_acl_id or ''
        if current_waf != desired_waf:
            drift.append(f"WAF web ACL {current_waf or '(none)'} -> {desired_waf or '(none)'}")
            if desired_waf:
                config['WebACLId'] = desired_waf
            else:
                config.pop('WebACLId', None)

    if not drift:
        success("CloudFront distribution config in sync")
        return

    for change in drift:
        progress(f"    {change}")

    if DRY_RUN:
        plan(f"update CloudFront distribution {dist_id} managed settings")
        return

    if not confirm(f"Update distribution {dist_id} managed settings?"):
        failure("CloudFront distribution reconcile (not confirmed)")
        return

    try:
        cloudfront_client.update_distribution(
            Id=dist_id, IfMatch=etag, DistributionConfig=config
        )
        success("CloudFront distribution reconciled")
    except Exception as e:
        failure("CloudFront distribution reconcile")
        progress(f"    Error: {str(e)}")


def cloudfront_logging(session: boto3.Session, log_bucket: str, dist_id: str) -> None:
    """Enable CloudFront logging to S3 bucket.
    
    Args:
        session: AWS boto3 session
        log_bucket: Name of the S3 bucket for logs
        dist_id: CloudFront distribution ID
    """
    # CloudFront vended access-log delivery is configured in us-east-1,
    # independently of the session's default region.
    cloudwatch_client = session.client('logs', region_name='us-east-1')
    
    account_id = session.client('sts').get_caller_identity()['Account']
    
    try:
        for delivery in cloudwatch_client.describe_deliveries()['deliveries']:
            if delivery['deliverySourceName'] == f'SCRAM-cloudfront-{dist_id}':
                success(f"CloudFront logging enabled for distribution {dist_id}")
                return

    except Exception as e:
        progress(f"    Error: {str(e)}")
        pass

    if DRY_RUN:
        plan(f"enable CloudFront logging for distribution {dist_id}")
        return

    try:
        # Create a delivery source for CloudFront logs
        response = cloudwatch_client.put_delivery_source(
            name=f'SCRAM-cloudfront-{dist_id}',
            resourceArn=f'arn:aws:cloudfront::{account_id}:distribution/{dist_id}',
            logType='ACCESS_LOGS'
        )
        
        # Create a delivery destination for the S3 bucket
        progress(f"log delivery source {dist_id}")

        destination =cloudwatch_client.put_delivery_destination(
            name=f'SCRAM-cloudfront-{dist_id}-s3',
            outputFormat='w3c',
            deliveryDestinationConfiguration={
                'destinationResourceArn': f'arn:aws:s3:::{log_bucket}'
            }
        )

        destination_arn = destination['deliveryDestination']['arn']

        # Link the source to the destination
        cloudwatch_client.create_delivery(
            deliverySourceName=f'SCRAM-cloudfront-{dist_id}',
            deliveryDestinationArn=destination_arn
        )
        
        success(f"CloudFront logging enabled for distribution {dist_id}")
        
    except Exception as e:
        failure("CloudFront logging configuration")
        progress(f"    Error: {str(e)}")

def cloudfront_domain(session: boto3.Session, dist_id: str) -> Optional[str]:
    """Get the target domain for a CloudFront distribution.
    
    Args:
        session: AWS boto3 session
        dist_id: CloudFront distribution ID
        
    Returns:
        The distribution's domain name if found, None otherwise
    """
    cloudfront_client = session.client('cloudfront')
    
    try:
        response = cloudfront_client.get_distribution(Id=dist_id)
        domain = response['Distribution']['DomainName']
        success(f"CloudFront distribution domain for {dist_id}")
        return domain
    except Exception as e:
        failure(f"CloudFront distribution domain for {dist_id}")
        progress(f"    Error: {str(e)}")
        return None 

def _alias_upsert_is_safe(route53_client, hosted_zone_id: str, domain: str,
                          record_type: str, target_domain: str) -> bool:
    """Decide whether upserting an alias record is safe without confirmation.

    Principle 1 (Safe): we must not silently replace a live record that points
    somewhere else. This reads the existing record for (name, type) and:
      - returns True if no such record exists (nothing to break), or if it
        already points at our CloudFront target (idempotent no-op);
      - otherwise prompts the user, returning their decision.
    """
    fqdn = domain.rstrip('.') + '.'
    try:
        existing = route53_client.list_resource_record_sets(
            HostedZoneId=hosted_zone_id,
            StartRecordName=domain,
            StartRecordType=record_type,
            MaxItems='1'
        )
    except Exception as e:
        # If we can't read the current state, be conservative and ask.
        progress(f"    Could not read existing {record_type} record for {domain}: {str(e)}")
        return confirm(f"Proceed with updating the {record_type} record for {domain}?")

    for rrset in existing.get('ResourceRecordSets', []):
        if rrset.get('Name') != fqdn or rrset.get('Type') != record_type:
            continue

        # An alias record already exists for this name/type.
        alias = rrset.get('AliasTarget', {})
        current_target = alias.get('DNSName', '').rstrip('.')
        if current_target == target_domain.rstrip('.'):
            # Already points at our distribution: idempotent, no change.
            return True

        # Points somewhere else (alias or plain record): this would overwrite
        # live config. Require explicit confirmation.
        if alias:
            progress(f"    {domain} {record_type} already aliases {current_target}")
        else:
            values = [r.get('Value') for r in rrset.get('ResourceRecords', [])]
            progress(f"    {domain} {record_type} already resolves to {', '.join(values)}")
        return confirm(
            f"Overwrite the existing {record_type} record for {domain} "
            f"to point at CloudFront ({target_domain})?"
        )

    # No existing record of this name/type: safe to create.
    return True


def route53_aliases(session: boto3.Session, hosted_zones: Dict[str, Dict],
                    domains_to_parents: Dict[str, str], dist_id: str) -> None:
    """Create Route 53 aliases for the domains.

    Args:
        session: AWS boto3 session
        hosted_zones: Dictionary of hosted zones
        domains_to_parents: Dictionary mapping domains to their parent domains
        dist_id: CloudFront distribution ID
    """
    route53_client = session.client('route53')

    # In dry-run setup there is no real distribution to look up yet.
    if DRY_RUN and isinstance(dist_id, str) and dist_id.startswith('DRYRUN'):
        target_domain = 'DRYRUN-CLOUDFRONT-DOMAIN'
    else:
        target_domain = cloudfront_domain(session, dist_id)

    if not target_domain:
        failure("Failed to get CloudFront distribution domain")
        return

    # Phase 1: issue every domain's alias UPSERT, collecting change ids. We
    # don't wait between domains here — the waits happen together afterwards.
    pending_changes = []
    for domain, parent in domains_to_parents.items():
        zone = hosted_zones.get(parent)

        if not zone:
            if DRY_RUN:
                plan(f"upsert 2 alias record(s) for {domain} in hosted zone "
                     f"{parent} -> {target_domain}")
                continue
            failure(f"Route53 aliases for {domain}")
            progress(f"    Error: no hosted zone for {parent}")
            continue

        hosted_zone_id = zone['Id']

        if DRY_RUN:
            plan(f"upsert 2 alias record(s) for {domain} -> {target_domain}")
            continue

        # Safety check each record type before overwriting live DNS.
        changes = []
        for record_type in ('A', 'AAAA'):
            if _alias_upsert_is_safe(route53_client, hosted_zone_id, domain,
                                     record_type, target_domain):
                changes.append({
                    'Action': 'UPSERT',
                    'ResourceRecordSet': {
                        'Name': domain,
                        'Type': record_type,
                        'AliasTarget': {
                            'HostedZoneId': 'Z2FDTNDATAQYW2',
                            'DNSName': target_domain,
                            'EvaluateTargetHealth': False
                        }
                    }
                })
            else:
                failure(f"Skipped {record_type} record for {domain} (not confirmed)")

        if not changes:
            continue

        change = route53_client.change_resource_record_sets(
            HostedZoneId=hosted_zone_id,
            ChangeBatch={'Changes': changes}
        )

        success(f"Route53 aliases created for {domain}")
        pending_changes.append(
            (change.get('ChangeInfo', {}).get('Id'), f"alias records for {domain}")
        )

    # Phase 2: wait for all the alias changes to propagate concurrently.
    _wait_for_route53_changes(route53_client, pending_changes)


def calculate_file_checksum(file_path: pathlib.Path) -> str:
    """Calculate SHA256 checksum of a file.
    
    Args:
        file_path: Path to the file
        
    Returns:
        SHA256 checksum as a hex string
    """
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        # Read the file in chunks to handle large files
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

# Files and directories that must never be published to the website. These are
# operational/secret-bearing files, not site content.
DEFAULT_EXCLUDED_DIRS = frozenset({
    '.git', '.hg', '.svn', '__pycache__', 'node_modules',
    '.venv', 'venv', '.tox', '.mypy_cache', '.pytest_cache',
    '.scram',
})
DEFAULT_EXCLUDED_FILES = frozenset({
    'scram.toml', 'aliases', '.scramignore', '.DS_Store',
})
IGNORE_FILE = '.scramignore'
HIDDEN_ALLOWED_DIRS = frozenset({'.well-known'})

# Configured by main() before any scan. Kept as module state because the same
# selection must be used by sync, prune, and verification.
SCAN_EXCLUDED_FILES: Set[str] = set(DEFAULT_EXCLUDED_FILES)
SCAN_INCLUDE_HIDDEN = False


def configure_file_scan(config_path: Optional[str] = None,
                        include_hidden: bool = False) -> None:
    """Configure which local files are eligible for publishing.

    The config file is excluded even when it has a non-default name, and hidden
    files are excluded by default (with .well-known as the public exception).
    """
    global SCAN_EXCLUDED_FILES, SCAN_INCLUDE_HIDDEN

    SCAN_EXCLUDED_FILES = set(DEFAULT_EXCLUDED_FILES)
    SCAN_INCLUDE_HIDDEN = bool(include_hidden)

    if not config_path:
        return

    try:
        relative = pathlib.Path(config_path).resolve().relative_to(
            pathlib.Path.cwd().resolve()
        )
    except (OSError, ValueError):
        return

    if relative.parts:
        SCAN_EXCLUDED_FILES.add(relative.as_posix())


def _load_ignore_patterns(directory: pathlib.Path) -> List[str]:
    """Read .scramignore, returning glob patterns (blank lines/comments out)."""
    ignore_path = directory / IGNORE_FILE
    try:
        lines = ignore_path.read_text().splitlines()
    except FileNotFoundError:
        return []
    except OSError as e:
        progress(f"    Warning: could not read {IGNORE_FILE}: {str(e)}")
        return []

    return [line.strip() for line in lines
            if line.strip() and not line.lstrip().startswith('#')]


def _matches_ignore(relative_path: str, name: str, is_dir: bool,
                    patterns: List[str]) -> bool:
    """Return True if a relative path matches a .scramignore glob."""
    for raw_pattern in patterns:
        pattern = raw_pattern.strip().lstrip('/')
        if not pattern:
            continue
        if pattern.endswith('/'):
            pattern = pattern.rstrip('/')
        if not pattern:
            continue

        # Match the whole relative path or a basename (so "*.log" works at
        # any depth). Directory patterns also match everything underneath.
        if (fnmatch.fnmatch(relative_path, pattern) or
                fnmatch.fnmatch(name, pattern) or
                fnmatch.fnmatch(relative_path, pattern + '/*')):
            return True
        if is_dir and fnmatch.fnmatch(relative_path + '/', pattern + '/'):
            return True
    return False


def build_local_checksum_map(directory: pathlib.Path,
                             include_hidden: Optional[bool] = None,
                             extra_ignore_patterns: Optional[List[str]] = None) -> Dict[str, str]:
    """Recursively build a map of publishable file paths to SHA256 checksums.

    Operational files (VCS metadata, virtualenvs, SCRAM config, .scramignore,
    dotfiles) are excluded by default so they can never be published by
    accident. .well-known is the one hidden directory that is public by
    convention. Additional glob exclusions can be listed in .scramignore.

    Args:
        directory: Root directory to scan
        include_hidden: Override the module-level hidden-file setting
        extra_ignore_patterns: Additional .scramignore-style globs

    Returns:
        Dictionary mapping relative file paths to their checksums
    """
    if include_hidden is None:
        include_hidden = SCAN_INCLUDE_HIDDEN

    ignore_patterns = _load_ignore_patterns(directory)
    if extra_ignore_patterns:
        ignore_patterns.extend(extra_ignore_patterns)

    checksum_map = {}

    def process_directory(current_dir: pathlib.Path) -> None:
        try:
            items = list(current_dir.iterdir())
        except OSError as e:
            progress(f"    Warning: could not read directory {current_dir}: {str(e)}")
            return

        for item in items:
            try:
                relative_path = item.relative_to(directory).as_posix()
                name = item.name

                if item.is_dir():
                    # Never follow directory symlinks: cycles would recurse
                    # forever and a symlink could escape the site directory.
                    if item.is_symlink():
                        continue
                    if name in DEFAULT_EXCLUDED_DIRS:
                        continue
                    if (not include_hidden and name.startswith('.') and
                            name not in HIDDEN_ALLOWED_DIRS):
                        continue
                    if _matches_ignore(relative_path, name, True, ignore_patterns):
                        continue
                    process_directory(item)
                    continue

                if not item.is_file():
                    continue

                is_public_hidden = relative_path.startswith('.well-known/')
                if (not include_hidden and name.startswith('.') and
                        not is_public_hidden):
                    continue

                # SCRAM's own config/aliases are operational files. Match the
                # configured path exactly, and .DS_Store anywhere.
                if relative_path in SCAN_EXCLUDED_FILES or name == '.DS_Store':
                    continue

                if _matches_ignore(relative_path, name, False, ignore_patterns):
                    continue

                checksum_map[relative_path] = calculate_file_checksum(item)
            except OSError as e:
                progress(f"    Warning: could not read {item}: {str(e)}")

    process_directory(directory)
    return checksum_map

def get_s3_sync_state(s3_client, bucket: str,
                      prefix: str = '') -> Dict[str, Dict[str, str]]:
    """Get the checksum and cache settings SCRAM stored for S3 objects.

    Keys are returned relative to prefix, so the same local path can be
    compared against either a normal sync or a release prefix.

    Args:
        s3_client: AWS S3 client
        bucket: Name of the S3 bucket
        prefix: Only inspect keys under this prefix

    Returns:
        Dictionary mapping relative keys to {'sha256', 'cache_control'}
    """
    state = {}
    paginator = s3_client.get_paginator('list_objects_v2')
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get('Contents', []):
            full_key = obj['Key']
            if prefix and not full_key.startswith(prefix):
                continue
            relative_key = full_key[len(prefix):] if prefix else full_key
            if not relative_key:
                continue
            try:
                response = s3_client.head_object(Bucket=bucket, Key=full_key)
                metadata = response.get('Metadata', {})
                checksum = metadata.get('sha256', '')
                if checksum:
                    state[relative_key] = {
                        'sha256': checksum,
                        'cache_control': metadata.get('cache-control', ''),
                    }
            except Exception as e:
                progress(f"    Error getting checksum for {full_key}: {str(e)}")
    return state


def get_s3_checksums(s3_client, bucket: str,
                     prefix: str = '') -> Dict[str, str]:
    """Get SHA256 checksums of all files in S3 bucket.

    Args:
        s3_client: AWS S3 client
        bucket: Name of the S3 bucket
        prefix: Only inspect keys under this prefix

    Returns:
        Dictionary mapping file paths to their checksums
    """
    state = get_s3_sync_state(s3_client, bucket, prefix)
    return {key: value['sha256'] for key, value in state.items()}


# Explicit content-type overrides for extensions mimetypes gets wrong or may
# not know depending on the platform's registry. These win over mimetypes.
_CONTENT_TYPE_OVERRIDES = {
    '.js': 'application/javascript',
    '.mjs': 'application/javascript',
    '.json': 'application/json',
    '.svg': 'image/svg+xml',
    '.webp': 'image/webp',
    '.avif': 'image/avif',
    '.woff': 'font/woff',
    '.woff2': 'font/woff2',
    '.ttf': 'font/ttf',
    '.otf': 'font/otf',
    '.ico': 'image/x-icon',
    '.wasm': 'application/wasm',
    '.map': 'application/json',
}

# Content types that should carry an explicit UTF-8 charset.
_TEXT_CONTENT_TYPES = {
    'text/html', 'text/css', 'text/plain', 'text/csv', 'text/markdown',
    'application/javascript', 'application/json', 'image/svg+xml', 'application/xml',
}


def _content_type_for(path: pathlib.Path) -> str:
    """Determine the Content-Type for a file.

    Prefers explicit overrides, then Python's mimetypes, falling back to
    application/octet-stream. Text types get an explicit UTF-8 charset so
    browsers
    render non-ASCII content correctly.
    """
    suffix = path.suffix.lower()
    content_type = _CONTENT_TYPE_OVERRIDES.get(suffix)
    if content_type is None:
        guessed, _ = mimetypes.guess_type(str(path))
        content_type = guessed or 'application/octet-stream'

    if content_type in _TEXT_CONTENT_TYPES:
        return f'{content_type}; charset=utf-8'
    return content_type


DEFAULT_CACHE_CONTROL = 'public, max-age=0, must-revalidate'


def _cache_control_for(relative_path: str, cache_rules: List[Dict]) -> str:
    """Return the Cache-Control value for a path.

    Rules are evaluated in order; the first matching glob wins. Paths are
    matched both with and without a leading slash, and by basename, so
    "*.html" and "/assets/*" both behave as expected.
    """
    name = relative_path.rsplit('/', 1)[-1]
    for rule in cache_rules:
        pattern = rule['pattern']
        if (fnmatch.fnmatch(relative_path, pattern) or
                fnmatch.fnmatch('/' + relative_path, pattern) or
                fnmatch.fnmatch(name, pattern)):
            max_age = int(rule['max_age'])
            value = f'public, max-age={max_age}'
            if max_age == 0:
                value += ', must-revalidate'
            if rule.get('immutable'):
                value += ', immutable'
            return value
    return DEFAULT_CACHE_CONTROL


# Populated by s3_sync so main() can fail the run after still invalidating any
# files that did upload successfully.
SYNC_FAILURES: List[str] = []


def s3_sync(session: boto3.Session, bucket: str, prefix: str = '',
            cache_rules: Optional[List[Dict]] = None) -> Set[str]:
    """Synchronize local files with S3 bucket using checksums.

    Only files selected by build_local_checksum_map() are published. Upload
    failures are recorded in SYNC_FAILURES and omitted from the returned set;
    main() turns that into a non-zero exit after invalidating successful
    uploads.

    Args:
        session: AWS boto3 session
        bucket: Name of the S3 bucket
        prefix: S3 key prefix (used for release deployments)
        cache_rules: Per-path cache rules from config

    Returns:
        Set of file paths that were uploaded (or would be in dry-run mode)
    """
    global SYNC_FAILURES
    SYNC_FAILURES = []

    s3_client = session.client('s3')
    cwd = pathlib.Path.cwd()
    cache_rules = cache_rules or []

    try:
        progress("Building local file checksums")
        local_checksums = build_local_checksum_map(cwd)
        progress("Getting S3 file checksums")
        s3_state = get_s3_sync_state(s3_client, bucket, prefix)
    except Exception as e:
        from botocore.exceptions import ClientError

        # In a dry-run, the bucket may be one of the resources that would be
        # created. Treat it as empty so the plan can show every upload.
        status_code = None
        error_code = None
        if isinstance(e, ClientError):
            status_code = e.response.get('ResponseMetadata', {}).get('HTTPStatusCode')
            error_code = e.response.get('Error', {}).get('Code')
        if DRY_RUN and (status_code == 404 or error_code in ('404', 'NoSuchBucket')):
            progress(f"    Bucket {bucket} does not exist yet; all files would be uploaded")
            s3_state = {}
        else:
            failure("S3 Sync")
            progress(f"    Error: {str(e)}")
            SYNC_FAILURES.append('(sync)')
            return set()

    # A local checksum or cache policy that differs from S3 needs an upload.
    files_to_upload = []
    for local_path, local_checksum in local_checksums.items():
        remote = s3_state.get(local_path, {})
        cache_control = _cache_control_for(local_path, cache_rules)
        if (remote.get('sha256') != local_checksum or
                remote.get('cache_control') != cache_control):
            files_to_upload.append(local_path)
    files_to_upload.sort()

    if not files_to_upload:
        success("All files are in sync with S3")
        return set()

    if DRY_RUN:
        for file_path in files_to_upload:
            plan(f"upload {prefix}{file_path}")
        return set(files_to_upload)

    uploaded = set()
    for file_path in files_to_upload:
        full_path = cwd / file_path
        content_type = _content_type_for(full_path)
        cache_control = _cache_control_for(file_path, cache_rules)
        key = prefix + file_path

        try:
            checksum = local_checksums[file_path]
            s3_client.upload_file(
                str(full_path),
                bucket,
                key,
                ExtraArgs={
                    'ContentType': content_type,
                    'CacheControl': cache_control,
                    'Metadata': {
                        'sha256': checksum,
                        'cache-control': cache_control,
                    }
                }
            )
            success(f"S3 Upload {key}")
            uploaded.add(file_path)
        except Exception as e:
            failure(f"S3 Upload {key}")
            progress(f"    Error: {str(e)}")
            SYNC_FAILURES.append(file_path)

    if SYNC_FAILURES:
        failure(f"S3 Sync completed with {len(SYNC_FAILURES)} failed upload(s)")
    else:
        success("S3 Sync Complete")

    return uploaded


# How long to wait, by default, after marking an object orphaned before it is
# eligible for deletion. This must cover the longest cache lifetime so that no
# browser or CloudFront edge can still be serving a reference to it.
PRUNE_DEFAULT_GRACE = 86400  # 1 day

# Tag key used to record when an orphaned object was first observed.
PRUNE_TAG_KEY = 'scram-orphaned-at'


def _get_object_tags(s3_client, bucket: str, key: str) -> Dict[str, str]:
    """Return an object's tag set as a {key: value} dict."""
    try:
        resp = s3_client.get_object_tagging(Bucket=bucket, Key=key)
        return {t['Key']: t['Value'] for t in resp.get('TagSet', [])}
    except Exception:
        return {}


def _set_object_tag(s3_client, bucket: str, key: str, tag_key: str, tag_value: str) -> None:
    """Set (merge) a single tag on an object, preserving existing tags."""
    tags = _get_object_tags(s3_client, bucket, key)
    tags[tag_key] = tag_value
    s3_client.put_object_tagging(
        Bucket=bucket,
        Key=key,
        Tagging={'TagSet': [{'Key': k, 'Value': v} for k, v in tags.items()]}
    )


def s3_prune(session: boto3.Session, bucket: str, dist_id: Optional[str] = None,
             grace_seconds: int = PRUNE_DEFAULT_GRACE,
             now: Optional[float] = None, prefix: str = '') -> Set[str]:
    """Safely remove S3 objects that no longer have a local counterpart.

    Uses a two-phase, cache-safe approach (Principle 1):

      1. Tag phase: an orphaned object (present in S3, absent locally) that is
         not yet tagged gets a 'scram-orphaned-at=<epoch>' tag. It is NOT
         deleted on this run, so any cached reference to it keeps working.
      2. Delete phase: an object whose orphan tag is older than grace_seconds
         is eligible for deletion. After the grace period every cache (browser
         and CloudFront, bounded by their TTLs) has had time to stop referring
         to it. Deletion is confirmed, performed, and the deleted paths are
         invalidated on CloudFront.

    If a file reappears locally, its orphan tag is cleared so it is no longer a
    deletion candidate.

    Args:
        session: AWS boto3 session
        bucket: Content bucket name
        dist_id: CloudFront distribution id (for invalidating deleted paths)
        grace_seconds: Minimum age of the orphan tag before deletion is allowed
        now: Override for the current epoch time (used in tests)
        prefix: Only consider keys under this prefix (release deployments)

    Returns:
        The set of relative keys actually deleted.
    """
    s3_client = session.client('s3')
    current_time = time.time() if now is None else now

    # Local files, relative-path form, matching how s3_sync stores keys.
    cwd = pathlib.Path.cwd()
    local_paths = set(build_local_checksum_map(cwd).keys())

    # Enumerate S3 objects under the prefix. Store (full key, relative key)
    # pairs so tag/delete calls use the full key while comparisons use the
    # same relative path form as the local scan.
    s3_keys = []
    try:
        paginator = s3_client.get_paginator('list_objects_v2')
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            for obj in page.get('Contents', []):
                full_key = obj['Key']
                relative_key = full_key[len(prefix):] if prefix else full_key
                if relative_key:
                    s3_keys.append((full_key, relative_key))
    except Exception as e:
        from botocore.exceptions import ClientError
        status_code = None
        if isinstance(e, ClientError):
            status_code = e.response.get('ResponseMetadata', {}).get('HTTPStatusCode')
        if DRY_RUN and status_code == 404:
            plan(f"bucket {bucket} does not exist yet; nothing to prune")
            return set()
        failure("S3 Prune")
        progress(f"    Error: {str(e)}")
        return set()

    to_delete = []
    newly_tagged = 0
    untagged = 0

    for full_key, key in s3_keys:
        tags = _get_object_tags(s3_client, bucket, full_key)
        orphaned_at = tags.get(PRUNE_TAG_KEY)

        if key in local_paths:
            # File exists locally: it is not an orphan. Clear any stale tag.
            if orphaned_at is not None:
                if DRY_RUN:
                    plan(f"clear orphan mark on {key} (reappeared locally)")
                    continue
                remaining = {k: v for k, v in tags.items() if k != PRUNE_TAG_KEY}
                if remaining:
                    s3_client.put_object_tagging(
                        Bucket=bucket, Key=full_key,
                        Tagging={'TagSet': [{'Key': k, 'Value': v} for k, v in remaining.items()]}
                    )
                else:
                    # No tags left: an empty TagSet is invalid, so delete instead.
                    s3_client.delete_object_tagging(Bucket=bucket, Key=full_key)
                untagged += 1
            continue

        # Orphan: tag it now, or consider it for deletion if the grace elapsed.
        if orphaned_at is None:
            if DRY_RUN:
                plan(f"mark orphan (defer deletion): {key}")
            else:
                _set_object_tag(
                    s3_client, bucket, full_key, PRUNE_TAG_KEY,
                    str(int(current_time))
                )
                newly_tagged += 1
                progress(f"    Marked orphan (will delete after grace): {key}")
        else:
            try:
                age = current_time - float(orphaned_at)
            except ValueError:
                # Corrupt tag value: re-tag from now rather than delete early.
                _set_object_tag(
                    s3_client, bucket, full_key, PRUNE_TAG_KEY,
                    str(int(current_time))
                )
                continue

            if age >= grace_seconds:
                to_delete.append((full_key, key))
            else:
                remaining = int(grace_seconds - age)
                progress(f"    Orphan not yet eligible ({remaining}s of grace left): {key}")

    if newly_tagged:
        progress(f"    {newly_tagged} object(s) newly marked as orphaned")
    if untagged:
        progress(f"    {untagged} object(s) reappeared locally; orphan mark cleared")

    if not to_delete:
        success("S3 Prune: nothing eligible for deletion")
        return set()

    # Deleting is destructive: confirm, showing exactly what will go.
    progress(f"    {len(to_delete)} object(s) past the grace period and eligible for deletion:")
    for _, key in to_delete:
        progress(f"        {key}")

    if DRY_RUN:
        for _, key in to_delete:
            plan(f"delete orphaned object {key}")
        return set()

    if not confirm(f"Delete these {len(to_delete)} object(s) from {bucket}?"):
        failure("S3 Prune cancelled (not confirmed)")
        return set()

    deleted = set()
    for full_key, key in to_delete:
        try:
            s3_client.delete_object(Bucket=bucket, Key=full_key)
            success(f"S3 Prune deleted {key}")
            deleted.add(key)
        except Exception as e:
            failure(f"S3 Prune delete {key}")
            progress(f"    Error: {str(e)}")

    # Invalidate the deleted paths so edge caches drop them immediately.
    if deleted and dist_id:
        cloudfront_invalidation(session, dist_id, set(deleted))

    return deleted


# Default retry budget for deployment verification. CloudFront propagation is
# uneven, so a transient mismatch or 404 is retried a few times before failing.
VERIFY_MAX_RETRIES = 5
VERIFY_RETRY_DELAY = 5  # seconds between attempts (~25s max per file)


def _verify_one_file(url: str, local_checksum: str,
                     max_retries: int = VERIFY_MAX_RETRIES,
                     retry_delay: int = VERIFY_RETRY_DELAY) -> bool:
    """Fetch a single URL and compare its checksum, retrying transient failures.

    A mismatch, HTTP error, or network error is retried up to max_retries times
    because CloudFront may still be serving stale content or returning 404 for a
    freshly-uploaded object. Returns True if the remote content matched.
    """
    last_problem = None

    for attempt in range(1, max_retries + 1):
        try:
            with urllib.request.urlopen(url, timeout=10) as response:
                remote_content = response.read()
                remote_checksum = hashlib.sha256(remote_content).hexdigest()

            if remote_checksum == local_checksum:
                return True

            last_problem = (
                f"checksum mismatch (local {local_checksum[:12]}..., "
                f"remote {remote_checksum[:12]}...)"
            )

        except urllib.error.HTTPError as e:
            last_problem = f"HTTP {e.code} {e.reason}"
        except urllib.error.URLError as e:
            last_problem = f"network error: {e.reason}"
        except Exception as e:
            last_problem = f"error: {str(e)}"

        # Don't sleep after the final attempt
        if attempt < max_retries:
            progress(f"    {last_problem} (attempt {attempt}/{max_retries}, retrying)")
            time.sleep(retry_delay)

    progress(f"    Gave up after {max_retries} attempts: {last_problem}")
    return False


def verify_deployment(domains: List[str], local_checksums: Dict[str, str],
                      files_to_verify: Optional[Set[str]] = None,
                      max_retries: int = VERIFY_MAX_RETRIES,
                      retry_delay: int = VERIFY_RETRY_DELAY) -> bool:
    """Verify that deployed files match local files by fetching and comparing.
    
    Args:
        domains: List of domains to check
        local_checksums: Dictionary mapping file paths to their local checksums
        files_to_verify: Optional set of specific files to verify. If None, verifies all files.
        max_retries: Attempts per file before giving up (CloudFront propagation).
        retry_delay: Seconds to wait between attempts.
        
    Returns:
        True if all files match, False otherwise
    """
    if not local_checksums:
        progress("No files to verify")
        return True
    
    # If specific files provided, only verify those
    if files_to_verify is not None:
        checksums_to_verify = {path: checksum for path, checksum in local_checksums.items() 
                               if path in files_to_verify}
    else:
        checksums_to_verify = local_checksums
    
    if not checksums_to_verify:
        progress("No files to verify")
        return True
    
    # Use the first domain for verification
    domain = domains[0]
    base_url = f"https://{domain}"
    
    progress(f"Verifying {len(checksums_to_verify)} file(s) at {base_url}")
    
    all_match = True
    verified_count = 0
    failed_files = []
    
    for file_path, local_checksum in checksums_to_verify.items():
        # Skip hidden files and directories
        if file_path.startswith('.'):
            continue
            
        url = f"{base_url}/{urllib.parse.quote(file_path)}"
        
        if _verify_one_file(url, local_checksum, max_retries, retry_delay):
            verified_count += 1
        else:
            failure(f"Verification failed: {file_path}")
            all_match = False
            failed_files.append(file_path)
    
    if all_match:
        success(f"Deployment verified: {verified_count} files match")
    else:
        failure(f"Deployment verification failed")
        progress(f"    {len(failed_files)} file(s) failed verification")
        
    return all_match


def cloudfront_invalidation(session: boto3.Session, dist_id: str, paths: Set[str]) -> None:
    """Create a CloudFront invalidation for the specified paths.

    Args:
        session: AWS boto3 session
        dist_id: CloudFront distribution ID
        paths: Set of paths to invalidate
    """
    if not paths:
        progress("No files to invalidate")
        return

    # Do not mutate the caller's set.
    paths = set(paths)
    if 'index.html' in paths or '/index.html' in paths:
        paths.add('/')

    # URL-encode each path (spaces, unicode, query characters) while keeping
    # slashes intact. Sort so output and tests are deterministic. The
    # wildcard invalidation is already in its final form.
    sanitized_paths = sorted(
        path if path == '/*' else urllib.parse.quote(path)
        for path in paths
    )

    formatted_paths = [
        path if path.startswith('/') else f'/{path}'
        for path in sanitized_paths
    ]

    # A wildcard invalidation is one billable path and avoids the 3000-path
    # API limit. For a static site, dropping every cached object is safe.
    if len(formatted_paths) > 100:
        progress(f"Invalidating all paths ({len(formatted_paths)} changed)")
        formatted_paths = ['/*']
    else:
        progress(f'Invalidating {len(formatted_paths)} paths')
        for path in formatted_paths:
            progress(f'    {path}')

    if DRY_RUN:
        plan(f"create CloudFront invalidation for {len(formatted_paths)} path(s)")
        return

    cloudfront_client = session.client('cloudfront')
    try:
        response = cloudfront_client.create_invalidation(
            DistributionId=dist_id,
            InvalidationBatch={
                'Paths': {
                    'Quantity': len(formatted_paths),
                    'Items': formatted_paths
                },
                'CallerReference': str(uuid.uuid4())
            }
        )

        invalidation_id = response['Invalidation']['Id']
        success(f"CloudFront invalidation created: {invalidation_id}")

        progress("Waiting for CloudFront invalidation to complete...")
        max_attempts = 300  # 10 minutes maximum
        attempts = 0

        while attempts < max_attempts:
            invalidation = cloudfront_client.get_invalidation(
                DistributionId=dist_id,
                Id=invalidation_id
            )
            invalidation_status = invalidation['Invalidation']['Status']

            if invalidation_status == 'Completed':
                success("CloudFront invalidation completed")
                return

            # Show progress every 30 seconds
            if attempts % 15 == 0:  # 15 attempts = 30 seconds (15 * 2 seconds)
                progress(f"    Still invalidating... (attempt {attempts + 1}/{max_attempts})")

            attempts += 1
            time.sleep(2)  # Wait 2 seconds between checks

        failure("CloudFront invalidation timed out")

    except Exception as e:
        failure("CloudFront invalidation")
        progress(f"    Error: {str(e)}")


def _ensure_monitoring(session: boto3.Session, bucket: str, dist_id: str,
                       alarm_email: Optional[str],
                       cert_arn: Optional[str] = None) -> bool:
    """Create CloudWatch alarms and an SNS email subscription for a site.

    Monitoring is opt-in. The SNS topic and alarms are idempotent; the email
    subscription requires the recipient to confirm it before notifications
    are delivered.
    """
    if not alarm_email:
        return True

    if DRY_RUN:
        plan(f"create CloudWatch alarms for {bucket} -> {alarm_email}")
        return True

    try:
        sns = session.client('sns', region_name='us-east-1')
        cloudwatch = session.client('cloudwatch', region_name='us-east-1')
        topic_name = 'scram-' + ''.join(
            c for c in bucket if c.isalnum() or c == '-'
        )[:50] + '-alarms'
        topic_arn = sns.create_topic(Name=topic_name)['TopicArn']

        subscribed = False
        for sub in sns.list_subscriptions_by_topic(
                TopicArn=topic_arn).get('Subscriptions', []):
            if (sub.get('Protocol') == 'email' and
                    sub.get('Endpoint') == alarm_email):
                subscribed = True
                break
        if not subscribed:
            sns.subscribe(
                TopicArn=topic_arn,
                Protocol='email',
                Endpoint=alarm_email,
            )
            progress(f"    Subscription confirmation sent to {alarm_email}")

        cloudwatch.put_metric_alarm(
            AlarmName=f'SCRAM-{bucket}-5xx',
            AlarmDescription='SCRAM: CloudFront 5xx error rate',
            Namespace='AWS/CloudFront',
            MetricName='5xxErrorRate',
            Dimensions=[
                {'Name': 'DistributionId', 'Value': dist_id},
                {'Name': 'Region', 'Value': 'Global'},
            ],
            Statistic='Average',
            Period=300,
            EvaluationPeriods=2,
            Threshold=5.0,
            ComparisonOperator='GreaterThanThreshold',
            AlarmActions=[topic_arn],
            TreatMissingData='notBreaching',
        )

        if cert_arn:
            cloudwatch.put_metric_alarm(
                AlarmName=f'SCRAM-{bucket}-cert-expiry',
                AlarmDescription='SCRAM: ACM certificate nearing expiry',
                Namespace='AWS/CertificateManager',
                MetricName='DaysToExpiry',
                Dimensions=[
                    {'Name': 'CertificateArn', 'Value': cert_arn},
                ],
                Statistic='Minimum',
                Period=86400,
                EvaluationPeriods=1,
                Threshold=14.0,
                ComparisonOperator='LessThanThreshold',
                AlarmActions=[topic_arn],
                TreatMissingData='notBreaching',
            )

        success(f"CloudWatch alarms configured for {bucket}")
        return True
    except Exception as e:
        failure("CloudWatch monitoring")
        progress(f"    Error: {str(e)}")
        return False


def site_stats(session: boto3.Session, bucket: str, log_bucket: str,
               days: int = 7) -> None:
    """Summarize CloudFront access logs stored in the log bucket.

    Reads W3C-format CloudFront logs (gzipped) for the requested time window
    and reports requests, bytes, status classes, and top paths.
    """
    s3_client = session.client('s3')
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)

    requests = 0
    total_bytes = 0
    status_counts = collections.Counter()
    path_counts = collections.Counter()
    files_read = 0

    try:
        paginator = s3_client.get_paginator('list_objects_v2')
        for page in paginator.paginate(Bucket=log_bucket, Prefix='AWSLogs/'):
            for obj in page.get('Contents', []):
                modified = obj.get('LastModified')
                if modified and modified < cutoff:
                    continue
                key = obj['Key']
                if not key.endswith('.gz'):
                    continue
                body = s3_client.get_object(Bucket=log_bucket, Key=key)['Body'].read()
                content = gzip.decompress(body).decode('utf-8', errors='replace')
                files_read += 1

                for line in content.splitlines():
                    if not line or line.startswith('#'):
                        continue
                    fields = line.split('\t')
                    if len(fields) < 9:
                        continue
                    requests += 1
                    try:
                        total_bytes += int(fields[3])
                    except ValueError:
                        pass
                    status = fields[8]
                    status_counts[status[0] + 'xx' if status else 'unknown'] += 1
                    path_counts[fields[7]] += 1
    except Exception as e:
        failure("CloudFront log stats")
        progress(f"    Error: {str(e)}")
        return

    if not files_read:
        progress(f"    No CloudFront logs found in the last {days} day(s)")
        return

    success(f"CloudFront stats for the last {days} day(s)")
    progress(f"    Log files read: {files_read}")
    progress(f"    Requests: {requests}")
    progress(f"    Bytes served: {total_bytes}")
    for status_class in sorted(status_counts):
        progress(f"    {status_class}: {status_counts[status_class]}")
    for path, count in path_counts.most_common(10):
        progress(f"    {count:8d}  {path}")


def _empty_bucket(s3_client, bucket: str) -> bool:
    """Delete all objects (and object versions) from a bucket.

    Versioned buckets must have every version and delete marker removed before
    the bucket itself can be deleted. Returns True on success.
    """
    try:
        versioning = s3_client.get_bucket_versioning(Bucket=bucket).get('Status')
        to_delete = []

        if versioning in ('Enabled', 'Suspended'):
            paginator = s3_client.get_paginator('list_object_versions')
            for page in paginator.paginate(Bucket=bucket):
                for item in page.get('Versions', []) + page.get('DeleteMarkers', []):
                    to_delete.append({
                        'Key': item['Key'],
                        'VersionId': item['VersionId'],
                    })
        else:
            paginator = s3_client.get_paginator('list_objects_v2')
            for page in paginator.paginate(Bucket=bucket):
                for obj in page.get('Contents', []):
                    to_delete.append({'Key': obj['Key']})

        if DRY_RUN:
            if to_delete:
                plan(f"delete {len(to_delete)} object(s) from {bucket}")
            return True

        # Delete in batches of 1000 (the API limit).
        for i in range(0, len(to_delete), 1000):
            batch = to_delete[i:i + 1000]
            if not batch:
                continue
            response = s3_client.delete_objects(
                Bucket=bucket, Delete={'Objects': batch}
            )
            if response.get('Errors'):
                for error in response['Errors']:
                    failure(f"Deleting {error.get('Key')} from {bucket}")
                    progress(f"    Error: {error.get('Message')}")
                return False
        return True
    except Exception as e:
        failure(f"Emptying bucket {bucket}")
        progress(f"    Error: {str(e)}")
        return False


def _destroy_distribution(session: boto3.Session, dist_id: str) -> bool:
    """Disable then delete a CloudFront distribution.

    Returns True only when the distribution is gone (or would be in dry-run).
    A disabled distribution must reach Deployed before it can be deleted, so a
    timeout aborts teardown rather than leaving a half-disabled distribution.
    """
    cloudfront_client = session.client('cloudfront')

    if DRY_RUN:
        plan(f"disable and delete CloudFront distribution {dist_id}")
        return True

    try:
        current = cloudfront_client.get_distribution_config(Id=dist_id)
        config = current['DistributionConfig']
        etag = current['ETag']

        if config.get('Enabled', False):
            config['Enabled'] = False
            updated = cloudfront_client.update_distribution(
                Id=dist_id, IfMatch=etag, DistributionConfig=config
            )
            etag = updated['ETag']
            progress("    Distribution disabled; waiting for it to deploy before delete")

            for attempt in range(ROUTE53_SYNC_MAX_ATTEMPTS):
                d = cloudfront_client.get_distribution(Id=dist_id)
                if d['Distribution']['Status'] == 'Deployed':
                    etag = d['ETag']
                    break
                if attempt < ROUTE53_SYNC_MAX_ATTEMPTS - 1:
                    time.sleep(ROUTE53_SYNC_DELAY)
            else:
                failure(f"CloudFront distribution {dist_id} did not finish disabling")
                return False

        cloudfront_client.delete_distribution(Id=dist_id, IfMatch=etag)
        success(f"CloudFront distribution {dist_id} deleted")
        return True
    except Exception as e:
        failure(f"CloudFront distribution {dist_id} delete")
        progress(f"    Error: {str(e)}")
        return False


def _iter_record_sets(route53_client, hosted_zone_id: str):
    """Yield every record set in a hosted zone, following pagination."""
    kwargs = {'HostedZoneId': hosted_zone_id}
    while True:
        response = route53_client.list_resource_record_sets(**kwargs)
        for record in response.get('ResourceRecordSets', []):
            yield record
        if not response.get('IsTruncated'):
            return
        kwargs = {
            'HostedZoneId': hosted_zone_id,
            'StartRecordName': response['NextRecordName'],
            'StartRecordType': response['NextRecordType'],
        }
        if response.get('NextRecordIdentifier'):
            kwargs['StartRecordIdentifier'] = response['NextRecordIdentifier']


def destroy(session: boto3.Session, domains: List[str], parent_domains: List[str],
            domains_to_parents: Dict[str, str], bucket: str, log_bucket: str,
            destroy_zone: bool = False) -> None:
    """Tear down the infrastructure SCRAM created, in dependency order.

    Destructive and opt-in. Every step confirms (unless --yes), object/bucket
    deletion refuses silently-unexpected states, and the hosted zone is only
    removed when destroy_zone is set (deleting a zone breaks DNS for everything
    in it, so it is never part of the default teardown).
    """
    progress("Tearing down SCRAM-managed infrastructure")

    if not confirm(f"Destroy infrastructure for {', '.join(domains)}? This removes the "
                   f"distribution, buckets, DNS aliases, and certificate."):
        failure("Destroy cancelled (not confirmed)")
        return

    # 1. CloudFront distribution (must go before the bucket/OAC it references).
    dist_id = cloudfront_distribution(session, domains)
    if dist_id:
        if not _destroy_distribution(session, dist_id):
            failure("Destroy aborted: the distribution is still present")
            progress("    Refusing to delete buckets out from under a live distribution")
            return
    else:
        progress("    No CloudFront distribution found")

    # 2. S3 buckets (empty first; refuse unless confirmed for the content bucket).
    s3_client = session.client('s3')
    for b in (bucket, log_bucket):
        try:
            s3_client.head_bucket(Bucket=b)
        except Exception:
            progress(f"    Bucket {b} not present, skipping")
            continue

        if confirm(f"Empty and delete bucket {b}?"):
            if _empty_bucket(s3_client, b):
                if DRY_RUN:
                    plan(f"delete bucket {b}")
                else:
                    try:
                        s3_client.delete_bucket(Bucket=b)
                        success(f"S3 bucket {b} deleted")
                    except Exception as e:
                        failure(f"S3 bucket {b} delete")
                        progress(f"    Error: {str(e)}")
        else:
            failure(f"Bucket {b} left in place (not confirmed)")

    # 3. Route 53 alias records (A/AAAA) for each domain.
    route53_client = session.client('route53')
    for domain, parent in domains_to_parents.items():
        zone = _find_hosted_zone(route53_client, parent)
        if not zone:
            continue
        for rr in _iter_record_sets(route53_client, zone['Id']):
            if rr['Name'].rstrip('.') == domain and rr['Type'] in ('A', 'AAAA') and 'AliasTarget' in rr:
                if DRY_RUN:
                    plan(f"delete {rr['Type']} alias for {domain}")
                    continue
                try:
                    route53_client.change_resource_record_sets(
                        HostedZoneId=zone['Id'],
                        ChangeBatch={'Changes': [{'Action': 'DELETE', 'ResourceRecordSet': rr}]}
                    )
                    success(f"Deleted {rr['Type']} alias for {domain}")
                except Exception as e:
                    failure(f"Delete {rr['Type']} alias for {domain}")
                    progress(f"    Error: {str(e)}")

    # 4. ACM certificate (only if it is not in use elsewhere).
    acm_client = session.client('acm', region_name='us-east-1')
    try:
        certs = _list_certificate_summaries(
            acm_client, ['ISSUED', 'PENDING_VALIDATION']
        )
        for cert in certs:
            details = acm_client.describe_certificate(CertificateArn=cert['CertificateArn'])['Certificate']
            cert_domains = {details['DomainName'], *details.get('SubjectAlternativeNames', [])}
            if set(domains).issubset(cert_domains):
                if details.get('InUseBy'):
                    progress(f"    Certificate still in use, not deleting: {cert['CertificateArn']}")
                    break
                if DRY_RUN:
                    plan(f"delete ACM certificate {cert['CertificateArn']}")
                elif confirm(f"Delete ACM certificate {cert['CertificateArn']}?"):
                    acm_client.delete_certificate(CertificateArn=cert['CertificateArn'])
                    success("ACM certificate deleted")
                break
    except Exception as e:
        progress(f"    Certificate cleanup skipped: {str(e)}")

    # 5. Hosted zone(s) only when explicitly requested.
    if destroy_zone:
        for parent in parent_domains:
            if not confirm(f"Delete the hosted zone for {parent}? This breaks ALL DNS for it."):
                failure(f"Hosted zone {parent} left in place (not confirmed)")
                continue
            if DRY_RUN:
                plan(f"delete hosted zone for {parent}")
                continue
            zones = route53_client.list_hosted_zones_by_name(DNSName=parent)
            zone = next((z for z in zones['HostedZones'] if z['Name'].rstrip('.') == parent), None)
            if zone:
                try:
                    route53_client.delete_hosted_zone(Id=zone['Id'])
                    success(f"Hosted zone {parent} deleted")
                except Exception as e:
                    failure(f"Hosted zone {parent} delete")
                    progress(f"    Error: {str(e)} (zone must be empty of non-default records)")


# Recognized config keys and their default values. Unknown keys trigger a
# warning so typos don't silently do nothing.
CONFIG_DEFAULTS = {
    'domains': [],            # extra domains (supersedes the legacy 'aliases' file)
    'bucket': None,           # stable bucket name (default: primary domain)
    'include_hidden': False,  # publish dotfiles other than .well-known
    'spa': False,
    'prune': False,
    'prune_grace': PRUNE_DEFAULT_GRACE,
    'verify_all': False,
    'route53_sync_attempts': ROUTE53_SYNC_MAX_ATTEMPTS,
    'route53_sync_delay': ROUTE53_SYNC_DELAY,
    'price_class': 'PriceClass_All',
    'security_headers': {},   # overrides merged onto DEFAULT_SECURITY_HEADERS
    'releases': False,        # deploy immutable release prefixes
    'keep_releases': 5,       # old releases retained for rollback
    'release_prefix': 'releases',
    'cache': [],              # [[cache]] path rules
    'compress': False,        # CloudFront gzip/brotli compression
    'redirects_file': '_redirects',
    'error_pages': {},        # {404: '/404.html', ...}
    'maintenance': False,
    'basic_auth': None,       # {username, password} for staging
    'ip_allowlist': [],       # CIDRs allowed by a WAF web ACL
    'monitoring': False,
    'alarm_email': None,
    'locking': True,          # remote deploy lock in the log bucket
}

PRICE_CLASSES = {'PriceClass_All', 'PriceClass_200', 'PriceClass_100'}


def load_config(path: pathlib.Path) -> Optional[Dict]:
    """Load and validate scram.toml, returning a settings dict.

    Missing file -> all defaults. Unknown top-level keys are warned about and
    ignored. security_headers is merged onto DEFAULT_SECURITY_HEADERS so a
    config need only override the keys it cares about. Malformed or
    type-invalid config returns None; callers must stop rather than continue
    with defaults that may not reflect the user's intent.
    """
    settings = dict(CONFIG_DEFAULTS)
    settings['security_headers'] = dict(DEFAULT_SECURITY_HEADERS)

    if not path.exists():
        return settings

    try:
        with open(path, 'rb') as f:
            raw = tomllib.load(f)
    except Exception as e:
        failure(f"Config {path.name}")
        progress(f"    Error parsing: {str(e)}")
        return None

    for key, value in raw.items():
        if key == 'security_headers':
            if isinstance(value, dict):
                for header_key, header_value in value.items():
                    if header_key not in DEFAULT_SECURITY_HEADERS:
                        progress(f"    Warning: unknown security_headers key "
                                 f"'{header_key}' ignored")
                        continue
                    settings['security_headers'][header_key] = header_value
            else:
                progress("    Warning: 'security_headers' must be a table; ignoring")
        elif key in CONFIG_DEFAULTS:
            settings[key] = value
        else:
            progress(f"    Warning: unknown config key '{key}' ignored")

    errors = []

    if not isinstance(settings['domains'], list) or not all(
            isinstance(domain, str) for domain in settings['domains']):
        errors.append("'domains' must be an array of strings")

    if settings['bucket'] is not None and (
            not isinstance(settings['bucket'], str) or not settings['bucket']):
        errors.append("'bucket' must be a non-empty string")

    for key in ('spa', 'prune', 'verify_all', 'include_hidden', 'releases',
                'compress', 'maintenance', 'monitoring', 'locking'):
        if not isinstance(settings[key], bool):
            errors.append(f"'{key}' must be true or false")

    for key in ('prune_grace', 'route53_sync_attempts', 'route53_sync_delay',
                'keep_releases'):
        if not isinstance(settings[key], int) or isinstance(settings[key], bool) \
                or settings[key] < 0:
            errors.append(f"'{key}' must be a non-negative integer")

    if not isinstance(settings['release_prefix'], str) or \
            not settings['release_prefix'].strip('/'):
        errors.append("'release_prefix' must be a non-empty path")
    if not isinstance(settings['cache'], list):
        errors.append("'cache' must be an array of tables")
    else:
        for index, rule in enumerate(settings['cache']):
            if not isinstance(rule, dict):
                errors.append(f"'cache[{index}]' must be a table")
                continue
            if not isinstance(rule.get('pattern'), str) or not rule['pattern']:
                errors.append(f"'cache[{index}].pattern' must be a non-empty string")
            if not isinstance(rule.get('max_age'), int) or \
                    isinstance(rule.get('max_age'), bool) or rule['max_age'] < 0:
                errors.append(
                    f"'cache[{index}].max_age' must be a non-negative integer"
                )
            if 'immutable' in rule and not isinstance(rule['immutable'], bool):
                errors.append(f"'cache[{index}].immutable' must be true or false")
    if not isinstance(settings['redirects_file'], str) or \
            not settings['redirects_file']:
        errors.append("'redirects_file' must be a non-empty string")
    if not isinstance(settings['error_pages'], dict):
        errors.append("'error_pages' must be a table")
    else:
        for code, page in settings['error_pages'].items():
            if not str(code).isdigit() or not 400 <= int(code) <= 599:
                errors.append(f"'error_pages.{code}' must be an HTTP error code")
            if not isinstance(page, str) or not page.startswith('/'):
                errors.append(f"'error_pages.{code}' must be an absolute path")
    if settings['basic_auth'] is not None:
        auth = settings['basic_auth']
        if not isinstance(auth, dict) or not isinstance(auth.get('username'), str) \
                or not isinstance(auth.get('password'), str) \
                or not auth.get('username') or not auth.get('password'):
            errors.append(
                "'basic_auth' must be a table with non-empty username and password"
            )
    if not isinstance(settings['ip_allowlist'], list):
        errors.append("'ip_allowlist' must be an array of CIDR strings")
    else:
        for cidr in settings['ip_allowlist']:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except (TypeError, ValueError):
                errors.append(f"'ip_allowlist' contains an invalid CIDR: {cidr!r}")
    if settings['alarm_email'] is not None and (
            not isinstance(settings['alarm_email'], str)
            or '@' not in settings['alarm_email']):
        errors.append("'alarm_email' must be an email address")
    if settings['monitoring'] and not settings['alarm_email']:
        errors.append("'monitoring = true' requires 'alarm_email'")
    if settings['price_class'] not in PRICE_CLASSES:
        errors.append(
            f"'price_class' must be one of {', '.join(sorted(PRICE_CLASSES))}"
        )

    headers = settings['security_headers']
    if not isinstance(headers.get('hsts_max_age'), int) or \
            isinstance(headers.get('hsts_max_age'), bool) or \
            headers.get('hsts_max_age') < 0:
        errors.append("'security_headers.hsts_max_age' must be a non-negative integer")
    for key in ('hsts_include_subdomains', 'hsts_preload', 'content_type_options'):
        if not isinstance(headers.get(key), bool):
            errors.append(f"'security_headers.{key}' must be true or false")
    if headers.get('frame_options') is not None and \
            headers.get('frame_options') not in ('DENY', 'SAMEORIGIN'):
        errors.append(
            "'security_headers.frame_options' must be 'DENY', 'SAMEORIGIN', or omitted"
        )
    if headers.get('referrer_policy') is not None and \
            not isinstance(headers.get('referrer_policy'), str):
        errors.append("'security_headers.referrer_policy' must be a string")

    if errors:
        failure(f"Config {path.name}")
        for error in errors:
            progress(f"    Error: {error}")
        return None

    success(f"Config {path.name}")
    return settings


def _find_record_set(route53_client, hosted_zone_id: str, name: str,
                     record_type: str) -> Optional[Dict]:
    """Find one record set by exact name/type, following pagination."""
    fqdn = name.rstrip('.') + '.'
    for record in _iter_record_sets(route53_client, hosted_zone_id):
        if record.get('Name') == fqdn and record.get('Type') == record_type:
            return record
    return None


def _covering_certificate(acm_client, domains: List[str]) -> Optional[Dict]:
    """Find a certificate covering all domains, preferring ISSUED."""
    pending = None
    for summary in _list_certificate_summaries(
            acm_client, ['ISSUED', 'PENDING_VALIDATION']):
        details = acm_client.describe_certificate(
            CertificateArn=summary['CertificateArn']
        )['Certificate']
        cert_domains = {details['DomainName']}
        cert_domains.update(details.get('SubjectAlternativeNames', []))
        if not all(domain in cert_domains for domain in domains):
            continue
        if details.get('Status') == 'ISSUED':
            return details
        pending = details
    return pending


def site_status(session: boto3.Session, domains: List[str],
                parent_domains: List[str], domains_to_parents: Dict[str, str],
                bucket: str, log_bucket: str) -> None:
    """Read-only report of the AWS resources for a site."""
    progress("Checking hosted zones")
    route53_client = session.client('route53')
    hosted_zones = {}
    for parent in parent_domains:
        try:
            zone = _find_hosted_zone(route53_client, parent)
        except Exception as e:
            failure(f"Route53 zone {parent}")
            progress(f"    Error: {str(e)}")
            continue
        if zone:
            hosted_zones[parent] = zone
            success(f"Route53 zone {parent}")
        else:
            failure(f"Route53 zone {parent} (missing)")

    progress("Checking certificate")
    try:
        acm_client = session.client('acm', region_name='us-east-1')
        cert = _covering_certificate(acm_client, domains)
        if cert:
            expiry = cert.get('NotAfter')
            detail = f" ({cert.get('Status')}"
            if expiry:
                detail += f", expires {expiry}"
            detail += ")"
            success(f"ACM certificate {cert['CertificateArn']}{detail}")
        else:
            failure("ACM certificate covering all domains (missing)")
    except Exception as e:
        failure("ACM certificate")
        progress(f"    Error: {str(e)}")

    progress("Checking buckets")
    s3_client = session.client('s3')
    for name in (bucket, log_bucket):
        try:
            s3_client.head_bucket(Bucket=name)
            success(f"S3 bucket {name}")
            try:
                pab = s3_client.get_public_access_block(
                    Bucket=name
                )['PublicAccessBlockConfiguration']
                if all(pab.get(key) for key in PUBLIC_ACCESS_BLOCK):
                    success(f"S3 Public Access Block {name}")
                else:
                    failure(f"S3 Public Access Block {name} (incomplete)")
            except Exception:
                failure(f"S3 Public Access Block {name} (missing)")
        except Exception:
            failure(f"S3 bucket {name} (missing or inaccessible)")

    progress("Checking CloudFront")
    dist_id = None
    dist_domain = None
    try:
        cloudfront_client = session.client('cloudfront')
        for dist in _iter_distributions(cloudfront_client):
            aliases = dist.get('Aliases', {}).get('Items', [])
            if aliases and all(domain in {a.lower() for a in aliases}
                               for domain in domains):
                dist_id = dist['Id']
                dist_domain = dist.get('DomainName')
                break
        if not dist_id:
            failure("CloudFront distribution covering all domains (missing)")
        else:
            success(f"CloudFront distribution {dist_id} ({dist_domain})")
            config = cloudfront_client.get_distribution_config(
                Id=dist_id
            )['DistributionConfig']
            progress(f"    Status: {dist.get('Status', 'unknown')}")
            progress(f"    Price class: {config.get('PriceClass')}")
            progress(f"    Compression: {bool(config.get('DefaultCacheBehavior', {}).get('Compress', False))}")
            progress(f"    Web ACL: {config.get('WebACLId', '(none)')}")
            origin = config.get('Origins', {}).get('Items', [{}])[0]
            progress(f"    Origin: {origin.get('DomainName')}")
    except Exception as e:
        failure("CloudFront distribution")
        progress(f"    Error: {str(e)}")

    if not dist_domain:
        return

    progress("Checking DNS aliases")
    for domain in domains:
        parent = domains_to_parents.get(domain, domain)
        zone = hosted_zones.get(parent)
        if not zone:
            failure(f"DNS alias {domain} (no hosted zone)")
            continue
        try:
            record = _find_record_set(route53_client, zone['Id'], domain, 'A')
            target = (record or {}).get('AliasTarget', {}).get('DNSName', '')
            if target.rstrip('.') == dist_domain.rstrip('.'):
                success(f"DNS alias {domain} -> {dist_domain}")
            elif record:
                failure(f"DNS alias {domain} points elsewhere ({target})")
            else:
                failure(f"DNS alias {domain} (missing)")
        except Exception as e:
            failure(f"DNS alias {domain}")
            progress(f"    Error: {str(e)}")


def site_diff(session: boto3.Session, domains: List[str], bucket: str,
              prefix: str = '', cache_rules: Optional[List[Dict]] = None,
              price_class: Optional[str] = None,
              spa: Optional[bool] = None,
              error_pages: Optional[Dict] = None,
              compress: Optional[bool] = None) -> None:
    """Read-only diff of local files and managed configuration."""
    cache_rules = cache_rules or []
    local_checksums = build_local_checksum_map(pathlib.Path.cwd())

    try:
        s3_client = session.client('s3')
        remote = get_s3_sync_state(s3_client, bucket, prefix)
    except Exception as e:
        failure("S3 diff")
        progress(f"    Error: {str(e)}")
        return

    added = []
    changed = []
    for path, checksum in local_checksums.items():
        state = remote.get(path)
        cache_control = _cache_control_for(path, cache_rules)
        if state is None:
            added.append(path)
        elif state.get('sha256') != checksum or \
                state.get('cache_control') != cache_control:
            changed.append(path)
    orphaned = sorted(set(remote) - set(local_checksums))

    progress(f"Files: {len(added)} to upload, {len(changed)} changed, "
             f"{len(orphaned)} orphaned")
    for path in sorted(added):
        progress(f"    + {path}")
    for path in sorted(changed):
        progress(f"    ~ {path}")
    for path in orphaned:
        progress(f"    - {path}")

    dist_id = cloudfront_distribution(session, domains)
    if not dist_id:
        failure("CloudFront distribution (missing)")
        return

    try:
        cloudfront_client = session.client('cloudfront')
        config = cloudfront_client.get_distribution_config(
            Id=dist_id
        )['DistributionConfig']
    except Exception as e:
        failure("CloudFront distribution config")
        progress(f"    Error: {str(e)}")
        return

    drift = []
    if price_class is not None and config.get('PriceClass') != price_class:
        drift.append(f"price class {config.get('PriceClass')} -> {price_class}")
    current_compress = bool(config.get('DefaultCacheBehavior', {}).get('Compress', False))
    if compress is not None and current_compress != compress:
        drift.append(f"compression {current_compress} -> {compress}")
    if spa is not None or error_pages is not None:
        desired = _custom_error_responses(bool(spa), error_pages)
        if config.get('CustomErrorResponses') != desired:
            drift.append("custom error responses")
    current_aliases = set(config.get('Aliases', {}).get('Items', []))
    if current_aliases != set(domains):
        drift.append("distribution aliases")

    if drift:
        progress("Configuration drift:")
        for item in drift:
            progress(f"    {item}")
    else:
        success("Managed configuration in sync")


STATE_PREFIX = 'scram-state'
LOCAL_STATE_DIR = pathlib.Path('.scram')


def _git_commit() -> Optional[str]:
    """Return the short git commit for the site, if this is a git worktree."""
    try:
        result = subprocess.run(
            ['git', 'rev-parse', '--short', 'HEAD'],
            cwd=pathlib.Path.cwd(),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.returncode == 0:
            return result.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _new_release_id() -> str:
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime(
        '%Y%m%dT%H%M%SZ'
    )
    commit = _git_commit()
    suffix = commit or uuid.uuid4().hex[:6]
    return f'{timestamp}-{suffix}'


def _release_paths(release_prefix: str, release_id: str) -> Tuple[str, str]:
    """Return (S3 key prefix, CloudFront origin path) for a release."""
    base = release_prefix.strip('/')
    return f'{base}/{release_id}/', f'/{base}/{release_id}'


def _write_release_manifest(session: boto3.Session, log_bucket: str,
                            manifest: Dict) -> None:
    """Write a release manifest to local state and the log bucket."""
    body = json.dumps(manifest, indent=2, sort_keys=True)
    key = f"{STATE_PREFIX}/releases/{manifest['id']}.json"

    try:
        session.client('s3').put_object(
            Bucket=log_bucket,
            Key=key,
            Body=body.encode(),
            ContentType='application/json',
        )
    except Exception as e:
        progress(f"    Warning: could not store release manifest in S3: {str(e)}")

    local_dir = LOCAL_STATE_DIR / 'releases'
    try:
        local_dir.mkdir(parents=True, exist_ok=True)
        (local_dir / f"{manifest['id']}.json").write_text(body)
    except OSError as e:
        progress(f"    Warning: could not write local release manifest: {str(e)}")


def _list_release_manifests(session: boto3.Session,
                            log_bucket: str) -> List[Dict]:
    """List release manifests from S3, falling back to local state."""
    manifests = []
    try:
        s3_client = session.client('s3')
        paginator = s3_client.get_paginator('list_objects_v2')
        prefix = f'{STATE_PREFIX}/releases/'
        for page in paginator.paginate(Bucket=log_bucket, Prefix=prefix):
            for obj in page.get('Contents', []):
                if not obj['Key'].endswith('.json'):
                    continue
                try:
                    body = s3_client.get_object(
                        Bucket=log_bucket, Key=obj['Key']
                    )['Body'].read()
                    manifests.append(json.loads(body))
                except Exception as e:
                    progress(f"    Warning: could not read {obj['Key']}: {str(e)}")
    except Exception as e:
        progress(f"    Warning: could not list release manifests: {str(e)}")

    if not manifests:
        local_dir = LOCAL_STATE_DIR / 'releases'
        if local_dir.exists():
            for path in local_dir.glob('*.json'):
                try:
                    manifests.append(json.loads(path.read_text()))
                except (OSError, json.JSONDecodeError):
                    continue

    return sorted(manifests, key=lambda m: m.get('created', ''), reverse=True)


def _current_origin_path(session: boto3.Session, dist_id: str) -> str:
    """Return the CloudFront origin path for the primary origin."""
    try:
        cloudfront_client = session.client('cloudfront')
        config = cloudfront_client.get_distribution_config(
            Id=dist_id
        )['DistributionConfig']
        origins = config.get('Origins', {}).get('Items', [])
        if origins:
            return origins[0].get('OriginPath', '')
    except Exception as e:
        progress(f"    Could not read distribution origin: {str(e)}")
    return ''


def _set_distribution_origin_path(session: boto3.Session, dist_id: str,
                                  bucket: str, origin_path: str) -> bool:
    """Point a distribution's S3 origin at a release prefix."""
    cloudfront_client = session.client('cloudfront')
    try:
        current = cloudfront_client.get_distribution_config(Id=dist_id)
    except Exception as e:
        failure("CloudFront distribution config")
        progress(f"    Error: {str(e)}")
        return False

    config = current['DistributionConfig']
    etag = current['ETag']
    origins = config.get('Origins', {}).get('Items', [])
    origin = next(
        (item for item in origins
         if item.get('DomainName', '').startswith(bucket + '.s3')),
        None,
    )
    if origin is None:
        failure(f"CloudFront origin for bucket {bucket} (not found)")
        return False

    desired = origin_path.rstrip('/')
    if desired and not desired.startswith('/'):
        desired = '/' + desired

    if origin.get('OriginPath', '') == desired:
        success(f"CloudFront origin already at {desired or '/'}")
        return True

    if DRY_RUN:
        plan(f"switch CloudFront distribution {dist_id} origin to {desired or '/'}")
        return True

    if not confirm(
            f"Switch distribution {dist_id} to serve {desired or '/'}?"):
        failure("CloudFront origin switch (not confirmed)")
        return False

    origin['OriginPath'] = desired
    try:
        cloudfront_client.update_distribution(
            Id=dist_id, IfMatch=etag, DistributionConfig=config
        )
        success(f"CloudFront origin switched to {desired or '/'}")
        return True
    except Exception as e:
        failure("CloudFront origin switch")
        progress(f"    Error: {str(e)}")
        return False


def _wait_for_distribution_deployed(session: boto3.Session,
                                    dist_id: str) -> bool:
    """Wait for a distribution update to finish deploying."""
    cloudfront_client = session.client('cloudfront')
    max_attempts = 300
    for attempt in range(max_attempts):
        try:
            details = cloudfront_client.get_distribution(Id=dist_id)
            if details['Distribution']['Status'] == 'Deployed':
                success("CloudFront distribution is fully deployed")
                return True
        except Exception as e:
            progress(f"    Error polling distribution: {str(e)}")
            return False
        if attempt % 15 == 0:
            progress(f"    Still deploying... (attempt {attempt + 1}/{max_attempts})")
        time.sleep(2)
    failure("CloudFront distribution deployment timed out")
    return False


def _delete_prefix(s3_client, bucket: str, prefix: str) -> int:
    """Delete every object under a prefix. Returns the number deleted."""
    paginator = s3_client.get_paginator('list_objects_v2')
    to_delete = []
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get('Contents', []):
            to_delete.append({'Key': obj['Key']})

    deleted = 0
    for i in range(0, len(to_delete), 1000):
        batch = to_delete[i:i + 1000]
        if not batch:
            continue
        response = s3_client.delete_objects(
            Bucket=bucket, Delete={'Objects': batch}
        )
        deleted += len(batch) - len(response.get('Errors', []))
    return deleted


def _prune_releases(session: boto3.Session, bucket: str, log_bucket: str,
                    release_prefix: str, keep: int,
                    current_release: str) -> None:
    """Delete old release prefixes and manifests, keeping the newest N."""
    manifests = _list_release_manifests(session, log_bucket)
    ids = [m['id'] for m in manifests if 'id' in m]
    keep_ids = set(ids[:max(0, keep)])
    keep_ids.add(current_release)
    old_ids = [release_id for release_id in ids if release_id not in keep_ids]

    if not old_ids:
        return

    progress(f"    {len(old_ids)} old release(s) can be removed")
    for release_id in old_ids:
        progress(f"        {release_id}")

    if DRY_RUN:
        for release_id in old_ids:
            plan(f"delete release {release_id}")
        return

    if not confirm(f"Delete {len(old_ids)} old release(s)?"):
        failure("Release cleanup (not confirmed)")
        return

    s3_client = session.client('s3')
    for release_id in old_ids:
        key_prefix, _ = _release_paths(release_prefix, release_id)
        removed = _delete_prefix(s3_client, bucket, key_prefix)
        try:
            s3_client.delete_object(
                Bucket=log_bucket,
                Key=f'{STATE_PREFIX}/releases/{release_id}.json',
            )
        except Exception:
            pass
        try:
            (LOCAL_STATE_DIR / 'releases' / f'{release_id}.json').unlink()
        except OSError:
            pass
        success(f"Deleted release {release_id} ({removed} objects)")


def deploy_release(session: boto3.Session, bucket: str, log_bucket: str,
                   dist_id: str, domains: List[str], cache_rules: List[Dict],
                   release_prefix: str, keep_releases: int) -> Tuple[Optional[str], Set[str]]:
    """Deploy an immutable release prefix and switch CloudFront to it.

    Returns (release_id, uploaded_paths). release_id is None on failure.
    """
    release_id = _new_release_id()
    key_prefix, origin_path = _release_paths(release_prefix, release_id)

    progress(f"Deploying release {release_id}")
    uploaded = s3_sync(session, bucket, prefix=key_prefix,
                       cache_rules=cache_rules)

    if SYNC_FAILURES:
        # Clean up our own partial release so it can never be served.
        if not DRY_RUN:
            s3_client = session.client('s3')
            _delete_prefix(s3_client, bucket, key_prefix)
        failure(f"Release {release_id} failed during upload")
        return None, set()

    manifest = {
        'id': release_id,
        'created': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'commit': _git_commit(),
        'bucket': bucket,
        'domains': domains,
        'prefix': key_prefix,
        'origin_path': origin_path,
        'files': build_local_checksum_map(pathlib.Path.cwd()),
    }
    _write_release_manifest(session, log_bucket, manifest)

    if not _set_distribution_origin_path(
            session, dist_id, bucket, origin_path):
        # The release was never served, so do not leave it behind.
        if not DRY_RUN:
            try:
                s3_client = session.client('s3')
                _delete_prefix(s3_client, bucket, key_prefix)
                s3_client.delete_object(
                    Bucket=log_bucket,
                    Key=f'{STATE_PREFIX}/releases/{release_id}.json',
                )
                (LOCAL_STATE_DIR / 'releases' / f'{release_id}.json').unlink()
            except Exception:
                pass
        return None, set()

    if not DRY_RUN and not _wait_for_distribution_deployed(session, dist_id):
        return None, set()

    if uploaded:
        cloudfront_invalidation(session, dist_id, uploaded)

    _prune_releases(
        session, bucket, log_bucket, release_prefix,
        keep_releases, release_id,
    )
    return release_id, uploaded


def rollback_release(session: boto3.Session, bucket: str, log_bucket: str,
                     dist_id: str, release_id: Optional[str],
                     release_prefix: str) -> bool:
    """Switch the distribution back to a previous release."""
    manifests = _list_release_manifests(session, log_bucket)
    if not manifests:
        failure("No releases found")
        return False

    current_path = _current_origin_path(session, dist_id)
    current_id = None
    for manifest in manifests:
        if manifest.get('origin_path', '').rstrip('/') == current_path.rstrip('/'):
            current_id = manifest.get('id')
            break

    selected = None
    if release_id in (None, 'previous'):
        for manifest in manifests:
            if manifest.get('id') != current_id:
                selected = manifest
                break
    else:
        selected = next(
            (m for m in manifests if m.get('id') == release_id), None
        )

    if not selected:
        failure(f"Release {release_id or 'previous'} (not found)")
        return False

    if not _set_distribution_origin_path(
            session, dist_id, bucket, selected['origin_path']):
        return False

    if not DRY_RUN and not _wait_for_distribution_deployed(session, dist_id):
        return False

    cloudfront_invalidation(session, dist_id, {'/*'})
    success(f"Rolled back to release {selected['id']}")
    return True


def list_releases(session: boto3.Session, log_bucket: str,
                  dist_id: Optional[str]) -> None:
    """Print known releases, marking the one currently served."""
    manifests = _list_release_manifests(session, log_bucket)
    if not manifests:
        progress("    No releases found")
        return

    current_path = _current_origin_path(session, dist_id) if dist_id else ''
    for manifest in manifests:
        marker = ' (current)' if manifest.get('origin_path', '').rstrip('/') == \
            current_path.rstrip('/') else ''
        commit = manifest.get('commit') or 'unknown'
        progress(
            f"    {manifest.get('id')}{marker} "
            f"[{commit}] {manifest.get('created', '')}"
        )


PREVIEW_STATE_FILE = LOCAL_STATE_DIR / 'preview.json'


def _preview_bucket_name(name: Optional[str], account_id: str) -> str:
    slug = ''.join(
        c if c.isalnum() else '-' for c in (name or 'site').lower()
    ).strip('-')[:20] or 'site'
    return f'scram-preview-{account_id}-{slug}-{uuid.uuid4().hex[:6]}'[:63].rstrip('-')


def _preview_distribution_config(bucket: str, oac_id: str) -> Dict:
    return {
        'CallerReference': str(uuid.uuid4()),
        'Aliases': {'Quantity': 0},
        'DefaultRootObject': 'index.html',
        'Origins': {
            'Quantity': 1,
            'Items': [{
                'Id': f'S3-{bucket}',
                'DomainName': f'{bucket}.s3.amazonaws.com',
                'OriginAccessControlId': oac_id,
                'S3OriginConfig': {'OriginAccessIdentity': ''},
            }],
        },
        'DefaultCacheBehavior': {
            'TargetOriginId': f'S3-{bucket}',
            'ForwardedValues': {
                'QueryString': False,
                'Cookies': {'Forward': 'none'},
            },
            'TrustedSigners': {'Enabled': False, 'Quantity': 0},
            'ViewerProtocolPolicy': 'redirect-to-https',
            'MinTTL': 0,
            'DefaultTTL': 0,
            'MaxTTL': 0,
            'Compress': True,
        },
        'CacheBehaviors': {'Quantity': 0},
        'CustomErrorResponses': {'Quantity': 0},
        'Comment': f'SCRAM preview for {bucket}',
        'Enabled': True,
        'PriceClass': 'PriceClass_100',
        'ViewerCertificate': {'CloudFrontDefaultCertificate': True},
        'HttpVersion': 'http2and3',
        'IsIPV6Enabled': True,
    }


def preview_deploy(session: boto3.Session,
                   name: Optional[str] = None) -> Optional[str]:
    """Deploy the current directory to a temporary, unadvertised preview.

    The preview uses its own bucket and a CloudFront distribution with the
    default *.cloudfront.net certificate, so it needs no DNS or ACM changes.
    The bucket is private and served only through CloudFront/OAC.
    """
    s3_client = session.client('s3')
    region = session.region_name or 'us-east-1'
    account_id = session.client('sts').get_caller_identity()['Account']
    bucket = _preview_bucket_name(name, account_id)

    if DRY_RUN:
        plan(f"create preview bucket {bucket}")
        plan("create preview CloudFront distribution")
        plan("upload site files")
        return 'DRYRUN-PREVIEW'

    try:
        if region == 'us-east-1':
            s3_client.create_bucket(Bucket=bucket)
        else:
            s3_client.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={'LocationConstraint': region},
            )
        success(f"Preview bucket {bucket} created")
        _lock_down_bucket(s3_client, bucket)
    except Exception as e:
        failure("Preview bucket creation")
        progress(f"    Error: {str(e)}")
        return None

    uploaded = s3_sync(session, bucket)
    if SYNC_FAILURES:
        failure("Preview upload failed")
        return None

    oac_id = cloudfront_oac(session, bucket)
    if not oac_id:
        failure("Preview distribution creation")
        return None

    cloudfront_client = session.client('cloudfront')
    try:
        response = cloudfront_client.create_distribution(
            DistributionConfig=_preview_distribution_config(bucket, oac_id)
        )
        dist_id = response['Distribution']['Id']
        domain = response['Distribution']['DomainName']
        success(f"Preview distribution {dist_id} created")
    except Exception as e:
        failure("Preview distribution creation")
        progress(f"    Error: {str(e)}")
        return None

    # Grant this distribution access to the preview bucket.
    statement = {
        'Sid': 'SCRAM-AllowCloudFrontServicePrincipalReadOnly',
        'Effect': 'Allow',
        'Principal': {'Service': 'cloudfront.amazonaws.com'},
        'Action': 's3:GetObject',
        'Resource': f'arn:aws:s3:::{bucket}/*',
        'Condition': {
            'StringEquals': {
                'AWS:SourceArn': (
                    f'arn:aws:cloudfront::{account_id}:distribution/{dist_id}'
                )
            }
        },
    }
    if not _apply_bucket_policy_statement(s3_client, bucket, statement):
        failure("Preview bucket policy")
        return None

    PREVIEW_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    PREVIEW_STATE_FILE.write_text(json.dumps({
        'bucket': bucket,
        'distribution_id': dist_id,
        'domain': domain,
        'created': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }, indent=2))

    progress("Waiting for preview distribution to deploy...")
    if not _wait_for_distribution_deployed(session, dist_id):
        return None

    success(f"Preview ready: https://{domain}")
    return dist_id


def preview_destroy(session: boto3.Session) -> bool:
    """Tear down the preview recorded in .scram/preview.json."""
    if not PREVIEW_STATE_FILE.exists():
        failure("Preview state (not found)")
        return False

    try:
        state = json.loads(PREVIEW_STATE_FILE.read_text())
    except (OSError, json.JSONDecodeError) as e:
        failure("Preview state")
        progress(f"    Error: {str(e)}")
        return False

    bucket = state['bucket']
    dist_id = state['distribution_id']

    if not confirm(
            f"Destroy preview {bucket} and distribution {dist_id}?"):
        failure("Preview destroy cancelled (not confirmed)")
        return False

    if dist_id:
        if not _destroy_distribution(session, dist_id):
            return False

    s3_client = session.client('s3')
    if _empty_bucket(s3_client, bucket):
        if DRY_RUN:
            plan(f"delete preview bucket {bucket}")
            return True
        try:
            s3_client.delete_bucket(Bucket=bucket)
            success(f"Preview bucket {bucket} deleted")
        except Exception as e:
            failure(f"Preview bucket {bucket} delete")
            progress(f"    Error: {str(e)}")
            return False

    try:
        PREVIEW_STATE_FILE.unlink()
    except OSError:
        pass
    success("Preview destroyed")
    return True


def _git_root() -> Optional[pathlib.Path]:
    try:
        result = subprocess.run(
            ['git', 'rev-parse', '--show-toplevel'],
            cwd=pathlib.Path.cwd(),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip():
            return pathlib.Path(result.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _ci_iam_policy(bucket: str, log_bucket: str) -> Dict:
    """IAM policy for a CI deploy role (service-scoped where AWS allows)."""
    bucket_arns = [
        f'arn:aws:s3:::{bucket}',
        f'arn:aws:s3:::{bucket}/*',
        f'arn:aws:s3:::{log_bucket}',
        f'arn:aws:s3:::{log_bucket}/*',
    ]
    return {
        'Version': '2012-10-17',
        'Statement': [
            {
                'Sid': 'SCRAMBucketAccess',
                'Effect': 'Allow',
                'Action': [
                    's3:CreateBucket', 's3:DeleteBucket', 's3:ListBucket',
                    's3:GetBucketLocation', 's3:GetBucketPolicy',
                    's3:PutBucketPolicy', 's3:GetBucketPublicAccessBlock',
                    's3:PutBucketPublicAccessBlock',
                    's3:GetBucketVersioning', 's3:ListBucketVersions',
                    's3:GetObject', 's3:PutObject', 's3:DeleteObject',
                    's3:GetObjectTagging', 's3:PutObjectTagging',
                    's3:DeleteObjectTagging',
                ],
                'Resource': bucket_arns,
            },
            {
                'Sid': 'SCRAMCloudFront',
                'Effect': 'Allow',
                'Action': [
                    'cloudfront:CreateDistribution',
                    'cloudfront:GetDistribution',
                    'cloudfront:GetDistributionConfig',
                    'cloudfront:ListDistributions',
                    'cloudfront:UpdateDistribution',
                    'cloudfront:DeleteDistribution',
                    'cloudfront:CreateInvalidation',
                    'cloudfront:GetInvalidation',
                    'cloudfront:CreateOriginAccessControl',
                    'cloudfront:GetOriginAccessControl',
                    'cloudfront:ListOriginAccessControls',
                    'cloudfront:CreateResponseHeadersPolicy',
                    'cloudfront:GetResponseHeadersPolicy',
                    'cloudfront:GetResponseHeadersPolicyConfig',
                    'cloudfront:ListResponseHeadersPolicies',
                    'cloudfront:UpdateResponseHeadersPolicy',
                    'cloudfront:CreateFunction',
                    'cloudfront:GetFunction',
                    'cloudfront:DescribeFunction',
                    'cloudfront:UpdateFunction',
                    'cloudfront:PublishFunction',
                ],
                'Resource': '*',
            },
            {
                'Sid': 'SCRAMCertificatesAndDNS',
                'Effect': 'Allow',
                'Action': [
                    'acm:RequestCertificate', 'acm:DescribeCertificate',
                    'acm:ListCertificates', 'acm:DeleteCertificate',
                    'route53:CreateHostedZone', 'route53:DeleteHostedZone',
                    'route53:GetChange', 'route53:ListHostedZonesByName',
                    'route53:ListResourceRecordSets',
                    'route53:ChangeResourceRecordSets',
                    'route53domains:GetDomainDetail',
                    'route53domains:UpdateDomainNameservers',
                    'route53domains:ListDomains',
                    'route53domains:CheckDomainAvailability',
                    'route53domains:RegisterDomain',
                ],
                'Resource': '*',
            },
            {
                'Sid': 'SCRAMLoggingAndMonitoring',
                'Effect': 'Allow',
                'Action': [
                    'logs:PutDeliverySource', 'logs:PutDeliveryDestination',
                    'logs:CreateDelivery', 'logs:DescribeDeliveries',
                    'cloudwatch:PutMetricAlarm',
                    'sns:CreateTopic', 'sns:Subscribe',
                    'sns:ListSubscriptionsByTopic',
                    'wafv2:CreateWebACL', 'wafv2:GetWebACL',
                    'wafv2:ListWebACLs', 'wafv2:UpdateWebACL',
                    'wafv2:CreateIPSet', 'wafv2:GetIPSet',
                    'wafv2:ListIPSets', 'wafv2:UpdateIPSet',
                    'sts:GetCallerIdentity',
                ],
                'Resource': '*',
            },
        ],
    }


def _ci_trust_policy(account_id: str, github_repo: str,
                     branch: str, role_name: str) -> Dict:
    repo = github_repo or 'OWNER/REPOSITORY'
    return {
        'Version': '2012-10-17',
        'Statement': [{
            'Effect': 'Allow',
            'Principal': {
                'Federated': (
                    f'arn:aws:iam::{account_id}:oidc-provider/'
                    'token.actions.githubusercontent.com'
                )
            },
            'Action': 'sts:AssumeRoleWithWebIdentity',
            'Condition': {
                'StringEquals': {
                    'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com',
                },
                'StringLike': {
                    'token.actions.githubusercontent.com:sub': (
                        f'repo:{repo}:ref:refs/heads/{branch}'
                    ),
                },
            },
        }],
    }


def init_ci(session: boto3.Session, bucket: str, log_bucket: str,
            provider: str = 'github', github_repo: Optional[str] = None,
            branch: str = 'main', role_name: str = 'scram-deploy') -> bool:
    """Generate a CI workflow and the IAM policy/trust policy for it."""
    if provider != 'github':
        failure(f"CI provider {provider} (unsupported; use github)")
        return False

    root = _git_root() or pathlib.Path.cwd()
    try:
        working_dir = pathlib.Path.cwd().relative_to(root)
    except ValueError:
        working_dir = pathlib.Path('.')
    working_dir_str = str(working_dir)
    defaults_block = ''
    if working_dir_str != '.':
        defaults_block = (
            f'    defaults:\n'
            f'      run:\n'
            f'        working-directory: {working_dir_str}\n'
        )

    workflow = f"""name: SCRAM deploy

on:
  push:
    branches: [{branch}]
  workflow_dispatch:

permissions:
  id-token: write
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
{defaults_block}    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.x'
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{{{ vars.AWS_ROLE_ARN }}}}
          aws-region: us-east-1
      - name: Install SCRAM
        run: pip install boto3 termcolor
      - name: Deploy
        run: python scram.py --setup --yes
"""

    account_id = session.client('sts').get_caller_identity()['Account']
    policy = _ci_iam_policy(bucket, log_bucket)
    trust = _ci_trust_policy(account_id, github_repo or '', branch, role_name)

    workflow_path = root / '.github' / 'workflows' / 'scram.yml'
    ci_dir = LOCAL_STATE_DIR / 'ci'
    files = {
        workflow_path: workflow,
        ci_dir / 'iam-policy.json': json.dumps(policy, indent=2),
        ci_dir / 'trust-policy.json': json.dumps(trust, indent=2),
    }

    for path, content in files.items():
        if path.exists() and not confirm(f"Overwrite {path}?"):
            failure(f"CI file {path} (not confirmed)")
            return False

    if DRY_RUN:
        for path in files:
            plan(f"write {path}")
        return True

    for path, content in files.items():
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            success(f"Wrote {path}")
        except OSError as e:
            failure(f"Write {path}")
            progress(f"    Error: {str(e)}")
            return False

    progress("Next steps:")
    progress(f"    1. Create the OIDC provider for token.actions.githubusercontent.com")
    progress(f"    2. Create role {role_name} with .scram/ci/trust-policy.json")
    progress(f"    3. Attach .scram/ci/iam-policy.json to the role")
    progress(f"    4. Set repository variable AWS_ROLE_ARN to the role ARN")
    return True


_ACTIVE_LOCK = None


def _release_active_lock() -> None:
    """Release the remote deployment lock, if one was acquired."""
    global _ACTIVE_LOCK
    lock = _ACTIVE_LOCK
    _ACTIVE_LOCK = None
    if not lock:
        return
    try:
        lock['session'].client('s3').delete_object(
            Bucket=lock['bucket'], Key=lock['key']
        )
    except Exception:
        pass


atexit.register(_release_active_lock)


def _acquire_deploy_lock(session: boto3.Session, bucket: str,
                         log_bucket: str) -> Optional[Dict]:
    """Acquire a best-effort remote deploy lock.

    Returns a lock dict on success, {} when locking is not possible (for
    example during first setup before the log bucket exists), or None when
    another deployment holds an unexpired lock.
    """
    from botocore.exceptions import ClientError

    s3_client = session.client('s3')
    key = f'{STATE_PREFIX}/locks/{bucket}.lock'

    try:
        s3_client.head_bucket(Bucket=log_bucket)
    except ClientError as e:
        status_code = e.response.get('ResponseMetadata', {}).get('HTTPStatusCode')
        if status_code == 404:
            return {}
        progress(f"    Warning: cannot check lock bucket: {str(e)}")
        return {}
    except Exception as e:
        progress(f"    Warning: cannot check lock bucket: {str(e)}")
        return {}

    owner = uuid.uuid4().hex
    expires = datetime.datetime.now(datetime.timezone.utc) + \
        datetime.timedelta(minutes=30)
    body = json.dumps({
        'owner': owner,
        'expires': expires.isoformat(),
    })

    def write_lock():
        s3_client.put_object(
            Bucket=log_bucket,
            Key=key,
            Body=body.encode(),
            IfNoneMatch='*',
        )

    try:
        write_lock()
        return {'session': session, 'bucket': log_bucket, 'key': key}
    except ClientError as e:
        code = e.response.get('Error', {}).get('Code')
        status = e.response.get('ResponseMetadata', {}).get('HTTPStatusCode')
        if code not in ('PreconditionFailed', 'ConditionalRequestConflict') \
                and status not in (409, 412):
            progress(f"    Warning: could not acquire deploy lock: {str(e)}")
            return {}

    # A lock exists: take it only if it has expired.
    try:
        existing = s3_client.get_object(
            Bucket=log_bucket, Key=key
        )['Body'].read()
        data = json.loads(existing)
        expires_at = datetime.datetime.fromisoformat(data['expires'])
        if expires_at > datetime.datetime.now(datetime.timezone.utc):
            failure("Another deployment is in progress")
            progress(f"    Lock: {data.get('owner', 'unknown')} "
                     f"(expires {data.get('expires')})")
            return None
    except Exception:
        # Unreadable lock: do not steal it.
        failure("A deploy lock exists but could not be read")
        return None

    try:
        s3_client.delete_object(Bucket=log_bucket, Key=key)
        write_lock()
        return {'session': session, 'bucket': log_bucket, 'key': key}
    except Exception as e:
        failure("Could not acquire expired deploy lock")
        progress(f"    Error: {str(e)}")
        return None


def main() -> None:
    """CLI entry point. Parses arguments and runs the requested mode."""
    global OUTPUT_MODE, DRY_RUN, ASSUME_YES
    global ROUTE53_SYNC_MAX_ATTEMPTS, ROUTE53_SYNC_DELAY
    global _JSON_RECORDS, _ACTIVE_LOCK

    parser = argparse.ArgumentParser(description='Manage AWS infrastructure for static websites')
    parser.add_argument('--register', action='store_true', help='Register new domains')
    parser.add_argument('--setup', action='store_true', help='Set up AWS infrastructure')
    parser.add_argument('--verify-all', action='store_true', help='Verify all files (default: only changed files)')
    parser.add_argument('--yes', action='store_true', help='Auto-approve confirmation prompts for overwriting existing resources')
    parser.add_argument('--spa', action='store_true', help='Single-page app mode: route 403/404 to /index.html with a 200')
    parser.add_argument('--prune', action='store_true', help='Remove S3 objects with no local counterpart (cache-safe, grace-period deferred)')
    parser.add_argument('--prune-grace', type=int, default=None,
                        help=f'Seconds an orphan must be marked before deletion (default {PRUNE_DEFAULT_GRACE})')
    parser.add_argument('--config', default='scram.toml', help='Path to config file (default: scram.toml)')
    parser.add_argument('--quiet', action='store_true', help='Only print failures')
    parser.add_argument('--json', action='store_true', help='Emit machine-readable JSON output')
    parser.add_argument('--plan', action='store_true', help='Dry run: show what would change without making any changes')
    parser.add_argument('--destroy', action='store_true', help='Tear down the infrastructure SCRAM created')
    parser.add_argument('--destroy-zone', action='store_true', help='With --destroy, also delete the Route 53 hosted zone')
    parser.add_argument('--status', action='store_true', help='Read-only report of deployed resources')
    parser.add_argument('--diff', action='store_true', help='Read-only local/remote and config diff')
    parser.add_argument('--stats', action='store_true', help='Summarize CloudFront access logs')
    parser.add_argument('--stats-days', type=int, default=7,
                        help='Days of logs to include with --stats (default 7)')
    parser.add_argument('--history', '--releases', dest='history',
                        action='store_true', help='List release deployments')
    parser.add_argument('--rollback', nargs='?', const='previous', default=None,
                        metavar='RELEASE', help='Roll back to a release (default: previous)')
    parser.add_argument('--preview', action='store_true', help='Deploy a temporary preview environment')
    parser.add_argument('--preview-name', default=None, help='Name for the preview environment')
    parser.add_argument('--preview-destroy', action='store_true', help='Tear down the preview environment')
    parser.add_argument('--init-ci', action='store_true', help='Generate CI workflow and IAM policies')
    parser.add_argument('--ci-provider', default='github', help='CI provider (default: github)')
    parser.add_argument('--github-repo', default=None, help='GitHub OWNER/REPOSITORY for OIDC trust')
    parser.add_argument('--ci-branch', default='main', help='Branch allowed to deploy (default: main)')
    parser.add_argument('--ci-role', default='scram-deploy', help='IAM role name for CI')
    parser.add_argument('--no-lock', action='store_true', help='Skip the remote deployment lock')
    parser.add_argument('domains', nargs='*', help='Additional domains')

    try:
        args = parser.parse_args()
    except Exception:
        usage()
        sys.exit(1)

    # Output mode must be set before any status output.
    if args.json:
        OUTPUT_MODE = 'json'
    elif args.quiet:
        OUTPUT_MODE = 'quiet'
    else:
        OUTPUT_MODE = 'human'
    _JSON_RECORDS = []

    DRY_RUN = args.plan
    ASSUME_YES = args.yes

    config_path = pathlib.Path(args.config)
    config = load_config(config_path)
    if config is None:
        flush_json()
        sys.exit(1)

    if args.prune_grace is not None and args.prune_grace < 0:
        failure("--prune-grace must be non-negative")
        flush_json()
        sys.exit(1)
    if args.stats_days < 0:
        failure("--stats-days must be non-negative")
        flush_json()
        sys.exit(1)

    configure_file_scan(
        str(config_path), include_hidden=config['include_hidden']
    )

    ROUTE53_SYNC_MAX_ATTEMPTS = int(config['route53_sync_attempts'])
    ROUTE53_SYNC_DELAY = int(config['route53_sync_delay'])

    spa = args.spa or config['spa']
    do_prune = args.prune or config['prune']
    prune_grace = args.prune_grace if args.prune_grace is not None else config['prune_grace']
    verify_all = args.verify_all or config['verify_all']
    security_headers = config['security_headers']
    price_class = config['price_class']

    primary_domain = pathlib.Path.cwd().name.lower()
    extra_domains = list(args.domains) + list(config['domains'])

    aliases_path = pathlib.Path("aliases")
    if aliases_path.exists():
        try:
            extra_domains += [
                line.strip() for line in aliases_path.read_text().splitlines()
                if line.strip()
            ]
        except OSError as e:
            progress(f"    Warning: could not read 'aliases' file: {str(e)}")

    try:
        domains, parent_domains, domains_to_parents = resolve_domains(
            primary_domain, extra_domains
        )
    except ValueError as e:
        failure("Domain configuration")
        progress(f"    Error: {str(e)}")
        flush_json()
        sys.exit(1)

    bucket = config['bucket'] or primary_domain
    log_bucket = "scram-" + ''.join(
        c for c in bucket if c.isalnum() or c == '-'
    )

    session = boto3.Session()

    # Read-only and standalone modes.
    if args.init_ci:
        ok = init_ci(
            session, bucket, log_bucket,
            provider=args.ci_provider,
            github_repo=args.github_repo,
            branch=args.ci_branch,
            role_name=args.ci_role,
        )
        flush_json()
        sys.exit(0 if ok else 1)

    if args.preview_destroy:
        ok = preview_destroy(session)
        flush_json()
        sys.exit(0 if ok else 1)

    if args.preview:
        dist_id = preview_deploy(session, args.preview_name)
        flush_json()
        sys.exit(0 if dist_id else 1)

    if args.status:
        site_status(session, domains, parent_domains, domains_to_parents,
                    bucket, log_bucket)
        flush_json()
        sys.exit(0)

    if args.stats:
        site_stats(session, bucket, log_bucket, days=args.stats_days)
        flush_json()
        sys.exit(0)

    if args.history:
        dist_id = cloudfront_distribution(session, domains)
        list_releases(session, log_bucket, dist_id)
        flush_json()
        sys.exit(0)

    if args.diff:
        dist_id = cloudfront_distribution(session, domains)
        prefix = ''
        if dist_id and config['releases']:
            origin = _current_origin_path(session, dist_id).strip('/')
            prefix = f'{origin}/' if origin else ''
        site_diff(
            session, domains, bucket, prefix=prefix,
            cache_rules=config['cache'], price_class=price_class,
            spa=spa, error_pages=config['error_pages'],
            compress=config['compress'],
        )
        flush_json()
        sys.exit(0)

    # Everything below mutates AWS state: take the remote lock when possible.
    if not DRY_RUN and config['locking'] and not args.no_lock:
        lock = _acquire_deploy_lock(session, bucket, log_bucket)
        if lock is None:
            flush_json()
            sys.exit(1)
        if lock:
            _ACTIVE_LOCK = lock

    # Teardown is its own mode: destroy and exit, skipping setup/sync.
    if args.destroy:
        destroy(session, domains, parent_domains, domains_to_parents,
                bucket, log_bucket, destroy_zone=args.destroy_zone)
        flush_json()
        sys.exit(0)

    if args.rollback is not None:
        dist_id = cloudfront_distribution(session, domains)
        if not dist_id:
            failure("CloudFront distribution (not found)")
            flush_json()
            sys.exit(1)
        ok = rollback_release(
            session, bucket, log_bucket, dist_id,
            None if args.rollback == 'previous' else args.rollback,
            config['release_prefix'],
        )
        flush_json()
        sys.exit(0 if ok else 1)

    # Registration is a separate, interactive mode. It must not fall through
    # into sync just because the user asked to register a domain.
    if args.register:
        route53_register(session, parent_domains)
        if not args.setup:
            flush_json()
            return

    dist_id = None
    cert_arn = None
    if args.setup:
        hosted_zones = route53_zones(session, parent_domains)

        # The certificate must cover every alias, not just the parent zones.
        cert_arn = acm(session, domains, hosted_zones, domains_to_parents)
        if not cert_arn:
            failure("Failed to obtain ACM certificate")
            flush_json()
            sys.exit(1)

        if not s3_buckets(session, bucket, log_bucket):
            failure("Failed to secure S3 buckets")
            flush_json()
            sys.exit(1)

        redirects = _load_redirects(pathlib.Path(config['redirects_file']))
        maintenance_html = ''
        if config['maintenance']:
            maintenance_path = pathlib.Path('maintenance.html')
            if maintenance_path.exists():
                try:
                    maintenance_html = maintenance_path.read_text()
                except OSError as e:
                    progress(f"    Warning: could not read maintenance.html: {str(e)}")
        router_code = _router_function_code(
            redirects,
            config['maintenance'],
            config['basic_auth'],
            maintenance_html,
        )
        if config['basic_auth']:
            progress("    Warning: basic-auth credentials are embedded in the "
                     "CloudFront Function; restrict cloudfront:GetFunction")

        if config['ip_allowlist']:
            waf_managed, waf_arn = _ensure_waf_web_acl(
                session, bucket, config['ip_allowlist']
            )
        else:
            # Do not touch a web ACL that SCRAM did not create.
            waf_managed, waf_arn = False, None

        dist_id = cloudfront(
            session, domains, cert_arn, spa=spa,
            security_headers=security_headers,
            price_class=price_class,
            bucket=bucket,
            compress=config['compress'],
            error_pages=config['error_pages'],
            router_code=router_code,
            web_acl_id=waf_arn,
            manage_waf=waf_managed,
        )
        if not dist_id:
            failure("Failed to create or find CloudFront distribution")
            flush_json()
            sys.exit(1)

        s3_policy(session, bucket, log_bucket, dist_id)
        cloudfront_logging(session, log_bucket, dist_id)
        route53_aliases(session, hosted_zones, domains_to_parents, dist_id)

        if config['monitoring']:
            _ensure_monitoring(
                session, bucket, dist_id,
                config['alarm_email'], cert_arn,
            )

    if config['releases']:
        if dist_id is None:
            dist_id = cloudfront_distribution(session, domains)
        if not dist_id:
            failure("No CloudFront distribution found for this site")
            progress("    Run --setup before deploying a release")
            flush_json()
            sys.exit(1)

        release_id, uploaded = deploy_release(
            session, bucket, log_bucket, dist_id, domains,
            config['cache'], config['release_prefix'],
            config['keep_releases'],
        )
        if not release_id:
            flush_json()
            sys.exit(1)

        if do_prune:
            origin = _current_origin_path(session, dist_id).strip('/')
            prefix = f'{origin}/' if origin else ''
            s3_prune(
                session, bucket, dist_id,
                grace_seconds=prune_grace, prefix=prefix,
            )
    else:
        # Sync the files to S3.
        uploaded = s3_sync(session, bucket, cache_rules=config['cache'])

        if dist_id is None:
            dist_id = cloudfront_distribution(session, domains)

        if dist_id:
            cloudfront_invalidation(session, dist_id, uploaded)
        elif uploaded:
            failure("No CloudFront distribution found for this site")
            progress("    Run --setup before syncing")
            flush_json()
            sys.exit(1)

        # A failed upload must fail the run. Prune is skipped because a partial
        # sync is not a safe basis for deciding what is orphaned.
        if SYNC_FAILURES:
            failure("Deployment failed during S3 sync")
            flush_json()
            sys.exit(1)

        if do_prune:
            s3_prune(session, bucket, dist_id, grace_seconds=prune_grace)

    # Verification is only meaningful after real uploads. In dry-run mode the
    # returned set describes planned uploads, so verifying it would report
    # failures for changes that were never made.
    if not DRY_RUN and (uploaded or args.setup):
        local_checksums = build_local_checksum_map(pathlib.Path.cwd())

        # Verify only changed files by default, or all files if verify-all is set
        files_to_verify = None if verify_all else uploaded
        verified = verify_deployment(domains, local_checksums, files_to_verify)

        if not verified:
            flush_json()
            sys.exit(1)

    # Emit collected JSON output (no-op unless --json).
    flush_json()


if __name__ == "__main__":
    main()
