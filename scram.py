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

from typing import Dict, Set, List, Optional
import os
import sys

import termcolor
import argparse
import hashlib
import pathlib
import boto3
import json
import time
import urllib.request
import urllib.error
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

    while True:
        answer = input(f"{question} (yes/no): ").strip().lower()
        if answer in ('yes', 'y'):
            return True
        if answer in ('no', 'n'):
            return False
        print("Please enter 'yes' or 'no'")

# Register domains with Route 53
def route53_register(session: boto3.Session, domains: List[str]) -> None:
    """Register domains with Route 53.
    
    Args:
        session: AWS boto3 session
        domains: List of domains to register
    """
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
                print("Found existing contact details:")
                print(f"    Name: {contact_info.get('FirstName', '')} {contact_info.get('LastName', '')}")
                print(f"    Organization: {contact_info.get('OrganizationName', '')}")
                print(f"    Address: {contact_info.get('AddressLine1', '')}")
                print(f"    City: {contact_info.get('City', '')}, {contact_info.get('State', '')} {contact_info.get('ZipCode', '')}")
                print(f"    Country: {contact_info.get('CountryCode', '')}")
                print(f"    Phone: {contact_info.get('PhoneNumber', '')}")
                print(f"    Email: {contact_info.get('Email', '')}")
                print()
                
                while True:
                    response = input("Would you like to use these contact details? (yes/no): ").lower()
                    if response in ['yes', 'no']:
                        break
                    print("Please enter 'yes' or 'no'")
                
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
        print(f"Warning: Could not fetch existing domains: {str(e)}")
        contact_template = None
    
    # If no contact template was set, prompt for details
    if not contact_template:
        print("\nPlease provide contact details for domain registration:")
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
def _create_hosted_zone(route53_client, domain: str) -> Optional[Dict]:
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
    
    try:
        for domain in domains:
            # List all hosted zones
            response = route53_client.list_hosted_zones_by_name(DNSName = domain)
        
            # Create a map of domain names to their hosted zones
            for zone in response['HostedZones']:
                # Remove trailing dot from zone name for comparison
                zone_name = zone['Name'].rstrip('.')

                if domain != zone_name:
                    continue

                hosted_zones[zone_name] = zone
            
    except Exception as e:
        failure("Route53 zone listing")
        progress(f"    Error: {str(e)}")

    # Check each domain; create the zone if it is missing (one-shot).
    for domain in domains:
        if domain in hosted_zones:
            success(f"Route53 zone {domain}")
        else:
            failure(f"Route53 zone {domain}")
            progress(f"    No hosted zone found for {domain}; creating one")
            created = _create_hosted_zone(route53_client, domain)
            if created is not None:
                hosted_zones[domain] = created
    
    return hosted_zones

# Create an ACM certificate for all of the domains
def acm(session: boto3.Session, domains: List[str], hosted_zones: Dict[str, Dict]) -> Optional[str]:
    """Create an ACM certificate for all of the domains.
    
    Args:
        session: AWS boto3 session
        domains: List of domains to create certificate for
        hosted_zones: Dictionary of hosted zones
        
    Returns:
        Certificate ARN if successful, None otherwise
    """
    # CloudFront only accepts ACM certificates from us-east-1, regardless of
    # the session's default region. Pin the ACM client there so a non-us-east-1
    # default region doesn't create a cert CloudFront can't use.
    acm_client = session.client('acm', region_name='us-east-1')
    route53_client = session.client('route53')
    
    # First, try to find an existing certificate that covers all domains
    certificates = acm_client.list_certificates(CertificateStatuses=['ISSUED', 'PENDING_VALIDATION'])
    matching_cert = None
    
    for cert in certificates['CertificateSummaryList']:
        cert_arn = cert['CertificateArn']
        cert_details = acm_client.describe_certificate(CertificateArn=cert_arn)
        
        # Get all domain names from the certificate
        cert_domains = set()
        cert_domains.add(cert_details['Certificate']['DomainName'])
        cert_domains.update(cert_details['Certificate'].get('SubjectAlternativeNames', []))
        
        # Check if all our domains are covered
        if all(domain in cert_domains for domain in domains):
            matching_cert = cert_details['Certificate']
            break
    
    if matching_cert:
        success("ACM Certificate found")
        return matching_cert['CertificateArn']

    elif DRY_RUN:
        plan(f"request ACM certificate for {', '.join(domains)} and add DNS validation records")
        return 'DRYRUN-CERT-ARN'

    else:    
    
        # If no matching certificate found, create a new one
        try:
            # Prepare the request parameters
            request_params = {
                'DomainName': domains[0],
                'ValidationMethod': 'DNS'
            }
        
            # Only add SubjectAlternativeNames if there are additional domains
            if len(domains) > 1:
                request_params['SubjectAlternativeNames'] = domains[1:]
        
            response = acm_client.request_certificate(**request_params)
            
            cert_arn = response['CertificateArn']
            success("ACM Certificate requested")
            print(f"    Certificate ARN: {cert_arn}")
            
        except Exception as e:
            failure("ACM Certificate request")
            print(f"    Error: {str(e)}")
            return None
        
    # Get the validation options
    cert_details = acm_client.describe_certificate(CertificateArn=cert_arn)

    if cert_details['Certificate']['Status'] == 'ISSUED':
        success("ACM Certificate issued")
        return cert_arn

    validation_options = cert_details['Certificate']['DomainValidationOptions']
    
    # Add DNS validation records to Route 53
    failed_domains = []
    validation_change_ids = []
    for option in validation_options:
        domain = option['DomainName']
        record = option['ResourceRecord']
        
        # Check if hosted zone exists for this domain
        if domain not in hosted_zones:
            failure(f"DNS validation record for {domain}")
            progress(f"    Error: No hosted zone found for {domain}")
            failed_domains.append(domain)
            continue
        
        zone_id = hosted_zones[domain]['Id']

        if DRY_RUN:
            plan(f"add DNS validation record for {domain}")
            continue
    
        try:
            # Create the validation record
            change = route53_client.change_resource_record_sets(
                HostedZoneId=zone_id,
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
            print(f"    Error: {str(e)}")
            failed_domains.append(domain)
    
    # If any DNS records failed to create, abort
    if failed_domains:
        failure("ACM Certificate validation setup failed")
        print(f"    Failed to create DNS records for: {', '.join(failed_domains)}")
        print(f"    Certificate {cert_arn} left in PENDING_VALIDATION state")
        print(f"    You can manually add DNS records or delete the certificate")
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
            print(f"    Error: {cert_details['Certificate']['FailureReason']}")
            return None
        
        # Check if all validation records are valid
        all_valid = True
        for option in cert_details['Certificate']['DomainValidationOptions']:
            if option['ValidationStatus'] != 'SUCCESS':
                all_valid = False
                break
        
        if all_valid and attempts % 15 == 0:
            print("\nAll validation records are valid, waiting for final issuance...")
        
        attempts += 1
        time.sleep(2)  # Wait 2 seconds between checks
    
    failure("ACM Certificate validation time out")
    return None

# Create S3 buckets
def _ensure_bucket(s3_client, region: str, bucket: str) -> None:
    """Ensure a single S3 bucket exists, creating it only if it's truly absent.

    Distinguishes "not found" (404 -> create) from "exists but access denied"
    (403 -> re-raise). A bare except here would have silently tried to create
    a bucket the caller actually lacks permission to read.
    """
    from botocore.exceptions import ClientError

    try:
        s3_client.head_bucket(Bucket=bucket)
        success("S3 Bucket " + bucket)
        return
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
        return
    progress(f"    Creating S3 bucket {bucket}")
    if region == 'us-east-1':
        s3_client.create_bucket(Bucket=bucket)
    else:
        s3_client.create_bucket(
            Bucket=bucket,
            CreateBucketConfiguration={'LocationConstraint': region}
        )


def _lock_down_bucket(s3_client, bucket: str) -> None:
    """Enforce an S3 Public Access Block so the bucket cannot be made public.

    This is applied whether the bucket was just created or already existed, so
    that protection does not depend on account-level defaults (Principle 3:
    the content bucket must never be publicly accessible). Applying the block
    is idempotent.
    """
    if DRY_RUN:
        plan(f"enforce S3 Public Access Block on {bucket}")
        return
    s3_client.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            'BlockPublicAcls': True,
            'IgnorePublicAcls': True,
            'BlockPublicPolicy': True,
            'RestrictPublicBuckets': True,
        }
    )
    success("S3 Public Access Block " + bucket)


def s3_buckets(session: boto3.Session, bucket: str, log_bucket: str) -> None:
    """Create S3 buckets for website content and logs.
    
    Args:
        session: AWS boto3 session
        bucket: Name of the main S3 bucket
        log_bucket: Name of the log S3 bucket
    """
    s3_client = session.client('s3')
    region = session.region_name

    _ensure_bucket(s3_client, region, bucket)
    _lock_down_bucket(s3_client, bucket)

    _ensure_bucket(s3_client, region, log_bucket)
    _lock_down_bucket(s3_client, log_bucket)
        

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
            # A statement with our Sid already exists. SCRAM Sids are namespaced
            # with a 'SCRAM-' prefix; if we find one, it's ours to update. If
            # somehow it isn't recognizably ours, confirm before overwriting.
            if not sid.startswith('SCRAM-'):
                if not confirm(
                    f"Bucket {bucket} already has a policy statement '{sid}'. Overwrite it?"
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

    
def cloudfront_distribution(session: boto3.Session, domains: List[str]) -> Optional[str]:
    """Find an existing CloudFront distribution that covers all domains.
    
    Args:
        session: AWS boto3 session
        domains: List of domains to check
        
    Returns:
        Distribution ID if found, None otherwise
    """
    cloudfront_client = session.client('cloudfront')
    
    # First, try to find an existing distribution that covers all domains
    distributions = cloudfront_client.list_distributions()
    matching_dist = None
    
    if 'DistributionList' in distributions and 'Items' in distributions['DistributionList']:
        for dist in distributions['DistributionList']['Items']:
            # Get distribution details
            dist_details = cloudfront_client.get_distribution(Id=dist['Id'])
            config = dist_details['Distribution']['DistributionConfig']
            
            # Check if all our domains are in the aliases
            if 'Aliases' in config and 'Items' in config['Aliases']:
                dist_domains = set(alias.lower() for alias in config['Aliases']['Items'])
                if all(domain in dist_domains for domain in domains):
                    matching_dist = dist_details['Distribution']
                    break
    
    if matching_dist:
        success(f"CloudFront Distribution found {matching_dist['Id']}")
        return matching_dist['Id']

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
        existing = cloudfront_client.list_origin_access_controls()
        items = existing.get('OriginAccessControlList', {}).get('Items', [])
        for item in items:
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


def _custom_error_responses(spa: bool) -> Dict:
    """Build the CloudFront CustomErrorResponses config.

    In SPA mode, 403 and 404 from the S3 origin are rewritten to serve
    /index.html with a 200 so client-side routing works. Otherwise no custom
    error handling is configured (the origin's own responses pass through).
    """
    if not spa:
        return {'Quantity': 0}

    items = [
        {
            'ErrorCode': code,
            'ResponsePagePath': '/index.html',
            'ResponseCode': '200',
            'ErrorCachingMinTTL': 10,
        }
        for code in (403, 404)
    ]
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


def cloudfront_response_headers_policy(session: boto3.Session, bucket: str,
                                       settings: Dict) -> Optional[str]:
    """Find or create a ResponseHeadersPolicy carrying security headers.

    Returns the policy id, or None if the API is unavailable (in which case the
    distribution is still created, just without the managed header policy).
    """
    cloudfront_client = session.client('cloudfront')
    policy_name = f'SCRAM-{bucket}'

    try:
        existing = cloudfront_client.list_response_headers_policies()
        items = existing.get('ResponseHeadersPolicyList', {}).get('Items', [])
        for item in items:
            cfg = item.get('ResponseHeadersPolicy', {}).get('ResponseHeadersPolicyConfig', {})
            if cfg.get('Name') == policy_name:
                success(f"CloudFront response headers policy found")
                return item['ResponseHeadersPolicy']['Id']
    except Exception as e:
        progress(f"    Warning: could not list response headers policies: {str(e)}")

    if DRY_RUN:
        plan(f"create CloudFront response headers policy {policy_name}")
        return 'DRYRUN-RHP'

    try:
        response = cloudfront_client.create_response_headers_policy(
            ResponseHeadersPolicyConfig=_security_headers_config(policy_name, settings)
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
               price_class: str = 'PriceClass_All') -> Optional[str]:
    """Create a CloudFront distribution for the domains.
    
    Args:
        session: AWS boto3 session
        domains: List of domains to create distribution for
        cert_arn: ACM certificate ARN
        spa: If True, route 403/404 to /index.html with 200 (single-page app).
        security_headers: Settings dict for the response headers policy, or None
            to use DEFAULT_SECURITY_HEADERS.
        price_class: CloudFront price class (PriceClass_All/200/100).
        
    Returns:
        Distribution ID if successful, None otherwise
    """
    cloudfront_client = session.client('cloudfront')
    dist_id = cloudfront_distribution(session, domains)
    
    if dist_id:
        return dist_id
    
    # Get the S3 bucket name (first domain)
    s3_bucket = domains[0]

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
            **({'ResponseHeadersPolicyId': headers_policy_id} if headers_policy_id else {})
        },
        'CacheBehaviors': {'Quantity': 0},
        'CustomErrorResponses': _custom_error_responses(spa),
        'Comment': f'Distribution for {", ".join(domains)}',
        'Enabled': True,
        'PriceClass': price_class,
        'ViewerCertificate': {
            'ACMCertificateArn': cert_arn,
            'SSLSupportMethod': 'sni-only',
            'MinimumProtocolVersion': 'TLSv1.2_2021'
        },
        'HttpVersion': 'http2and3',
        'IsIPV6Enabled': True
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
        print(f"    Error: {str(e)}")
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
            print(f"    Still deploying... (attempt {attempts + 1}/{max_attempts})")
            
        attempts += 1
        time.sleep(2)  # Wait 2 seconds between checks
        
    failure("CloudFront distribution deployment timed out after 10 minutes")

    return dist_id

def cloudfront_reconcile(session: boto3.Session, dist_id: str,
                         price_class: Optional[str] = None) -> None:
    """Reconcile a few managed settings on an existing distribution.

    SCRAM reuses an existing distribution rather than recreating it, so config
    changed out-of-band (or in SCRAM's own defaults) can drift. This checks the
    managed fields it can compare cleanly and, on a difference, confirms and
    updates via update_distribution. Currently reconciles PriceClass; other
    fields (SPA error responses, headers policy) are left to a create-time
    config and noted as a known limitation.
    """
    if price_class is None:
        return

    cloudfront_client = session.client('cloudfront')

    try:
        current = cloudfront_client.get_distribution_config(Id=dist_id)
    except Exception as e:
        progress(f"    Could not read distribution config for drift check: {str(e)}")
        return

    config = current['DistributionConfig']
    etag = current['ETag']

    if config.get('PriceClass') == price_class:
        success(f"CloudFront distribution config in sync ({price_class})")
        return

    progress(f"    PriceClass drift: {config.get('PriceClass')} -> {price_class}")

    if DRY_RUN:
        plan(f"update CloudFront distribution {dist_id} PriceClass to {price_class}")
        return

    if not confirm(f"Update distribution {dist_id} PriceClass to {price_class}?"):
        failure("CloudFront distribution reconcile (not confirmed)")
        return

    config['PriceClass'] = price_class
    try:
        cloudfront_client.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)
        success(f"CloudFront distribution reconciled to {price_class}")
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
    cloudwatch_client = session.client('logs')
    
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
        account_id = session.client('sts').get_caller_identity()['Account']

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


def route53_aliases(session: boto3.Session, hosted_zones: Dict[str, Dict], domains_to_parents: Dict[str, str], dist_id: str) -> None:
    """Create Route 53 aliases for the domains.
    
    Args:
        session: AWS boto3 session
        hosted_zones: Dictionary of hosted zones
        domains_to_parents: Dictionary mapping domains to their parent domains
        dist_id: CloudFront distribution ID
    """
    route53_client = session.client('route53')
    
    # Get the CloudFront distribution domain
    target_domain = cloudfront_domain(session, dist_id)
    if not target_domain:
        failure("Failed to get CloudFront distribution domain")
        return

    # Phase 1: issue every domain's alias UPSERT, collecting change ids. We
    # don't wait between domains here — the waits happen together afterwards.
    pending_changes = []
    for domain in domains_to_parents.keys():
        hosted_zone_id = hosted_zones[domains_to_parents[domain]]['Id']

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

        if DRY_RUN:
            plan(f"upsert {len(changes)} alias record(s) for {domain} -> {target_domain}")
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

def build_local_checksum_map(directory: pathlib.Path) -> Dict[str, str]:
    """Recursively build a map of file paths to their SHA256 checksums.
    
    Args:
        directory: Root directory to scan
        
    Returns:
        Dictionary mapping file paths to their checksums
    """
    checksum_map = {}
    
    def process_directory(current_dir: pathlib.Path):
        for item in current_dir.iterdir():
            if item.is_file():
                # Skip .git directory and its contents
                if '.git' in str(item):
                    continue
                relative_path = str(item.relative_to(directory))
                checksum = calculate_file_checksum(item)
                checksum_map[relative_path] = checksum
            elif item.is_dir():
                process_directory(item)
    
    process_directory(directory)
    return checksum_map

def get_s3_checksums(s3_client, bucket: str) -> Dict[str, str]:
    """Get SHA256 checksums of all files in S3 bucket.
    
    Args:
        s3_client: AWS S3 client
        bucket: Name of the S3 bucket
        
    Returns:
        Dictionary mapping file paths to their checksums
    """
    checksum_map = {}
    paginator = s3_client.get_paginator('list_objects_v2')
    
    for page in paginator.paginate(Bucket=bucket):
        if 'Contents' in page:
            for obj in page['Contents']:
                key = obj['Key']
                # Get the object's metadata to find the SHA256 checksum
                try:
                    response = s3_client.head_object(Bucket=bucket, Key=key)
                    checksum = response.get('Metadata', {}).get('sha256', '')
                    if checksum:
                        checksum_map[key] = checksum
                except Exception as e:
                    progress(f"    Error getting checksum for {key}: {str(e)}")
    
    return checksum_map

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
    binary/octet-stream. Text types get an explicit UTF-8 charset so browsers
    render non-ASCII content correctly.
    """
    suffix = path.suffix.lower()
    content_type = _CONTENT_TYPE_OVERRIDES.get(suffix)
    if content_type is None:
        guessed, _ = mimetypes.guess_type(str(path))
        content_type = guessed or 'binary/octet-stream'

    if content_type in _TEXT_CONTENT_TYPES:
        return f'{content_type}; charset=utf-8'
    return content_type


def s3_sync(session: boto3.Session, bucket: str) -> Set[str]:
    """Synchronize local files with S3 bucket using checksums.
    
    Args:
        session: AWS boto3 session
        bucket: Name of the S3 bucket
        
    Returns:
        Set of file paths that were uploaded
    """
    s3_client = session.client('s3')
    
    try:
        # Get current working directory
        cwd = pathlib.Path.cwd()
        
        # Build local checksum map
        progress("Building local file checksums")
        local_checksums = build_local_checksum_map(cwd)
        
        # Get S3 checksums
        progress("Getting S3 file checksums")
        s3_checksums = get_s3_checksums(s3_client, bucket)
        
        # Find files that need to be uploaded
        files_to_upload = set()
        for local_path, local_checksum in local_checksums.items():
            s3_checksum = s3_checksums.get(local_path)
            if s3_checksum != local_checksum:
                files_to_upload.add(local_path)
        
        # Add files that exist locally but not in S3
        files_to_upload.update(set(local_checksums.keys()) - set(s3_checksums.keys()))
        
        if not files_to_upload:
            success("All files are in sync with S3")
            return set()
        
        if DRY_RUN:
            for file_path in sorted(files_to_upload):
                plan(f"upload {file_path}")
            return files_to_upload

        # Upload files that need updating
        for file_path in files_to_upload:
            full_path = cwd / file_path
            content_type = _content_type_for(full_path)
            
            try:
                checksum = local_checksums[file_path]
                # Upload with checksum in metadata
                s3_client.upload_file(
                    str(full_path),
                    bucket,
                    file_path,
                    ExtraArgs={
                        'ContentType': content_type,
                        'CacheControl': 'public, max-age=0, must-revalidate',  # Browsers don't cache, but CloudFront does
                        'Metadata': {
                            'sha256': checksum
                        }
                    }
                )
                success(f"S3 Upload {file_path}")
            except Exception as e:
                failure(f"S3 Upload {file_path}")
                progress(f"    Error: {str(e)}")
        
        success("S3 Sync Complete")
        
        return files_to_upload

    except Exception as e:
        failure("S3 Sync")
        progress(f"    Error: {str(e)}")
        return set()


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
             now: Optional[float] = None) -> Set[str]:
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

    Returns:
        The set of keys actually deleted.
    """
    s3_client = session.client('s3')
    current_time = time.time() if now is None else now

    # Local files, relative-path form, matching how s3_sync stores keys.
    cwd = pathlib.Path.cwd()
    local_paths = set(build_local_checksum_map(cwd).keys())

    # Enumerate S3 objects.
    s3_keys = []
    paginator = s3_client.get_paginator('list_objects_v2')
    for page in paginator.paginate(Bucket=bucket):
        for obj in page.get('Contents', []):
            s3_keys.append(obj['Key'])

    to_delete = []
    newly_tagged = 0
    untagged = 0

    for key in s3_keys:
        tags = _get_object_tags(s3_client, bucket, key)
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
                        Bucket=bucket, Key=key,
                        Tagging={'TagSet': [{'Key': k, 'Value': v} for k, v in remaining.items()]}
                    )
                else:
                    # No tags left: an empty TagSet is invalid, so delete instead.
                    s3_client.delete_object_tagging(Bucket=bucket, Key=key)
                untagged += 1
            continue

        # Orphan: tag it now, or consider it for deletion if the grace elapsed.
        if orphaned_at is None:
            if DRY_RUN:
                plan(f"mark orphan (defer deletion): {key}")
            else:
                _set_object_tag(s3_client, bucket, key, PRUNE_TAG_KEY, str(int(current_time)))
                newly_tagged += 1
                progress(f"    Marked orphan (will delete after grace): {key}")
        else:
            try:
                age = current_time - float(orphaned_at)
            except ValueError:
                # Corrupt tag value: re-tag from now rather than delete early.
                _set_object_tag(s3_client, bucket, key, PRUNE_TAG_KEY, str(int(current_time)))
                continue

            if age >= grace_seconds:
                to_delete.append(key)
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
    for key in to_delete:
        progress(f"        {key}")

    if DRY_RUN:
        for key in to_delete:
            plan(f"delete orphaned object {key}")
        return set()

    if not confirm(f"Delete these {len(to_delete)} object(s) from {bucket}?"):
        failure("S3 Prune cancelled (not confirmed)")
        return set()

    deleted = set()
    for key in to_delete:
        try:
            s3_client.delete_object(Bucket=bucket, Key=key)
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
            
        url = f"{base_url}/{file_path}"
        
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

    if 'index.html' in paths or '/index.html' in paths:
        paths.add('/')

    # Sanitize paths by replacing invalid characters with URL encoding
    sanitized_paths = set()
    for path in paths:
        # Check if path contains invalid characters
        has_invalid = False
        for char in path:
            if not (char.isalnum() or char in '-_/.'):
                has_invalid = True
                break
        
        if has_invalid:
            # URL encode the path
            import urllib.parse
            sanitized_path = urllib.parse.quote(path)
            sanitized_paths.add(sanitized_path)
        else:
            # If no invalid characters found, use the original path
            sanitized_paths.add(path)
    
    cloudfront_client = session.client('cloudfront')
    
    try:
        # Format paths with leading slash (but don't double up if already present)
        formatted_paths = [path if path.startswith('/') else f'/{path}' for path in sanitized_paths]
        
        progress(f'Invalidating {len(sanitized_paths)} paths')
        progress(formatted_paths)

        if DRY_RUN:
            plan(f"create CloudFront invalidation for {len(formatted_paths)} path(s)")
            return

        # Create the invalidation
        response = cloudfront_client.create_invalidation(
            DistributionId=dist_id,
            InvalidationBatch={
                'Paths': {
                    'Quantity': len(sanitized_paths),
                    'Items': formatted_paths
                },
                'CallerReference': str(uuid.uuid4())
            }
        )
        
        invalidation_id = response['Invalidation']['Id']
        success(f"CloudFront invalidation created: {invalidation_id}")
        
        # Wait for the invalidation to complete
        print("\nWaiting for CloudFront invalidation to complete...")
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


def _empty_bucket(s3_client, bucket: str) -> bool:
    """Delete all objects (and versions) from a bucket. Returns True on success."""
    try:
        paginator = s3_client.get_paginator('list_objects_v2')
        to_delete = []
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
            if batch:
                s3_client.delete_objects(Bucket=bucket, Delete={'Objects': batch})
        return True
    except Exception as e:
        failure(f"Emptying bucket {bucket}")
        progress(f"    Error: {str(e)}")
        return False


def _destroy_distribution(session: boto3.Session, dist_id: str) -> None:
    """Disable then delete a CloudFront distribution (must be disabled first)."""
    cloudfront_client = session.client('cloudfront')

    if DRY_RUN:
        plan(f"disable and delete CloudFront distribution {dist_id}")
        return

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
            # A disabled distribution must reach Deployed before it can be deleted.
            for _ in range(ROUTE53_SYNC_MAX_ATTEMPTS):
                d = cloudfront_client.get_distribution(Id=dist_id)
                if d['Distribution']['Status'] == 'Deployed':
                    etag = d['ETag']
                    break
                time.sleep(ROUTE53_SYNC_DELAY)

        cloudfront_client.delete_distribution(Id=dist_id, IfMatch=etag)
        success(f"CloudFront distribution {dist_id} deleted")
    except Exception as e:
        failure(f"CloudFront distribution {dist_id} delete")
        progress(f"    Error: {str(e)}")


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
        _destroy_distribution(session, dist_id)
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
        zones = route53_client.list_hosted_zones_by_name(DNSName=parent)
        zone = next((z for z in zones['HostedZones'] if z['Name'].rstrip('.') == parent), None)
        if not zone:
            continue
        records = route53_client.list_resource_record_sets(HostedZoneId=zone['Id'])
        for rr in records['ResourceRecordSets']:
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
        certs = acm_client.list_certificates(CertificateStatuses=['ISSUED', 'PENDING_VALIDATION'])
        for cert in certs['CertificateSummaryList']:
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
    'spa': False,
    'prune': False,
    'prune_grace': PRUNE_DEFAULT_GRACE,
    'verify_all': False,
    'route53_sync_attempts': ROUTE53_SYNC_MAX_ATTEMPTS,
    'route53_sync_delay': ROUTE53_SYNC_DELAY,
    'price_class': 'PriceClass_All',
    'security_headers': {},   # overrides merged onto DEFAULT_SECURITY_HEADERS
}


def load_config(path: pathlib.Path) -> Dict:
    """Load and validate scram.toml, returning a settings dict.

    Missing file -> all defaults. Unknown top-level keys are warned about and
    ignored. security_headers is merged onto DEFAULT_SECURITY_HEADERS so a
    config need only override the keys it cares about.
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
        return settings

    for key, value in raw.items():
        if key == 'security_headers':
            if isinstance(value, dict):
                settings['security_headers'].update(value)
            else:
                progress(f"    Warning: 'security_headers' must be a table; ignoring")
        elif key in CONFIG_DEFAULTS:
            settings[key] = value
        else:
            progress(f"    Warning: unknown config key '{key}' ignored")

    success(f"Config {path.name}")
    return settings


if __name__ == "__main__":
    # Parse command line arguments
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
    parser.add_argument('domains', nargs='*', help='Additional domains')

    try:
        args = parser.parse_args()
    except Exception as e:
        usage()
        sys.exit(1)

    # Output mode must be set before any status output.
    if args.json:
        OUTPUT_MODE = 'json'
    elif args.quiet:
        OUTPUT_MODE = 'quiet'

    # Dry-run: mutating calls become plan() lines instead of AWS writes.
    DRY_RUN = args.plan

    # Load config file (CLI flags take precedence over it; it over defaults).
    config = load_config(pathlib.Path(args.config))

    # Principle 1 (Safe): prompts are on by default; --yes opts out.
    ASSUME_YES = args.yes

    # Apply configurable Route 53 sync budget (helpers default to these globals).
    ROUTE53_SYNC_MAX_ATTEMPTS = int(config['route53_sync_attempts'])
    ROUTE53_SYNC_DELAY = int(config['route53_sync_delay'])

    # Resolve settings with precedence: CLI flag > config file > default.
    spa = args.spa or config['spa']
    do_prune = args.prune or config['prune']
    prune_grace = args.prune_grace if args.prune_grace is not None else config['prune_grace']
    verify_all = args.verify_all or config['verify_all']
    security_headers = config['security_headers']
    price_class = config['price_class']
    
    # Our working directory is always our main site name
    domains = [pathlib.Path.cwd().name.lower()]
    
    # Add command line domains
    domains += args.domains

    # Add any domains declared in the config file
    domains += config['domains']
    
    # And anything in an 'aliases' file (absent is fine; unreadable is not)
    aliases_path = pathlib.Path("aliases")
    if aliases_path.exists():
        try:
            domains += [line.strip() for line in aliases_path.read_text().splitlines()
                        if line.strip()]
        except OSError as e:
            progress(f"    Warning: could not read 'aliases' file: {str(e)}")
    
    # Normalize everything to lowercase
    domains = list(map(str.lower, domains))
    
    # Create a boto3 session
    session = boto3.Session()
    
    # Filter out subdomains of domains that are already in the list
    
    # Sort by length (shortest first) to ensure we check parent domains first
    domains.sort(key=len)
    parent_domains = []
    domains_to_parents = {}
    
    for domain in domains:

        domains_to_parents[domain] = domain
        # Check if this domain is a subdomain of any domain already in unique_domains
        is_subdomain = False
        for parent in parent_domains:
            if domain.endswith('.' + parent):
                is_subdomain = True
                domains_to_parents[domain] = parent
                break

        if not is_subdomain:
            parent_domains.append(domain)

    bucket = domains[0]
    log_bucket = "scram-" + ''.join(c for c in bucket if c.isalnum() or c == '-')

    # Teardown is its own mode: destroy and exit, skipping setup/sync.
    if args.destroy:
        destroy(session, domains, parent_domains, domains_to_parents,
                bucket, log_bucket, destroy_zone=args.destroy_zone)
        flush_json()
        sys.exit(0)

    if args.register:
        # Register domains
        route53_register(session, parent_domains)
    
    if args.setup:
        # Check if we have these domains registered
        hosted_zones = route53_zones(session, parent_domains)
        
        # Check if we have a certificate with all of these names on it
        cert_arn = acm(session, parent_domains, hosted_zones)
        
        if not cert_arn:
            failure("Failed to obtain ACM certificate")
            sys.exit(1)

        # Make sure an S3 bucket exists
        s3_buckets(session, bucket, log_bucket)

        # Now create a cloudfront distribution
        dist_id = cloudfront(session, domains, cert_arn, spa=spa,
                             security_headers=security_headers,
                             price_class=price_class)

        if not dist_id:
            failure("Failed to create or find CloudFront distribution")
            sys.exit(1)

        # Reconcile managed settings on a reused distribution (drift).
        cloudfront_reconcile(session, dist_id, price_class=price_class)

        # S3 permissions
        s3_policy(session, bucket, log_bucket, dist_id)
        
        # Enable CloudFront logging
        cloudfront_logging(session, log_bucket, dist_id)

        route53_aliases(session, hosted_zones, domains_to_parents, dist_id)
        
    # At long last, sync the files to S3
    uploaded = s3_sync(session, bucket)

    dist_id = cloudfront_distribution(session, domains)

    # Create a CloudFront invalidation
    cloudfront_invalidation(session, dist_id, uploaded)

    # Optionally prune orphaned S3 objects (cache-safe, grace-period deferred).
    if do_prune:
        s3_prune(session, bucket, dist_id, grace_seconds=prune_grace)
    
    # Verify deployment by fetching files from the web. verify_deployment
    # retries per-file to absorb CloudFront propagation delay, so no fixed
    # upfront sleep is needed here.
    if uploaded or args.setup:
        # Build local checksums for verification
        cwd = pathlib.Path.cwd()
        local_checksums = build_local_checksum_map(cwd)
        
        # Verify only changed files by default, or all files if verify-all is set
        files_to_verify = None if verify_all else uploaded
        verified = verify_deployment(domains, local_checksums, files_to_verify)

        # Flush any collected JSON output before exiting.
        if not verified:
            flush_json()
            sys.exit(1)

    # Emit collected JSON output (no-op unless --json).
    flush_json()
