"""Tests for Route 53-related functionality."""
import pytest
from moto import mock_aws
import scram


class TestRoute53Zones:
    """Test Route 53 hosted zone management."""
    
    @mock_aws
    def test_route53_zones_finds_existing_zones(self, mock_session, sample_domains):
        """Test finding existing hosted zones."""
        route53_client = mock_session.client('route53')
        
        # Create hosted zones
        for domain in sample_domains:
            route53_client.create_hosted_zone(
                Name=domain,
                CallerReference=f'test-{domain}'
            )
        
        hosted_zones = scram.route53_zones(mock_session, sample_domains)
        
        assert len(hosted_zones) == len(sample_domains)
        for domain in sample_domains:
            assert domain in hosted_zones
    
    @mock_aws
    def test_route53_zones_creates_missing_zones(self, mock_session, sample_domains):
        """One-shot (Principle 2): missing zones are created, not just reported."""
        hosted_zones = scram.route53_zones(mock_session, sample_domains)

        # Every requested domain should now have a zone.
        assert len(hosted_zones) == len(sample_domains)
        for domain in sample_domains:
            assert domain in hosted_zones

        # And the zones must actually exist in Route 53.
        route53_client = mock_session.client('route53')
        existing = {
            z['Name'].rstrip('.')
            for z in route53_client.list_hosted_zones()['HostedZones']
        }
        for domain in sample_domains:
            assert domain in existing

    @mock_aws
    def test_route53_zones_fills_in_partial_zones(self, mock_session, sample_domains):
        """When only some zones exist, the rest are created (idempotent for the
        pre-existing one)."""
        route53_client = mock_session.client('route53')

        # Pre-create only the first domain's zone.
        route53_client.create_hosted_zone(
            Name=sample_domains[0],
            CallerReference=f'test-{sample_domains[0]}'
        )

        hosted_zones = scram.route53_zones(mock_session, sample_domains)

        # All domains covered now.
        assert len(hosted_zones) == len(sample_domains)
        for domain in sample_domains:
            assert domain in hosted_zones

        # The pre-existing domain must not have been duplicated.
        zones_for_first = [
            z for z in route53_client.list_hosted_zones()['HostedZones']
            if z['Name'].rstrip('.') == sample_domains[0]
        ]
        assert len(zones_for_first) == 1


class TestRoute53Aliases:
    """Test Route 53 alias record creation."""
    
    @mock_aws
    def test_route53_aliases_creates_a_and_aaaa_records(self, mock_session, sample_domains):
        """Test that both A and AAAA records are created."""
        route53_client = mock_session.client('route53')
        
        # Create hosted zones
        hosted_zones = {}
        for domain in sample_domains:
            response = route53_client.create_hosted_zone(
                Name=domain,
                CallerReference=f'test-{domain}'
            )
            hosted_zones[domain] = response['HostedZone']
        
        # Create CloudFront distribution
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        
        # Create domain to parent mapping
        domains_to_parents = {domain: domain for domain in sample_domains}
        
        scram.route53_aliases(mock_session, hosted_zones, domains_to_parents, dist_id)
        
        # Verify A and AAAA records were created
        for domain in sample_domains:
            zone_id = hosted_zones[domain]['Id']
            records = route53_client.list_resource_record_sets(HostedZoneId=zone_id)
            
            record_types = [r['Type'] for r in records['ResourceRecordSets'] if r['Name'].rstrip('.') == domain]
            assert 'A' in record_types
            assert 'AAAA' in record_types
    
    @mock_aws
    def test_route53_aliases_points_to_cloudfront(self, mock_session, sample_domains):
        """Test that alias records point to CloudFront."""
        route53_client = mock_session.client('route53')
        
        # Create hosted zone
        response = route53_client.create_hosted_zone(
            Name=sample_domains[0],
            CallerReference=f'test-{sample_domains[0]}'
        )
        hosted_zones = {sample_domains[0]: response['HostedZone']}
        
        # Create CloudFront distribution
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, [sample_domains[0]], cert_arn)
        cf_domain = scram.cloudfront_domain(mock_session, dist_id)
        
        domains_to_parents = {sample_domains[0]: sample_domains[0]}
        
        scram.route53_aliases(mock_session, hosted_zones, domains_to_parents, dist_id)
        
        # Verify alias target
        zone_id = hosted_zones[sample_domains[0]]['Id']
        records = route53_client.list_resource_record_sets(HostedZoneId=zone_id)
        
        a_record = next(r for r in records['ResourceRecordSets'] 
                       if r['Type'] == 'A' and r['Name'].rstrip('.') == sample_domains[0])
        
        assert a_record['AliasTarget']['DNSName'] == cf_domain
        assert a_record['AliasTarget']['HostedZoneId'] == 'Z2FDTNDATAQYW2'  # CloudFront zone ID
    
    @mock_aws
    def test_route53_aliases_subdomain_to_parent_zone(self, mock_session):
        """Test creating alias for subdomain in parent zone."""
        route53_client = mock_session.client('route53')
        
        parent_domain = 'example.com'
        subdomain = 'www.example.com'
        
        # Create only parent zone
        response = route53_client.create_hosted_zone(
            Name=parent_domain,
            CallerReference=f'test-{parent_domain}'
        )
        hosted_zones = {parent_domain: response['HostedZone']}
        
        # Create CloudFront distribution
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=parent_domain,
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, [parent_domain, subdomain], cert_arn)
        
        # Subdomain points to parent zone
        domains_to_parents = {
            parent_domain: parent_domain,
            subdomain: parent_domain
        }
        
        scram.route53_aliases(mock_session, hosted_zones, domains_to_parents, dist_id)
        
        # Verify subdomain record was created in parent zone
        zone_id = hosted_zones[parent_domain]['Id']
        records = route53_client.list_resource_record_sets(HostedZoneId=zone_id)
        
        subdomain_records = [r for r in records['ResourceRecordSets'] 
                            if r['Name'].rstrip('.') == subdomain]
        assert len(subdomain_records) >= 2  # A and AAAA


class TestWaitForRoute53Change:
    """Test the INSYNC polling helper."""

    def test_none_change_id_is_treated_as_in_sync(self):
        from unittest.mock import MagicMock
        client = MagicMock()
        assert scram._wait_for_route53_change(client, None, 'noop') is True
        client.get_change.assert_not_called()

    def test_insync_on_first_poll(self):
        from unittest.mock import MagicMock
        client = MagicMock()
        client.get_change.return_value = {'ChangeInfo': {'Status': 'INSYNC'}}

        result = scram._wait_for_route53_change(client, '/change/ABC', 'rec', delay=0)

        assert result is True
        # get_change should receive the bare id, not the '/change/' prefix.
        client.get_change.assert_called_with(Id='ABC')

    def test_pending_then_insync(self, monkeypatch):
        from unittest.mock import MagicMock
        client = MagicMock()
        client.get_change.side_effect = [
            {'ChangeInfo': {'Status': 'PENDING'}},
            {'ChangeInfo': {'Status': 'PENDING'}},
            {'ChangeInfo': {'Status': 'INSYNC'}},
        ]
        # Avoid real sleeping.
        monkeypatch.setattr(scram.time, 'sleep', lambda s: None)

        result = scram._wait_for_route53_change(
            client, 'C123', 'rec', max_attempts=5, delay=0
        )

        assert result is True
        assert client.get_change.call_count == 3

    def test_budget_exhausted_returns_false(self, monkeypatch):
        from unittest.mock import MagicMock
        client = MagicMock()
        client.get_change.return_value = {'ChangeInfo': {'Status': 'PENDING'}}
        monkeypatch.setattr(scram.time, 'sleep', lambda s: None)

        result = scram._wait_for_route53_change(
            client, 'C123', 'rec', max_attempts=3, delay=0
        )

        assert result is False
        assert client.get_change.call_count == 3

    def test_error_polling_returns_false(self):
        from unittest.mock import MagicMock
        client = MagicMock()
        client.get_change.side_effect = Exception('boom')

        result = scram._wait_for_route53_change(client, 'C123', 'rec', delay=0)

        assert result is False


class TestWaitForRoute53ChangesConcurrent:
    """Test the multiplexed (concurrent) wait over multiple changes."""

    def test_empty_and_none_changes_are_in_sync(self):
        from unittest.mock import MagicMock
        client = MagicMock()
        assert scram._wait_for_route53_changes(client, []) is True
        assert scram._wait_for_route53_changes(client, [(None, 'x'), (None, 'y')]) is True
        client.get_change.assert_not_called()

    def test_all_insync_first_cycle(self):
        from unittest.mock import MagicMock
        client = MagicMock()
        client.get_change.return_value = {'ChangeInfo': {'Status': 'INSYNC'}}

        result = scram._wait_for_route53_changes(
            client, [('/change/A', 'a'), ('/change/B', 'b'), ('/change/C', 'c')],
            delay=0
        )

        assert result is True
        # Three changes checked in a single cycle = 3 calls, not 3 serial waits.
        assert client.get_change.call_count == 3
        called_ids = {c.kwargs['Id'] for c in client.get_change.call_args_list}
        assert called_ids == {'A', 'B', 'C'}

    def test_slowest_change_determines_cycles(self, monkeypatch):
        """One change lags; total poll cycles equal the slowest, not the sum."""
        from unittest.mock import MagicMock
        monkeypatch.setattr(scram.time, 'sleep', lambda s: None)

        # A is INSYNC immediately; B stays PENDING for two cycles then INSYNC.
        statuses = {
            'A': ['INSYNC'],
            'B': ['PENDING', 'PENDING', 'INSYNC'],
        }

        client = MagicMock()

        def fake_get_change(Id):
            seq = statuses[Id]
            # Pop the next status, holding the last once exhausted.
            value = seq.pop(0) if len(seq) > 1 else seq[0]
            return {'ChangeInfo': {'Status': value}}

        client.get_change.side_effect = fake_get_change

        result = scram._wait_for_route53_changes(
            client, [('A', 'a'), ('B', 'b')], max_attempts=10, delay=0
        )

        assert result is True
        # A should only have been polled until it was INSYNC (cycle 1), so it is
        # not re-polled afterwards. B is polled every cycle until INSYNC.
        a_calls = [c for c in client.get_change.call_args_list if c.kwargs['Id'] == 'A']
        assert len(a_calls) == 1  # dropped after first cycle

    def test_one_change_times_out(self, monkeypatch):
        from unittest.mock import MagicMock
        monkeypatch.setattr(scram.time, 'sleep', lambda s: None)

        client = MagicMock()

        def fake_get_change(Id):
            status = 'INSYNC' if Id == 'A' else 'PENDING'
            return {'ChangeInfo': {'Status': status}}

        client.get_change.side_effect = fake_get_change

        result = scram._wait_for_route53_changes(
            client, [('A', 'a'), ('B', 'b')], max_attempts=3, delay=0
        )

        assert result is False  # B never synced

    def test_one_change_errors_others_still_waited(self, monkeypatch):
        from unittest.mock import MagicMock
        monkeypatch.setattr(scram.time, 'sleep', lambda s: None)

        client = MagicMock()

        def fake_get_change(Id):
            if Id == 'A':
                raise Exception('transient')
            return {'ChangeInfo': {'Status': 'INSYNC'}}

        client.get_change.side_effect = fake_get_change

        result = scram._wait_for_route53_changes(
            client, [('A', 'a'), ('B', 'b')], max_attempts=3, delay=0
        )

        # B synced, but A errored, so overall result is False.
        assert result is False


class TestRoute53AliasSafety:
    """Principle 1: don't silently overwrite a live DNS record."""

    def _setup_zone_and_dist(self, mock_session):
        route53_client = mock_session.client('route53')
        response = route53_client.create_hosted_zone(
            Name='example.com', CallerReference='test-example.com'
        )
        hosted_zones = {'example.com': response['HostedZone']}

        acm_client = mock_session.client('acm')
        cert_arn = acm_client.request_certificate(
            DomainName='example.com', ValidationMethod='DNS'
        )['CertificateArn']
        dist_id = scram.cloudfront(mock_session, ['example.com'], cert_arn)
        return route53_client, hosted_zones, dist_id

    @mock_aws
    def test_no_prompt_when_no_existing_record(self, mock_session, monkeypatch):
        """A brand-new record needs no confirmation."""
        route53_client, hosted_zones, dist_id = self._setup_zone_and_dist(mock_session)

        # confirm() must NOT be called in this path.
        monkeypatch.setattr(
            scram, 'confirm',
            lambda q: (_ for _ in ()).throw(AssertionError("should not prompt"))
        )

        scram.route53_aliases(
            mock_session, hosted_zones, {'example.com': 'example.com'}, dist_id
        )

        zone_id = hosted_zones['example.com']['Id']
        records = route53_client.list_resource_record_sets(HostedZoneId=zone_id)
        types = [r['Type'] for r in records['ResourceRecordSets']
                 if r['Name'].rstrip('.') == 'example.com']
        assert 'A' in types and 'AAAA' in types

    @mock_aws
    def test_declining_skips_overwrite_of_existing_record(self, mock_session, monkeypatch):
        """An existing record pointing elsewhere is left intact if user declines."""
        route53_client, hosted_zones, dist_id = self._setup_zone_and_dist(mock_session)
        zone_id = hosted_zones['example.com']['Id']

        # Pre-existing A record pointing at an unrelated IP.
        route53_client.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={'Changes': [{
                'Action': 'UPSERT',
                'ResourceRecordSet': {
                    'Name': 'example.com',
                    'Type': 'A',
                    'TTL': 300,
                    'ResourceRecords': [{'Value': '203.0.113.42'}],
                }
            }]}
        )

        # User declines every confirmation.
        monkeypatch.setattr(scram, 'confirm', lambda q: False)

        scram.route53_aliases(
            mock_session, hosted_zones, {'example.com': 'example.com'}, dist_id
        )

        records = route53_client.list_resource_record_sets(HostedZoneId=zone_id)
        a_record = next(r for r in records['ResourceRecordSets']
                        if r['Type'] == 'A' and r['Name'].rstrip('.') == 'example.com')
        # Still the original plain record, not converted to a CloudFront alias.
        assert 'AliasTarget' not in a_record
        assert a_record['ResourceRecords'][0]['Value'] == '203.0.113.42'

    @mock_aws
    def test_approving_overwrites_existing_record(self, mock_session, monkeypatch):
        """If the user approves, the record is updated to the CloudFront alias."""
        route53_client, hosted_zones, dist_id = self._setup_zone_and_dist(mock_session)
        zone_id = hosted_zones['example.com']['Id']

        route53_client.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={'Changes': [{
                'Action': 'UPSERT',
                'ResourceRecordSet': {
                    'Name': 'example.com',
                    'Type': 'A',
                    'TTL': 300,
                    'ResourceRecords': [{'Value': '203.0.113.42'}],
                }
            }]}
        )

        monkeypatch.setattr(scram, 'confirm', lambda q: True)

        scram.route53_aliases(
            mock_session, hosted_zones, {'example.com': 'example.com'}, dist_id
        )

        records = route53_client.list_resource_record_sets(HostedZoneId=zone_id)
        a_record = next(r for r in records['ResourceRecordSets']
                        if r['Type'] == 'A' and r['Name'].rstrip('.') == 'example.com')
        assert 'AliasTarget' in a_record  # now a CloudFront alias
