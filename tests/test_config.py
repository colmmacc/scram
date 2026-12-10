"""Tests for scram.toml config loading and precedence."""
import pathlib
import pytest
import scram


class TestLoadConfig:
    """Test load_config parsing, defaults, and validation."""

    def test_missing_file_returns_defaults(self, tmp_path):
        cfg = scram.load_config(tmp_path / 'nope.toml')
        assert cfg['spa'] is False
        assert cfg['prune'] is False
        assert cfg['prune_grace'] == scram.PRUNE_DEFAULT_GRACE
        assert cfg['domains'] == []
        # security_headers starts from the built-in defaults
        assert cfg['security_headers']['hsts_max_age'] == \
            scram.DEFAULT_SECURITY_HEADERS['hsts_max_age']

    def test_reads_known_keys(self, tmp_path):
        config_file = tmp_path / 'scram.toml'
        config_file.write_text(
            'spa = true\n'
            'prune = true\n'
            'prune_grace = 120\n'
            'price_class = "PriceClass_100"\n'
            'route53_sync_attempts = 10\n'
            'route53_sync_delay = 1\n'
            'domains = ["www.example.com", "blog.example.com"]\n'
        )
        cfg = scram.load_config(config_file)
        assert cfg['spa'] is True
        assert cfg['prune'] is True
        assert cfg['prune_grace'] == 120
        assert cfg['price_class'] == 'PriceClass_100'
        assert cfg['route53_sync_attempts'] == 10
        assert cfg['route53_sync_delay'] == 1
        assert cfg['domains'] == ['www.example.com', 'blog.example.com']

    def test_security_headers_merge_onto_defaults(self, tmp_path):
        config_file = tmp_path / 'scram.toml'
        config_file.write_text(
            '[security_headers]\n'
            'hsts_max_age = 31536000\n'
            'hsts_preload = true\n'
        )
        cfg = scram.load_config(config_file)
        sh = cfg['security_headers']
        # Overridden values
        assert sh['hsts_max_age'] == 31536000
        assert sh['hsts_preload'] is True
        # Untouched default preserved
        assert sh['content_type_options'] == \
            scram.DEFAULT_SECURITY_HEADERS['content_type_options']

    def test_unknown_key_is_ignored_with_warning(self, tmp_path, capsys):
        config_file = tmp_path / 'scram.toml'
        config_file.write_text('bogus_key = 123\n')
        cfg = scram.load_config(config_file)
        captured = capsys.readouterr()
        assert 'unknown config key' in captured.out
        assert 'bogus_key' not in cfg

    def test_malformed_toml_is_fatal(self, tmp_path, capsys):
        config_file = tmp_path / 'scram.toml'
        config_file.write_text('this is = = not valid toml\n')
        cfg = scram.load_config(config_file)
        # Malformed config must stop the run, not silently continue with
        # defaults that may not reflect the user's intent.
        assert cfg is None

    def test_security_headers_wrong_type_is_rejected(self, tmp_path, capsys):
        config_file = tmp_path / 'scram.toml'
        config_file.write_text('security_headers = "not a table"\n')
        cfg = scram.load_config(config_file)
        captured = capsys.readouterr()
        assert "'security_headers' must be a table" in captured.out
        # Defaults preserved
        assert isinstance(cfg['security_headers'], dict)
        assert 'hsts_max_age' in cfg['security_headers']
