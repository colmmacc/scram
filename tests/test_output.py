"""Tests for output modes (human / quiet / json)."""
import json
import pytest
import scram


@pytest.fixture(autouse=True)
def reset_output_mode():
    """Keep OUTPUT_MODE and the JSON buffer isolated per test."""
    saved_mode = scram.OUTPUT_MODE
    saved_records = list(scram._JSON_RECORDS)
    yield
    scram.OUTPUT_MODE = saved_mode
    scram._JSON_RECORDS.clear()
    scram._JSON_RECORDS.extend(saved_records)


class TestQuietMode:
    def test_quiet_suppresses_pass_and_progress(self, capsys):
        scram.OUTPUT_MODE = 'quiet'
        scram.success("should be hidden")
        scram.progress("also hidden")
        captured = capsys.readouterr()
        assert captured.out == ''

    def test_quiet_still_shows_failures(self, capsys):
        scram.OUTPUT_MODE = 'quiet'
        scram.failure("this must show")
        captured = capsys.readouterr()
        assert 'this must show' in captured.out


class TestJsonMode:
    def test_json_collects_records_and_flushes(self, capsys):
        scram.OUTPUT_MODE = 'json'
        scram._JSON_RECORDS.clear()

        scram.success("made a thing")
        scram.failure("broke a thing")
        scram.progress("working")

        # Nothing printed until flush
        assert capsys.readouterr().out == ''

        scram.flush_json()
        out = capsys.readouterr().out
        payload = json.loads(out)
        levels = [(e['level'], e['message']) for e in payload['events']]
        assert ('pass', 'made a thing') in levels
        assert ('fail', 'broke a thing') in levels
        # progress messages are indented
        assert any(lvl == 'progress' and 'working' in msg for lvl, msg in levels)

    def test_flush_json_is_noop_in_human_mode(self, capsys):
        scram.OUTPUT_MODE = 'human'
        scram.flush_json()
        assert capsys.readouterr().out == ''

    def test_json_confirm_declines_without_input(self, monkeypatch):
        scram.OUTPUT_MODE = 'json'
        scram._JSON_RECORDS.clear()
        monkeypatch.setattr(scram, 'ASSUME_YES', False)
        monkeypatch.setattr(
            'builtins.input',
            lambda *a: (_ for _ in ()).throw(
                AssertionError('must not prompt in JSON mode')
            ),
        )

        assert scram.confirm("Overwrite live record?") is False
        assert any(
            record['level'] == 'fail' and '--yes' in record['message']
            for record in scram._JSON_RECORDS
        )


class TestHumanMode:
    def test_human_prints_labels(self, capsys):
        scram.OUTPUT_MODE = 'human'
        scram.success("hello")
        out = capsys.readouterr().out
        assert 'hello' in out
        assert 'pass' in out  # color disabled under capsys (not a TTY)
