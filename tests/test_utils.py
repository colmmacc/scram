"""Tests for utility functions."""
import pytest
from unittest.mock import patch
from io import StringIO
import scram


class TestStatusMessages:
    """Test status message functions."""
    
    def test_success_message(self, capsys):
        """Test success message output."""
        scram.success("Test operation")
        captured = capsys.readouterr()
        assert "Test operation" in captured.out
        assert "pass" in captured.out
    
    def test_failure_message(self, capsys):
        """Test failure message output."""
        scram.failure("Test operation")
        captured = capsys.readouterr()
        assert "Test operation" in captured.out
        assert "fail" in captured.out
    
    def test_progress_message(self, capsys):
        """Test progress message output."""
        scram.progress("Working on it")
        captured = capsys.readouterr()
        assert "Working on it" in captured.out
        assert "...." in captured.out
    
    def test_status_message_formatting(self, capsys):
        """Test that status messages are properly formatted."""
        scram.status("Test", "CODE")
        captured = capsys.readouterr()
        assert "[" in captured.out
        assert "]" in captured.out
        assert "CODE" in captured.out


class TestUsage:
    """Test usage function."""
    
    def test_usage_prints_help(self, capsys):
        """Test that usage prints help information."""
        scram.usage()
        captured = capsys.readouterr()
        assert "Usage:" in captured.out
        assert "--register" in captured.out
        assert "--setup" in captured.out
        assert "scram.py" in captured.out
