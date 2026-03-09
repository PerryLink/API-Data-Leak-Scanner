"""工具函数测试"""
import pytest
from api_data_leak_scan.utils import parse_headers, validate_url


def test_parse_headers():
    """测试header解析"""
    headers = parse_headers([
        "Authorization: Bearer token123",
        "Content-Type: application/json"
    ])
    assert headers["Authorization"] == "Bearer token123"
    assert headers["Content-Type"] == "application/json"


def test_parse_headers_with_spaces():
    """测试带空格的header解析"""
    headers = parse_headers(["Key:  Value with spaces  "])
    assert headers["Key"] == "Value with spaces"


def test_parse_headers_invalid():
    """测试无效header"""
    headers = parse_headers(["InvalidHeader"])
    assert len(headers) == 0


def test_validate_url_valid():
    """测试有效URL"""
    assert validate_url("https://api.example.com") is True
    assert validate_url("http://localhost:8000") is True


def test_validate_url_invalid():
    """测试无效URL"""
    assert validate_url("not-a-url") is False
    assert validate_url("ftp://example.com") is False
