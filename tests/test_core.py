"""核心扫描引擎测试"""
import pytest
from api_data_leak_scan.core import SensitiveDataScanner, Finding


@pytest.fixture
def scanner():
    return SensitiveDataScanner()


@pytest.fixture
def mock_sensitive_response():
    return {
        "status": "success",
        "data": {
            "user": {
                "id": 12345,
                "username": "testuser",
                "email": "test@example.com",
                "password_salt": "a3f9b2c8d1e4",
                "id_card": "110101199001011234",
                "phone": "13800138000"
            }
        }
    }


def test_scan_detects_critical_keywords(scanner, mock_sensitive_response):
    """测试检测CRITICAL级别关键词"""
    findings = scanner.scan_response(mock_sensitive_response, "https://api.test.com/user")
    critical = [f for f in findings if f.severity == 'CRITICAL']
    assert len(critical) > 0
    assert any('password_salt' in f.field_name for f in critical)


def test_scan_detects_high_patterns(scanner, mock_sensitive_response):
    """测试检测HIGH级别数据格式"""
    findings = scanner.scan_response(mock_sensitive_response, "https://api.test.com/user")
    high = [f for f in findings if f.severity == 'HIGH']
    assert len(high) > 0


def test_scan_detects_medium_patterns(scanner, mock_sensitive_response):
    """测试检测MEDIUM级别数据格式"""
    findings = scanner.scan_response(mock_sensitive_response, "https://api.test.com/user")
    medium = [f for f in findings if f.severity == 'MEDIUM']
    assert len(medium) > 0


def test_recursive_scan_nested_dict(scanner):
    """测试递归扫描嵌套字典"""
    data = {
        "level1": {
            "level2": {
                "level3": {
                    "password": "secret123"
                }
            }
        }
    }
    findings = scanner.scan_response(data, "https://api.test.com")
    assert len(findings) > 0
    assert any('level3.password' in f.json_path for f in findings)


def test_recursive_scan_array(scanner):
    """测试递归扫描数组"""
    data = {
        "users": [
            {"id": 1, "password": "pass1"},
            {"id": 2, "password": "pass2"}
        ]
    }
    findings = scanner.scan_response(data, "https://api.test.com")
    assert len(findings) >= 2


def test_value_masking(scanner):
    """测试值脱敏"""
    masked = scanner._mask_value("1234567890")
    assert "******" in masked
    assert "1234567890" != masked  # 确保值被脱敏，不是原文
    assert masked.startswith("123456")  # 显示前6位


def test_empty_response(scanner):
    """测试空响应"""
    findings = scanner.scan_response({}, "https://api.test.com")
    assert len(findings) == 0


def test_null_values(scanner):
    """测试null值"""
    data = {"password": None, "email": None}
    findings = scanner.scan_response(data, "https://api.test.com")
    assert len(findings) == 2  # password(CRITICAL) + email(MEDIUM) 均被检测到


def test_case_insensitive_key_matching(scanner):
    """测试大小写不敏感的关键词匹配"""
    data = {"PASSWORD": "test", "Password": "test", "password": "test"}
    findings = scanner.scan_response(data, "https://api.test.com")
    assert len(findings) == 3
