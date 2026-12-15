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


def test_common_field_names_are_not_substring_matches(scanner):
    """普通字段名不应因为包含敏感词的子串而被误报"""
    data = {
        "status": "ok",
        "message": "done",
        "page": 1,
        "image": "x.png",
        "usage": 5,
        "className": "btn",
        "language": "en",
        "secretary": "Jane Doe",
    }
    findings = scanner.scan_response(data, "https://api.test.com")
    assert findings == []


def test_tokenized_field_names_are_still_detected(scanner):
    """拆分后的词元精确匹配仍应覆盖常见敏感字段"""
    data = {
        "user": {
            "passwordHash": "x",
            "apiKey": "x",
            "idCard": "x",
            "birthDate": "x",
            "phoneNumber": "x",
            "emailAddress": "x",
        }
    }
    findings = scanner.scan_response(data, "https://api.test.com")
    by_field = {finding.field_name: finding.severity for finding in findings}
    assert by_field["passwordHash"] == "CRITICAL"
    assert by_field["apiKey"] == "CRITICAL"
    assert by_field["idCard"] == "HIGH"
    assert by_field["birthDate"] == "MEDIUM"
    assert by_field["phoneNumber"] == "MEDIUM"
    assert by_field["emailAddress"] == "MEDIUM"


def test_compound_field_names_without_separators(scanner):
    """idcard/apikey 这类无分隔符写法按整体精确匹配"""
    findings = scanner.scan_response(
        {"idcard": "x", "apikey": "x", "message": "x"},
        "https://api.test.com",
    )
    by_field = {finding.field_name: finding.severity for finding in findings}
    assert by_field == {"idcard": "HIGH", "apikey": "CRITICAL"}


def test_non_string_values_are_checked_against_value_patterns(scanner):
    """JSON 数字形式的身份证号/手机号也应参与格式检测"""
    findings = scanner.scan_response(
        {"info": 110101199003071234, "contact": 13800138000},
        "https://api.test.com",
    )
    assert len(findings) == 2
    assert any("中国身份证号" in finding.pattern_type for finding in findings)
    assert any("中国手机号" in finding.pattern_type for finding in findings)
    assert all(finding.pattern_type.startswith("敏感数据格式匹配") for finding in findings)


def test_bool_and_null_values_are_ignored(scanner):
    findings = scanner.scan_response(
        {"flag": True, "other": None},
        "https://api.test.com",
    )
    assert findings == []


def test_duplicate_findings_for_same_field_are_merged(scanner):
    """同一字段的关键词命中与值格式命中应合并为一条"""
    findings = scanner.scan_response(
        {"id_card": "110101199001011234"},
        "https://api.test.com",
    )
    assert len(findings) == 1
    finding = findings[0]
    assert finding.field_name == "id_card"
    assert finding.severity == "HIGH"
    assert "敏感关键词匹配" in finding.pattern_type
    assert "中国身份证号" in finding.pattern_type


def test_merged_finding_keeps_highest_severity(scanner):
    findings = scanner.scan_response(
        {"secret": "13800138000"},
        "https://api.test.com",
    )
    assert len(findings) == 1
    assert findings[0].severity == "CRITICAL"
    assert "敏感关键词匹配" in findings[0].pattern_type
    assert "中国手机号" in findings[0].pattern_type
