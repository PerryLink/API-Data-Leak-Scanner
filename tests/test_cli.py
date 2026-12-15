"""CLI测试"""
import pytest
from click.testing import CliRunner
from unittest.mock import Mock, patch
from api_data_leak_scan.cli import main


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def mock_response():
    mock = Mock()
    mock.status_code = 200
    mock.json.return_value = {
        "user": {
            "id": 123,
            "password": "secret123"
        }
    }
    return mock


def test_cli_basic_usage(runner, mock_response):
    """测试基本CLI使用"""
    with patch('api_data_leak_scan.utils.requests.get', return_value=mock_response):
        result = runner.invoke(main, ['https://api.example.com/user'])
        assert result.exit_code == 0


def test_cli_invalid_url(runner):
    """测试无效URL"""
    result = runner.invoke(main, ['not-a-url'])
    assert result.exit_code == 1
    assert "无效的URL" in result.output


def test_cli_with_headers(runner, mock_response):
    """测试带header的请求"""
    with patch('api_data_leak_scan.utils.requests.get', return_value=mock_response):
        result = runner.invoke(main, [
            'https://api.example.com/user',
            '-H', 'Authorization: Bearer token'
        ])
        assert result.exit_code == 0


def test_cli_post_method(runner, mock_response):
    """测试POST方法"""
    with patch('api_data_leak_scan.utils.requests.post', return_value=mock_response):
        result = runner.invoke(main, [
            'https://api.example.com/user',
            '-m', 'POST',
            '-d', '{"username":"test"}'
        ])
        assert result.exit_code == 0


def test_cli_escapes_rich_markup_in_response(runner):
    """API 响应中的 Rich 标记不应让 CLI 崩溃"""
    mock = Mock()
    mock.status_code = 200
    mock.json.return_value = {"secret[/red]": "value"}

    with patch('api_data_leak_scan.utils.requests.get', return_value=mock):
        result = runner.invoke(main, ['https://api.example.com/user'])
    assert result.exit_code == 0
    assert 'secret[/red]' in result.output
