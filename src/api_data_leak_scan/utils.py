"""工具函数"""
import json
from typing import Dict, List, Optional
import requests


def parse_headers(header_list: List[str]) -> Dict[str, str]:
    """解析命令行header格式"""
    headers = {}
    for header in header_list:
        if ':' not in header:
            continue
        key, value = header.split(':', 1)
        headers[key.strip()] = value.strip()
    return headers


def validate_url(url: str) -> bool:
    """验证URL格式"""
    return url.startswith(('http://', 'https://'))


def make_request(url: str, method: str, headers: Optional[Dict[str, str]],
                 data: Optional[str], timeout: int) -> requests.Response:
    """发起HTTP请求"""
    kwargs = {
        'timeout': timeout,
        'headers': headers or {}
    }

    if data:
        try:
            kwargs['json'] = json.loads(data)
        except json.JSONDecodeError:
            kwargs['data'] = data

    method_func = getattr(requests, method.lower())
    return method_func(url, **kwargs)
