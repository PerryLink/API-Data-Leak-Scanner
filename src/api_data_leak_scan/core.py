"""核心扫描引擎"""
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from .patterns import SENSITIVE_KEYS, VALUE_PATTERNS


@dataclass
class Finding:
    """扫描发现的敏感数据"""
    severity: str
    api_url: str
    json_path: str
    field_name: str
    value_preview: str
    pattern_type: str


class SensitiveDataScanner:
    """敏感数据扫描器"""

    def __init__(self):
        self._key_patterns = self._build_key_patterns()
        self._value_patterns = self._compile_value_patterns()

    def _build_key_patterns(self) -> Dict[str, str]:
        """构建关键词到严重级别的映射"""
        mapping = {}
        for severity, keys in SENSITIVE_KEYS.items():
            for key in keys:
                mapping[key.lower()] = severity
        return mapping

    def _compile_value_patterns(self) -> List[Tuple[re.Pattern, str, str]]:
        """编译正则表达式"""
        compiled = []
        for name, (pattern, severity, desc) in VALUE_PATTERNS.items():
            compiled.append((re.compile(pattern), severity, desc))
        return compiled

    def scan_response(self, response_data: Any, api_url: str) -> List[Finding]:
        """扫描API响应"""
        findings = []
        self._recursive_scan(response_data, "$", api_url, findings)
        return findings

    def _recursive_scan(self, data: Any, path: str, api_url: str, findings: List[Finding]) -> None:
        """递归扫描JSON结构"""
        if isinstance(data, dict):
            for key, value in data.items():
                current_path = f"{path}.{key}"

                # 检查key是否敏感
                if severity := self._check_key_pattern(key):
                    findings.append(Finding(
                        severity=severity,
                        api_url=api_url,
                        json_path=current_path,
                        field_name=key,
                        value_preview=self._mask_value(str(value)),
                        pattern_type="敏感关键词匹配"
                    ))

                # 递归扫描value
                self._recursive_scan(value, current_path, api_url, findings)

        elif isinstance(data, list):
            for i, item in enumerate(data):
                self._recursive_scan(item, f"{path}[{i}]", api_url, findings)

        else:
            # 检查基本类型的值格式
            if match := self._check_value_pattern(data):
                severity, desc = match
                findings.append(Finding(
                    severity=severity,
                    api_url=api_url,
                    json_path=path,
                    field_name=path.split('.')[-1] if '.' in path else path,
                    value_preview=self._mask_value(str(data)),
                    pattern_type=f"敏感数据格式匹配 ({desc})"
                ))

    def _check_key_pattern(self, key: str) -> Optional[str]:
        """检查字段名是否敏感"""
        key_lower = key.lower()
        for pattern_key, severity in self._key_patterns.items():
            if pattern_key in key_lower:
                return severity
        return None

    def _check_value_pattern(self, value: Any) -> Optional[Tuple[str, str]]:
        """检查值格式是否敏感"""
        if not isinstance(value, str):
            return None

        for pattern, severity, desc in self._value_patterns:
            if pattern.match(value):
                return (severity, desc)
        return None

    def _mask_value(self, value: str, show_chars: int = 6) -> str:
        """脱敏显示值"""
        if len(value) <= show_chars:
            return "*" * len(value)
        return value[:show_chars] + "******"
