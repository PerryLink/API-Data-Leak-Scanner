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

    @staticmethod
    def _tokenize_key(key: str) -> List[str]:
        """将字段名拆分为单词元，支持 snake_case、kebab-case 与 camelCase。"""
        if not key:
            return []
        step = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', key)
        step = re.sub(r'[^A-Za-z0-9]+', '_', step)
        return [token.lower() for token in step.strip('_').split('_') if token]

    def _build_key_patterns(self) -> Dict[Tuple[str, ...], str]:
        """构建关键词到严重级别的映射"""
        mapping = {}
        for severity, keys in SENSITIVE_KEYS.items():
            for key in keys:
                tokens = tuple(self._tokenize_key(key))
                if tokens:
                    mapping[tokens] = severity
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
        return self._merge_findings(findings)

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
        """检查字段名是否敏感。

        字段名按词元匹配（snake_case/kebab-case/camelCase 会先拆分），
        避免 `age` 命中 `message`、`ssn` 命中 `className` 这类子串误报。
        同时保留对 `idcard`、`apikey` 等无分隔符写法的精确整体匹配。
        """
        key_tokens = self._tokenize_key(key)
        if not key_tokens:
            return None
        key_flat = ''.join(key_tokens)

        for pattern_tokens, severity in self._key_patterns.items():
            if len(pattern_tokens) == 1:
                if pattern_tokens[0] in key_tokens:
                    return severity
            elif key_flat == ''.join(pattern_tokens):
                return severity
            elif self._has_token_sequence(key_tokens, pattern_tokens):
                return severity
        return None

    @staticmethod
    def _has_token_sequence(tokens: List[str], pattern_tokens: Tuple[str, ...]) -> bool:
        width = len(pattern_tokens)
        for index in range(len(tokens) - width + 1):
            if tuple(tokens[index:index + width]) == pattern_tokens:
                return True
        return False

    def _check_value_pattern(self, value: Any) -> Optional[Tuple[str, str]]:
        """检查值格式是否敏感"""
        if isinstance(value, bool) or value is None:
            return None
        if isinstance(value, str):
            text = value
        elif isinstance(value, (int, float)):
            # JSON 中手机号/身份证号常被序列化为数字，转成字符串后再匹配。
            text = str(value)
        else:
            return None

        for pattern, severity, desc in self._value_patterns:
            if pattern.match(text):
                return (severity, desc)
        return None

    @staticmethod
    def _merge_findings(findings: List[Finding]) -> List[Finding]:
        """合并同一字段的关键词命中与值格式命中，避免重复报告。"""
        ranks = {'CRITICAL': 3, 'HIGH': 2, 'MEDIUM': 1}
        merged: Dict[Tuple[str, str], Finding] = {}
        order: List[Tuple[str, str]] = []

        for finding in findings:
            key = (finding.api_url, finding.json_path)
            if key not in merged:
                merged[key] = finding
                order.append(key)
                continue

            existing = merged[key]
            if ranks.get(finding.severity, 0) > ranks.get(existing.severity, 0):
                existing.severity = finding.severity
            if finding.pattern_type not in existing.pattern_type:
                existing.pattern_type = f"{existing.pattern_type}; {finding.pattern_type}"

        return [merged[key] for key in order]

    def _mask_value(self, value: str, show_chars: int = 6) -> str:
        """脱敏显示值"""
        if len(value) <= show_chars:
            return "*" * len(value)
        return value[:show_chars] + "******"
