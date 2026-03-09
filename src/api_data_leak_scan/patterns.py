"""敏感数据模式定义"""
from typing import Dict, List, Tuple

# 敏感关键词字典 (Key匹配)
SENSITIVE_KEYS: Dict[str, List[str]] = {
    'CRITICAL': [
        'password', 'passwd', 'pwd', 'secret', 'private_key',
        'api_key', 'access_token', 'refresh_token', 'auth_token',
        'salt', 'password_salt', 'encryption_key', 'secret_key'
    ],
    'HIGH': [
        'id_card', 'identity_card', 'ssn', 'social_security',
        'credit_card', 'card_number', 'cvv', 'bank_account',
        'passport', 'driver_license'
    ],
    'MEDIUM': [
        'phone', 'mobile', 'telephone', 'email', 'address',
        'birth_date', 'birthday', 'dob', 'age'
    ]
}

# 敏感数据格式 (Value正则匹配)
# 格式: (正则表达式, 严重级别, 描述)
VALUE_PATTERNS: Dict[str, Tuple[str, str, str]] = {
    'id_card_cn': (r'^\d{17}[\dXx]$', 'HIGH', '中国身份证号'),
    'phone_cn': (r'^1[3-9]\d{9}$', 'MEDIUM', '中国手机号'),
    'email': (r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', 'MEDIUM', '邮箱地址'),
    'jwt_token': (r'^eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$', 'CRITICAL', 'JWT令牌'),
    'credit_card': (r'^\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}$', 'HIGH', '信用卡号'),
    'api_key': (r'^[A-Za-z0-9_-]{32,}$', 'CRITICAL', 'API密钥'),
}
