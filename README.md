# API Data Leak Scanner
[![Gitee](https://img.shields.io/badge/Gitee-mirror-c71d23?logo=gitee)](https://gitee.com/perrylink/api-data-leak-scanner)

> Detect sensitive data accidentally exposed in API responses

[![Python](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Tests](https://github.com/PerryLink/api-data-leak-scan/actions/workflows/test.yml/badge.svg)](https://github.com/PerryLink/api-data-leak-scan/actions/workflows/test.yml)
[![Code Style](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

A powerful CLI tool that scans API responses for accidentally exposed sensitive information — passwords, ID numbers, phone numbers, tokens, and more — helping developers catch security issues before they reach production.

---

## Features

- **Recursive JSON Scanning** — Handles arbitrarily nested JSON structures
- **Dual Detection Strategy** — Combines keyword matching with value-pattern regex
- **Three Severity Levels** — CRITICAL / HIGH / MEDIUM classification
- **Rich Terminal Output** — Color-coded alerts powered by the Rich library
- **Extensible Rule System** — Easily add custom detection patterns
- **Multiple HTTP Methods** — Supports GET / POST / PUT / DELETE
- **Custom Request Headers** — Pass authentication and arbitrary headers

## Quick Start

### Installation

```bash
# Using pip (recommended)
pip install -e .

# Using Poetry
poetry install
```

### Basic Usage

```bash
# Scan a GET endpoint
api-data-leak-scan https://api.example.com/users/123

# With authentication header
api-data-leak-scan https://api.example.com/users/123 \
  -H "Authorization: Bearer your_token_here"

# POST request with body
api-data-leak-scan https://api.example.com/login \
  -m POST \
  -d '{"username":"test","password":"test123"}'

# Filter by severity level
api-data-leak-scan https://api.example.com/users/123 -s CRITICAL

# Save results to JSON file
api-data-leak-scan https://api.example.com/users/123 -o results.json
```

## Usage Guide

### CLI Options

```
Usage: api-data-leak-scan [OPTIONS] URL

Arguments:
  URL  The API endpoint URL to scan

Options:
  -m, --method [GET|POST|PUT|DELETE]         HTTP method  [default: GET]
  -H, --headers TEXT                         Request header (format: "Key: Value")
  -d, --data TEXT                            Request body (JSON string)
  -s, --severity [CRITICAL|HIGH|MEDIUM|ALL]  Filter by severity  [default: ALL]
  -o, --output PATH                          Output file path (JSON format)
  -t, --timeout INTEGER                      Request timeout in seconds  [default: 30]
  -v, --verbose                              Verbose output
  --help                                     Show this message and exit
```

### Detection Rules

**Sensitive Key Names (field name matching)**

| Level    | Keywords |
|----------|----------|
| CRITICAL | `password`, `passwd`, `pwd`, `secret`, `secret_key`, `private_key`, `api_key`, `access_token`, `refresh_token`, `salt` |
| HIGH     | `id_card`, `ssn`, `social_security`, `credit_card`, `card_number`, `cvv`, `bank_account`, `passport` |
| MEDIUM   | `phone`, `mobile`, `email`, `address`, `birth_date`, `birthday`, `dob` |

**Value Patterns (regex matching)**

| Pattern | Level | Description |
|---------|-------|-------------|
| Chinese ID number | HIGH | 18-digit format |
| Chinese phone number | MEDIUM | 11-digit starting with 1 |
| Email address | MEDIUM | Standard email format |
| JWT token | CRITICAL | Standard JWT format |
| Credit card number | HIGH | 16-digit format |
| API key | CRITICAL | 32+ alphanumeric characters |

### Output Example

```
╭─────────────────────────────────────────────────────────────╮
│      🚨 CRITICAL ALERT - Sensitive Data Exposed!             │
├─────────────────────────────────────────────────────────────┤
│ Path          │ $.user.password_salt                        │
│ Field         │ password_salt                               │
│ Value Preview │ a3f9b2******                                │
│ Type          │ Sensitive keyword match                     │
╰─────────────────────────────────────────────────────────────╯
```

### Extending Detection Rules

Edit `src/api_data_leak_scan/patterns.py` to add custom rules:

```python
SENSITIVE_KEYS = {
    'CRITICAL': [
        'password', 'secret', 'api_key',
        'your_custom_keyword',  # add your keyword here
    ],
}

VALUE_PATTERNS = {
    'custom_pattern': (r'^YOUR_REGEX$', 'HIGH', 'Description'),
}
```

## Project Structure

```
api-data-leak-scan/
├── .github/workflows/
│   ├── test.yml               # CI: multi-OS/Python version testing
│   └── publish.yml            # CD: publish to PyPI
├── src/api_data_leak_scan/
│   ├── __init__.py            # Package exports
│   ├── __main__.py            # Entry point
│   ├── cli.py                 # Click CLI interface
│   ├── core.py                # Core scanning logic
│   ├── patterns.py            # Sensitive data pattern definitions
│   └── utils.py               # Utility functions
├── tests/
│   ├── test_core.py
│   ├── test_cli.py
│   └── test_utils.py
├── pyproject.toml
├── CONTRIBUTING.md
├── LICENSE
└── README.md
```

## Tech Stack

| Component | Technology |
|-----------|------------|
| Language | Python 3.9+ |
| CLI Framework | [Click](https://click.palletsprojects.com/) |
| Terminal UI | [Rich](https://rich.readthedocs.io/) |
| HTTP Client | [Requests](https://requests.readthedocs.io/) |
| Testing | pytest + pytest-cov + pytest-mock |
| Code Style | Black + Ruff |
| Build Tool | Poetry |

## Use Cases

1. **API Development** — Verify no sensitive fields leak during development
2. **Security Audits** — Scan existing APIs for data exposure issues
3. **CI/CD Integration** — Automate leak detection in your pipeline
4. **Penetration Testing** — Use as part of a broader security assessment

## Important Notes

- This tool is intended for **authorized security testing and development purposes only**
- Always ensure you have permission to scan the target API
- Findings require human review to confirm actual security issues
- Recommended for use in test/staging environments

## License

Apache License 2.0 — see [LICENSE](LICENSE) for details.

Copyright 2026 Chance Dean \<novelnexusai@outlook.com\>

---

---

# API 数据泄露扫描器

> 检测 API 响应中意外暴露的敏感数据

一款强大的 CLI 工具，通过关键词匹配和正则模式双重检测机制，自动扫描 API 接口响应中可能泄露的敏感信息（如密码、身份证号、手机号、Token 等），帮助开发者在生产环境前发现安全隐患。

---

## 特性

- **递归 JSON 扫描** — 支持任意深度的嵌套 JSON 结构
- **双重检测机制** — 关键词匹配 + 数据格式正则匹配
- **三级严重程度** — CRITICAL / HIGH / MEDIUM 分级
- **美观终端输出** — 基于 Rich 库的彩色警告框
- **可扩展规则系统** — 轻松添加自定义检测规则
- **多种 HTTP 方法** — 支持 GET / POST / PUT / DELETE
- **自定义请求头** — 支持认证及其他自定义 Header

## 快速开始

### 安装

```bash
# 使用 pip（推荐）
pip install -e .

# 使用 Poetry
poetry install
```

### 基本用法

```bash
# 扫描 GET 请求
api-data-leak-scan https://api.example.com/users/123

# 带认证 Header
api-data-leak-scan https://api.example.com/users/123 \
  -H "Authorization: Bearer your_token_here"

# POST 请求带请求体
api-data-leak-scan https://api.example.com/login \
  -m POST \
  -d '{"username":"test","password":"test123"}'

# 只显示 CRITICAL 级别发现
api-data-leak-scan https://api.example.com/users/123 -s CRITICAL

# 保存结果到 JSON 文件
api-data-leak-scan https://api.example.com/users/123 -o results.json
```

## 使用指南

### 命令行选项

```
用法: api-data-leak-scan [选项] URL

参数:
  URL  要扫描的 API 端点 URL

选项:
  -m, --method [GET|POST|PUT|DELETE]         HTTP 请求方法  [默认: GET]
  -H, --headers TEXT                         请求头（格式: "Key: Value"）
  -d, --data TEXT                            请求体（JSON 字符串）
  -s, --severity [CRITICAL|HIGH|MEDIUM|ALL]  过滤严重级别  [默认: ALL]
  -o, --output PATH                          输出文件路径（JSON 格式）
  -t, --timeout INTEGER                      请求超时时间（秒）  [默认: 30]
  -v, --verbose                              详细输出模式
  --help                                     显示帮助信息
```

### 检测规则说明

**敏感关键词（字段名匹配）**

| 级别     | 关键词 |
|----------|--------|
| CRITICAL | `password`, `passwd`, `pwd`, `secret`, `secret_key`, `private_key`, `api_key`, `access_token`, `refresh_token`, `salt` |
| HIGH     | `id_card`, `ssn`, `social_security`, `credit_card`, `card_number`, `cvv`, `bank_account`, `passport` |
| MEDIUM   | `phone`, `mobile`, `email`, `address`, `birth_date`, `birthday`, `dob` |

**值格式匹配（正则表达式）**

| 模式 | 级别 | 说明 |
|------|------|------|
| 中国身份证号 | HIGH | 18位格式 |
| 中国手机号 | MEDIUM | 1开头的11位号码 |
| 邮箱地址 | MEDIUM | 标准邮箱格式 |
| JWT Token | CRITICAL | 标准 JWT 格式 |
| 信用卡号 | HIGH | 16位格式 |
| API 密钥 | CRITICAL | 32位以上字母数字组合 |

### 自定义扩展规则

编辑 `src/api_data_leak_scan/patterns.py` 添加自定义规则：

```python
SENSITIVE_KEYS = {
    'CRITICAL': [
        'password', 'secret', 'api_key',
        'your_custom_keyword',  # 添加自定义关键词
    ],
}

VALUE_PATTERNS = {
    'custom_pattern': (r'^YOUR_REGEX$', 'HIGH', '描述'),
}
```

## 项目结构

```
api-data-leak-scan/
├── .github/workflows/
│   ├── test.yml               # CI：多 OS/Python 版本测试
│   └── publish.yml            # CD：发布到 PyPI
├── src/api_data_leak_scan/
│   ├── __init__.py            # 包导出
│   ├── __main__.py            # 入口点
│   ├── cli.py                 # Click 命令行接口
│   ├── core.py                # 核心扫描逻辑
│   ├── patterns.py            # 敏感数据模式定义
│   └── utils.py               # 工具函数
├── tests/
│   ├── test_core.py
│   ├── test_cli.py
│   └── test_utils.py
├── pyproject.toml
├── CONTRIBUTING.md
├── LICENSE
└── README.md
```

## 技术栈

| 组件 | 技术 |
|------|------|
| 编程语言 | Python 3.9+ |
| CLI 框架 | Click |
| 终端 UI | Rich |
| HTTP 客户端 | Requests |
| 测试框架 | pytest + pytest-cov + pytest-mock |
| 代码风格 | Black + Ruff |
| 构建工具 | Poetry |

## 使用场景

1. **API 开发测试** — 在开发阶段检查 API 是否意外返回敏感数据
2. **安全审计** — 对现有 API 进行数据泄露扫描
3. **CI/CD 集成** — 在持续集成流程中自动化检测
4. **渗透测试** — 作为安全测试工具组合的一部分

## 注意事项

- 本工具仅用于**合法的安全测试和开发用途**
- 请确保您有权限扫描目标 API
- 扫描结果仅供参考，需人工确认是否为真正的安全问题
- 建议在测试/预发环境中使用

## 许可证

Apache License 2.0 — 详见 [LICENSE](LICENSE)

Copyright 2026 Chance Dean \<novelnexusai@outlook.com\>
