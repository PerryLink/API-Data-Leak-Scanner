"""命令行接口"""
import json
import sys
import requests
import click
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from .core import SensitiveDataScanner
from .utils import parse_headers, validate_url, make_request


console = Console()


@click.command()
@click.argument('url')
@click.option('--method', '-m', default='GET',
              type=click.Choice(['GET', 'POST', 'PUT', 'DELETE']),
              help='HTTP请求方法')
@click.option('--headers', '-H', multiple=True,
              help='请求头 (格式: "Key: Value")')
@click.option('--data', '-d', help='请求体 (JSON字符串)')
@click.option('--severity', '-s', default='ALL',
              type=click.Choice(['CRITICAL', 'HIGH', 'MEDIUM', 'ALL']),
              help='过滤严重级别')
@click.option('--output', '-o', type=click.Path(),
              help='输出文件路径 (JSON格式)')
@click.option('--timeout', '-t', default=30, type=int,
              help='请求超时时间(秒)')
@click.option('--verbose', '-v', is_flag=True,
              help='详细输出')
def main(url, method, headers, data, severity, output, timeout, verbose):
    """API数据泄露扫描工具"""

    # 验证URL
    if not validate_url(url):
        console.print("[red]错误: 无效的URL格式[/red]")
        sys.exit(1)

    # 解析headers
    parsed_headers = parse_headers(list(headers))

    try:
        # 发起请求
        if verbose:
            console.print(f"[cyan]正在请求: {escape(method)} {escape(url)}[/cyan]")

        response = make_request(url, method, parsed_headers, data, timeout)
        response.raise_for_status()

        # 解析响应
        try:
            response_data = response.json()
        except json.JSONDecodeError:
            console.print("[red]错误: 响应不是有效的JSON格式[/red]")
            sys.exit(1)

        # 扫描敏感数据
        scanner = SensitiveDataScanner()
        findings = scanner.scan_response(response_data, url)

        # 过滤严重级别
        if severity != 'ALL':
            findings = [f for f in findings if f.severity == severity]

        # 显示结果
        display_findings(findings, verbose)

        # 保存到文件
        if output:
            save_findings(findings, output)
            console.print(f"[green]结果已保存到: {escape(str(output))}[/green]")

    except requests.exceptions.Timeout:
        console.print(f"[red]错误: 请求超时 ({timeout}秒)[/red]")
        sys.exit(1)
    except requests.exceptions.RequestException as e:
        console.print(f"[red]错误: 请求失败 - {escape(str(e))}[/red]")
        sys.exit(1)
    except Exception as e:
        console.print(f"[red]错误: {escape(str(e))}[/red]")
        if verbose:
            raise
        sys.exit(1)


def display_findings(findings, verbose):
    """显示扫描结果"""
    if not findings:
        console.print(Panel(
            "[green]✓ 未发现敏感数据泄露[/green]",
            border_style="green"
        ))
        return

    # 按严重级别分组
    critical = [f for f in findings if f.severity == 'CRITICAL']
    high = [f for f in findings if f.severity == 'HIGH']
    medium = [f for f in findings if f.severity == 'MEDIUM']

    # 显示CRITICAL
    if critical:
        table = create_findings_table(critical)
        panel = Panel(
            table,
            title="[bold red]🚨 CRITICAL ALERT - 敏感数据泄露![/bold red]",
            border_style="red",
            padding=(1, 2)
        )
        console.print(panel)

    # 显示HIGH
    if high:
        table = create_findings_table(high)
        panel = Panel(
            table,
            title="[bold yellow]⚠️  HIGH - 高风险数据暴露[/bold yellow]",
            border_style="yellow",
            padding=(1, 2)
        )
        console.print(panel)

    # 显示MEDIUM
    if medium:
        table = create_findings_table(medium)
        panel = Panel(
            table,
            title="[bold blue]ℹ️  MEDIUM - 中等风险数据暴露[/bold blue]",
            border_style="blue",
            padding=(1, 2)
        )
        console.print(panel)

    # 统计信息
    console.print(f"\n[bold]总计发现 {len(findings)} 个敏感数据泄露[/bold]")


def create_findings_table(findings):
    """创建发现结果表格"""
    table = Table(show_header=True, header_style="bold")
    table.add_column("路径", style="cyan")
    table.add_column("字段", style="magenta")
    table.add_column("值预览", style="yellow")
    table.add_column("类型", style="green")

    for finding in findings:
        table.add_row(
            escape(finding.json_path),
            escape(finding.field_name),
            escape(finding.value_preview),
            escape(finding.pattern_type)
        )

    return table


def save_findings(findings, output_path):
    """保存结果到文件"""
    data = [
        {
            'severity': f.severity,
            'api_url': f.api_url,
            'json_path': f.json_path,
            'field_name': f.field_name,
            'value_preview': f.value_preview,
            'pattern_type': f.pattern_type
        }
        for f in findings
    ]

    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


if __name__ == '__main__':
    main()
