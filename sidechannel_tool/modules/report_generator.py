"""
Report Generator Module for H_S_SIDE.
Aggregates all module results into unified JSON, text, or HTML reports.
"""

import json
import os
import platform
from datetime import datetime

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

from sidechannel_tool.utils.colors import (
    print_header, print_sub_header, print_info, print_success,
    print_warning, print_error, print_result, bold, dim, info,
    success, warning, error, vuln, safe, critical
)
from sidechannel_tool.utils.banner import print_module_banner
from sidechannel_tool.utils.validators import sanitize_filename


def _get_system_fingerprint():
    """Generate a system fingerprint for the report header."""
    fingerprint = {
        'hostname': platform.node(),
        'os': platform.system(),
        'os_version': platform.version(),
        'os_release': platform.release(),
        'architecture': platform.machine(),
        'processor': platform.processor(),
        'python_version': platform.python_version(),
    }

    if HAS_PSUTIL:
        try:
            fingerprint['physical_cores'] = psutil.cpu_count(logical=False)
            fingerprint['logical_cores'] = psutil.cpu_count(logical=True)
            mem = psutil.virtual_memory()
            fingerprint['total_memory_gb'] = round(mem.total / (1024**3), 2)
        except Exception:
            pass

    return fingerprint


def _calculate_overall_risk(scan_data):
    """
    Calculate an overall risk score from all module results.

    Args:
        scan_data: Dictionary with results from all modules.

    Returns:
        Dictionary with overall risk assessment.
    """
    risk_levels = {
        'CRITICAL': 5,
        'HIGH': 4,
        'MEDIUM': 3,
        'LOW': 2,
        'INFO': 1,
        'SAFE': 0,
        'UNKNOWN': 1,
    }

    scores = []
    module_risks = {}

    for module_name, module_data in scan_data.items():
        if isinstance(module_data, dict):
            risk = module_data.get('risk_level', 'UNKNOWN')
            score = risk_levels.get(risk.upper(), 1)
            scores.append(score)
            module_risks[module_name] = risk

    if not scores:
        return {'level': 'UNKNOWN', 'score': 0, 'module_risks': {}}

    avg_score = sum(scores) / len(scores)
    max_score = max(scores)

    # Overall risk weighted toward maximum finding
    weighted_score = (avg_score * 0.4) + (max_score * 0.6)

    if weighted_score >= 4.0:
        overall_level = 'CRITICAL'
    elif weighted_score >= 3.0:
        overall_level = 'HIGH'
    elif weighted_score >= 2.0:
        overall_level = 'MEDIUM'
    elif weighted_score >= 1.0:
        overall_level = 'LOW'
    else:
        overall_level = 'SAFE'

    return {
        'level': overall_level,
        'score': round(weighted_score, 2),
        'max_score': max_score,
        'module_risks': module_risks,
    }


def _generate_json_report(report_data, output_path):
    """Generate a JSON report file."""
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, default=str, ensure_ascii=False)
        print_success(f"JSON report saved: {output_path}")
        return True
    except IOError as e:
        print_error(f"Failed to save JSON report: {e}")
        return False


def _generate_text_report(report_data, output_path):
    """Generate a plain text report file."""
    try:
        lines = []
        lines.append("=" * 70)
        lines.append("H_S_SIDE — SIDE-CHANNEL ANALYSIS ASSESSMENT REPORT")
        lines.append("=" * 70)
        lines.append(f"Generated: {report_data.get('timestamp', 'Unknown')}")
        lines.append(f"Tool Version: {report_data.get('tool_version', 'Unknown')}")
        lines.append("")

        # System fingerprint
        fp = report_data.get('system_fingerprint', {})
        lines.append("-" * 70)
        lines.append("SYSTEM INFORMATION")
        lines.append("-" * 70)
        for key, val in fp.items():
            lines.append(f"  {key.replace('_', ' ').title()}: {val}")
        lines.append("")

        # Overall risk
        risk = report_data.get('overall_risk', {})
        lines.append("-" * 70)
        lines.append(f"OVERALL RISK: {risk.get('level', 'UNKNOWN')} "
                      f"(Score: {risk.get('score', 'N/A')})")
        lines.append("-" * 70)
        for module, risk_level in risk.get('module_risks', {}).items():
            lines.append(f"  {module}: {risk_level}")
        lines.append("")

        # Module results
        for module_name, module_data in report_data.get('scan_results', {}).items():
            lines.append("-" * 70)
            lines.append(f"MODULE: {module_name.upper()}")
            lines.append("-" * 70)
            if isinstance(module_data, dict):
                risk_lvl = module_data.get('risk_level', 'UNKNOWN')
                lines.append(f"  Risk Level: {risk_lvl}")
                for key, val in module_data.items():
                    if key in ('risk_level', 'known_cves', 'timestamp'):
                        continue
                    if isinstance(val, (dict, list)):
                        lines.append(f"  {key}:")
                        lines.append(f"    {json.dumps(val, indent=4, default=str)[:500]}")
                    else:
                        lines.append(f"  {key}: {val}")
            lines.append("")

        # Recommendations
        recs = report_data.get('recommendations', [])
        if recs:
            lines.append("-" * 70)
            lines.append("REMEDIATION RECOMMENDATIONS")
            lines.append("-" * 70)
            for i, rec in enumerate(recs, 1):
                lines.append(f"\n  {i}. [{rec.get('severity', 'INFO')}] "
                             f"{rec.get('title', 'N/A')}")
                lines.append(f"     {rec.get('description', '')[:120]}")
                lines.append(f"     Impact: {rec.get('performance_impact', 'Unknown')}")

        lines.append("")
        lines.append("=" * 70)
        lines.append("END OF REPORT")
        lines.append("=" * 70)

        with open(output_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        print_success(f"Text report saved: {output_path}")
        return True
    except IOError as e:
        print_error(f"Failed to save text report: {e}")
        return False


def _generate_html_report(report_data, output_path):
    """Generate an HTML report file."""
    risk = report_data.get('overall_risk', {})
    risk_level = risk.get('level', 'UNKNOWN')
    risk_color_map = {
        'CRITICAL': '#ff1744', 'HIGH': '#ff5252', 'MEDIUM': '#ffa726',
        'LOW': '#66bb6a', 'SAFE': '#00e676', 'UNKNOWN': '#78909c',
    }
    risk_color_val = risk_color_map.get(risk_level, '#78909c')
    fp = report_data.get('system_fingerprint', {})

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>H_S_SIDE — Side-Channel Analysis Report</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    background: #0a0a1a; color: #e0e0e0;
    line-height: 1.6; padding: 2rem;
  }}
  .container {{ max-width: 1000px; margin: 0 auto; }}
  h1 {{
    font-size: 2rem; color: #fff; text-align: center;
    margin-bottom: 0.5rem; letter-spacing: 2px;
  }}
  .subtitle {{
    text-align: center; color: #888; margin-bottom: 2rem;
    font-size: 0.9rem;
  }}
  .risk-badge {{
    text-align: center; padding: 1.5rem; margin: 1.5rem 0;
    border-radius: 12px; font-size: 1.5rem; font-weight: 700;
    background: {risk_color_val}22;
    border: 2px solid {risk_color_val};
    color: {risk_color_val};
  }}
  .risk-score {{ font-size: 3rem; display: block; margin-top: 0.5rem; }}
  .card {{
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.08);
    border-radius: 12px; padding: 1.5rem;
    margin-bottom: 1.5rem;
    backdrop-filter: blur(10px);
  }}
  .card h2 {{
    font-size: 1.2rem; color: #64b5f6;
    margin-bottom: 1rem; padding-bottom: 0.5rem;
    border-bottom: 1px solid rgba(255,255,255,0.1);
  }}
  table {{ width: 100%; border-collapse: collapse; margin: 0.5rem 0; }}
  th, td {{
    padding: 0.6rem 1rem; text-align: left;
    border-bottom: 1px solid rgba(255,255,255,0.06);
  }}
  th {{ color: #90caf9; font-weight: 600; font-size: 0.85rem; text-transform: uppercase; }}
  td {{ font-size: 0.9rem; }}
  .severity-critical {{ color: #ff1744; font-weight: 700; }}
  .severity-high {{ color: #ff5252; font-weight: 600; }}
  .severity-medium {{ color: #ffa726; }}
  .severity-low {{ color: #66bb6a; }}
  .severity-info {{ color: #78909c; }}
  .rec-item {{
    padding: 1rem; margin: 0.8rem 0;
    border-left: 4px solid #64b5f6;
    background: rgba(255,255,255,0.02);
    border-radius: 0 8px 8px 0;
  }}
  .rec-title {{ font-weight: 600; font-size: 1rem; }}
  .rec-desc {{ color: #aaa; margin-top: 0.5rem; font-size: 0.9rem; }}
  .rec-impact {{ color: #ffa726; font-size: 0.85rem; margin-top: 0.3rem; }}
  code {{ background: rgba(255,255,255,0.08); padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.85rem; }}
  .footer {{
    text-align: center; color: #555; margin-top: 3rem;
    padding-top: 1rem; border-top: 1px solid rgba(255,255,255,0.06);
    font-size: 0.8rem;
  }}
</style>
</head>
<body>
<div class="container">
  <h1>🔵 H_S_SIDE</h1>
  <p class="subtitle">Side-Channel Attack Vector Static Analysis Report</p>
  <p class="subtitle">Generated: {report_data.get('timestamp', 'Unknown')} | By SwiftSafe</p>

  <div class="risk-badge">
    OVERALL RISK LEVEL
    <span class="risk-score">{risk_level}</span>
    Score: {risk.get('score', 'N/A')} / 5.0
  </div>

  <div class="card">
    <h2>📋 System Information</h2>
    <table>
      <tr><th>Property</th><th>Value</th></tr>
      <tr><td>Hostname</td><td>{fp.get('hostname', 'N/A')}</td></tr>
      <tr><td>OS</td><td>{fp.get('os', 'N/A')} {fp.get('os_release', '')}</td></tr>
      <tr><td>Architecture</td><td>{fp.get('architecture', 'N/A')}</td></tr>
      <tr><td>Processor</td><td>{fp.get('processor', 'N/A')}</td></tr>
      <tr><td>Physical Cores</td><td>{fp.get('physical_cores', 'N/A')}</td></tr>
      <tr><td>Logical Cores</td><td>{fp.get('logical_cores', 'N/A')}</td></tr>
      <tr><td>Memory</td><td>{fp.get('total_memory_gb', 'N/A')} GB</td></tr>
    </table>
  </div>

  <div class="card">
    <h2>🔍 Module Risk Summary</h2>
    <table>
      <tr><th>Module</th><th>Risk Level</th></tr>
"""

    for mod_name, mod_risk in risk.get('module_risks', {}).items():
        sev_class = (f"severity-{mod_risk.lower()}"
                     if mod_risk.lower() in ('critical', 'high', 'medium', 'low', 'info')
                     else '')
        html += (f'      <tr><td>{mod_name.replace("_", " ").title()}</td>'
                 f'<td class="{sev_class}">{mod_risk}</td></tr>\n')

    html += """    </table>
  </div>
"""

    # Recommendations
    recs = report_data.get('recommendations', [])
    if recs:
        html += '  <div class="card">\n    <h2>🛡️ Remediation Recommendations</h2>\n'
        for i, rec in enumerate(recs, 1):
            sev = rec.get('severity', 'INFO')
            sev_class = f"severity-{sev.lower()}"
            border_color = risk_color_map.get(sev, '#78909c')
            html += f"""    <div class="rec-item" style="border-left-color: {border_color}">
      <div class="rec-title"><span class="{sev_class}">[{sev}]</span> {i}. {rec.get('title', 'N/A')}</div>
      <div class="rec-desc">{rec.get('description', '')}</div>
      <div class="rec-impact">Performance Impact: {rec.get('performance_impact', 'Unknown')}</div>
    </div>
"""
        html += '  </div>\n'

    html += f"""
  <div class="footer">
    <p>H_S_SIDE v{report_data.get('tool_version', '1.0.0')} | Side-Channel Analysis Tool | By SwiftSafe</p>
    <p>For authorized security testing and educational purposes only.</p>
  </div>
</div>
</body>
</html>"""

    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
        print_success(f"HTML report saved: {output_path}")
        return True
    except IOError as e:
        print_error(f"Failed to save HTML report: {e}")
        return False


def generate_report(scan_data=None, output_format='json', output_path=None):
    """
    Generate a comprehensive assessment report.

    Args:
        scan_data: Dictionary with results from all modules.
        output_format: 'json', 'text', or 'html'.
        output_path: File path for the report. Auto-generated if None.

    Returns:
        Dictionary with report metadata.
    """
    from sidechannel_tool import __version__

    if scan_data is None:
        scan_data = {}

    timestamp = datetime.now()

    report_data = {
        'tool': 'H_S_SIDE',
        'tool_version': __version__,
        'timestamp': timestamp.isoformat(),
        'system_fingerprint': _get_system_fingerprint(),
        'overall_risk': _calculate_overall_risk(scan_data),
        'scan_results': scan_data,
        'recommendations': [],
    }

    # Get recommendations
    if 'mitigate' in scan_data:
        report_data['recommendations'] = scan_data['mitigate'].get('recommendations', [])
    else:
        from sidechannel_tool.modules.mitigation_advisor import generate_mitigations
        mit_results = generate_mitigations(scan_data)
        report_data['recommendations'] = mit_results.get('recommendations', [])

    # Generate output filename
    if not output_path:
        ts_str = timestamp.strftime('%Y%m%d_%H%M%S')
        ext = {'json': 'json', 'text': 'txt', 'html': 'html'}.get(output_format, 'json')
        output_path = f"sidechannel_report_{ts_str}.{ext}"

    # Generate report
    if output_format == 'json':
        _generate_json_report(report_data, output_path)
    elif output_format == 'text':
        _generate_text_report(report_data, output_path)
    elif output_format == 'html':
        _generate_html_report(report_data, output_path)
    else:
        print_error(f"Unknown format: {output_format}")

    return {
        'output_path': output_path,
        'format': output_format,
        'overall_risk': report_data['overall_risk'],
        'timestamp': report_data['timestamp'],
    }


def run_report(args):
    """
    Execute report generation and display results.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Results dictionary.
    """
    print_module_banner("Report Generator",
                        "Generate comprehensive side-channel assessment report")

    output_format = getattr(args, 'format', 'json')
    output_path = getattr(args, 'output', None)
    scan_data = getattr(args, '_scan_data', {})

    # If no prior scan data, run a quick scan
    if not scan_data:
        print_info("No prior scan data — running quick assessment...")
        try:
            from sidechannel_tool.modules.timing_analyzer import analyze_timing
            scan_data['timing'] = analyze_timing(iterations=50)
        except Exception as e:
            print_warning(f"Timing analysis failed: {e}")

        try:
            from sidechannel_tool.modules.cache_analyzer import analyze_cache
            scan_data['cache'] = analyze_cache()
        except Exception as e:
            print_warning(f"Cache analysis failed: {e}")

        try:
            from sidechannel_tool.modules.kernel_checker import analyze_kernel
            scan_data['kernel'] = analyze_kernel()
        except Exception as e:
            print_warning(f"Kernel check failed: {e}")

    print_info(f"Generating {output_format.upper()} report...")

    results = generate_report(
        scan_data=scan_data,
        output_format=output_format,
        output_path=output_path
    )

    # Display summary
    risk = results.get('overall_risk', {})
    risk_level = risk.get('level', 'UNKNOWN')

    print_sub_header("Report Summary")
    print_result("Format", output_format.upper())
    print_result("Output", results.get('output_path', 'N/A'))
    print_result("Overall Risk", risk_level)
    print_result("Risk Score", f"{risk.get('score', 'N/A')} / 5.0")

    print(f"\n  {dim('─' * 60)}")
    return results
