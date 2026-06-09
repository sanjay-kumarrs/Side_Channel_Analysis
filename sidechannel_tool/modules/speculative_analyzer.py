"""
Speculative Execution Analyzer for H_S_SIDE.
Detects speculative execution side-channel vulnerabilities including
Spectre, Meltdown, MDS, and related microarchitectural attacks.
Cross-platform: Windows, Linux, macOS.
"""

import os
import sys
import platform
import subprocess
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


# ─── Known Speculative Execution CVEs ────────────────────────────────
SPECULATIVE_CVES = {
    'CVE-2017-5753': {
        'name': 'Spectre V1',
        'type': 'Bounds Check Bypass',
        'severity': 'HIGH',
        'description': 'Conditional branch misprediction allows bounds-check bypass',
        'mitigation': 'LFENCE / serializing instructions, array masking',
    },
    'CVE-2017-5715': {
        'name': 'Spectre V2',
        'type': 'Branch Target Injection',
        'severity': 'HIGH',
        'description': 'Indirect branch predictor manipulation for cross-boundary leaks',
        'mitigation': 'Retpolines, IBRS, STIBP, IBPB',
    },
    'CVE-2017-5754': {
        'name': 'Meltdown',
        'type': 'Rogue Data Cache Load',
        'severity': 'CRITICAL',
        'description': 'Out-of-order execution bypasses supervisor bit check',
        'mitigation': 'KPTI / Page Table Isolation',
    },
    'CVE-2018-3639': {
        'name': 'Spectre V4 (SSBD)',
        'type': 'Speculative Store Bypass',
        'severity': 'MEDIUM',
        'description': 'Speculative loads bypass preceding stores',
        'mitigation': 'SSBD microcode + OS configuration',
    },
    'CVE-2018-3615': {
        'name': 'L1TF / Foreshadow',
        'type': 'L1 Terminal Fault',
        'severity': 'CRITICAL',
        'description': 'Speculative L1 cache access via terminal page fault',
        'mitigation': 'PTE inversion, L1D flush on VM entry',
    },
    'CVE-2018-3620': {
        'name': 'L1TF (OS variant)',
        'type': 'L1 Terminal Fault',
        'severity': 'HIGH',
        'description': 'OS variant of L1TF affecting kernel memory',
        'mitigation': 'PTE inversion on present=0 entries',
    },
    'CVE-2019-11091': {
        'name': 'MDSUM / ZombieLoad',
        'type': 'Microarchitectural Data Sampling',
        'severity': 'HIGH',
        'description': 'Uncacheable memory sampling via fill buffer',
        'mitigation': 'Microcode + buffer clearing (VERW)',
    },
    'CVE-2019-11135': {
        'name': 'TSX Async Abort',
        'type': 'MDS via TSX',
        'severity': 'MEDIUM',
        'description': 'Asynchronous abort in TSX leaks internal CPU buffers',
        'mitigation': 'Disable TSX, microcode update',
    },
    'CVE-2020-0543': {
        'name': 'SRBDS / CrossTalk',
        'type': 'Special Register Buffer',
        'severity': 'MEDIUM',
        'description': 'Cross-core data leakage via shared staging buffer',
        'mitigation': 'Microcode update + SRBDS mitigation',
    },
    'CVE-2022-40982': {
        'name': 'Downfall / GDS',
        'type': 'Gather Data Sampling',
        'severity': 'HIGH',
        'description': 'AVX GATHER instructions leak data from internal vector registers',
        'mitigation': 'Microcode update (performance impact)',
    },
    'CVE-2023-20569': {
        'name': 'Inception',
        'type': 'Return Address Prediction',
        'severity': 'HIGH',
        'description': 'AMD Zen3/4 return address speculation can leak data',
        'mitigation': 'Microcode + IBPB-on-entry',
    },
}


def _check_cpu_speculation_features():
    """
    Check CPU features related to speculative execution.

    Returns:
        Dictionary with CPU speculation features.
    """
    results = {
        'cpu_vendor': 'UNKNOWN',
        'cpu_model': 'UNKNOWN',
        'cpu_family': 'UNKNOWN',
        'speculation_features': [],
        'hardware_mitigations': [],
    }

    system = platform.system().lower()

    if system == 'linux':
        if os.path.exists('/proc/cpuinfo'):
            try:
                with open('/proc/cpuinfo', 'r') as f:
                    cpuinfo = f.read()

                for line in cpuinfo.split('\n'):
                    if 'vendor_id' in line:
                        results['cpu_vendor'] = line.split(':')[1].strip()
                    elif 'model name' in line:
                        results['cpu_model'] = line.split(':')[1].strip()
                    elif 'cpu family' in line:
                        results['cpu_family'] = line.split(':')[1].strip()
                    elif 'flags' in line:
                        flags = line.split(':')[1].strip().split()
                        # Check for speculation-related CPU flags
                        spec_flags = {
                            'ibrs': 'Indirect Branch Restricted Speculation',
                            'ibpb': 'Indirect Branch Prediction Barrier',
                            'stibp': 'Single Thread Indirect Branch Predictors',
                            'ssbd': 'Speculative Store Bypass Disable',
                            'spec_ctrl': 'Speculation Control (MSR)',
                            'spec_ctrl_ssbd': 'Spec Control SSBD',
                            'ibrs_enhanced': 'Enhanced IBRS (always-on)',
                            'flush_l1d': 'L1D Cache Flush',
                            'md_clear': 'MDS Buffer Clearing (VERW)',
                            'tsx_ctrl': 'TSX Control',
                            'srbds_ctrl': 'SRBDS Mitigation Control',
                            'arch_capabilities': 'Architecture Capabilities MSR',
                        }

                        for flag, desc in spec_flags.items():
                            if flag in flags:
                                results['hardware_mitigations'].append({
                                    'flag': flag,
                                    'description': desc,
                                    'present': True,
                                })
                            else:
                                results['speculation_features'].append({
                                    'flag': flag,
                                    'description': desc,
                                    'present': False,
                                })
                        break  # Only need first processor's flags
            except Exception:
                pass

    elif system == 'windows':
        try:
            out = subprocess.check_output(
                'wmic cpu get Name,Manufacturer /value',
                shell=True, text=True, stderr=subprocess.DEVNULL
            )
            for line in out.strip().split('\n'):
                line = line.strip()
                if line.startswith('Name='):
                    results['cpu_model'] = line.split('=', 1)[1].strip()
                elif line.startswith('Manufacturer='):
                    results['cpu_vendor'] = line.split('=', 1)[1].strip()
        except Exception:
            pass

    elif system == 'darwin':
        try:
            out = subprocess.check_output(
                ['sysctl', '-n', 'machdep.cpu.brand_string'],
                text=True, stderr=subprocess.DEVNULL
            )
            results['cpu_model'] = out.strip()
        except Exception:
            pass

        try:
            out = subprocess.check_output(
                ['sysctl', '-n', 'machdep.cpu.vendor'],
                text=True, stderr=subprocess.DEVNULL
            )
            results['cpu_vendor'] = out.strip()
        except Exception:
            pass

    return results


def _check_speculative_mitigations():
    """
    Check OS-level speculative execution mitigations.

    Returns:
        Dictionary with mitigation status for each known vulnerability.
    """
    results = {
        'vulnerabilities': {},
        'overall_mitigated': 0,
        'overall_vulnerable': 0,
        'overall_unknown': 0,
    }

    system = platform.system().lower()

    if system == 'linux':
        vuln_dir = '/sys/devices/system/cpu/vulnerabilities'
        if os.path.exists(vuln_dir):
            try:
                for vuln_file in os.listdir(vuln_dir):
                    vuln_path = os.path.join(vuln_dir, vuln_file)
                    try:
                        with open(vuln_path, 'r') as f:
                            status = f.read().strip()

                        is_vuln = 'vulnerable' in status.lower() and 'not vulnerable' not in status.lower()
                        is_mitigated = 'mitigation' in status.lower() or 'not affected' in status.lower()

                        results['vulnerabilities'][vuln_file] = {
                            'status': status,
                            'vulnerable': is_vuln and not is_mitigated,
                            'mitigated': is_mitigated,
                        }

                        if is_mitigated:
                            results['overall_mitigated'] += 1
                        elif is_vuln:
                            results['overall_vulnerable'] += 1
                        else:
                            results['overall_unknown'] += 1

                    except PermissionError:
                        results['vulnerabilities'][vuln_file] = {
                            'status': 'ACCESS DENIED',
                            'vulnerable': False,
                            'mitigated': False,
                        }
                        results['overall_unknown'] += 1
            except PermissionError:
                pass
        else:
            # Older kernel without vulnerability reporting
            results['vulnerabilities']['kernel_support'] = {
                'status': 'Vulnerability reporting not available',
                'vulnerable': False,
                'mitigated': False,
            }

    elif system == 'windows':
        # Use Get-SpeculationControlSettings equivalent
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
                0, winreg.KEY_READ
            )

            checks = {
                'FeatureSettingsOverride': 'Spectre V2 Override',
                'FeatureSettingsOverrideMask': 'Spectre V2 Mask',
            }

            for reg_val, desc in checks.items():
                try:
                    val, _ = winreg.QueryValueEx(key, reg_val)
                    results['vulnerabilities'][desc] = {
                        'status': f'{reg_val} = {val}',
                        'vulnerable': False,
                        'mitigated': val == 0,
                    }
                    if val == 0:
                        results['overall_mitigated'] += 1
                    else:
                        results['overall_unknown'] += 1
                except FileNotFoundError:
                    results['vulnerabilities'][desc] = {
                        'status': 'Not configured (using defaults)',
                        'vulnerable': False,
                        'mitigated': True,  # Defaults are usually safe
                    }
                    results['overall_mitigated'] += 1

            winreg.CloseKey(key)
        except Exception:
            results['vulnerabilities']['Windows Mitigations'] = {
                'status': 'Registry check failed',
                'vulnerable': False,
                'mitigated': False,
            }
            results['overall_unknown'] += 1

    elif system == 'darwin':
        # macOS has mitigations built in since Mojave
        results['vulnerabilities']['macOS_Builtin'] = {
            'status': 'macOS includes built-in speculative execution mitigations',
            'vulnerable': False,
            'mitigated': True,
        }
        results['overall_mitigated'] += 1

    return results


def _check_smt_exposure():
    """
    Check if SMT/HyperThreading is enabled — key enabler for
    many speculative execution attacks.

    Returns:
        Dictionary with SMT status.
    """
    results = {
        'smt_enabled': False,
        'physical_cores': 0,
        'logical_cores': 0,
        'threads_per_core': 0,
    }

    if HAS_PSUTIL:
        results['physical_cores'] = psutil.cpu_count(logical=False) or 0
        results['logical_cores'] = psutil.cpu_count(logical=True) or 0
    else:
        system = platform.system().lower()
        if system == 'windows':
            try:
                results['logical_cores'] = int(os.environ.get('NUMBER_OF_PROCESSORS', 0))
                out = subprocess.check_output(
                    'wmic cpu get NumberOfCores /value',
                    shell=True, text=True, stderr=subprocess.DEVNULL
                )
                for line in out.strip().split('\n'):
                    if 'NumberOfCores' in line:
                        results['physical_cores'] = int(line.split('=')[1].strip())
                        break
            except Exception:
                pass

    if results['physical_cores'] > 0 and results['logical_cores'] > 0:
        results['threads_per_core'] = results['logical_cores'] // results['physical_cores']
        results['smt_enabled'] = results['threads_per_core'] > 1

    return results


def analyze_speculative():
    """
    Perform comprehensive speculative execution analysis.

    Returns:
        Dictionary with all speculative execution analysis results.
    """
    results = {
        'timestamp': datetime.now().isoformat(),
        'platform': platform.system().lower(),
    }

    results['cpu_features'] = _check_cpu_speculation_features()
    results['mitigations'] = _check_speculative_mitigations()
    results['smt_exposure'] = _check_smt_exposure()
    results['known_cves'] = SPECULATIVE_CVES

    # Compute risk level
    mits = results['mitigations']
    risk_factors = mits['overall_vulnerable'] * 3
    risk_factors += mits['overall_unknown']

    if results['smt_exposure']['smt_enabled']:
        risk_factors += 2

    # Missing hardware mitigations
    missing_hw = len(results['cpu_features']['speculation_features'])
    present_hw = len(results['cpu_features']['hardware_mitigations'])
    if present_hw == 0 and missing_hw == 0:
        risk_factors += 1  # Can't determine

    if risk_factors >= 5:
        results['risk_level'] = 'CRITICAL'
    elif risk_factors >= 3:
        results['risk_level'] = 'HIGH'
    elif risk_factors >= 1:
        results['risk_level'] = 'MEDIUM'
    else:
        results['risk_level'] = 'LOW'

    return results


def run_speculative(args):
    """
    Execute speculative execution analysis and display results.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Results dictionary.
    """
    print_module_banner("Speculative Execution Analyzer",
                        "Detect Spectre/Meltdown and related vulnerabilities")

    print_info("Analyzing speculative execution configuration...")

    results = analyze_speculative()

    # Display CPU features
    print_sub_header("CPU Information")
    cpu = results['cpu_features']
    print_result("Vendor", cpu['cpu_vendor'])
    print_result("Model", cpu['cpu_model'])
    print_result("Family", cpu['cpu_family'])

    # Display hardware mitigations
    if cpu['hardware_mitigations']:
        print_sub_header("Hardware Mitigation Flags (Present)")
        for mit in cpu['hardware_mitigations']:
            print(f"    {success('✓')} {bold(mit['flag'])}: {dim(mit['description'])}")

    if cpu['speculation_features']:
        print_sub_header("Missing Hardware Mitigation Flags")
        for feat in cpu['speculation_features'][:8]:  # Limit display
            print(f"    {error('✗')} {bold(feat['flag'])}: {dim(feat['description'])}")

    # Display SMT exposure
    print_sub_header("SMT / HyperThreading Status")
    smt = results['smt_exposure']
    print_result("Physical Cores", str(smt['physical_cores']))
    print_result("Logical Cores", str(smt['logical_cores']))
    print_result("Threads/Core", str(smt['threads_per_core']))

    if smt['smt_enabled']:
        print(f"\n    {critical(' ⚠ SMT IS ENABLED ')}")
        print(f"    {vuln('SMT enables cross-thread speculative execution attacks.')}")
    else:
        print(f"\n    {safe(' ✓ SMT IS DISABLED ')}")

    # Display vulnerability mitigations
    print_sub_header("Vulnerability Mitigation Status")
    mits = results['mitigations']
    for vuln_name, vuln_info in mits['vulnerabilities'].items():
        status = vuln_info['status'][:65]
        if vuln_info['mitigated']:
            print(f"    {success('✓')} {bold(vuln_name)}: {info(status)}")
        elif vuln_info['vulnerable']:
            print(f"    {error('✗')} {bold(vuln_name)}: {vuln(status)}")
        else:
            print(f"    {warning('?')} {bold(vuln_name)}: {warning(status)}")

    print_result("Mitigated", str(mits['overall_mitigated']))
    print_result("Vulnerable", str(mits['overall_vulnerable']))
    print_result("Unknown", str(mits['overall_unknown']))

    # Display known CVEs
    print_sub_header("Relevant Speculative Execution CVEs")
    for cve_id, cve in list(results['known_cves'].items())[:6]:  # Show top 6
        severity = cve['severity']
        if severity == 'CRITICAL':
            sev_display = critical(f' {severity} ')
        elif severity == 'HIGH':
            sev_display = vuln(severity)
        else:
            sev_display = warning(severity)
        print(f"    {dim(cve_id)} {sev_display} {bold(cve['name'])}")
        print(f"      {dim(cve['description'])}")
    remaining = len(results['known_cves']) - 6
    print(f"    {dim(f'... and {remaining} more')}")

    # Overall risk
    print_sub_header("Overall Speculative Execution Risk")
    risk = results['risk_level']
    if risk in ('CRITICAL', 'HIGH'):
        print(f"    {critical(f' RISK: {risk} ')}")
    elif risk == 'MEDIUM':
        print(f"    {warning(f' RISK: {risk} ')}")
    else:
        print(f"    {safe(f' RISK: {risk} ')}")

    print(f"\n  {dim('─' * 60)}")
    return results
