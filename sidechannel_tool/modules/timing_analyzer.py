"""
Timing Side-Channel Analyzer for H_S_SIDE.
Detects timing-based side-channel vulnerabilities through static analysis
of system timing resolution, high-resolution timer access, and timing
measurement infrastructure that could be exploited.
Cross-platform: Windows, Linux, macOS.
"""

import os
import sys
import time
import platform
import subprocess
import statistics
from datetime import datetime

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

from sidechannel_tool.utils.colors import (
    print_header, print_sub_header, print_info, print_success,
    print_warning, print_error, print_result, bold, dim, info,
    success, warning, error, vuln, safe, critical, progress_bar
)
from sidechannel_tool.utils.banner import print_module_banner


# ─── Known Timing Attack CVEs ────────────────────────────────────────
TIMING_CVES = {
    'CVE-2018-5407': {
        'name': 'PortSmash',
        'type': 'Port Contention',
        'severity': 'HIGH',
        'description': 'SMT port contention allows secret key recovery',
        'affected': 'Intel CPUs with HyperThreading',
    },
    'CVE-2019-1135': {
        'name': 'SWAPGS',
        'type': 'Speculative Timing',
        'severity': 'MEDIUM',
        'description': 'Speculative execution timing side channel via SWAPGS',
        'affected': 'Intel CPUs',
    },
    'CVE-2017-5715': {
        'name': 'Spectre V2',
        'type': 'Branch Prediction Timing',
        'severity': 'HIGH',
        'description': 'Branch target injection allows cross-boundary timing leaks',
        'affected': 'Intel, AMD, ARM CPUs',
    },
    'CVE-2014-0160': {
        'name': 'Heartbleed (timing variant)',
        'type': 'Timing Oracle',
        'severity': 'CRITICAL',
        'description': 'OpenSSL timing variations can reveal memory contents',
        'affected': 'OpenSSL < 1.0.1g',
    },
    'CVE-2016-0778': {
        'name': 'SSH Roaming',
        'type': 'Timing Leak',
        'severity': 'HIGH',
        'description': 'SSH client timing leak through roaming feature',
        'affected': 'OpenSSH 5.4–7.1',
    },
}


def _measure_timer_resolution():
    """
    Measure the system's timer resolution to assess timing attack feasibility.
    High-resolution timers enable more precise timing side-channel attacks.

    Returns:
        Dictionary with timer resolution measurements.
    """
    results = {
        'time_time_resolution_ns': 0,
        'perf_counter_resolution_ns': 0,
        'monotonic_resolution_ns': 0,
        'process_time_resolution_ns': 0,
        'high_res_available': False,
        'measurements': [],
    }

    # Measure time.time() resolution
    deltas = []
    for _ in range(100):
        t1 = time.time()
        t2 = time.time()
        while t2 == t1:
            t2 = time.time()
        deltas.append((t2 - t1) * 1e9)  # Convert to nanoseconds
    results['time_time_resolution_ns'] = round(min(deltas), 2)

    # Measure time.perf_counter() resolution
    deltas = []
    for _ in range(100):
        t1 = time.perf_counter()
        t2 = time.perf_counter()
        while t2 == t1:
            t2 = time.perf_counter()
        deltas.append((t2 - t1) * 1e9)
    results['perf_counter_resolution_ns'] = round(min(deltas), 2)

    # Measure time.monotonic() resolution
    deltas = []
    for _ in range(100):
        t1 = time.monotonic()
        t2 = time.monotonic()
        while t2 == t1:
            t2 = time.monotonic()
        deltas.append((t2 - t1) * 1e9)
    results['monotonic_resolution_ns'] = round(min(deltas), 2)

    # Measure time.process_time() resolution
    deltas = []
    for _ in range(100):
        t1 = time.process_time()
        t2 = time.process_time()
        while t2 == t1:
            t2 = time.process_time()
        deltas.append((t2 - t1) * 1e9)
    results['process_time_resolution_ns'] = round(min(deltas), 2)

    # Check if high resolution is available (sub-microsecond)
    best = min(
        results['time_time_resolution_ns'],
        results['perf_counter_resolution_ns'],
        results['monotonic_resolution_ns'],
    )
    results['best_resolution_ns'] = round(best, 2)
    results['high_res_available'] = best < 1000  # < 1 microsecond

    return results


def _check_rdtsc_access():
    """
    Check if RDTSC (Read Time-Stamp Counter) instruction is accessible.
    RDTSC provides cycle-accurate timing which is highly useful for timing attacks.

    Returns:
        Dictionary with RDTSC accessibility info.
    """
    results = {
        'rdtsc_accessible': False,
        'rdtsc_restricted': False,
        'tsc_deadline_timer': False,
        'details': '',
    }

    system = platform.system().lower()

    if system == 'linux':
        # Check if RDTSC is restricted via CR4.TSD bit
        try:
            with open('/proc/cpuinfo', 'r') as f:
                cpuinfo = f.read()
            if 'tsc' in cpuinfo.lower():
                results['rdtsc_accessible'] = True
            if 'tsc_deadline_timer' in cpuinfo.lower():
                results['tsc_deadline_timer'] = True

            # Check sysctl for RDTSC restriction
            try:
                out = subprocess.check_output(
                    ['sysctl', '-n', 'kernel.perf_event_paranoid'],
                    text=True, stderr=subprocess.DEVNULL
                )
                paranoid = int(out.strip())
                results['perf_event_paranoid'] = paranoid
                if paranoid >= 3:
                    results['rdtsc_restricted'] = True
                    results['details'] = 'perf_event_paranoid >= 3, RDTSC may be restricted'
            except Exception:
                pass
        except Exception:
            pass
    elif system == 'windows':
        # On Windows, RDTSC is generally accessible from user mode
        results['rdtsc_accessible'] = True
        results['details'] = 'RDTSC is accessible from user mode on Windows'

        # Check if hypervisor intercepts TSC
        try:
            out = subprocess.check_output(
                'wmic cpu get Name /value',
                shell=True, text=True, stderr=subprocess.DEVNULL
            )
            results['cpu_name'] = out.strip().split('=')[-1].strip() if '=' in out else 'Unknown'
        except Exception:
            pass
    elif system == 'darwin':
        results['rdtsc_accessible'] = True
        results['details'] = 'RDTSC is accessible from user mode on macOS'

    return results


def _check_timing_mitigations():
    """
    Check for OS-level timing side-channel mitigations.

    Returns:
        Dictionary with mitigation status.
    """
    results = {
        'mitigations': [],
        'missing_mitigations': [],
    }

    system = platform.system().lower()

    if system == 'linux':
        # Check for jitter-based timer hardening
        mitigations_to_check = {
            '/proc/sys/kernel/timer_migration': 'Timer migration control',
            '/proc/sys/kernel/sched_rt_runtime_us': 'RT scheduler runtime limit',
            '/proc/sys/kernel/perf_event_paranoid': 'Perf event paranoid level',
        }

        for path, description in mitigations_to_check.items():
            if os.path.exists(path):
                try:
                    with open(path, 'r') as f:
                        value = f.read().strip()
                    results['mitigations'].append({
                        'name': description,
                        'path': path,
                        'value': value,
                        'status': 'CONFIGURED',
                    })
                except PermissionError:
                    results['mitigations'].append({
                        'name': description,
                        'path': path,
                        'value': 'ACCESS DENIED',
                        'status': 'UNKNOWN',
                    })
            else:
                results['missing_mitigations'].append({
                    'name': description,
                    'path': path,
                    'status': 'NOT_FOUND',
                })

        # Check for kernel.randomize_va_space (ASLR)
        aslr_path = '/proc/sys/kernel/randomize_va_space'
        if os.path.exists(aslr_path):
            try:
                with open(aslr_path, 'r') as f:
                    aslr = int(f.read().strip())
                results['aslr_level'] = aslr
                results['mitigations'].append({
                    'name': 'ASLR (timing randomization)',
                    'value': str(aslr),
                    'status': 'ENABLED' if aslr >= 2 else 'PARTIAL' if aslr == 1 else 'DISABLED',
                })
            except Exception:
                pass

    elif system == 'windows':
        # Check Windows mitigations via registry
        try:
            import winreg
            # Check for Spectre mitigations
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
                0, winreg.KEY_READ
            )
            try:
                val, _ = winreg.QueryValueEx(key, "FeatureSettingsOverride")
                results['mitigations'].append({
                    'name': 'Spectre Mitigation Override',
                    'value': str(val),
                    'status': 'CONFIGURED',
                })
            except FileNotFoundError:
                results['missing_mitigations'].append({
                    'name': 'Spectre Mitigation Override',
                    'status': 'NOT_CONFIGURED',
                })
            winreg.CloseKey(key)
        except Exception:
            results['missing_mitigations'].append({
                'name': 'Windows Spectre Mitigations',
                'status': 'CHECK_FAILED',
            })

    return results


def _measure_timing_variance(iterations=100):
    """
    Measure timing variance of basic operations to detect potential
    timing side-channel exploitability.

    Args:
        iterations: Number of measurement iterations.

    Returns:
        Dictionary with timing variance analysis.
    """
    results = {
        'iterations': iterations,
        'operation_timings': {},
        'variance_assessment': 'UNKNOWN',
    }

    # Measure string comparison timing (constant-time vs variable-time)
    timings_equal = []
    timings_diff_early = []
    timings_diff_late = []

    test_string = "a" * 64
    match_string = "a" * 64
    early_diff = "b" + "a" * 63
    late_diff = "a" * 63 + "b"

    for i in range(iterations):
        # Equal comparison
        start = time.perf_counter_ns()
        _ = test_string == match_string
        end = time.perf_counter_ns()
        timings_equal.append(end - start)

        # Early difference
        start = time.perf_counter_ns()
        _ = test_string == early_diff
        end = time.perf_counter_ns()
        timings_diff_early.append(end - start)

        # Late difference
        start = time.perf_counter_ns()
        _ = test_string == late_diff
        end = time.perf_counter_ns()
        timings_diff_late.append(end - start)

    results['operation_timings'] = {
        'string_equal': {
            'mean_ns': round(statistics.mean(timings_equal), 2),
            'stdev_ns': round(statistics.stdev(timings_equal), 2) if len(timings_equal) > 1 else 0,
            'min_ns': min(timings_equal),
            'max_ns': max(timings_equal),
        },
        'string_diff_early': {
            'mean_ns': round(statistics.mean(timings_diff_early), 2),
            'stdev_ns': round(statistics.stdev(timings_diff_early), 2) if len(timings_diff_early) > 1 else 0,
            'min_ns': min(timings_diff_early),
            'max_ns': max(timings_diff_early),
        },
        'string_diff_late': {
            'mean_ns': round(statistics.mean(timings_diff_late), 2),
            'stdev_ns': round(statistics.stdev(timings_diff_late), 2) if len(timings_diff_late) > 1 else 0,
            'min_ns': min(timings_diff_late),
            'max_ns': max(timings_diff_late),
        },
    }

    # Check if there's a measurable timing difference (non-constant-time comparison)
    mean_equal = statistics.mean(timings_equal)
    mean_early = statistics.mean(timings_diff_early)
    mean_late = statistics.mean(timings_diff_late)

    timing_diff = abs(mean_early - mean_late)
    ratio = timing_diff / mean_equal if mean_equal > 0 else 0

    results['timing_difference_ns'] = round(timing_diff, 2)
    results['timing_ratio'] = round(ratio, 4)

    if ratio > 0.5:
        results['variance_assessment'] = 'HIGH_VARIANCE'
    elif ratio > 0.1:
        results['variance_assessment'] = 'MODERATE_VARIANCE'
    else:
        results['variance_assessment'] = 'LOW_VARIANCE'

    return results


def analyze_timing(iterations=100):
    """
    Perform comprehensive timing side-channel analysis.

    Args:
        iterations: Number of measurement iterations.

    Returns:
        Dictionary with all timing analysis results.
    """
    results = {
        'timestamp': datetime.now().isoformat(),
        'platform': platform.system().lower(),
    }

    results['timer_resolution'] = _measure_timer_resolution()
    results['rdtsc_access'] = _check_rdtsc_access()
    results['timing_mitigations'] = _check_timing_mitigations()
    results['timing_variance'] = _measure_timing_variance(iterations)
    results['known_cves'] = TIMING_CVES

    # Compute risk level
    risk_factors = 0
    if results['timer_resolution']['high_res_available']:
        risk_factors += 2
    if results['rdtsc_access']['rdtsc_accessible'] and not results['rdtsc_access']['rdtsc_restricted']:
        risk_factors += 2
    if results['timing_variance']['variance_assessment'] == 'HIGH_VARIANCE':
        risk_factors += 2
    elif results['timing_variance']['variance_assessment'] == 'MODERATE_VARIANCE':
        risk_factors += 1
    if len(results['timing_mitigations']['missing_mitigations']) > 0:
        risk_factors += 1

    if risk_factors >= 5:
        results['risk_level'] = 'HIGH'
    elif risk_factors >= 3:
        results['risk_level'] = 'MEDIUM'
    else:
        results['risk_level'] = 'LOW'

    return results


def run_timing(args):
    """
    Execute timing analysis and display results.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Results dictionary.
    """
    print_module_banner("Timing Side-Channel Analyzer",
                        "Detect timing-based side-channel vulnerabilities")

    iterations = getattr(args, 'iterations', 100)
    print_info(f"Running timing analysis with {iterations} iterations...")

    results = analyze_timing(iterations)

    # Display timer resolution
    print_sub_header("Timer Resolution")
    timer = results['timer_resolution']
    print_result("time.time()", f"{timer['time_time_resolution_ns']:.0f} ns")
    print_result("perf_counter()", f"{timer['perf_counter_resolution_ns']:.0f} ns")
    print_result("monotonic()", f"{timer['monotonic_resolution_ns']:.0f} ns")
    print_result("process_time()", f"{timer['process_time_resolution_ns']:.0f} ns")
    print_result("Best Resolution", f"{timer['best_resolution_ns']:.0f} ns")

    if timer['high_res_available']:
        print(f"\n    {critical(' ⚠ HIGH-RESOLUTION TIMERS AVAILABLE ')}")
        print(f"    {vuln('Sub-microsecond timing enables precise side-channel measurements.')}")
    else:
        print(f"\n    {safe(' ✓ NO HIGH-RESOLUTION TIMERS ')}")
        print(f"    {success('Timer resolution is too coarse for precise timing attacks.')}")

    # Display RDTSC access
    print_sub_header("RDTSC / TSC Access")
    rdtsc = results['rdtsc_access']
    print_result("RDTSC Accessible", str(rdtsc['rdtsc_accessible']))
    print_result("RDTSC Restricted", str(rdtsc['rdtsc_restricted']))
    if rdtsc.get('details'):
        print_result("Details", rdtsc['details'])

    if rdtsc['rdtsc_accessible'] and not rdtsc['rdtsc_restricted']:
        print(f"\n    {vuln('RDTSC is unrestricted — cycle-accurate timing available.')}")
    elif rdtsc['rdtsc_restricted']:
        print(f"\n    {safe('RDTSC access is restricted by OS policy.')}")

    # Display mitigations
    print_sub_header("Timing Mitigations")
    mits = results['timing_mitigations']
    for mit in mits['mitigations']:
        status = mit['status']
        if status in ('ENABLED', 'CONFIGURED'):
            print(f"    {success('✓')} {mit['name']}: {info(str(mit['value']))}")
        elif status == 'PARTIAL':
            print(f"    {warning('~')} {mit['name']}: {warning(str(mit['value']))}")
        else:
            print(f"    {error('✗')} {mit['name']}: {error(str(mit['value']))}")

    for mit in mits['missing_mitigations']:
        print(f"    {error('✗')} {mit['name']}: {error('NOT CONFIGURED')}")

    # Display timing variance
    print_sub_header("Timing Variance Analysis")
    tv = results['timing_variance']
    for op_name, timing in tv['operation_timings'].items():
        label = op_name.replace('_', ' ').title()
        print(f"    {dim(label + ':')} mean={info(str(timing['mean_ns']))}ns "
              f"σ={dim(str(timing['stdev_ns']))}ns")

    variance = tv['variance_assessment']
    if variance == 'HIGH_VARIANCE':
        print(f"\n    {critical(' ⚠ HIGH TIMING VARIANCE DETECTED ')}")
        print(f"    {vuln('Significant timing differences found — exploitable via timing oracle.')}")
    elif variance == 'MODERATE_VARIANCE':
        print(f"\n    {warning('⚠ Moderate timing variance detected.')}")
    else:
        print(f"\n    {safe('✓ Low timing variance — constant-time behavior observed.')}")

    # Overall risk
    print_sub_header("Overall Timing Risk")
    risk = results['risk_level']
    if risk == 'HIGH':
        print(f"    {critical(f' RISK: {risk} ')}")
    elif risk == 'MEDIUM':
        print(f"    {warning(f' RISK: {risk} ')}")
    else:
        print(f"    {safe(f' RISK: {risk} ')}")

    print(f"\n  {dim('─' * 60)}")
    return results
