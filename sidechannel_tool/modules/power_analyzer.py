"""
Power Analysis Detector for H_S_SIDE.
Detects power-based side-channel vulnerabilities by analyzing power management
interfaces, DVFS (Dynamic Voltage and Frequency Scaling), and power monitoring
capabilities that could be exploited for power analysis attacks.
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


# ─── Known Power Side-Channel CVEs ───────────────────────────────────
POWER_CVES = {
    'CVE-2020-8694': {
        'name': 'PLATYPUS',
        'type': 'Software Power Analysis',
        'severity': 'HIGH',
        'description': 'Intel RAPL interface leaks data through power consumption readings',
        'affected': 'Intel CPUs with RAPL (Running Average Power Limit)',
        'mitigation': 'Restrict RAPL access to privileged users',
    },
    'CVE-2020-8695': {
        'name': 'PLATYPUS (SGX variant)',
        'type': 'Power Side-Channel on SGX',
        'severity': 'HIGH',
        'description': 'RAPL allows distinguishing SGX instructions via power readings',
        'affected': 'Intel CPUs with SGX + RAPL',
        'mitigation': 'Microcode update + restricted RAPL',
    },
    'CVE-2021-0086': {
        'name': 'Hertzbleed (related)',
        'type': 'DVFS Frequency Side-Channel',
        'severity': 'MEDIUM',
        'description': 'Data-dependent CPU frequency scaling leaks crypto keys',
        'affected': 'Intel, AMD CPUs with DVFS',
        'mitigation': 'Disable frequency boosting, constant-time crypto',
    },
    'CVE-2022-23823': {
        'name': 'Hertzbleed (AMD variant)',
        'type': 'DVFS Frequency Leak',
        'severity': 'MEDIUM',
        'description': 'AMD frequency scaling observable via timing, leaking SIKE keys',
        'affected': 'AMD Zen2/Zen3 CPUs',
        'mitigation': 'Constant-time implementations, disable boost',
    },
}


def _check_rapl_access():
    """
    Check if Intel RAPL (Running Average Power Limit) interface is accessible.
    RAPL access enables PLATYPUS-style software power analysis attacks.

    Returns:
        Dictionary with RAPL accessibility status.
    """
    results = {
        'rapl_available': False,
        'rapl_accessible': False,
        'rapl_domains': [],
        'restriction_status': 'UNKNOWN',
    }

    system = platform.system().lower()

    if system == 'linux':
        # Check for RAPL via powercap sysfs
        rapl_base = '/sys/class/powercap'
        if os.path.exists(rapl_base):
            try:
                entries = os.listdir(rapl_base)
                rapl_entries = [e for e in entries if 'intel-rapl' in e]
                results['rapl_available'] = len(rapl_entries) > 0

                for entry in rapl_entries:
                    domain_path = os.path.join(rapl_base, entry)
                    name_path = os.path.join(domain_path, 'name')
                    energy_path = os.path.join(domain_path, 'energy_uj')

                    domain_info = {'id': entry}
                    if os.path.exists(name_path):
                        try:
                            with open(name_path, 'r') as f:
                                domain_info['name'] = f.read().strip()
                        except PermissionError:
                            domain_info['name'] = 'ACCESS_DENIED'

                    if os.path.exists(energy_path):
                        try:
                            with open(energy_path, 'r') as f:
                                energy = f.read().strip()
                            domain_info['energy_uj'] = energy
                            domain_info['readable'] = True
                            results['rapl_accessible'] = True
                        except PermissionError:
                            domain_info['readable'] = False
                            domain_info['energy_uj'] = 'ACCESS_DENIED'

                    results['rapl_domains'].append(domain_info)

            except PermissionError:
                results['restriction_status'] = 'RESTRICTED_BY_PERMISSIONS'

        # Check for perf_event RAPL access
        try:
            out = subprocess.check_output(
                ['sysctl', '-n', 'kernel.perf_event_paranoid'],
                text=True, stderr=subprocess.DEVNULL
            )
            paranoid = int(out.strip())
            if paranoid >= 3:
                results['restriction_status'] = 'RESTRICTED_BY_PARANOID'
            elif paranoid >= 1:
                results['restriction_status'] = 'PARTIALLY_RESTRICTED'
            else:
                results['restriction_status'] = 'UNRESTRICTED'
        except Exception:
            pass

    elif system == 'windows':
        # On Windows, RAPL is accessible via MSR or Intel Power Gadget
        try:
            # Check if Intel Power Gadget is installed
            result = subprocess.run(
                'where IntelPowerGadget.exe',
                shell=True, capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                results['rapl_available'] = True
                results['rapl_accessible'] = True
                results['restriction_status'] = 'ACCESSIBLE_VIA_POWER_GADGET'
        except Exception:
            pass

        # Check for Libre Hardware Monitor or HWiNFO
        try:
            import winreg
            for sw_name in ['LibreHardwareMonitor', 'HWiNFO64', 'HWiNFO32']:
                try:
                    key = winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        rf"SOFTWARE\{sw_name}",
                        0, winreg.KEY_READ
                    )
                    results['rapl_available'] = True
                    results['restriction_status'] = f'AVAILABLE_VIA_{sw_name.upper()}'
                    winreg.CloseKey(key)
                    break
                except FileNotFoundError:
                    continue
        except Exception:
            pass

    elif system == 'darwin':
        # macOS has powermetrics (requires root)
        try:
            result = subprocess.run(
                ['which', 'powermetrics'],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                results['rapl_available'] = True
                results['restriction_status'] = 'REQUIRES_ROOT'
        except Exception:
            pass

    return results


def _check_dvfs_exposure():
    """
    Check Dynamic Voltage and Frequency Scaling configuration.
    DVFS can leak data through observable frequency changes (Hertzbleed).

    Returns:
        Dictionary with DVFS status.
    """
    results = {
        'dvfs_enabled': False,
        'governor': 'UNKNOWN',
        'boost_enabled': False,
        'frequency_range': {},
        'risk_factors': [],
    }

    system = platform.system().lower()

    if system == 'linux':
        # Check CPU frequency governor
        gov_path = '/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor'
        if os.path.exists(gov_path):
            try:
                with open(gov_path, 'r') as f:
                    results['governor'] = f.read().strip()
                results['dvfs_enabled'] = results['governor'] != 'performance'
            except PermissionError:
                pass

        # Check frequency range
        for attr, key in [('scaling_min_freq', 'min_freq_khz'),
                          ('scaling_max_freq', 'max_freq_khz'),
                          ('cpuinfo_cur_freq', 'current_freq_khz')]:
            freq_path = f'/sys/devices/system/cpu/cpu0/cpufreq/{attr}'
            if os.path.exists(freq_path):
                try:
                    with open(freq_path, 'r') as f:
                        results['frequency_range'][key] = int(f.read().strip())
                except (PermissionError, ValueError):
                    pass

        # Check turbo/boost
        boost_path = '/sys/devices/system/cpu/cpufreq/boost'
        no_turbo_path = '/sys/devices/system/cpu/intel_pstate/no_turbo'
        if os.path.exists(boost_path):
            try:
                with open(boost_path, 'r') as f:
                    results['boost_enabled'] = f.read().strip() == '1'
            except PermissionError:
                pass
        elif os.path.exists(no_turbo_path):
            try:
                with open(no_turbo_path, 'r') as f:
                    results['boost_enabled'] = f.read().strip() == '0'
            except PermissionError:
                pass

        if results['dvfs_enabled']:
            results['risk_factors'].append(
                'DVFS is enabled — CPU frequency varies with workload, '
                'potentially leaking data via Hertzbleed'
            )
        if results['boost_enabled']:
            results['risk_factors'].append(
                'Turbo Boost is enabled — data-dependent frequency scaling '
                'can leak cryptographic keys'
            )

    elif system == 'windows':
        # Check power plan
        try:
            out = subprocess.check_output(
                'powercfg /getactivescheme',
                shell=True, text=True, stderr=subprocess.DEVNULL
            )
            results['governor'] = out.strip()
            results['dvfs_enabled'] = True
            results['risk_factors'].append(
                'Windows power management enables dynamic frequency scaling'
            )
        except Exception:
            pass

        # Check if CPU frequency changes
        if HAS_PSUTIL:
            try:
                freq = psutil.cpu_freq()
                if freq:
                    results['frequency_range'] = {
                        'current_mhz': round(freq.current, 1),
                        'min_mhz': round(freq.min, 1) if freq.min else 0,
                        'max_mhz': round(freq.max, 1) if freq.max else 0,
                    }
                    if freq.min and freq.max and freq.min != freq.max:
                        results['dvfs_enabled'] = True
                        results['boost_enabled'] = True
            except Exception:
                pass

    elif system == 'darwin':
        if HAS_PSUTIL:
            try:
                freq = psutil.cpu_freq()
                if freq:
                    results['frequency_range'] = {
                        'current_mhz': round(freq.current, 1),
                    }
            except Exception:
                pass

    return results


def _check_power_monitoring():
    """
    Check what power monitoring interfaces are exposed.

    Returns:
        Dictionary with power monitoring status.
    """
    results = {
        'monitoring_interfaces': [],
        'battery_info': {},
        'risk_factors': [],
    }

    system = platform.system().lower()

    if system == 'linux':
        # Check for hwmon sensors
        hwmon_base = '/sys/class/hwmon'
        if os.path.exists(hwmon_base):
            try:
                for hwmon in os.listdir(hwmon_base):
                    hwmon_path = os.path.join(hwmon_base, hwmon)
                    name_path = os.path.join(hwmon_path, 'name')
                    if os.path.exists(name_path):
                        try:
                            with open(name_path, 'r') as f:
                                name = f.read().strip()
                            results['monitoring_interfaces'].append({
                                'name': name,
                                'path': hwmon_path,
                                'type': 'hwmon',
                            })
                        except PermissionError:
                            pass
            except PermissionError:
                pass

    elif system == 'windows':
        # Check for battery (laptops have power readings)
        if HAS_PSUTIL:
            try:
                battery = psutil.sensors_battery()
                if battery:
                    results['battery_info'] = {
                        'percent': battery.percent,
                        'power_plugged': battery.power_plugged,
                        'secsleft': battery.secsleft,
                    }
                    results['risk_factors'].append(
                        'Battery power data accessible — may allow coarse power analysis'
                    )
            except Exception:
                pass

    # Check if GPU power monitoring is available
    try:
        out = subprocess.check_output(
            'nvidia-smi --query-gpu=power.draw --format=csv,noheader',
            shell=True, text=True, stderr=subprocess.DEVNULL, timeout=5
        )
        if out.strip():
            results['monitoring_interfaces'].append({
                'name': 'NVIDIA GPU',
                'type': 'nvidia-smi',
                'power_draw': out.strip(),
            })
            results['risk_factors'].append(
                'GPU power monitoring accessible via nvidia-smi'
            )
    except Exception:
        pass

    return results


def analyze_power():
    """
    Perform comprehensive power side-channel analysis.

    Returns:
        Dictionary with all power analysis results.
    """
    results = {
        'timestamp': datetime.now().isoformat(),
        'platform': platform.system().lower(),
    }

    results['rapl_access'] = _check_rapl_access()
    results['dvfs_exposure'] = _check_dvfs_exposure()
    results['power_monitoring'] = _check_power_monitoring()
    results['known_cves'] = POWER_CVES

    # Compute risk level
    risk_factors = 0
    if results['rapl_access']['rapl_accessible']:
        risk_factors += 3
    elif results['rapl_access']['rapl_available']:
        risk_factors += 1

    if results['dvfs_exposure']['dvfs_enabled']:
        risk_factors += 1
    if results['dvfs_exposure']['boost_enabled']:
        risk_factors += 1

    risk_factors += len(results['power_monitoring']['risk_factors'])

    if risk_factors >= 5:
        results['risk_level'] = 'HIGH'
    elif risk_factors >= 3:
        results['risk_level'] = 'MEDIUM'
    else:
        results['risk_level'] = 'LOW'

    return results


def run_power(args):
    """
    Execute power analysis and display results.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Results dictionary.
    """
    print_module_banner("Power Analysis Detector",
                        "Detect power-based side-channel vulnerabilities")

    print_info("Analyzing power management interfaces...")

    results = analyze_power()

    # Display RAPL access
    print_sub_header("Intel RAPL Interface (PLATYPUS Attack Surface)")
    rapl = results['rapl_access']
    print_result("RAPL Available", str(rapl['rapl_available']))
    print_result("RAPL Accessible", str(rapl['rapl_accessible']))
    print_result("Restriction Status", rapl['restriction_status'])

    if rapl['rapl_domains']:
        for domain in rapl['rapl_domains']:
            readable = domain.get('readable', False)
            name = domain.get('name', domain['id'])
            if readable:
                print(f"    {error('✗')} {name}: {vuln('READABLE')} "
                      f"({dim(domain.get('energy_uj', '?'))} µJ)")
            else:
                print(f"    {success('✓')} {name}: {safe('RESTRICTED')}")

    if rapl['rapl_accessible']:
        print(f"\n    {critical(' ⚠ RAPL ENERGY DATA IS ACCESSIBLE ')}")
        print(f"    {vuln('PLATYPUS attack possible — power readings can leak crypto keys.')}")
    elif rapl['rapl_available']:
        print(f"\n    {warning('⚠ RAPL is available but access is restricted.')}")
    else:
        print(f"\n    {safe('✓ RAPL interface not detected.')}")

    # Display DVFS status
    print_sub_header("DVFS / Frequency Scaling (Hertzbleed Surface)")
    dvfs = results['dvfs_exposure']
    print_result("DVFS Enabled", str(dvfs['dvfs_enabled']))
    print_result("Governor", dvfs['governor'][:50])
    print_result("Turbo/Boost Enabled", str(dvfs['boost_enabled']))

    if dvfs['frequency_range']:
        for key, val in dvfs['frequency_range'].items():
            label = key.replace('_', ' ').title()
            print_result(label, str(val))

    for rf in dvfs['risk_factors']:
        print(f"    {warning('⚠')} {rf}")

    # Display power monitoring
    print_sub_header("Power Monitoring Interfaces")
    pm = results['power_monitoring']
    if pm['monitoring_interfaces']:
        for iface in pm['monitoring_interfaces']:
            print(f"    {warning('⚠')} {iface['name']} ({dim(iface['type'])})")
    else:
        print_info("No power monitoring interfaces detected")

    if pm['battery_info']:
        print_result("Battery Level", f"{pm['battery_info'].get('percent', '?')}%")

    for rf in pm['risk_factors']:
        print(f"    {warning('⚠')} {rf}")

    # Display known CVEs
    print_sub_header("Relevant Power Side-Channel CVEs")
    for cve_id, cve in results['known_cves'].items():
        severity = cve['severity']
        if severity == 'HIGH':
            sev_display = vuln(severity)
        else:
            sev_display = warning(severity)
        print(f"    {dim(cve_id)} {sev_display} {bold(cve['name'])}")
        print(f"      {dim(cve['description'])}")

    # Overall risk
    print_sub_header("Overall Power Risk")
    risk = results['risk_level']
    if risk == 'HIGH':
        print(f"    {critical(f' RISK: {risk} ')}")
    elif risk == 'MEDIUM':
        print(f"    {warning(f' RISK: {risk} ')}")
    else:
        print(f"    {safe(f' RISK: {risk} ')}")

    print(f"\n  {dim('─' * 60)}")
    return results
