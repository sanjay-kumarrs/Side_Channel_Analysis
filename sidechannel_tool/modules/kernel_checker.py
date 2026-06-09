"""
Kernel & OS Hardening Checker for H_S_SIDE.
Checks operating system and kernel-level protections against
side-channel attacks including ASLR, KASLR, kernel lockdown,
and other security configurations.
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


def _check_aslr():
    """
    Check Address Space Layout Randomization (ASLR) status.
    ASLR is critical to prevent side-channel information from being
    actionable for exploitation.

    Returns:
        Dictionary with ASLR configuration.
    """
    results = {
        'aslr_enabled': False,
        'aslr_level': 0,
        'kaslr_enabled': False,
        'details': '',
    }

    system = platform.system().lower()

    if system == 'linux':
        # Check userspace ASLR
        aslr_path = '/proc/sys/kernel/randomize_va_space'
        if os.path.exists(aslr_path):
            try:
                with open(aslr_path, 'r') as f:
                    level = int(f.read().strip())
                results['aslr_level'] = level
                results['aslr_enabled'] = level >= 1
                level_desc = {0: 'Disabled', 1: 'Partial (stack/mmap)',
                              2: 'Full (stack/mmap/brk)'}
                results['details'] = level_desc.get(level, f'Unknown level: {level}')
            except Exception:
                pass

        # Check KASLR via /proc/cmdline
        if os.path.exists('/proc/cmdline'):
            try:
                with open('/proc/cmdline', 'r') as f:
                    cmdline = f.read()
                if 'nokaslr' in cmdline:
                    results['kaslr_enabled'] = False
                    results['kaslr_detail'] = 'Explicitly disabled via nokaslr'
                else:
                    results['kaslr_enabled'] = True
                    results['kaslr_detail'] = 'Active (not disabled in cmdline)'
            except Exception:
                pass

    elif system == 'windows':
        # Windows ASLR is always on by default since Vista
        results['aslr_enabled'] = True
        results['aslr_level'] = 2
        results['details'] = 'Windows ASLR enabled by default'

        # Check for additional hardening
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel",
                0, winreg.KEY_READ
            )
            try:
                val, _ = winreg.QueryValueEx(key, "MitigationOptions")
                results['mitigation_options'] = str(val)
            except FileNotFoundError:
                pass
            winreg.CloseKey(key)
        except Exception:
            pass

        # KASLR equivalent (Kernel ASLR on Windows)
        results['kaslr_enabled'] = True
        results['kaslr_detail'] = 'Windows kernel ASLR enabled by default since Win8'

    elif system == 'darwin':
        results['aslr_enabled'] = True
        results['aslr_level'] = 2
        results['details'] = 'macOS ASLR enabled by default'
        results['kaslr_enabled'] = True
        results['kaslr_detail'] = 'macOS KASLR enabled by default'

    return results


def _check_kernel_hardening():
    """
    Check kernel hardening features relevant to side-channel defense.

    Returns:
        Dictionary with kernel hardening status.
    """
    results = {
        'features': [],
        'missing_features': [],
    }

    system = platform.system().lower()

    if system == 'linux':
        # Kernel parameters to check
        kernel_checks = {
            '/proc/sys/kernel/kptr_restrict': {
                'name': 'Kernel Pointer Restriction',
                'secure_values': ['1', '2'],
                'description': 'Restricts kernel pointer exposure in /proc',
            },
            '/proc/sys/kernel/dmesg_restrict': {
                'name': 'Dmesg Restriction',
                'secure_values': ['1'],
                'description': 'Restricts dmesg access to privileged users',
            },
            '/proc/sys/kernel/perf_event_paranoid': {
                'name': 'Perf Event Paranoid',
                'secure_values': ['2', '3'],
                'description': 'Restricts performance counter access',
            },
            '/proc/sys/kernel/yama/ptrace_scope': {
                'name': 'Ptrace Scope (YAMA)',
                'secure_values': ['1', '2', '3'],
                'description': 'Restricts ptrace attachment scope',
            },
            '/proc/sys/kernel/unprivileged_bpf_disabled': {
                'name': 'Unprivileged BPF Disabled',
                'secure_values': ['1', '2'],
                'description': 'Disables unprivileged BPF programs',
            },
            '/proc/sys/vm/mmap_min_addr': {
                'name': 'Minimum mmap Address',
                'secure_values': None,  # Just check it exists and isn't 0
                'description': 'Prevents low-address mappings (NULL deref protection)',
            },
        }

        for path, check in kernel_checks.items():
            if os.path.exists(path):
                try:
                    with open(path, 'r') as f:
                        value = f.read().strip()

                    is_secure = True
                    if check['secure_values']:
                        is_secure = value in check['secure_values']
                    elif value == '0':
                        is_secure = False

                    results['features'].append({
                        'name': check['name'],
                        'path': path,
                        'value': value,
                        'secure': is_secure,
                        'description': check['description'],
                    })
                except PermissionError:
                    results['features'].append({
                        'name': check['name'],
                        'path': path,
                        'value': 'ACCESS_DENIED',
                        'secure': False,
                        'description': check['description'],
                    })
            else:
                results['missing_features'].append({
                    'name': check['name'],
                    'path': path,
                    'description': check['description'],
                })

        # Check for kernel lockdown mode
        lockdown_path = '/sys/kernel/security/lockdown'
        if os.path.exists(lockdown_path):
            try:
                with open(lockdown_path, 'r') as f:
                    lockdown = f.read().strip()
                results['lockdown_mode'] = lockdown
                results['features'].append({
                    'name': 'Kernel Lockdown',
                    'value': lockdown,
                    'secure': 'none' not in lockdown.lower(),
                    'description': 'Restricts kernel-level access from userspace',
                })
            except PermissionError:
                pass

    elif system == 'windows':
        # Check Windows security features
        win_features = [
            {
                'name': 'Virtualization Based Security (VBS)',
                'check': 'DeviceGuard',
                'description': 'Hardware-enforced isolation via hypervisor',
            },
            {
                'name': 'Credential Guard',
                'check': 'CredentialGuard',
                'description': 'Isolates credentials in virtualization container',
            },
            {
                'name': 'Secure Boot',
                'check': 'SecureBoot',
                'description': 'Validates boot chain integrity',
            },
        ]

        # Check Device Guard via registry
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
                0, winreg.KEY_READ
            )
            try:
                vbs, _ = winreg.QueryValueEx(key, "EnableVirtualizationBasedSecurity")
                results['features'].append({
                    'name': 'Virtualization Based Security',
                    'value': str(vbs),
                    'secure': vbs == 1,
                    'description': 'Hardware-enforced isolation',
                })
            except FileNotFoundError:
                results['missing_features'].append({
                    'name': 'Virtualization Based Security',
                    'description': 'Not configured',
                })
            winreg.CloseKey(key)
        except Exception:
            pass

        # Check Secure Boot
        try:
            out = subprocess.check_output(
                'powershell -Command "Confirm-SecureBootUEFI 2>$null"',
                shell=True, text=True, stderr=subprocess.DEVNULL, timeout=10
            )
            is_secure = 'true' in out.lower().strip()
            results['features'].append({
                'name': 'Secure Boot',
                'value': out.strip(),
                'secure': is_secure,
                'description': 'UEFI Secure Boot status',
            })
        except Exception:
            results['missing_features'].append({
                'name': 'Secure Boot',
                'description': 'Check failed',
            })

    elif system == 'darwin':
        # Check macOS security features
        try:
            out = subprocess.check_output(
                ['csrutil', 'status'],
                text=True, stderr=subprocess.DEVNULL
            )
            sip_enabled = 'enabled' in out.lower()
            results['features'].append({
                'name': 'System Integrity Protection (SIP)',
                'value': out.strip(),
                'secure': sip_enabled,
                'description': 'Restricts root-level system modifications',
            })
        except Exception:
            pass

    return results


def _check_process_isolation():
    """
    Check process isolation mechanisms that defend against
    cross-process side-channel attacks.

    Returns:
        Dictionary with process isolation status.
    """
    results = {
        'isolation_features': [],
        'running_sensitive': [],
    }

    system = platform.system().lower()

    if system == 'linux':
        # Check for seccomp
        if os.path.exists('/proc/self/status'):
            try:
                with open('/proc/self/status', 'r') as f:
                    for line in f:
                        if 'Seccomp' in line:
                            mode = line.split(':')[1].strip()
                            results['isolation_features'].append({
                                'name': 'Seccomp',
                                'value': mode,
                                'description': 'Syscall filtering for sandboxing',
                            })
            except Exception:
                pass

        # Check cgroup isolation
        if os.path.exists('/proc/1/cgroup'):
            results['isolation_features'].append({
                'name': 'Cgroups',
                'value': 'Available',
                'description': 'Resource isolation via control groups',
            })

        # Check namespace support
        ns_path = '/proc/self/ns'
        if os.path.exists(ns_path):
            try:
                namespaces = os.listdir(ns_path)
                results['isolation_features'].append({
                    'name': 'Namespaces',
                    'value': ', '.join(namespaces[:6]),
                    'description': 'Kernel namespace isolation',
                })
            except Exception:
                pass

    elif system == 'windows':
        results['isolation_features'].append({
            'name': 'Process Isolation',
            'value': 'Windows Integrity Levels',
            'description': 'Mandatory integrity control for process isolation',
        })

    # Check for sensitive processes running
    if HAS_PSUTIL:
        sensitive_names = {
            'sshd', 'ssh-agent', 'gpg-agent', 'gnome-keyring',
            'keepass', 'keepassxc', 'bitwarden', 'lastpass',
            'openssl', 'nginx', 'apache2', 'httpd',
            'mysqld', 'postgres', 'mongod', 'redis-server',
            'openvpn', 'wireguard',
        }
        try:
            for proc in psutil.process_iter(['name', 'pid']):
                name = proc.info['name'].lower()
                if any(s in name for s in sensitive_names):
                    results['running_sensitive'].append({
                        'name': proc.info['name'],
                        'pid': proc.info['pid'],
                    })
        except Exception:
            pass

    return results


def analyze_kernel():
    """
    Perform comprehensive kernel hardening analysis.

    Returns:
        Dictionary with all kernel analysis results.
    """
    results = {
        'timestamp': datetime.now().isoformat(),
        'platform': platform.system().lower(),
        'kernel_version': platform.release(),
    }

    results['aslr'] = _check_aslr()
    results['kernel_hardening'] = _check_kernel_hardening()
    results['process_isolation'] = _check_process_isolation()

    # Compute risk level
    risk_factors = 0

    if not results['aslr']['aslr_enabled']:
        risk_factors += 3
    elif results['aslr']['aslr_level'] < 2:
        risk_factors += 1
    if not results['aslr']['kaslr_enabled']:
        risk_factors += 2

    # Count insecure kernel features
    for feat in results['kernel_hardening']['features']:
        if not feat.get('secure', False):
            risk_factors += 1
    risk_factors += len(results['kernel_hardening']['missing_features'])

    # Sensitive processes running
    if len(results['process_isolation']['running_sensitive']) > 3:
        risk_factors += 1

    if risk_factors >= 6:
        results['risk_level'] = 'HIGH'
    elif risk_factors >= 3:
        results['risk_level'] = 'MEDIUM'
    else:
        results['risk_level'] = 'LOW'

    return results


def run_kernel(args):
    """
    Execute kernel hardening check and display results.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Results dictionary.
    """
    print_module_banner("Kernel & OS Hardening Checker",
                        "Verify OS-level side-channel defenses")

    print_info("Checking kernel and OS hardening configuration...")

    results = analyze_kernel()

    # Display ASLR
    print_sub_header("Address Space Layout Randomization")
    aslr = results['aslr']
    print_result("ASLR Enabled", str(aslr['aslr_enabled']))
    print_result("ASLR Level", str(aslr['aslr_level']))
    print_result("Details", aslr['details'])

    if aslr['aslr_enabled'] and aslr['aslr_level'] >= 2:
        print(f"\n    {safe(' ✓ FULL ASLR IS ENABLED ')}")
    elif aslr['aslr_enabled']:
        print(f"\n    {warning('⚠ Partial ASLR — consider enabling full randomization.')}")
    else:
        print(f"\n    {critical(' ⚠ ASLR IS DISABLED ')}")
        print(f"    {vuln('Side-channel leaked addresses are directly actionable!')}")

    print_result("KASLR Enabled", str(aslr['kaslr_enabled']))
    if aslr.get('kaslr_detail'):
        print_result("KASLR Detail", aslr['kaslr_detail'])

    if aslr['kaslr_enabled']:
        print(f"    {safe('✓ Kernel ASLR is active.')}")
    else:
        print(f"    {vuln('✗ Kernel ASLR is disabled — kernel addresses are predictable!')}")

    # Display kernel hardening
    print_sub_header("Kernel Hardening Parameters")
    kh = results['kernel_hardening']
    for feat in kh['features']:
        if feat.get('secure'):
            print(f"    {success('✓')} {bold(feat['name'])}: {info(str(feat['value']))}")
        else:
            print(f"    {error('✗')} {bold(feat['name'])}: {vuln(str(feat['value']))}")
        print(f"      {dim(feat['description'])}")

    if kh['missing_features']:
        print_sub_header("Missing Hardening Features")
        for feat in kh['missing_features']:
            print(f"    {error('✗')} {bold(feat['name'])}: {error('NOT FOUND')}")
            print(f"      {dim(feat['description'])}")

    # Display process isolation
    print_sub_header("Process Isolation")
    pi = results['process_isolation']
    for feat in pi['isolation_features']:
        print(f"    {success('✓')} {bold(feat['name'])}: {info(str(feat['value']))}")

    if pi['running_sensitive']:
        print_sub_header("Sensitive Processes Detected")
        for proc in pi['running_sensitive'][:10]:
            print(f"    {warning('⚠')} {bold(proc['name'])} (PID: {dim(str(proc['pid']))})")
        if len(pi['running_sensitive']) > 10:
            remaining = len(pi['running_sensitive']) - 10
            print(f"    {dim(f'... and {remaining} more')}")

    # Overall risk
    print_sub_header("Overall Kernel Hardening Risk")
    risk = results['risk_level']
    if risk == 'HIGH':
        print(f"    {critical(f' RISK: {risk} ')}")
    elif risk == 'MEDIUM':
        print(f"    {warning(f' RISK: {risk} ')}")
    else:
        print(f"    {safe(f' RISK: {risk} ')}")

    print(f"\n  {dim('─' * 60)}")
    return results
