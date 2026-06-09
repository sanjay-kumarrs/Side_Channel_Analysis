"""
Cache Side-Channel Analyzer for H_S_SIDE.
Detects cache-based side-channel vulnerabilities including Flush+Reload,
Prime+Probe, Evict+Time, and cache timing attacks.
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


# ─── Known Cache Attack CVEs ─────────────────────────────────────────
CACHE_CVES = {
    'CVE-2017-5754': {
        'name': 'Meltdown',
        'type': 'Cache Timing',
        'severity': 'CRITICAL',
        'description': 'Rogue data cache load allows kernel memory read from userspace',
        'affected': 'Intel CPUs (most pre-2018), some ARM',
        'mitigation': 'KPTI / Page Table Isolation',
    },
    'CVE-2017-5753': {
        'name': 'Spectre V1',
        'type': 'Bounds Check Bypass',
        'severity': 'HIGH',
        'description': 'Speculative execution of bounds-check-bypassed loads',
        'affected': 'Intel, AMD, ARM CPUs',
        'mitigation': 'LFENCE, compiler mitigations, retpolines',
    },
    'CVE-2018-3639': {
        'name': 'Spectre V4 (SSBD)',
        'type': 'Speculative Store Bypass',
        'severity': 'MEDIUM',
        'description': 'Speculative store bypass can leak stale memory values',
        'affected': 'Intel, AMD CPUs',
        'mitigation': 'SSBD microcode + OS flag',
    },
    'CVE-2018-3615': {
        'name': 'L1TF / Foreshadow',
        'type': 'L1 Cache Timing',
        'severity': 'CRITICAL',
        'description': 'L1 Terminal Fault exposes SGX enclave data via cache',
        'affected': 'Intel CPUs with SGX',
        'mitigation': 'Microcode update + PTE inversion',
    },
    'CVE-2019-11091': {
        'name': 'MDSUM (ZombieLoad)',
        'type': 'MDS Cache Leak',
        'severity': 'HIGH',
        'description': 'Microarchitectural data sampling from uncacheable memory',
        'affected': 'Intel CPUs',
        'mitigation': 'Microcode + OS buffer clearing',
    },
    'CVE-2020-0549': {
        'name': 'CacheOut / L1DES',
        'type': 'L1 Data Eviction',
        'severity': 'HIGH',
        'description': 'L1 Data Eviction Sampling allows data extraction from L1 cache',
        'affected': 'Intel CPUs',
        'mitigation': 'Microcode update',
    },
}


def _get_cache_topology():
    """
    Enumerate the CPU cache hierarchy and configuration.

    Returns:
        Dictionary with cache topology details.
    """
    results = {
        'cache_levels': [],
        'shared_caches': [],
        'total_cache_size_kb': 0,
    }

    system = platform.system().lower()

    if system == 'linux':
        # Read from sysfs
        cache_base = '/sys/devices/system/cpu/cpu0/cache'
        if os.path.exists(cache_base):
            index = 0
            while True:
                cache_dir = os.path.join(cache_base, f'index{index}')
                if not os.path.exists(cache_dir):
                    break

                cache_info = {}
                for attr in ['level', 'type', 'size', 'ways_of_associativity',
                             'number_of_sets', 'coherency_line_size', 'shared_cpu_list']:
                    attr_path = os.path.join(cache_dir, attr)
                    if os.path.exists(attr_path):
                        try:
                            with open(attr_path, 'r') as f:
                                cache_info[attr] = f.read().strip()
                        except PermissionError:
                            pass

                if cache_info:
                    results['cache_levels'].append(cache_info)
                    # Parse size
                    size_str = cache_info.get('size', '0K')
                    try:
                        if 'K' in size_str:
                            size_kb = int(size_str.replace('K', ''))
                        elif 'M' in size_str:
                            size_kb = int(size_str.replace('M', '')) * 1024
                        else:
                            size_kb = int(size_str)
                        results['total_cache_size_kb'] += size_kb
                    except ValueError:
                        pass

                    # Check if shared between cores
                    shared = cache_info.get('shared_cpu_list', '')
                    if ',' in shared or '-' in shared:
                        results['shared_caches'].append({
                            'level': cache_info.get('level', '?'),
                            'shared_cpus': shared,
                        })

                index += 1

    elif system == 'windows':
        try:
            out = subprocess.check_output(
                'wmic cpu get L2CacheSize,L3CacheSize,Name /value',
                shell=True, text=True, stderr=subprocess.DEVNULL
            )
            for line in out.strip().split('\n'):
                line = line.strip()
                if '=' in line:
                    key, val = line.split('=', 1)
                    key = key.strip()
                    val = val.strip()
                    if key == 'L2CacheSize' and val:
                        try:
                            l2_kb = int(val)
                            results['cache_levels'].append({
                                'level': '2', 'type': 'Unified',
                                'size': f"{l2_kb}K"
                            })
                            results['total_cache_size_kb'] += l2_kb
                        except ValueError:
                            pass
                    elif key == 'L3CacheSize' and val:
                        try:
                            l3_kb = int(val)
                            results['cache_levels'].append({
                                'level': '3', 'type': 'Unified',
                                'size': f"{l3_kb}K"
                            })
                            results['total_cache_size_kb'] += l3_kb
                            results['shared_caches'].append({
                                'level': '3',
                                'shared_cpus': 'All cores (shared LLC)',
                            })
                        except ValueError:
                            pass
        except Exception:
            pass

    elif system == 'darwin':
        sysctl_map = {
            'hw.l1icachesize': ('1', 'Instruction'),
            'hw.l1dcachesize': ('1', 'Data'),
            'hw.l2cachesize': ('2', 'Unified'),
            'hw.l3cachesize': ('3', 'Unified'),
        }
        for key, (level, cache_type) in sysctl_map.items():
            try:
                out = subprocess.check_output(
                    ['sysctl', '-n', key], text=True, stderr=subprocess.DEVNULL
                )
                size_bytes = int(out.strip())
                size_kb = size_bytes // 1024
                results['cache_levels'].append({
                    'level': level, 'type': cache_type,
                    'size': f"{size_kb}K"
                })
                results['total_cache_size_kb'] += size_kb
            except Exception:
                pass

    return results


def _check_cache_mitigations():
    """
    Check for OS-level cache side-channel mitigations (KPTI, etc.).

    Returns:
        Dictionary with mitigation status.
    """
    results = {
        'kpti_enabled': False,
        'l1tf_mitigated': False,
        'mds_mitigated': False,
        'ssbd_enabled': False,
        'mitigations': [],
        'missing_mitigations': [],
    }

    system = platform.system().lower()

    if system == 'linux':
        # Check kernel vulnerabilities directory
        vuln_dir = '/sys/devices/system/cpu/vulnerabilities'
        if os.path.exists(vuln_dir):
            vuln_checks = {
                'meltdown': ('KPTI / Meltdown', 'kpti_enabled'),
                'l1tf': ('L1TF / Foreshadow', 'l1tf_mitigated'),
                'mds': ('MDS / ZombieLoad', 'mds_mitigated'),
                'spec_store_bypass': ('Speculative Store Bypass', 'ssbd_enabled'),
                'spectre_v1': ('Spectre V1', None),
                'spectre_v2': ('Spectre V2', None),
                'tsx_async_abort': ('TSX Async Abort', None),
                'itlb_multihit': ('ITLB Multihit', None),
                'srbds': ('SRBDS', None),
            }

            for vuln_file, (name, flag_key) in vuln_checks.items():
                vuln_path = os.path.join(vuln_dir, vuln_file)
                if os.path.exists(vuln_path):
                    try:
                        with open(vuln_path, 'r') as f:
                            status = f.read().strip()

                        is_mitigated = 'mitigation' in status.lower() or 'not affected' in status.lower()
                        results['mitigations'].append({
                            'name': name,
                            'status': status,
                            'mitigated': is_mitigated,
                        })

                        if flag_key and is_mitigated:
                            results[flag_key] = True

                    except PermissionError:
                        results['mitigations'].append({
                            'name': name,
                            'status': 'ACCESS DENIED',
                            'mitigated': False,
                        })
                else:
                    results['missing_mitigations'].append({
                        'name': name,
                        'reason': 'Vulnerability file not found',
                    })
        else:
            results['missing_mitigations'].append({
                'name': 'Kernel vulnerability reporting',
                'reason': '/sys/devices/system/cpu/vulnerabilities not found',
            })

    elif system == 'windows':
        # Check via registry and PowerShell
        try:
            import winreg
            # KVA Shadow (Windows KPTI)
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
                0, winreg.KEY_READ
            )
            try:
                val, _ = winreg.QueryValueEx(key, "FeatureSettingsOverride")
                results['mitigations'].append({
                    'name': 'KVA Shadow (KPTI)',
                    'status': f'FeatureSettingsOverride = {val}',
                    'mitigated': val == 0,
                })
                if val == 0:
                    results['kpti_enabled'] = True
            except FileNotFoundError:
                results['mitigations'].append({
                    'name': 'KVA Shadow (KPTI)',
                    'status': 'Default (enabled on supported hardware)',
                    'mitigated': True,
                })
                results['kpti_enabled'] = True
            winreg.CloseKey(key)
        except Exception:
            results['missing_mitigations'].append({
                'name': 'Windows Spectre/Meltdown mitigations',
                'reason': 'Registry check failed',
            })

    elif system == 'darwin':
        # macOS generally has mitigations built into the kernel
        results['mitigations'].append({
            'name': 'macOS Kernel Mitigations',
            'status': 'Built-in (double-map, KTRR)',
            'mitigated': True,
        })
        results['kpti_enabled'] = True

    return results


def _check_shared_memory():
    """
    Check for shared memory configurations that could enable
    Flush+Reload style cache attacks.

    Returns:
        Dictionary with shared memory analysis.
    """
    results = {
        'shared_memory_segments': [],
        'deduplication_enabled': False,
        'risk_factors': [],
    }

    system = platform.system().lower()

    if system == 'linux':
        # Check for KSM (Kernel Same-page Merging) — enables Flush+Reload in VMs
        ksm_path = '/sys/kernel/mm/ksm/run'
        if os.path.exists(ksm_path):
            try:
                with open(ksm_path, 'r') as f:
                    ksm_run = int(f.read().strip())
                results['deduplication_enabled'] = ksm_run == 1
                if ksm_run == 1:
                    results['risk_factors'].append(
                        'KSM (Kernel Same-page Merging) is enabled — '
                        'enables Flush+Reload across VMs'
                    )
            except Exception:
                pass

        # Check for shared memory segments
        if os.path.exists('/proc/sysvipc/shm'):
            try:
                with open('/proc/sysvipc/shm', 'r') as f:
                    lines = f.readlines()
                # Skip header
                for line in lines[1:]:
                    parts = line.split()
                    if len(parts) >= 3:
                        results['shared_memory_segments'].append({
                            'key': parts[0],
                            'shmid': parts[1],
                            'size': parts[2] if len(parts) > 2 else 'unknown',
                        })
            except Exception:
                pass

        # Check for THP (Transparent Huge Pages) which affects cache behavior
        thp_path = '/sys/kernel/mm/transparent_hugepage/enabled'
        if os.path.exists(thp_path):
            try:
                with open(thp_path, 'r') as f:
                    thp = f.read().strip()
                if '[always]' in thp:
                    results['risk_factors'].append(
                        'Transparent Huge Pages are enabled (always) — '
                        'simplifies cache eviction attacks'
                    )
            except Exception:
                pass

    elif system == 'windows':
        # Check memory deduplication (Hyper-V)
        try:
            out = subprocess.check_output(
                'powershell -Command "Get-VMMemory -VMName * 2>$null | '
                'Select-Object VMName,DynamicMemoryEnabled"',
                shell=True, text=True, stderr=subprocess.DEVNULL, timeout=5
            )
            if 'True' in out:
                results['deduplication_enabled'] = True
                results['risk_factors'].append(
                    'Hyper-V dynamic memory may enable cross-VM cache attacks'
                )
        except Exception:
            pass

    return results


def analyze_cache():
    """
    Perform comprehensive cache side-channel analysis.

    Returns:
        Dictionary with all cache analysis results.
    """
    results = {
        'timestamp': datetime.now().isoformat(),
        'platform': platform.system().lower(),
    }

    results['cache_topology'] = _get_cache_topology()
    results['cache_mitigations'] = _check_cache_mitigations()
    results['shared_memory'] = _check_shared_memory()
    results['known_cves'] = CACHE_CVES

    # Compute risk level
    risk_factors = 0
    mits = results['cache_mitigations']
    unmitigated = sum(1 for m in mits['mitigations'] if not m.get('mitigated', False))
    risk_factors += unmitigated * 2
    risk_factors += len(mits['missing_mitigations'])

    if results['shared_memory']['deduplication_enabled']:
        risk_factors += 2
    risk_factors += len(results['shared_memory']['risk_factors'])

    if results['cache_topology']['shared_caches']:
        risk_factors += 1

    if risk_factors >= 5:
        results['risk_level'] = 'HIGH'
    elif risk_factors >= 3:
        results['risk_level'] = 'MEDIUM'
    else:
        results['risk_level'] = 'LOW'

    return results


def run_cache(args):
    """
    Execute cache analysis and display results.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Results dictionary.
    """
    print_module_banner("Cache Side-Channel Analyzer",
                        "Detect cache-based side-channel vulnerabilities")

    print_info("Analyzing cache topology and mitigations...")

    results = analyze_cache()

    # Display cache topology
    print_sub_header("Cache Hierarchy")
    cache = results['cache_topology']
    if cache['cache_levels']:
        for cl in cache['cache_levels']:
            level = cl.get('level', '?')
            ctype = cl.get('type', 'Unknown')
            size = cl.get('size', 'Unknown')
            ways = cl.get('ways_of_associativity', 'N/A')
            print(f"    {info(f'L{level}')} {bold(ctype)}: {success(size)} "
                  f"({dim(f'{ways}-way assoc.')})")
    else:
        print_warning("Could not enumerate cache hierarchy")

    print_result("Total Cache Size", f"{cache['total_cache_size_kb']} KB")

    if cache['shared_caches']:
        print_sub_header("Shared Caches (Cross-Core Attack Surface)")
        for sc in cache['shared_caches']:
            print(f"    {warning('⚠')} L{sc['level']} shared across: {vuln(sc['shared_cpus'])}")

    # Display mitigations
    print_sub_header("Cache Attack Mitigations")
    mits = results['cache_mitigations']
    for mit in mits['mitigations']:
        if mit.get('mitigated'):
            print(f"    {success('✓')} {mit['name']}: {info(mit['status'][:60])}")
        else:
            print(f"    {error('✗')} {mit['name']}: {vuln(mit['status'][:60])}")

    for mit in mits['missing_mitigations']:
        print(f"    {error('✗')} {mit['name']}: {error(mit.get('reason', 'NOT FOUND'))}")

    # Display shared memory analysis
    print_sub_header("Shared Memory & Deduplication")
    sm = results['shared_memory']
    print_result("Memory Deduplication", str(sm['deduplication_enabled']))
    print_result("Shared Segments", str(len(sm['shared_memory_segments'])))

    if sm['risk_factors']:
        for rf in sm['risk_factors']:
            print(f"    {warning('⚠')} {rf}")

    # Display known CVEs
    print_sub_header("Relevant Cache Attack CVEs")
    for cve_id, cve in results['known_cves'].items():
        severity = cve['severity']
        if severity == 'CRITICAL':
            sev_display = critical(f' {severity} ')
        elif severity == 'HIGH':
            sev_display = vuln(severity)
        else:
            sev_display = warning(severity)
        print(f"    {dim(cve_id)} {sev_display} {bold(cve['name'])}")
        print(f"      {dim(cve['description'])}")
        print(f"      {dim('Mitigation:')} {info(cve.get('mitigation', 'N/A'))}")

    # Overall risk
    print_sub_header("Overall Cache Risk")
    risk = results['risk_level']
    if risk == 'HIGH':
        print(f"    {critical(f' RISK: {risk} ')}")
    elif risk == 'MEDIUM':
        print(f"    {warning(f' RISK: {risk} ')}")
    else:
        print(f"    {safe(f' RISK: {risk} ')}")

    print(f"\n  {dim('─' * 60)}")
    return results
