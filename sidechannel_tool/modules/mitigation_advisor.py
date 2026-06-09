"""
Mitigation Advisor for H_S_SIDE.
Generates prioritized, platform-specific remediation recommendations
based on scan results from all analysis modules.
"""

import platform
from datetime import datetime

from sidechannel_tool.utils.colors import (
    print_header, print_sub_header, print_info, print_success,
    print_warning, print_error, print_result, bold, dim, info,
    success, warning, error, vuln, safe, critical
)
from sidechannel_tool.utils.banner import print_module_banner


# ─── Mitigation Database ─────────────────────────────────────────────
MITIGATION_DB = {
    'disable_smt': {
        'title': 'Disable SMT / Hyper-Threading',
        'severity': 'HIGH',
        'description': (
            'Disable Simultaneous Multi-Threading (SMT / Hyper-Threading) in BIOS/UEFI '
            'to prevent cross-thread side-channel attacks including PortSmash, TLBleed, '
            'and MDS variants.'
        ),
        'platforms': ['all'],
        'performance_impact': 'High — up to 30% throughput reduction in multi-threaded workloads',
        'commands': {
            'linux': 'echo off > /sys/devices/system/cpu/smt/control',
            'windows': 'Disable in BIOS/UEFI settings → CPU Configuration → Hyper-Threading',
        },
        'triggers': ['smt_enabled'],
    },
    'restrict_rapl': {
        'title': 'Restrict RAPL Power Interface Access',
        'severity': 'HIGH',
        'description': (
            'Restrict access to Intel RAPL (Running Average Power Limit) to prevent '
            'PLATYPUS-style software power analysis attacks. Set permissions to root-only.'
        ),
        'platforms': ['linux'],
        'performance_impact': 'None — only affects monitoring tools',
        'commands': {
            'linux': 'chmod 400 /sys/class/powercap/intel-rapl/*/energy_uj',
        },
        'triggers': ['rapl_accessible'],
    },
    'enable_kpti': {
        'title': 'Enable Kernel Page Table Isolation (KPTI)',
        'severity': 'CRITICAL',
        'description': (
            'Enable KPTI to mitigate Meltdown (CVE-2017-5754). This isolates kernel '
            'page tables from userspace, preventing speculative reads of kernel memory.'
        ),
        'platforms': ['linux'],
        'performance_impact': 'Moderate — 5-30% overhead depending on syscall frequency',
        'commands': {
            'linux': 'Ensure kernel is booted WITHOUT nopti parameter',
        },
        'triggers': ['kpti_missing'],
    },
    'enable_full_aslr': {
        'title': 'Enable Full ASLR (Level 2)',
        'severity': 'HIGH',
        'description': (
            'Set ASLR to level 2 (full randomization of stack, mmap, brk) to make '
            'side-channel leaked addresses harder to exploit.'
        ),
        'platforms': ['linux'],
        'performance_impact': 'Negligible',
        'commands': {
            'linux': 'echo 2 > /proc/sys/kernel/randomize_va_space',
        },
        'triggers': ['aslr_partial'],
    },
    'restrict_perf_events': {
        'title': 'Restrict Performance Counter Access',
        'severity': 'MEDIUM',
        'description': (
            'Set perf_event_paranoid to 3 to prevent unprivileged users from accessing '
            'hardware performance counters, which can be used for cache timing attacks.'
        ),
        'platforms': ['linux'],
        'performance_impact': 'Low — only affects debugging/profiling tools',
        'commands': {
            'linux': 'echo 3 > /proc/sys/kernel/perf_event_paranoid',
        },
        'triggers': ['perf_unrestricted'],
    },
    'restrict_kptr': {
        'title': 'Restrict Kernel Pointer Information',
        'severity': 'MEDIUM',
        'description': (
            'Set kptr_restrict to 2 to hide kernel pointers from all users. '
            'This prevents side-channel attacks from using leaked pointers.'
        ),
        'platforms': ['linux'],
        'performance_impact': 'None',
        'commands': {
            'linux': 'echo 2 > /proc/sys/kernel/kptr_restrict',
        },
        'triggers': ['kptr_exposed'],
    },
    'disable_ksm': {
        'title': 'Disable Kernel Same-page Merging (KSM)',
        'severity': 'HIGH',
        'description': (
            'Disable KSM to prevent Flush+Reload cache attacks across VMs. '
            'KSM merges identical pages which creates a shared attack surface.'
        ),
        'platforms': ['linux'],
        'performance_impact': 'Moderate — increased memory usage in VM environments',
        'commands': {
            'linux': 'echo 0 > /sys/kernel/mm/ksm/run',
        },
        'triggers': ['ksm_enabled'],
    },
    'update_microcode': {
        'title': 'Apply Latest CPU Microcode Updates',
        'severity': 'CRITICAL',
        'description': (
            'Install the latest CPU microcode updates to enable hardware-level mitigations '
            'for Spectre, Meltdown, MDS, L1TF, SRBDS, and Downfall vulnerabilities.'
        ),
        'platforms': ['all'],
        'performance_impact': 'Variable — 0-10% depending on workload and mitigations',
        'commands': {
            'linux': 'apt install intel-microcode / amd64-microcode && update-initramfs -u',
            'windows': 'Install via Windows Update or vendor firmware update',
        },
        'triggers': ['missing_hw_mitigations'],
    },
    'update_openssl': {
        'title': 'Update OpenSSL to Latest Version',
        'severity': 'HIGH',
        'description': (
            'Update OpenSSL to the latest stable release to patch known timing '
            'side-channel vulnerabilities including RSA timing oracles.'
        ),
        'platforms': ['all'],
        'performance_impact': 'None — may improve crypto performance',
        'commands': {
            'linux': 'apt update && apt upgrade openssl',
            'windows': 'Download latest from openssl.org or update via package manager',
        },
        'triggers': ['openssl_outdated'],
    },
    'disable_turbo_boost': {
        'title': 'Disable CPU Turbo/Boost (Hertzbleed)',
        'severity': 'MEDIUM',
        'description': (
            'Disable CPU frequency boosting to prevent Hertzbleed-style attacks '
            'where data-dependent frequency scaling leaks cryptographic keys.'
        ),
        'platforms': ['all'],
        'performance_impact': 'High — significant single-thread performance reduction',
        'commands': {
            'linux': 'echo 1 > /sys/devices/system/cpu/intel_pstate/no_turbo',
        },
        'triggers': ['boost_enabled'],
    },
    'constant_time_crypto': {
        'title': 'Use Constant-Time Cryptographic Implementations',
        'severity': 'HIGH',
        'description': (
            'Ensure all cryptographic operations use constant-time implementations. '
            'Use hmac.compare_digest() for comparisons, libsodium for crypto primitives, '
            'and avoid branching on secret data.'
        ),
        'platforms': ['all'],
        'performance_impact': 'None to Low',
        'commands': {
            'all': 'Use hmac.compare_digest() instead of == for secret comparison',
        },
        'triggers': ['timing_variance'],
    },
    'enable_vbs': {
        'title': 'Enable Virtualization-Based Security (Windows)',
        'severity': 'MEDIUM',
        'description': (
            'Enable Virtualization-Based Security (VBS) and Credential Guard on Windows '
            'to isolate sensitive data using hypervisor-enforced boundaries.'
        ),
        'platforms': ['windows'],
        'performance_impact': 'Low to Moderate',
        'commands': {
            'windows': 'Enable via Group Policy → Computer Config → Admin Templates → System → Device Guard',
        },
        'triggers': ['vbs_missing'],
    },
}


def generate_mitigations(scan_data=None):
    """
    Generate mitigation recommendations based on scan results.

    Args:
        scan_data: Dictionary with results from all analysis modules.

    Returns:
        Dictionary with prioritized recommendations.
    """
    if scan_data is None:
        scan_data = {}

    recommendations = []
    system = platform.system().lower()

    # Analyze scan data and trigger relevant mitigations
    triggered = set()

    # Check SMT
    for key in ('speculative', 'smt_exposure'):
        data = scan_data.get(key, {})
        if isinstance(data, dict):
            smt = data.get('smt_exposure', data)
            if isinstance(smt, dict) and smt.get('smt_enabled', False):
                triggered.add('smt_enabled')

    # Check RAPL
    power_data = scan_data.get('power', {})
    if isinstance(power_data, dict):
        rapl = power_data.get('rapl_access', {})
        if isinstance(rapl, dict) and rapl.get('rapl_accessible', False):
            triggered.add('rapl_accessible')

    # Check ASLR
    kernel_data = scan_data.get('kernel', {})
    if isinstance(kernel_data, dict):
        aslr = kernel_data.get('aslr', {})
        if isinstance(aslr, dict):
            if not aslr.get('aslr_enabled', True):
                triggered.add('aslr_partial')
            elif aslr.get('aslr_level', 2) < 2:
                triggered.add('aslr_partial')
            if not aslr.get('kaslr_enabled', True):
                triggered.add('kpti_missing')

    # Check timing
    timing_data = scan_data.get('timing', {})
    if isinstance(timing_data, dict):
        tv = timing_data.get('timing_variance', {})
        if isinstance(tv, dict):
            if tv.get('variance_assessment') in ('HIGH_VARIANCE', 'MODERATE_VARIANCE'):
                triggered.add('timing_variance')

    # Check DVFS
    if isinstance(power_data, dict):
        dvfs = power_data.get('dvfs_exposure', {})
        if isinstance(dvfs, dict) and dvfs.get('boost_enabled', False):
            triggered.add('boost_enabled')

    # Check cache mitigations
    cache_data = scan_data.get('cache', {})
    if isinstance(cache_data, dict):
        cm = cache_data.get('cache_mitigations', {})
        if isinstance(cm, dict):
            if not cm.get('kpti_enabled', True):
                triggered.add('kpti_missing')
        sm = cache_data.get('shared_memory', {})
        if isinstance(sm, dict) and sm.get('deduplication_enabled', False):
            triggered.add('ksm_enabled')

    # Check speculative mitigations
    spec_data = scan_data.get('speculative', {})
    if isinstance(spec_data, dict):
        cpu_feats = spec_data.get('cpu_features', {})
        if isinstance(cpu_feats, dict):
            if len(cpu_feats.get('hardware_mitigations', [])) == 0:
                triggered.add('missing_hw_mitigations')

    # If no specific triggers, add general recommendations
    if not triggered:
        triggered = {
            'smt_enabled', 'update_microcode', 'constant_time_crypto',
            'openssl_outdated',
        }

    # Build recommendations from triggered mitigations
    severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}

    for mit_id, mit_info in MITIGATION_DB.items():
        # Check platform compatibility
        platforms = mit_info['platforms']
        if 'all' not in platforms and system not in platforms:
            continue

        # Check if any trigger matches
        if any(t in triggered for t in mit_info['triggers']):
            rec = {
                'id': mit_id,
                'title': mit_info['title'],
                'severity': mit_info['severity'],
                'description': mit_info['description'],
                'performance_impact': mit_info['performance_impact'],
                'commands': mit_info.get('commands', {}),
            }
            recommendations.append(rec)

    # Sort by severity
    recommendations.sort(key=lambda x: severity_order.get(x['severity'], 99))

    return {
        'timestamp': datetime.now().isoformat(),
        'platform': system,
        'triggers_found': list(triggered),
        'recommendations': recommendations,
        'total_recommendations': len(recommendations),
    }


def run_mitigate(args):
    """
    Execute mitigation advisor and display results.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Results dictionary.
    """
    print_module_banner("Mitigation Advisor",
                        "Generate side-channel remediation recommendations")

    scan_data = getattr(args, '_scan_data', {})
    print_info("Analyzing scan results for remediation recommendations...")

    results = generate_mitigations(scan_data)

    if not results['recommendations']:
        print_success("No critical mitigations needed — system appears well-configured.")
        print(f"\n  {dim('─' * 60)}")
        return results

    print_info(f"Generated {results['total_recommendations']} recommendations\n")

    for i, rec in enumerate(results['recommendations'], 1):
        severity = rec['severity']
        if severity == 'CRITICAL':
            sev_display = critical(f' {severity} ')
        elif severity == 'HIGH':
            sev_display = vuln(severity)
        else:
            sev_display = warning(severity)

        print(f"  {bold(f'[{i}]')} {sev_display} {bold(rec['title'])}")
        print(f"      {dim(rec['description'][:120])}")
        if len(rec['description']) > 120:
            print(f"      {dim(rec['description'][120:])}")

        # Show platform-specific command
        system = platform.system().lower()
        cmd = rec['commands'].get(system, rec['commands'].get('all', ''))
        if cmd:
            print(f"      {info('Command:')} {bold(cmd)}")

        print(f"      {warning('Impact:')} {dim(rec['performance_impact'])}")
        print()

    # Summary
    print_sub_header("Mitigation Summary")
    crit = sum(1 for r in results['recommendations'] if r['severity'] == 'CRITICAL')
    high = sum(1 for r in results['recommendations'] if r['severity'] == 'HIGH')
    med = sum(1 for r in results['recommendations'] if r['severity'] == 'MEDIUM')

    if crit > 0:
        print(f"    {critical(f' {crit} CRITICAL ')} mitigations needed")
    if high > 0:
        print(f"    {vuln(f' {high} HIGH ')} priority mitigations")
    if med > 0:
        print(f"    {warning(f' {med} MEDIUM ')} priority mitigations")

    print(f"\n  {dim('─' * 60)}")
    return results
