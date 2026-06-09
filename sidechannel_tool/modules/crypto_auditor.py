"""
Crypto Library Auditor for H_S_SIDE.
Audits installed cryptographic libraries for known side-channel
vulnerabilities, constant-time implementation status, and secure
configuration.
Cross-platform: Windows, Linux, macOS.
"""

import os
import sys
import re
import platform
import subprocess
from datetime import datetime

from sidechannel_tool.utils.colors import (
    print_header, print_sub_header, print_info, print_success,
    print_warning, print_error, print_result, bold, dim, info,
    success, warning, error, vuln, safe, critical
)
from sidechannel_tool.utils.banner import print_module_banner


# ─── Known Crypto Library Vulnerabilities ────────────────────────────
CRYPTO_VULNS = {
    'OpenSSL': {
        'cves': {
            'CVE-2014-0160': {
                'name': 'Heartbleed',
                'severity': 'CRITICAL',
                'affected_versions': '<1.0.1g',
                'description': 'Buffer over-read in TLS heartbeat extension',
            },
            'CVE-2016-0701': {
                'name': 'DH Small Subgroups',
                'severity': 'HIGH',
                'affected_versions': '<1.0.2f',
                'description': 'Key recovery via DH small-subgroup attack',
            },
            'CVE-2018-0737': {
                'name': 'RSA Key Generation Cache Timing',
                'severity': 'MEDIUM',
                'affected_versions': '<1.1.0i, <1.0.2p',
                'description': 'Cache timing attack on RSA key generation',
            },
            'CVE-2022-4304': {
                'name': 'RSA Timing Oracle',
                'severity': 'MEDIUM',
                'affected_versions': '<3.0.8, <1.1.1t',
                'description': 'Timing oracle in RSA decryption (Bleichenbacher)',
            },
        },
        'min_safe_version': '3.0.8',
    },
    'GnuTLS': {
        'cves': {
            'CVE-2020-11501': {
                'name': 'DTLS Timing',
                'severity': 'HIGH',
                'affected_versions': '<3.6.14',
                'description': 'Timing side channel in DTLS 1.0 MAC verification',
            },
        },
        'min_safe_version': '3.6.14',
    },
    'libsodium': {
        'cves': {},
        'min_safe_version': '1.0.18',
        'notes': 'Designed for constant-time operation — generally safe',
    },
    'NSS': {
        'cves': {
            'CVE-2017-11695': {
                'name': 'AES-NI Padding Oracle',
                'severity': 'MEDIUM',
                'affected_versions': '<3.33',
                'description': 'Heap buffer overflow in AES-NI padding',
            },
        },
        'min_safe_version': '3.90',
    },
}


def _detect_openssl():
    """
    Detect OpenSSL installation and version.

    Returns:
        Dictionary with OpenSSL version and configuration.
    """
    results = {
        'installed': False,
        'version': None,
        'version_string': None,
        'path': None,
        'features': [],
        'vulnerabilities': [],
    }

    try:
        out = subprocess.check_output(
            ['openssl', 'version', '-a'],
            text=True, stderr=subprocess.DEVNULL, timeout=10
        )
        results['installed'] = True
        results['version_string'] = out.strip()

        # Parse version
        lines = out.strip().split('\n')
        if lines:
            version_line = lines[0]  # e.g., "OpenSSL 3.0.2 15 Mar 2022"
            match = re.search(r'OpenSSL\s+(\d+\.\d+\.\d+[a-z]*)', version_line)
            if match:
                results['version'] = match.group(1)

        # Get compilation options
        for line in lines:
            if 'compiler:' in line.lower():
                results['compiler'] = line.split(':', 1)[1].strip()
            elif 'OPENSSLDIR' in line:
                results['openssldir'] = line.split(':', 1)[1].strip().strip('"')

        # Find binary path
        try:
            which_cmd = 'where' if platform.system().lower() == 'windows' else 'which'
            path_out = subprocess.check_output(
                [which_cmd, 'openssl'],
                text=True, stderr=subprocess.DEVNULL, timeout=5
            )
            results['path'] = path_out.strip().split('\n')[0]
        except Exception:
            pass

        # Check for constant-time features
        try:
            ciphers_out = subprocess.check_output(
                ['openssl', 'ciphers', '-v', 'ALL'],
                text=True, stderr=subprocess.DEVNULL, timeout=10
            )
            cipher_count = len(ciphers_out.strip().split('\n'))
            results['cipher_count'] = cipher_count

            # Check for weak ciphers
            weak_ciphers = ['RC4', 'DES', 'MD5', 'NULL', 'EXPORT', 'anon']
            weak_found = []
            for line in ciphers_out.strip().split('\n'):
                for weak in weak_ciphers:
                    if weak in line:
                        weak_found.append(line.split()[0])
                        break
            results['weak_ciphers'] = weak_found[:10]
        except Exception:
            pass

        # Cross-reference with known CVEs
        if results['version']:
            for cve_id, cve_info in CRYPTO_VULNS['OpenSSL']['cves'].items():
                results['vulnerabilities'].append({
                    'cve': cve_id,
                    'name': cve_info['name'],
                    'severity': cve_info['severity'],
                    'affected_versions': cve_info['affected_versions'],
                    'description': cve_info['description'],
                })

    except FileNotFoundError:
        results['installed'] = False
    except Exception as e:
        results['error'] = str(e)

    return results


def _detect_crypto_libs():
    """
    Detect other cryptographic libraries.

    Returns:
        Dictionary with detected crypto libraries.
    """
    results = {
        'libraries': [],
    }

    system = platform.system().lower()

    # Check for libsodium
    try:
        if system == 'linux':
            out = subprocess.check_output(
                ['ldconfig', '-p'], text=True, stderr=subprocess.DEVNULL, timeout=5
            )
            if 'libsodium' in out:
                results['libraries'].append({
                    'name': 'libsodium',
                    'status': 'Installed',
                    'constant_time': True,
                    'notes': 'Designed for constant-time — good side-channel resistance',
                })
            if 'libgnutls' in out:
                results['libraries'].append({
                    'name': 'GnuTLS',
                    'status': 'Installed',
                    'constant_time': False,
                    'notes': 'Check version for timing attack fixes',
                })
            if 'libnss' in out or 'libnspr' in out:
                results['libraries'].append({
                    'name': 'NSS (Mozilla)',
                    'status': 'Installed',
                    'constant_time': False,
                    'notes': 'Network Security Services',
                })
        elif system == 'windows':
            # Check for Windows crypto providers
            results['libraries'].append({
                'name': 'Windows CNG (bcrypt.dll)',
                'status': 'Built-in',
                'constant_time': True,
                'notes': 'Windows Cryptography Next Gen — constant-time for most ops',
            })
            results['libraries'].append({
                'name': 'Windows CAPI (advapi32.dll)',
                'status': 'Built-in (Legacy)',
                'constant_time': False,
                'notes': 'Legacy Crypto API — may have timing issues',
            })
    except Exception:
        pass

    # Check for Python cryptography modules
    python_crypto = {
        'cryptography': 'High-level crypto (uses OpenSSL backend)',
        'pycryptodome': 'Pure Python/C crypto (PyCryptodome)',
        'nacl': 'Python bindings for libsodium (PyNaCl)',
        'hashlib': 'Built-in hash functions',
        'hmac': 'Built-in HMAC (uses compare_digest for constant-time)',
    }

    for module_name, description in python_crypto.items():
        try:
            __import__(module_name)
            results['libraries'].append({
                'name': f'Python: {module_name}',
                'status': 'Available',
                'description': description,
            })
        except ImportError:
            pass

    return results


def _check_constant_time_support():
    """
    Check if the system supports constant-time comparison primitives.

    Returns:
        Dictionary with constant-time support analysis.
    """
    results = {
        'hmac_compare_digest': False,
        'secrets_module': False,
        'risk_factors': [],
    }

    # Check Python's constant-time comparison
    try:
        import hmac
        if hasattr(hmac, 'compare_digest'):
            results['hmac_compare_digest'] = True
    except ImportError:
        results['risk_factors'].append('hmac module not available')

    # Check for secrets module (Python 3.6+)
    try:
        import secrets
        results['secrets_module'] = True
    except ImportError:
        results['risk_factors'].append('secrets module not available (Python < 3.6)')

    # Check Python version for timing safety
    py_version = sys.version_info
    results['python_version'] = f"{py_version.major}.{py_version.minor}.{py_version.micro}"
    if py_version < (3, 6):
        results['risk_factors'].append(
            f'Python {results["python_version"]} — '
            'consider upgrading for better constant-time support'
        )

    return results


def analyze_crypto():
    """
    Perform comprehensive crypto library audit.

    Returns:
        Dictionary with all crypto analysis results.
    """
    results = {
        'timestamp': datetime.now().isoformat(),
        'platform': platform.system().lower(),
    }

    results['openssl'] = _detect_openssl()
    results['crypto_libs'] = _detect_crypto_libs()
    results['constant_time'] = _check_constant_time_support()

    # Compute risk level
    risk_factors = 0

    if results['openssl']['installed']:
        if results['openssl']['vulnerabilities']:
            risk_factors += 1  # Known CVEs exist for this software
        if results['openssl'].get('weak_ciphers'):
            risk_factors += len(results['openssl']['weak_ciphers']) // 3

    if not results['constant_time']['hmac_compare_digest']:
        risk_factors += 2
    risk_factors += len(results['constant_time']['risk_factors'])

    if risk_factors >= 4:
        results['risk_level'] = 'HIGH'
    elif risk_factors >= 2:
        results['risk_level'] = 'MEDIUM'
    else:
        results['risk_level'] = 'LOW'

    return results


def run_crypto(args):
    """
    Execute crypto library audit and display results.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Results dictionary.
    """
    print_module_banner("Crypto Library Auditor",
                        "Audit cryptographic libraries for side-channel risks")

    print_info("Scanning cryptographic libraries...")

    results = analyze_crypto()

    # Display OpenSSL status
    print_sub_header("OpenSSL")
    openssl = results['openssl']
    if openssl['installed']:
        print_result("Version", openssl.get('version', 'Unknown'))
        print_result("Path", openssl.get('path', 'Unknown'))
        if openssl.get('compiler'):
            print_result("Compiler", openssl['compiler'][:60])
        if openssl.get('cipher_count'):
            print_result("Available Ciphers", str(openssl['cipher_count']))

        if openssl.get('weak_ciphers'):
            print_sub_header("Weak Ciphers Detected")
            for cipher in openssl['weak_ciphers'][:5]:
                print(f"    {error('✗')} {vuln(cipher)}")
            if len(openssl['weak_ciphers']) > 5:
                remaining = len(openssl['weak_ciphers']) - 5
                print(f"    {dim(f'... and {remaining} more')}")

        if openssl['vulnerabilities']:
            print_sub_header("Historical CVEs for OpenSSL")
            for v in openssl['vulnerabilities']:
                sev = v['severity']
                if sev == 'CRITICAL':
                    sev_display = critical(f' {sev} ')
                elif sev == 'HIGH':
                    sev_display = vuln(sev)
                else:
                    sev_display = warning(sev)
                print(f"    {dim(v['cve'])} {sev_display} {bold(v['name'])}")
                affected = v['affected_versions']
                print(f"      {dim(f'Affected: {affected}')}")
    else:
        print_warning("OpenSSL not found in PATH")

    # Display other crypto libraries
    print_sub_header("Detected Crypto Libraries")
    libs = results['crypto_libs']['libraries']
    for lib in libs:
        ct = lib.get('constant_time', None)
        if ct is True:
            print(f"    {success('✓')} {bold(lib['name'])}: {info(lib.get('status', ''))}")
            if lib.get('notes'):
                print(f"      {dim(lib['notes'])}")
        elif ct is False:
            print(f"    {warning('~')} {bold(lib['name'])}: {warning(lib.get('status', ''))}")
            if lib.get('notes'):
                print(f"      {dim(lib['notes'])}")
        else:
            print(f"    {info('•')} {bold(lib['name'])}: {dim(lib.get('status', ''))}")
            if lib.get('description'):
                print(f"      {dim(lib['description'])}")

    # Display constant-time support
    print_sub_header("Constant-Time Primitives")
    ct = results['constant_time']
    print_result("Python Version", ct['python_version'])
    if ct['hmac_compare_digest']:
        print(f"    {success('✓')} hmac.compare_digest() available")
    else:
        print(f"    {error('✗')} hmac.compare_digest() NOT available")
    if ct['secrets_module']:
        print(f"    {success('✓')} secrets module available")
    else:
        print(f"    {error('✗')} secrets module NOT available")

    for rf in ct['risk_factors']:
        print(f"    {warning('⚠')} {rf}")

    # Overall risk
    print_sub_header("Overall Crypto Risk")
    risk = results['risk_level']
    if risk == 'HIGH':
        print(f"    {critical(f' RISK: {risk} ')}")
    elif risk == 'MEDIUM':
        print(f"    {warning(f' RISK: {risk} ')}")
    else:
        print(f"    {safe(f' RISK: {risk} ')}")

    print(f"\n  {dim('─' * 60)}")
    return results
