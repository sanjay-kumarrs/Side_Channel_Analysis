"""
CLI argument parser for H_S_SIDE.
Defines all subcommands and their arguments using argparse.
"""

import argparse
from sidechannel_tool import __version__


def build_parser():
    """
    Build and return the main argument parser with all subcommands.

    Returns:
        argparse.ArgumentParser instance.
    """
    parser = argparse.ArgumentParser(
        prog="sidechannel-tool",
        description="H_S_SIDE — Side-Channel Attack Vector Static Analysis & Detection Tool",
        epilog="Use '%(prog)s <command> --help' for detailed help on each command.",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    parser.add_argument(
        '-V', '--version', action='version', version=f'H_S_SIDE v{__version__}'
    )
    parser.add_argument(
        '-v', '--verbose', action='store_true', help='Enable verbose/debug output'
    )
    parser.add_argument(
        '-o', '--output', type=str, default=None,
        help='Save results to a file (path)'
    )
    parser.add_argument(
        '--format', type=str, default='json', choices=['json', 'text', 'html'],
        help='Output format for reports (default: json)'
    )
    parser.add_argument(
        '--no-banner', action='store_true',
        help='Suppress the startup banner'
    )

    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    # ─── 1. Timing Analysis ──────────────────────────────────────────
    timing_parser = subparsers.add_parser(
        'timing', help='Analyze timing side-channel vulnerabilities',
        description='Measure timer resolution, RDTSC access, and timing variance '
                    'to assess timing-based side-channel attack feasibility.'
    )
    timing_parser.add_argument(
        '--iterations', type=int, default=100,
        help='Number of timing measurement iterations (default: 100)'
    )

    # ─── 2. Cache Analysis ───────────────────────────────────────────
    subparsers.add_parser(
        'cache', help='Analyze cache-based side-channel vulnerabilities',
        description='Enumerate cache topology, check Meltdown/Spectre mitigations, '
                    'and detect shared memory configurations exploitable for cache attacks.'
    )

    # ─── 3. Power Analysis ───────────────────────────────────────────
    subparsers.add_parser(
        'power', help='Detect power analysis side-channel vulnerabilities',
        description='Check RAPL/PLATYPUS accessibility, DVFS/Hertzbleed exposure, '
                    'and power monitoring interfaces.'
    )

    # ─── 4. Speculative Execution ────────────────────────────────────
    subparsers.add_parser(
        'speculative', help='Analyze speculative execution vulnerabilities',
        description='Detect Spectre, Meltdown, MDS, L1TF, Downfall, and related '
                    'speculative execution side-channel vulnerabilities.'
    )

    # ─── 5. Kernel Hardening ─────────────────────────────────────────
    subparsers.add_parser(
        'kernel', help='Check kernel and OS hardening against side-channels',
        description='Verify ASLR, KASLR, kernel parameters, process isolation, '
                    'and security features that defend against side-channel attacks.'
    )

    # ─── 6. Crypto Library Audit ─────────────────────────────────────
    subparsers.add_parser(
        'crypto', help='Audit cryptographic libraries for side-channel risks',
        description='Scan OpenSSL and crypto libraries for known vulnerabilities, '
                    'weak ciphers, and constant-time implementation support.'
    )

    # ─── 7. Mitigation Advisor ───────────────────────────────────────
    subparsers.add_parser(
        'mitigate', help='Generate remediation recommendations',
        description='Generate prioritized, platform-specific mitigation '
                    'recommendations based on scan results.'
    )

    # ─── 8. Report Generator ────────────────────────────────────────
    report_parser = subparsers.add_parser(
        'report', help='Generate comprehensive assessment report',
        description='Aggregate all scan results into a unified report (JSON, text, or HTML).'
    )
    report_parser.add_argument(
        '--report-format', dest='format', type=str, default='json',
        choices=['json', 'text', 'html'],
        help='Report output format (default: json)'
    )

    # ─── 9. Full Scan ───────────────────────────────────────────────
    full_parser = subparsers.add_parser(
        'full', help='Run all modules and generate a comprehensive report',
        description='Execute all detection, analysis, and reporting modules in sequence.'
    )
    full_parser.add_argument(
        '--report-format', dest='format', type=str, default='json',
        choices=['json', 'text', 'html'],
        help='Report output format (default: json)'
    )
    full_parser.add_argument(
        '--iterations', type=int, default=100,
        help='Timing analysis iterations (default: 100)'
    )
    full_parser.add_argument(
        '--skip-timing', action='store_true',
        help='Skip the timing analysis module (faster)'
    )

    return parser
