"""
H_S_SIDE — Main entry point and command dispatcher.
Supports both interactive menu mode and CLI subcommand mode.
"""

import sys
import json
from datetime import datetime

from sidechannel_tool.cli_parser import build_parser
from sidechannel_tool.utils.banner import print_banner
from sidechannel_tool.utils.logger import setup_logger
from sidechannel_tool.utils.colors import (
    print_error, print_info, print_warning, print_success,
    print_header, print_sub_header, success, error, warning,
    info, dim, bold, vuln, safe, critical, Colors
)


# ─── Menu Definition ──────────────────────────────────────────────────
MENU_OPTIONS = [
    {
        'key': '1',
        'name': 'Timing Analyzer',
        'command': 'timing',
        'icon': '⏱️',
        'desc': 'Timer resolution & timing variance',
    },
    {
        'key': '2',
        'name': 'Cache Analyzer',
        'command': 'cache',
        'icon': '💾',
        'desc': 'Cache topology & Meltdown/Spectre',
    },
    {
        'key': '3',
        'name': 'Power Analyzer',
        'command': 'power',
        'icon': '⚡',
        'desc': 'RAPL/PLATYPUS & DVFS/Hertzbleed',
    },
    {
        'key': '4',
        'name': 'Speculative Exec',
        'command': 'speculative',
        'icon': '🧠',
        'desc': 'Spectre/Meltdown/MDS detection',
    },
    {
        'key': '5',
        'name': 'Kernel Checker',
        'command': 'kernel',
        'icon': '🛡️',
        'desc': 'ASLR, KASLR & OS hardening',
    },
    {
        'key': '6',
        'name': 'Crypto Auditor',
        'command': 'crypto',
        'icon': '🔐',
        'desc': 'Crypto library side-channel audit',
    },
    {
        'key': '7',
        'name': 'Mitigation Advisor',
        'command': 'mitigate',
        'icon': '💡',
        'desc': 'Remediation recommendations',
    },
    {
        'key': '8',
        'name': 'Report Generator',
        'command': 'report',
        'icon': '📄',
        'desc': 'Generate JSON/Text/HTML report',
    },
    {
        'key': '9',
        'name': 'Full Scan',
        'command': 'full',
        'icon': '🚀',
        'desc': 'Run ALL modules & generate report',
    },
]


def save_results(results, output_path):
    """
    Save scan results to a JSON file.

    Args:
        results: Dictionary of results to save.
        output_path: File path for the JSON output.
    """
    results['metadata'] = {
        'tool': 'H_S_SIDE',
        'timestamp': datetime.now().isoformat(),
    }
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, default=str)
        print_info(f"Results saved to: {output_path}")
    except IOError as e:
        print_error(f"Failed to save results: {e}")


def _run_full_scan(args):
    """
    Run all modules sequentially and generate a comprehensive report.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Dictionary with all scan results.
    """
    from sidechannel_tool.modules.timing_analyzer import run_timing, analyze_timing
    from sidechannel_tool.modules.cache_analyzer import run_cache, analyze_cache
    from sidechannel_tool.modules.power_analyzer import run_power, analyze_power
    from sidechannel_tool.modules.speculative_analyzer import run_speculative, analyze_speculative
    from sidechannel_tool.modules.kernel_checker import run_kernel, analyze_kernel
    from sidechannel_tool.modules.crypto_auditor import run_crypto, analyze_crypto
    from sidechannel_tool.modules.mitigation_advisor import run_mitigate, generate_mitigations
    from sidechannel_tool.modules.report_generator import run_report, generate_report

    scan_data = {}

    print_header("FULL SIDE-CHANNEL VULNERABILITY ASSESSMENT")
    print_info("Running all 8 analysis modules...\n")

    # 1. Timing Analysis
    print(f"\n  {bold('━' * 60)}")
    print(f"  {info('[1/8]')} {bold('Timing Analysis')}")
    print(f"  {bold('━' * 60)}")
    skip_timing = getattr(args, 'skip_timing', False)
    if not skip_timing:
        try:
            scan_data['timing'] = run_timing(args)
        except Exception as e:
            print_error(f"Timing analysis failed: {e}")
            scan_data['timing'] = {'error': str(e), 'risk_level': 'UNKNOWN'}
    else:
        print_info("Timing analysis skipped (--skip-timing)")
        scan_data['timing'] = {'skipped': True, 'risk_level': 'UNKNOWN'}

    # 2. Cache Analysis
    print(f"\n  {bold('━' * 60)}")
    print(f"  {info('[2/8]')} {bold('Cache Analysis')}")
    print(f"  {bold('━' * 60)}")
    try:
        scan_data['cache'] = run_cache(args)
    except Exception as e:
        print_error(f"Cache analysis failed: {e}")
        scan_data['cache'] = {'error': str(e), 'risk_level': 'UNKNOWN'}

    # 3. Power Analysis
    print(f"\n  {bold('━' * 60)}")
    print(f"  {info('[3/8]')} {bold('Power Analysis')}")
    print(f"  {bold('━' * 60)}")
    try:
        scan_data['power'] = run_power(args)
    except Exception as e:
        print_error(f"Power analysis failed: {e}")
        scan_data['power'] = {'error': str(e), 'risk_level': 'UNKNOWN'}

    # 4. Speculative Execution
    print(f"\n  {bold('━' * 60)}")
    print(f"  {info('[4/8]')} {bold('Speculative Execution')}")
    print(f"  {bold('━' * 60)}")
    try:
        scan_data['speculative'] = run_speculative(args)
    except Exception as e:
        print_error(f"Speculative analysis failed: {e}")
        scan_data['speculative'] = {'error': str(e), 'risk_level': 'UNKNOWN'}

    # 5. Kernel Hardening
    print(f"\n  {bold('━' * 60)}")
    print(f"  {info('[5/8]')} {bold('Kernel Hardening')}")
    print(f"  {bold('━' * 60)}")
    try:
        scan_data['kernel'] = run_kernel(args)
    except Exception as e:
        print_error(f"Kernel check failed: {e}")
        scan_data['kernel'] = {'error': str(e), 'risk_level': 'UNKNOWN'}

    # 6. Crypto Audit
    print(f"\n  {bold('━' * 60)}")
    print(f"  {info('[6/8]')} {bold('Crypto Library Audit')}")
    print(f"  {bold('━' * 60)}")
    try:
        scan_data['crypto'] = run_crypto(args)
    except Exception as e:
        print_error(f"Crypto audit failed: {e}")
        scan_data['crypto'] = {'error': str(e), 'risk_level': 'UNKNOWN'}

    # 7. Mitigation Advisor
    print(f"\n  {bold('━' * 60)}")
    print(f"  {info('[7/8]')} {bold('Mitigation Advisor')}")
    print(f"  {bold('━' * 60)}")
    try:
        args._scan_data = scan_data
        scan_data['mitigate'] = run_mitigate(args)
    except Exception as e:
        print_error(f"Mitigation advisor failed: {e}")
        scan_data['mitigate'] = {'error': str(e)}

    # 8. Report Generation
    print(f"\n  {bold('━' * 60)}")
    print(f"  {info('[8/8]')} {bold('Report Generation')}")
    print(f"  {bold('━' * 60)}")
    try:
        args._scan_data = scan_data
        scan_data['report'] = run_report(args)
    except Exception as e:
        print_error(f"Report generation failed: {e}")
        scan_data['report'] = {'error': str(e)}

    print_header("FULL SCAN COMPLETE")
    return scan_data


def dispatch(args):
    """
    Dispatch the parsed CLI arguments to the appropriate module.

    Args:
        args: Parsed argparse.Namespace object.

    Returns:
        Results dictionary from the executed module, or None.
    """
    command = args.command
    results = None

    if command == 'timing':
        from sidechannel_tool.modules.timing_analyzer import run_timing
        results = run_timing(args)

    elif command == 'cache':
        from sidechannel_tool.modules.cache_analyzer import run_cache
        results = run_cache(args)

    elif command == 'power':
        from sidechannel_tool.modules.power_analyzer import run_power
        results = run_power(args)

    elif command == 'speculative':
        from sidechannel_tool.modules.speculative_analyzer import run_speculative
        results = run_speculative(args)

    elif command == 'kernel':
        from sidechannel_tool.modules.kernel_checker import run_kernel
        results = run_kernel(args)

    elif command == 'crypto':
        from sidechannel_tool.modules.crypto_auditor import run_crypto
        results = run_crypto(args)

    elif command == 'mitigate':
        from sidechannel_tool.modules.mitigation_advisor import run_mitigate
        results = run_mitigate(args)

    elif command == 'report':
        from sidechannel_tool.modules.report_generator import run_report
        results = run_report(args)

    elif command == 'full':
        results = _run_full_scan(args)

    else:
        print_error(f"Unknown command: {command}")
        return None

    return results


def _fix_encoding():
    """Fix Windows console encoding for Unicode characters."""
    import io
    if sys.stdout.encoding != 'utf-8':
        try:
            sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        except AttributeError:
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    if sys.stderr.encoding != 'utf-8':
        try:
            sys.stderr.reconfigure(encoding='utf-8', errors='replace')
        except AttributeError:
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')


def _print_menu():
    """Print the interactive main menu."""
    print(f"\n  {bold('╔══════════════════════════════════════════════════════════════╗')}")
    print(f"  {bold('║')}  {info('SELECT A MODULE')}                                              {bold('║')}")
    print(f"  {bold('╠══════════════════════════════════════════════════════════════╣')}")

    for opt in MENU_OPTIONS:
        num = opt['key'].rjust(2)
        name = opt['name']
        desc = opt['desc']
        icon = opt['icon']
        print(f"  {bold('║')}                                                              {bold('║')}")
        print(f"  {bold('║')}   {success(f'[{num}]')}  {icon}  {bold(f'{name:<22}')} {dim(f'{desc[:33]}')}  {bold('║')}")

    print(f"  {bold('║')}                                                              {bold('║')}")
    print(f"  {bold('╠══════════════════════════════════════════════════════════════╣')}")
    print(f"  {bold('║')}                                                              {bold('║')}")
    print(f"  {bold('║')}   {error('[0]')}  🚪  {bold('Exit')}                                              {bold('║')}")
    print(f"  {bold('║')}                                                              {bold('║')}")
    print(f"  {bold('╚══════════════════════════════════════════════════════════════╝')}")


def _prompt_input(prompt_text, required=False, default=''):
    """
    Prompt the user for input with optional default.

    Args:
        prompt_text: The prompt message.
        required: Whether input is required.
        default: Default value if user presses Enter.

    Returns:
        User input string.
    """
    default_hint = f" {dim(f'[{default}]')}" if default else ""
    required_hint = f" {error('*')}" if required else ""

    while True:
        try:
            value = input(f"    {info('>')} {prompt_text}{required_hint}{default_hint}: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None

        if not value and default:
            return default
        if not value and required:
            print_error("    This field is required. Please enter a value.")
            continue
        if not value:
            return ''
        return value


def _build_interactive_args(option):
    """
    Build argparse-compatible args from interactive menu selection.

    Args:
        option: Menu option dictionary.

    Returns:
        argparse.Namespace with arguments, or None if cancelled.
    """
    command = option['command']

    print(f"\n  {bold('─' * 50)}")
    print(f"  {info('Configure:')} {bold(option['name'])}")
    print(f"  {dim(option['desc'])}")
    print(f"  {dim('Press Ctrl+C to cancel and return to menu')}")
    print(f"  {bold('─' * 50)}\n")

    # Build CLI argument list
    cli_args = [command]

    # Module-specific prompts
    if command == 'timing':
        iterations = _prompt_input("Number of iterations", required=False, default='100')
        if iterations is None:
            return None
        if iterations and iterations != '100':
            cli_args.extend(['--iterations', iterations])

    elif command == 'report':
        fmt = _prompt_input("Report format (json/text/html)", required=False, default='json')
        if fmt is None:
            return None
        if fmt and fmt != 'json':
            cli_args.extend(['--report-format', fmt])

    elif command == 'full':
        fmt = _prompt_input("Report format (json/text/html)", required=False, default='json')
        if fmt is None:
            return None
        if fmt and fmt != 'json':
            cli_args.extend(['--report-format', fmt])

        skip = _prompt_input("Skip timing analysis? (y/N)", required=False, default='n')
        if skip is None:
            return None
        if skip.lower() in ('y', 'yes'):
            cli_args.append('--skip-timing')

    # Parse through argparse
    parser = build_parser()
    try:
        args = parser.parse_args(cli_args)
        return args
    except SystemExit:
        print_error("Invalid arguments. Please try again.")
        return None


def _interactive_menu():
    """
    Run the interactive menu loop.
    Shows module options, prompts for parameters, runs the module,
    then returns to the menu.
    """
    setup_logger(verbose=False)

    while True:
        print_banner()
        _print_menu()

        try:
            choice = input(f"\n  {bold('Enter your choice')} {dim('[0-9]')}: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            print_info("Goodbye!")
            break

        # Exit
        if choice == '0':
            print()
            print(f"  {dim('─' * 50)}")
            print_success("Thank you for using H_S_SIDE. Stay safe!")
            print(f"  {dim('─' * 50)}")
            break

        # Find selected option
        selected = None
        for opt in MENU_OPTIONS:
            if opt['key'] == choice:
                selected = opt
                break

        if not selected:
            print_error(f"Invalid choice: '{choice}'. Please enter 0-9.")
            continue

        # Build args from interactive prompts
        args = _build_interactive_args(selected)
        if args is None:
            print_warning("Operation cancelled. Returning to main menu...")
            continue

        # Add global defaults
        args.no_banner = True
        args.verbose = False
        if not hasattr(args, 'output') or args.output is None:
            args.output = None
        if not hasattr(args, 'format'):
            args.format = 'json'

        # Ask if they want to save results
        save_path = _prompt_input("Save results to file? (leave blank to skip)",
                                   required=False, default='')

        # Run the module
        print(f"\n{'=' * 60}")
        try:
            results = dispatch(args)

            if results and save_path:
                save_results(results, save_path)

        except KeyboardInterrupt:
            print()
            print_warning("Operation interrupted (Ctrl+C). Returning to menu...")
        except PermissionError:
            print_error("Insufficient permissions. Try running as administrator.")
        except Exception as e:
            print_error(f"Error: {e}")

        # Pause before returning to menu
        print(f"\n{'=' * 60}")
        try:
            input(f"\n  {dim('Press Enter to return to main menu...')}")
        except (EOFError, KeyboardInterrupt):
            pass


def main():
    """Main entry point for H_S_SIDE."""
    _fix_encoding()

    # Check if CLI arguments were provided (subcommand mode)
    if len(sys.argv) > 1:
        # CLI subcommand mode
        parser = build_parser()
        args = parser.parse_args()

        if not args.no_banner:
            print_banner()

        if not args.command:
            parser.print_help()
            print()
            print_warning("No command specified. Use one of the commands above.")
            sys.exit(0)

        log_file = None
        if args.verbose:
            log_file = f"logs/sidechannel_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        logger = setup_logger(verbose=args.verbose, log_file=log_file)

        if args.verbose:
            logger.debug(f"Command: {args.command}")
            logger.debug(f"Arguments: {vars(args)}")

        try:
            results = dispatch(args)
            if results and args.output:
                save_results(results, args.output)
        except KeyboardInterrupt:
            print()
            print_warning("Operation interrupted by user (Ctrl+C)")
            sys.exit(130)
        except PermissionError:
            print_error("Insufficient permissions. Try running as administrator/root.")
            sys.exit(1)
        except Exception as e:
            print_error(f"Unexpected error: {e}")
            if args.verbose:
                import traceback
                traceback.print_exc()
            sys.exit(1)
    else:
        # Interactive menu mode — no arguments provided
        _interactive_menu()


if __name__ == '__main__':
    main()
