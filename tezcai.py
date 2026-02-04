#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
TezcAI - Adversary Simulator based on BDI Agents

Main orchestrator for MITRE ATT&CK based adversary simulation.
Supports both BDI agent mode and direct technique execution.

Usage:
    python tezcai.py --mode bdi                    # Run BDI agent simulation
    python tezcai.py --mode direct --target <IP>   # Direct technique execution
    python tezcai.py --list-techniques             # List available techniques
    python tezcai.py --generate-report <session>   # Generate report from session
"""

import argparse
import json
import os
import sys
import uuid
import logging
from datetime import datetime
from typing import List, Optional

from colorama import init, Fore, Style

# Initialize colorama
init(autoreset=True)

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import (
    TechniqueRegistry,
    SimulationSession,
    TECHNIQUES_CATALOG,
    Tactic,
    PentestPhase,
    get_techniques_by_tactic,
    get_techniques_by_phase
)
from reporting import ReportGenerator

# Import techniques to register them
import techniques


BANNER = """
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║   ████████╗███████╗███████╗ ██████╗ █████╗ ██╗                              ║
║   ╚══██╔══╝██╔════╝╚══███╔╝██╔════╝██╔══██╗██║                              ║
║      ██║   █████╗    ███╔╝ ██║     ███████║██║                              ║
║      ██║   ██╔══╝   ███╔╝  ██║     ██╔══██║██║                              ║
║      ██║   ███████╗███████╗╚██████╗██║  ██║██║                              ║
║      ╚═╝   ╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝                              ║
║                                                                              ║
║   Adversary Simulator based on BDI Agents                                    ║
║   MITRE ATT&CK Framework Integration                                         ║
║   Version 2.0.0                                                              ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""


def setup_logging(verbose: bool = False) -> logging.Logger:
    """Configure logging"""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler('tezcai.log')
        ]
    )
    return logging.getLogger('tezcai')


def print_banner():
    """Print the TezcAI banner"""
    print(Fore.GREEN + BANNER + Style.RESET_ALL)


def list_techniques():
    """List all available techniques"""
    print(Fore.CYAN + "\n═══ MITRE ATT&CK Techniques Catalog ═══\n" + Style.RESET_ALL)

    # Group by tactic
    for tactic in Tactic:
        techniques = get_techniques_by_tactic(tactic)
        if techniques:
            print(Fore.YELLOW + f"\n[{tactic.tactic_id}] {tactic.tactic_name}" + Style.RESET_ALL)
            print(Fore.WHITE + f"    {tactic.description}" + Style.RESET_ALL)

            for t in techniques:
                implemented = TechniqueRegistry.is_implemented(t.technique_id)
                status = Fore.GREEN + "✓" if implemented else Fore.RED + "○"
                print(f"    {status} {t.technique_id}: {t.name}" + Style.RESET_ALL)

    # Summary
    total = len(TECHNIQUES_CATALOG)
    implemented = len(TechniqueRegistry.list_implemented())
    print(Fore.CYAN + f"\n═══ Summary ═══" + Style.RESET_ALL)
    print(f"Total techniques in catalog: {total}")
    print(f"Implemented: {Fore.GREEN}{implemented}{Style.RESET_ALL}")
    print(f"Pending: {Fore.YELLOW}{total - implemented}{Style.RESET_ALL}")


def list_phases():
    """List pentest phases and associated techniques"""
    print(Fore.CYAN + "\n═══ Pentest Methodology Phases ═══\n" + Style.RESET_ALL)

    for phase in PentestPhase:
        techniques = get_techniques_by_phase(phase)
        print(Fore.YELLOW + f"\n[{phase.phase_id}] {phase.phase_name}" + Style.RESET_ALL)
        print(Fore.WHITE + f"    {phase.description}" + Style.RESET_ALL)

        if techniques:
            for t in techniques:
                implemented = TechniqueRegistry.is_implemented(t.technique_id)
                status = Fore.GREEN + "✓" if implemented else Fore.RED + "○"
                print(f"    {status} {t.technique_id}: {t.name}" + Style.RESET_ALL)


def run_direct_mode(args, logger):
    """Run in direct technique execution mode"""
    session = SimulationSession(
        session_id=str(uuid.uuid4())[:8],
        name=args.session_name or f"Direct Simulation {datetime.now().strftime('%Y%m%d_%H%M%S')}",
        description=f"Target: {args.target}"
    )

    print(Fore.CYAN + f"\n[*] Starting simulation session: {session.session_id}" + Style.RESET_ALL)
    print(Fore.CYAN + f"[*] Target: {args.target}" + Style.RESET_ALL)

    # Determine which techniques to run
    techniques_to_run = []

    if args.techniques:
        techniques_to_run = args.techniques.split(',')
    elif args.phase:
        # Run all techniques for a phase
        phase_techniques = get_techniques_by_phase(PentestPhase[args.phase.upper()])
        techniques_to_run = [t.technique_id for t in phase_techniques]
    elif args.tactic:
        # Run all techniques for a tactic
        tactic_techniques = get_techniques_by_tactic(Tactic[args.tactic.upper()])
        techniques_to_run = [t.technique_id for t in tactic_techniques]
    else:
        # Default: reconnaissance workflow
        techniques_to_run = ['T1016', 'T1595.001', 'T1046', 'T1082']

    print(Fore.CYAN + f"[*] Techniques to execute: {', '.join(techniques_to_run)}" + Style.RESET_ALL)
    print(Fore.CYAN + "═" * 60 + Style.RESET_ALL)

    # Execute techniques
    for technique_id in techniques_to_run:
        technique_id = technique_id.strip()

        if not TechniqueRegistry.is_implemented(technique_id):
            print(Fore.YELLOW + f"\n[!] Technique {technique_id} not implemented, skipping" + Style.RESET_ALL)
            continue

        print(Fore.GREEN + f"\n[+] Executing: {technique_id}" + Style.RESET_ALL)

        try:
            executor = TechniqueRegistry.get_executor(technique_id)
            if executor:
                result = executor.execute(args.target)
                session.add_result(result)

                if result.success:
                    print(Fore.GREEN + f"    ✓ Success" + Style.RESET_ALL)
                else:
                    print(Fore.RED + f"    ✗ Failed" + Style.RESET_ALL)

                # Show evidence
                for evidence in result.evidence[:3]:
                    print(Fore.WHITE + f"      → {evidence}" + Style.RESET_ALL)

        except Exception as e:
            logger.error(f"Error executing {technique_id}: {e}")
            print(Fore.RED + f"    ✗ Error: {e}" + Style.RESET_ALL)

    # End session
    session.end_session()

    print(Fore.CYAN + "\n" + "═" * 60 + Style.RESET_ALL)

    # Generate reports
    if not args.no_report:
        print(Fore.CYAN + "\n[*] Generating reports..." + Style.RESET_ALL)

        reporter = ReportGenerator(session)
        files = reporter.generate_all()

        print(Fore.GREEN + "\n[+] Reports generated:" + Style.RESET_ALL)
        for format_name, filepath in files.items():
            print(f"    → {format_name}: {filepath}")

        # Save session
        session_file = f"output/session_{session.session_id}.json"
        session.save(session_file)
        print(f"    → session: {session_file}")

    # Print summary
    summary = session.get_summary()
    print(Fore.CYAN + "\n═══ Session Summary ═══" + Style.RESET_ALL)
    print(f"Total executions: {summary['total_executions']}")
    print(f"Successful: {Fore.GREEN}{summary['successful']}{Style.RESET_ALL}")
    print(f"Failed: {Fore.RED}{summary['failed']}{Style.RESET_ALL}")
    print(f"Success rate: {summary['success_rate']}")
    print(f"Techniques used: {summary['unique_techniques']}")
    print(f"Tactics covered: {summary['tactics_covered']}")


def run_bdi_mode(logger):
    """Run in BDI agent mode"""
    print(Fore.CYAN + "\n[*] Starting BDI Agent Mode..." + Style.RESET_ALL)

    try:
        # Import and run the BDI system
        import agDiscover
    except ImportError as e:
        logger.error(f"Could not import BDI module: {e}")
        print(Fore.RED + f"[!] Error: Could not start BDI mode. Check agentspeak installation." + Style.RESET_ALL)
        print(Fore.YELLOW + "[!] Install with: pip install agentspeak" + Style.RESET_ALL)


def main():
    parser = argparse.ArgumentParser(
        description='TezcAI - Adversary Simulator based on BDI Agents',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --list-techniques              List all MITRE ATT&CK techniques
  %(prog)s --list-phases                  List pentest methodology phases
  %(prog)s --mode direct -t 192.168.1.0/24   Run reconnaissance on network
  %(prog)s --mode direct -t 192.168.1.100 --techniques T1046,T1082
  %(prog)s --mode bdi                     Run full BDI agent simulation
        """
    )

    parser.add_argument('--mode', choices=['bdi', 'direct'], default='direct',
                        help='Execution mode: bdi (agent-based) or direct')
    parser.add_argument('-t', '--target', help='Target IP, hostname, or CIDR range')
    parser.add_argument('--techniques', help='Comma-separated list of technique IDs')
    parser.add_argument('--tactic', help='Run all techniques for a tactic (e.g., DISCOVERY)')
    parser.add_argument('--phase', help='Run all techniques for a pentest phase (e.g., SCANNING)')
    parser.add_argument('--session-name', help='Name for the simulation session')
    parser.add_argument('--list-techniques', action='store_true', help='List available techniques')
    parser.add_argument('--list-phases', action='store_true', help='List pentest phases')
    parser.add_argument('--no-report', action='store_true', help='Skip report generation')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('--no-banner', action='store_true', help='Skip banner')

    args = parser.parse_args()

    # Setup logging
    logger = setup_logging(args.verbose)

    # Print banner
    if not args.no_banner:
        print_banner()

    # Handle list commands
    if args.list_techniques:
        list_techniques()
        return

    if args.list_phases:
        list_phases()
        return

    # Validate target for direct mode
    if args.mode == 'direct' and not args.target:
        print(Fore.RED + "[!] Error: --target is required for direct mode" + Style.RESET_ALL)
        parser.print_help()
        return

    # Run appropriate mode
    if args.mode == 'bdi':
        run_bdi_mode(logger)
    else:
        run_direct_mode(args, logger)


if __name__ == "__main__":
    main()
