#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
TezcAI - BDI Agent Orchestrator

Orquestador principal para el simulador de adversarios basado en agentes BDI.
Carga y ejecuta los agentes AgentSpeak que implementan las técnicas MITRE ATT&CK.

Arquitectura de Agentes:
    ┌─────────────────────────────────────────────────────────────────┐
    │                    tezcaiCoordinator                            │
    │                    (Agente Coordinador)                         │
    │                                                                 │
    │  Beliefs: simulation_state, current_phase, target               │
    │  Desires: Completar simulación de adversario                    │
    │  Intentions: Secuenciar fases de pentesting                     │
    └─────────────────────┬───────────────────────────────────────────┘
                          │
            ┌─────────────┼─────────────┐
            │             │             │
            ▼             ▼             ▼
    ┌───────────┐ ┌───────────┐ ┌───────────┐
    │reconAgent │ │discovery  │ │reportAgent│
    │           │ │Agent      │ │           │
    │ T1016     │ │ T1046     │ │ JSON      │
    │ T1595.001 │ │ T1082     │ │ Navigator │
    │ T1595.002 │ │ T1018     │ │ HTML      │
    └───────────┘ └───────────┘ └───────────┘
         │             │             │
         └─────────────┴─────────────┘
                       │
                       ▼
              ┌───────────────┐
              │ bdi_actions.py│
              │ (Python API)  │
              └───────────────┘
                       │
                       ▼
              ┌───────────────┐
              │  Nmap, etc.   │
              │(External Tools)
              └───────────────┘

Uso:
    python tezcai_bdi.py                 # Ejecutar simulación completa
    python tezcai_bdi.py --help          # Mostrar ayuda
"""

import os
import sys
import argparse

# Asegurar imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from colorama import init, Fore, Style

# Inicializar colorama
init(autoreset=True)

# Banner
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
║   Framework: MITRE ATT&CK | Architecture: BDI (Belief-Desire-Intention)     ║
║   Version 2.0.0                                                              ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""


def print_banner():
    """Imprime el banner de TezcAI"""
    print(Fore.GREEN + BANNER + Style.RESET_ALL)


def print_architecture():
    """Imprime la arquitectura de agentes"""
    arch = """
    ╔═══════════════════════════════════════════════════════════════════╗
    ║                    ARQUITECTURA BDI DE AGENTES                    ║
    ╠═══════════════════════════════════════════════════════════════════╣
    ║                                                                   ║
    ║                     tezcaiCoordinator                             ║
    ║                     ─────────────────                             ║
    ║   Rol: Orquestador principal                                      ║
    ║   Beliefs: estado_simulación, fase_actual, objetivo               ║
    ║   Desires: Completar simulación siguiendo PTES                    ║
    ║   Intentions: Coordinar agentes especializados                    ║
    ║                            │                                      ║
    ║            ┌───────────────┼───────────────┐                      ║
    ║            ▼               ▼               ▼                      ║
    ║     ┌───────────┐   ┌───────────┐   ┌───────────┐                ║
    ║     │reconAgent │   │discovery  │   │reportAgent│                ║
    ║     │───────────│   │Agent      │   │───────────│                ║
    ║     │T1016      │   │───────────│   │JSON Report│                ║
    ║     │T1595.001  │   │T1046      │   │Navigator  │                ║
    ║     │T1595.002  │   │T1082      │   │HTML Report│                ║
    ║     │           │   │T1018      │   │Markdown   │                ║
    ║     └───────────┘   └───────────┘   └───────────┘                ║
    ║                                                                   ║
    ╚═══════════════════════════════════════════════════════════════════╝
    """
    print(Fore.CYAN + arch + Style.RESET_ALL)


def run_bdi_simulation():
    """
    Ejecuta la simulación usando agentes BDI.

    Esta función:
    1. Carga el módulo de acciones Python (bdi_actions.py)
    2. Inicializa el entorno AgentSpeak
    3. Carga cada agente desde su archivo .asl
    4. Ejecuta el ciclo de razonamiento BDI
    """
    try:
        import agentspeak
        import agentspeak.runtime
    except ImportError:
        print(Fore.RED + "[!] Error: agentspeak no está instalado" + Style.RESET_ALL)
        print(Fore.YELLOW + "[!] Instala con: pip install agentspeak" + Style.RESET_ALL)
        return False

    print(Fore.CYAN + "[*] Inicializando entorno BDI..." + Style.RESET_ALL)

    # Importar acciones
    try:
        from agents.bdi_actions import actions as bdi_actions
        print(Fore.GREEN + "[+] Acciones BDI cargadas" + Style.RESET_ALL)
    except ImportError as e:
        print(Fore.RED + f"[!] Error cargando acciones: {e}" + Style.RESET_ALL)
        return False

    # Crear entorno
    env = agentspeak.runtime.Environment()

    # Directorio de agentes
    agents_dir = os.path.join(os.path.dirname(__file__), "agents")

    # Definir agentes a cargar (orden importante para las referencias)
    agent_files = [
        ("reconAgent", "reconAgent.asl"),
        ("discoveryAgent", "discoveryAgent.asl"),
        ("reportAgent", "reportAgent.asl"),
        ("tezcaiCoordinator", "tezcaiCoordinator.asl"),  # Coordinador al final
    ]

    agents = []

    # Cargar cada agente
    for agent_name, filename in agent_files:
        filepath = os.path.join(agents_dir, filename)

        if not os.path.exists(filepath):
            print(Fore.RED + f"[!] Archivo no encontrado: {filepath}" + Style.RESET_ALL)
            continue

        try:
            with open(filepath) as source:
                agent = env.build_agent(source, bdi_actions)
                agent.name = agent_name
                agents.append(agent)
                print(Fore.GREEN + f"[+] Agente cargado: {agent_name}" + Style.RESET_ALL)
        except Exception as e:
            print(Fore.RED + f"[!] Error cargando {agent_name}: {e}" + Style.RESET_ALL)

    if not agents:
        print(Fore.RED + "[!] No se pudieron cargar los agentes" + Style.RESET_ALL)
        return False

    print(Fore.CYAN + f"[*] {len(agents)} agentes cargados" + Style.RESET_ALL)
    print(Fore.CYAN + "[*] Iniciando ciclo de razonamiento BDI..." + Style.RESET_ALL)
    print(Fore.CYAN + "═" * 70 + Style.RESET_ALL)

    # Ejecutar entorno
    try:
        env.run()
    except KeyboardInterrupt:
        print(Fore.YELLOW + "\n[!] Simulación interrumpida por el usuario" + Style.RESET_ALL)
    except Exception as e:
        print(Fore.RED + f"[!] Error durante la ejecución: {e}" + Style.RESET_ALL)
        import traceback
        traceback.print_exc()
        return False

    print(Fore.CYAN + "═" * 70 + Style.RESET_ALL)
    print(Fore.GREEN + "[+] Simulación BDI finalizada" + Style.RESET_ALL)

    return True


def main():
    parser = argparse.ArgumentParser(
        description='TezcAI - Adversary Simulator based on BDI Agents',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Arquitectura BDI (Belief-Desire-Intention):
  - Beliefs: Conocimiento del agente sobre el entorno
  - Desires: Objetivos que el agente quiere alcanzar
  - Intentions: Planes comprometidos para lograr los deseos

Agentes:
  - tezcaiCoordinator: Orquesta la simulación completa
  - reconAgent: Técnicas de Reconnaissance (T1016, T1595)
  - discoveryAgent: Técnicas de Discovery (T1046, T1082)
  - reportAgent: Generación de reportes multi-formato

Reportes generados:
  - JSON estructurado (para APIs web)
  - ATT&CK Navigator layer (visualización MITRE)
  - HTML ejecutivo (presentación)
  - Markdown (documentación)

Ejemplo:
  python tezcai_bdi.py              # Ejecutar simulación
  python tezcai_bdi.py --arch       # Ver arquitectura de agentes
        """
    )

    parser.add_argument('--arch', action='store_true',
                        help='Mostrar arquitectura de agentes')
    parser.add_argument('--no-banner', action='store_true',
                        help='No mostrar banner')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Modo verbose')

    args = parser.parse_args()

    # Banner
    if not args.no_banner:
        print_banner()

    # Arquitectura
    if args.arch:
        print_architecture()
        return

    # Crear directorio de output
    os.makedirs("output", exist_ok=True)

    # Ejecutar simulación BDI
    success = run_bdi_simulation()

    if success:
        print(Fore.GREEN + "\n[+] Revisa los reportes en el directorio 'output/'" + Style.RESET_ALL)
    else:
        print(Fore.RED + "\n[!] La simulación terminó con errores" + Style.RESET_ALL)
        sys.exit(1)


if __name__ == "__main__":
    main()
