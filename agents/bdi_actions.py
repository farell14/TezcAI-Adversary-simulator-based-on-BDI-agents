# -*- coding: UTF-8 -*-
"""
BDI Actions Module for TezcAI Agents

Este módulo implementa las acciones externas (environment actions) que los
agentes BDI escritos en AgentSpeak pueden invocar.

Cada acción aquí definida corresponde a una llamada .action_name en los
archivos .asl de los agentes.

Arquitectura:
    Agente ASL (.asl)  →  Acción Python (este archivo)  →  Herramientas externas (Nmap, etc.)

Convenciones:
    - Funciones: usa decorador @actions.add_function para retornar valores
    - Procedimientos: usa decorador @actions.add_procedure para side-effects
"""

import os
import sys
import json
import uuid
import socket
import platform
import nmap
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple

import agentspeak
import agentspeak.stdlib

# Agregar path del proyecto
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from netifaces import interfaces, ifaddresses, AF_INET, AF_LINK
    NETIFACES_AVAILABLE = True
except ImportError:
    NETIFACES_AVAILABLE = False

try:
    from ipaddress import IPv4Interface
    IPADDRESS_AVAILABLE = True
except ImportError:
    IPADDRESS_AVAILABLE = False

# Importar módulos de reporting
from reporting.report_generator import ReportGenerator, NavigatorLayer
from core.technique_base import SimulationSession, TechniqueResult
from core.mitre_attack import get_technique

# ============================================================================
# Registro de acciones para AgentSpeak
# ============================================================================

actions = agentspeak.Actions(agentspeak.stdlib.actions)

# Almacenamiento global de sesión y resultados
_current_session: Optional[SimulationSession] = None
_technique_results: List[Dict] = []


# ============================================================================
# ACCIONES DE SESIÓN
# ============================================================================

@actions.add_function(".create_session", (str,))
def create_session(name: str) -> str:
    """
    Crea una nueva sesión de simulación.

    Llamada desde ASL:
        SessionID = .create_session("Simulation Name")

    Args:
        name: Nombre descriptivo de la sesión

    Returns:
        str: ID único de la sesión (8 caracteres)
    """
    global _current_session, _technique_results

    session_id = str(uuid.uuid4())[:8]

    _current_session = SimulationSession(
        session_id=session_id,
        name=name,
        description=f"TezcAI Adversary Simulation - {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    )

    _technique_results = []

    # Crear directorio de output si no existe
    os.makedirs("output", exist_ok=True)

    print(f"[Python] Sesión creada: {session_id}")
    return session_id


@actions.add_procedure(".finalize_session", (str,))
def finalize_session(session_id: str):
    """
    Finaliza la sesión actual y guarda los resultados.

    Llamada desde ASL:
        .finalize_session(SessionID)
    """
    global _current_session

    if _current_session and _current_session.session_id == session_id:
        _current_session.end_session()

        # Guardar sesión
        session_file = f"output/session_{session_id}.json"
        _current_session.save(session_file)
        print(f"[Python] Sesión guardada: {session_file}")


# ============================================================================
# ACCIONES DE TÉCNICAS MITRE ATT&CK
# ============================================================================

@actions.add_function(".whoami_t1016", tuple())
def whoami_t1016() -> Dict[str, Any]:
    """
    T1016 - System Network Configuration Discovery

    Identifica la configuración de red del sistema local.

    Llamada desde ASL:
        NetworkInfo = .whoami_t1016

    Returns:
        Dict con: ip, netmask, network, interface, mac, gateway
    """
    result = {
        "ip": None,
        "netmask": None,
        "network": None,
        "interface": None,
        "mac": None,
        "gateway": None
    }

    system = platform.system()
    ignore_interfaces = ['lo', 'lo0', 'docker0', 'br-', 'veth', 'virbr']

    try:
        # Detectar IP activa mediante socket UDP
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        try:
            s.connect(('8.8.8.8', 80))
            active_ip = s.getsockname()[0]
        except Exception:
            active_ip = None
        finally:
            s.close()

        if NETIFACES_AVAILABLE:
            for iface_name in interfaces():
                if any(ignore in iface_name for ignore in ignore_interfaces):
                    continue

                addrs = ifaddresses(iface_name)

                if AF_INET in addrs:
                    for addr in addrs[AF_INET]:
                        ip = addr.get('addr')
                        netmask = addr.get('netmask')

                        if ip and ip.startswith('127.'):
                            continue

                        if ip and (ip == active_ip or (active_ip is None and not ip.startswith('169.254'))):
                            result['ip'] = ip
                            result['netmask'] = netmask
                            result['interface'] = iface_name

                            if IPADDRESS_AVAILABLE and netmask:
                                try:
                                    iface = IPv4Interface(f"{ip}/{netmask}")
                                    result['network'] = str(iface.network)
                                except:
                                    pass

                            if AF_LINK in addrs:
                                for link_addr in addrs[AF_LINK]:
                                    mac = link_addr.get('addr')
                                    if mac and mac != '00:00:00:00:00:00':
                                        result['mac'] = mac
                                        break

                            if ip == active_ip:
                                result['gateway'] = _get_default_gateway(system)
                                break

        # Guardar resultados
        with open('network_info.json', 'w') as f:
            json.dump(result, f, indent=2)

    except Exception as e:
        print(f"[Python] Error en whoami_t1016: {e}")

    return result


def _get_default_gateway(system: str) -> Optional[str]:
    """Obtiene el gateway por defecto"""
    try:
        if system == "Linux":
            with open("/proc/net/route") as f:
                for line in f:
                    fields = line.strip().split()
                    if len(fields) >= 3 and fields[1] == '00000000':
                        return socket.inet_ntoa(bytes.fromhex(fields[2])[::-1])
    except:
        pass
    return None


@actions.add_function(".network_scan_t1595_001", (str,))
def network_scan_t1595_001(ip: str) -> Dict[str, Any]:
    """
    T1595.001 - Active Scanning: Scanning IP Blocks

    Escanea bloques de IP para descubrir hosts activos.

    Llamada desde ASL:
        ScanResult = .network_scan_t1595_001(IP)

    Args:
        ip: Dirección IP base (se convierte a /24)

    Returns:
        Dict con: success, count, hosts
    """
    result = {
        "success": False,
        "count": 0,
        "hosts": [],
        "target_range": ip
    }

    try:
        scanner = nmap.PortScanner()

        # Asegurar notación CIDR
        if '/' not in ip:
            octets = ip.split('.')
            if len(octets) >= 3:
                ip = f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"

        result["target_range"] = ip
        print(f"[Python] Escaneando: {ip}")

        # Ping sweep
        scanner.scan(hosts=ip, arguments='-sn -T4')

        hosts = []
        for host in scanner.all_hosts():
            if scanner[host]['status']['state'] == 'up':
                host_info = {
                    "ip": host,
                    "hostname": scanner[host].hostname() or "unknown",
                    "state": "up",
                    "mac": None,
                    "vendor": None
                }

                if 'mac' in scanner[host].get('addresses', {}):
                    host_info['mac'] = scanner[host]['addresses']['mac']
                if scanner[host].get('vendor'):
                    vendors = scanner[host]['vendor']
                    if vendors:
                        host_info['vendor'] = list(vendors.values())[0]

                hosts.append(host_info)
                print(f"[Python]   Host: {host}")

        result["hosts"] = hosts
        result["count"] = len(hosts)
        result["success"] = True

        # Guardar targets
        with open('targets.json', 'w') as f:
            json.dump(hosts, f, indent=2)

    except Exception as e:
        print(f"[Python] Error en network_scan: {e}")
        result["error"] = str(e)

    return result


@actions.add_function(".vuln_scan_t1595_002", (str,))
def vuln_scan_t1595_002(target: str) -> Dict[str, Any]:
    """
    T1595.002 - Vulnerability Scanning

    Escanea vulnerabilidades en el objetivo.

    Returns:
        Dict con: success, vuln_count, vulnerabilities
    """
    result = {
        "success": False,
        "vuln_count": 0,
        "vulnerabilities": []
    }

    try:
        scanner = nmap.PortScanner()
        scanner.scan(hosts=target, arguments='--script=vuln -p 21,22,80,443,445 -T4')

        vulns = []
        for host in scanner.all_hosts():
            for proto in scanner[host].all_protocols():
                for port in scanner[host][proto].keys():
                    port_data = scanner[host][proto][port]
                    if 'script' in port_data:
                        for script_name, output in port_data['script'].items():
                            if 'VULNERABLE' in output.upper():
                                vulns.append({
                                    "host": host,
                                    "port": port,
                                    "script": script_name,
                                    "output": output[:200]
                                })

        result["vulnerabilities"] = vulns
        result["vuln_count"] = len(vulns)
        result["success"] = True

    except Exception as e:
        print(f"[Python] Error en vuln_scan: {e}")
        result["error"] = str(e)

    return result


@actions.add_function(".load_targets", tuple())
def load_targets() -> List[Dict]:
    """
    Carga la lista de targets desde targets.json.

    Llamada desde ASL:
        TargetList = .load_targets
    """
    try:
        with open('targets.json', 'r') as f:
            targets = json.load(f)
        return targets if isinstance(targets, list) else []
    except:
        return []


@actions.add_function(".service_scan_t1046", (str,))
def service_scan_t1046(target: str) -> Dict[str, Any]:
    """
    T1046 - Network Service Discovery

    Escanea servicios en los targets.
    """
    result = {
        "success": False,
        "total_services": 0,
        "hosts_analyzed": 0,
        "services": []
    }

    try:
        # Cargar targets si es "all"
        if target.lower() == "all":
            targets = load_targets()
            targets_to_scan = [t['ip'] if isinstance(t, dict) else t for t in targets]
        else:
            targets_to_scan = [target]

        scanner = nmap.PortScanner()
        all_services = []

        for ip in targets_to_scan[:10]:  # Limitar a 10 hosts
            print(f"[Python] Escaneando servicios en: {ip}")
            try:
                scanner.scan(hosts=ip, arguments='-sV -T4 --top-ports 100')

                if ip in scanner.all_hosts():
                    for proto in scanner[ip].all_protocols():
                        for port in scanner[ip][proto].keys():
                            port_data = scanner[ip][proto][port]
                            if port_data['state'] == 'open':
                                service = {
                                    "host": ip,
                                    "port": port,
                                    "protocol": proto,
                                    "service": port_data['name'],
                                    "product": port_data.get('product', ''),
                                    "version": port_data.get('version', '')
                                }
                                all_services.append(service)
                                print(f"[Python]   {port}/{proto} - {port_data['name']}")
            except Exception as e:
                print(f"[Python] Error escaneando {ip}: {e}")

        result["services"] = all_services
        result["total_services"] = len(all_services)
        result["hosts_analyzed"] = len(targets_to_scan)
        result["success"] = True

        # Guardar resultados
        with open('services.json', 'w') as f:
            json.dump(all_services, f, indent=2)

    except Exception as e:
        print(f"[Python] Error en service_scan: {e}")
        result["error"] = str(e)

    return result


@actions.add_function(".os_detect_t1082", tuple())
def os_detect_t1082() -> Dict[str, Any]:
    """
    T1082 - System Information Discovery

    Detecta sistemas operativos de los targets.
    """
    result = {
        "success": False,
        "os_detected": 0,
        "results": []
    }

    try:
        targets = load_targets()
        targets_to_scan = [t['ip'] if isinstance(t, dict) else t for t in targets]

        scanner = nmap.PortScanner()
        os_results = []

        for ip in targets_to_scan[:5]:  # Limitar a 5 hosts
            print(f"[Python] Detectando OS en: {ip}")
            try:
                scanner.scan(hosts=ip, arguments='-O -T4')

                if ip in scanner.all_hosts():
                    os_info = {
                        "ip": ip,
                        "os_match": "Unknown",
                        "accuracy": "0"
                    }

                    if 'osmatch' in scanner[ip] and scanner[ip]['osmatch']:
                        best_match = scanner[ip]['osmatch'][0]
                        os_info["os_match"] = best_match.get('name', 'Unknown')
                        os_info["accuracy"] = best_match.get('accuracy', '0')
                        print(f"[Python]   OS: {os_info['os_match']} ({os_info['accuracy']}%)")

                    os_results.append(os_info)

            except Exception as e:
                print(f"[Python] Error detectando OS en {ip}: {e}")

        result["results"] = os_results
        result["os_detected"] = len([r for r in os_results if r['os_match'] != 'Unknown'])
        result["success"] = True

        # Guardar resultados
        with open('results.json', 'w') as f:
            json.dump(os_results, f, indent=2)

    except Exception as e:
        print(f"[Python] Error en os_detect: {e}")
        result["error"] = str(e)

    return result


@actions.add_function(".remote_discovery_t1018", (str,))
def remote_discovery_t1018(network: str) -> Dict[str, Any]:
    """
    T1018 - Remote System Discovery
    """
    # Similar a network_scan pero con métodos alternativos
    return network_scan_t1595_001(network)


# ============================================================================
# ACCIONES DE LOGGING Y RESULTADOS
# ============================================================================

@actions.add_procedure(".log_technique_result", (str, str, bool, dict, str))
def log_technique_result(technique_id: str, target: str, success: bool,
                         data: Dict, severity: str):
    """
    Registra el resultado de una técnica para el reporte.

    Llamada desde ASL:
        .log_technique_result("T1016", "localhost", true, Data, "info")
    """
    global _current_session, _technique_results

    technique = get_technique(technique_id)
    if not technique:
        print(f"[Python] Técnica {technique_id} no encontrada")
        return

    result = TechniqueResult(
        technique=technique,
        success=success,
        target=target,
        data=data if isinstance(data, dict) else {},
        severity=severity
    )

    _technique_results.append(result.to_dict())

    if _current_session:
        _current_session.add_result(result)

    # Guardar resultados parciales
    with open('session_results.json', 'w') as f:
        json.dump(_technique_results, f, indent=2)


# ============================================================================
# ACCIONES DE REPORTING
# ============================================================================

@actions.add_function(".load_session_results", (str,))
def load_session_results(session_id: str) -> List[Dict]:
    """
    Carga los resultados de técnicas de la sesión.
    """
    global _technique_results

    try:
        with open('session_results.json', 'r') as f:
            results = json.load(f)
        return results
    except:
        return _technique_results


@actions.add_function(".calculate_metrics", (list,))
def calculate_metrics(results: List) -> Dict[str, Any]:
    """
    Calcula métricas de la sesión.
    """
    if not results:
        return {
            "total_executions": 0,
            "successful": 0,
            "failed": 0,
            "success_rate": "0%",
            "unique_techniques": 0,
            "tactics_covered": 0
        }

    total = len(results)
    successful = sum(1 for r in results if r.get('execution', {}).get('success', False))
    failed = total - successful

    techniques = set()
    tactics = set()

    for r in results:
        tech = r.get('technique', {})
        techniques.add(tech.get('technique_id', ''))
        tactics.add(tech.get('tactic', {}).get('id', ''))

    return {
        "total_executions": total,
        "successful": successful,
        "failed": failed,
        "success_rate": f"{(successful/total*100):.1f}%" if total > 0 else "0%",
        "unique_techniques": len(techniques),
        "tactics_covered": len(tactics)
    }


@actions.add_function(".generate_json_report", (str, list, dict))
def generate_json_report(session_id: str, results: List, metrics: Dict) -> str:
    """Genera reporte JSON"""
    global _current_session

    if _current_session:
        reporter = ReportGenerator(_current_session)
        return reporter.generate_json(f"tezcai_report_{session_id}.json")

    # Fallback
    filepath = f"output/tezcai_report_{session_id}.json"
    with open(filepath, 'w') as f:
        json.dump({"session_id": session_id, "results": results, "metrics": metrics}, f, indent=2)
    return filepath


@actions.add_function(".generate_navigator_layer", (str, list))
def generate_navigator_layer(session_id: str, results: List) -> str:
    """Genera ATT&CK Navigator layer"""
    global _current_session

    if _current_session:
        reporter = ReportGenerator(_current_session)
        return reporter.generate_navigator_layer(f"tezcai_report_{session_id}_navigator.json")

    return f"output/tezcai_report_{session_id}_navigator.json"


@actions.add_function(".generate_html_report", (str, list, dict))
def generate_html_report(session_id: str, results: List, metrics: Dict) -> str:
    """Genera reporte HTML"""
    global _current_session

    if _current_session:
        reporter = ReportGenerator(_current_session)
        return reporter.generate_html(f"tezcai_report_{session_id}.html")

    return f"output/tezcai_report_{session_id}.html"


@actions.add_function(".generate_markdown_report", (str, list, dict))
def generate_markdown_report(session_id: str, results: List, metrics: Dict) -> str:
    """Genera reporte Markdown"""
    global _current_session

    if _current_session:
        reporter = ReportGenerator(_current_session)
        return reporter.generate_markdown(f"tezcai_report_{session_id}.md")

    return f"output/tezcai_report_{session_id}.md"


# ============================================================================
# ACCIONES UTILITARIAS
# ============================================================================

@actions.add_function(".extract_field", (dict, str))
def extract_field(data: Dict, field: str) -> Any:
    """
    Extrae un campo de un diccionario.

    Llamada desde ASL:
        .extract_field(Dict, "field", Value)
    """
    if isinstance(data, dict):
        return data.get(field)
    return None


@actions.add_function(".list_length", (list,))
def list_length(lst: List) -> int:
    """Retorna la longitud de una lista"""
    return len(lst) if isinstance(lst, list) else 0


@actions.add_function(".list_first", (list,))
def list_first(lst: List) -> Any:
    """Retorna el primer elemento de una lista"""
    if isinstance(lst, list) and lst:
        return lst[0]
    return None


@actions.add_procedure(".list_add", (list, object, object))
def list_add(lst: List, item: Any, result: Any):
    """Agrega un elemento a una lista"""
    if isinstance(lst, list):
        new_list = lst + [item]
        return new_list
    return [item]


@actions.add_procedure(".print_os_summary", (list,))
def print_os_summary(os_list: List):
    """Imprime resumen de sistemas operativos detectados"""
    for item in os_list[:5]:
        if isinstance(item, dict):
            ip = item.get('ip', 'unknown')
            os_match = item.get('os_match', 'Unknown')
            print(f"[discoveryAgent]   {ip}: {os_match}")


@actions.add_procedure(".print_file_list", (list,))
def print_file_list(files: List):
    """Imprime lista de archivos"""
    for f in files:
        print(f"[reportAgent]   → {f}")
