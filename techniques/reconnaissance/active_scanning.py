# -*- coding: UTF-8 -*-
"""
MITRE ATT&CK Techniques: Reconnaissance - Active Scanning

T1595 - Active Scanning
T1595.001 - Active Scanning: Scanning IP Blocks
T1595.002 - Active Scanning: Vulnerability Scanning
"""

import nmap
import json
import socket
from typing import Dict, Any, List, Optional

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.technique_base import TechniqueExecutor, TechniqueResult, register_technique
from core.mitre_attack import get_technique


@register_technique("T1595")
class ActiveScanning(TechniqueExecutor):
    """
    T1595 - Active Scanning

    Adversarios pueden ejecutar escaneos activos para recopilar
    información sobre la infraestructura del objetivo.
    """

    def __init__(self, technique_id: str = "T1595"):
        super().__init__(technique_id)
        self.scanner = nmap.PortScanner()

    def execute(self, target: str, **kwargs) -> TechniqueResult:
        """
        Ejecuta escaneo activo contra el objetivo.

        Args:
            target: Red o host objetivo (ej: 192.168.1.0/24)
            scan_type: Tipo de escaneo ('ping', 'quick', 'full')
            ports: Puertos a escanear (default: top 100)
        """
        scan_type = kwargs.get('scan_type', 'quick')
        ports = kwargs.get('ports', None)

        self.logger.info(f"[T1595] Iniciando escaneo activo contra {target}")

        try:
            # Configurar argumentos según tipo de escaneo
            if scan_type == 'ping':
                arguments = '-sn -T4'
            elif scan_type == 'quick':
                arguments = '-sV -T4 --top-ports 100'
            elif scan_type == 'full':
                arguments = '-sV -sC -T4 -p-'
            else:
                arguments = '-sV -T4 --top-ports 100'

            if ports:
                arguments = f'-sV -T4 -p {ports}'

            self.logger.info(f"[T1595] Argumentos: {arguments}")

            # Ejecutar escaneo
            self.scanner.scan(hosts=target, arguments=arguments)

            # Procesar resultados
            hosts_data = []
            for host in self.scanner.all_hosts():
                host_info = {
                    "ip": host,
                    "hostname": self.scanner[host].hostname(),
                    "state": self.scanner[host].state(),
                    "protocols": {}
                }

                for proto in self.scanner[host].all_protocols():
                    ports_info = []
                    for port in sorted(self.scanner[host][proto].keys()):
                        port_data = self.scanner[host][proto][port]
                        ports_info.append({
                            "port": port,
                            "state": port_data['state'],
                            "service": port_data['name'],
                            "product": port_data.get('product', ''),
                            "version": port_data.get('version', ''),
                            "extrainfo": port_data.get('extrainfo', '')
                        })
                    host_info["protocols"][proto] = ports_info

                hosts_data.append(host_info)

            result_data = {
                "scan_type": scan_type,
                "arguments": arguments,
                "hosts_discovered": len(hosts_data),
                "hosts": hosts_data,
                "scan_info": dict(self.scanner.scaninfo())
            }

            return self._create_result(
                success=len(hosts_data) > 0,
                target=target,
                data=result_data,
                evidence=[f"Discovered {len(hosts_data)} hosts"],
                notes=f"Active scanning completed with {scan_type} profile",
                severity="info"
            )

        except nmap.PortScannerError as e:
            self.logger.error(f"[T1595] Nmap error: {e}")
            return self._create_result(
                success=False,
                target=target,
                data={"error": str(e)},
                notes=f"Nmap error: {e}",
                severity="info"
            )
        except Exception as e:
            self.logger.error(f"[T1595] Error: {e}")
            return self._create_result(
                success=False,
                target=target,
                data={"error": str(e)},
                notes=f"Error: {e}",
                severity="info"
            )


@register_technique("T1595.001")
class ScanningIPBlocks(TechniqueExecutor):
    """
    T1595.001 - Active Scanning: Scanning IP Blocks

    Escaneo de bloques de direcciones IP para identificar hosts activos.
    """

    def __init__(self, technique_id: str = "T1595.001"):
        super().__init__(technique_id)
        self.scanner = nmap.PortScanner()

    def execute(self, target: str, **kwargs) -> TechniqueResult:
        """
        Ejecuta ping sweep contra un bloque de IPs.

        Args:
            target: Red objetivo en notación CIDR (ej: 192.168.1.0/24)
            timing: Template de timing de Nmap (T1-T5, default T4)
        """
        timing = kwargs.get('timing', 'T4')

        self.logger.info(f"[T1595.001] Escaneando bloque IP: {target}")

        try:
            # Asegurar notación CIDR
            if '/' not in target:
                octets = target.split('.')
                if len(octets) >= 3:
                    target = f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"

            # Ping sweep
            arguments = f'-sn -{timing}'
            self.scanner.scan(hosts=target, arguments=arguments)

            # Recopilar hosts activos
            active_hosts = []
            for host in self.scanner.all_hosts():
                status = self.scanner[host]['status']
                if status['state'] == 'up':
                    host_info = {
                        "ip": host,
                        "hostname": self.scanner[host].hostname() or "unknown",
                        "state": status['state'],
                        "reason": status.get('reason', 'unknown'),
                        "mac": None,
                        "vendor": None
                    }

                    # Intentar obtener MAC y vendor
                    if 'mac' in self.scanner[host]['addresses']:
                        host_info['mac'] = self.scanner[host]['addresses']['mac']
                    if 'vendor' in self.scanner[host]:
                        vendors = self.scanner[host]['vendor']
                        if vendors:
                            host_info['vendor'] = list(vendors.values())[0]

                    active_hosts.append(host_info)

            result_data = {
                "target_range": target,
                "timing": timing,
                "total_hosts_scanned": len(self.scanner.all_hosts()),
                "active_hosts_count": len(active_hosts),
                "active_hosts": active_hosts
            }

            # Guardar para otras técnicas
            with open('targets.json', 'w') as f:
                json.dump(active_hosts, f, indent=2)

            return self._create_result(
                success=len(active_hosts) > 0,
                target=target,
                data=result_data,
                evidence=[
                    f"IP block: {target}",
                    f"Active hosts: {len(active_hosts)}",
                    "Results saved to targets.json"
                ],
                notes=f"Discovered {len(active_hosts)} active hosts in {target}",
                severity="low" if active_hosts else "info"
            )

        except Exception as e:
            self.logger.error(f"[T1595.001] Error: {e}")
            return self._create_result(
                success=False,
                target=target,
                data={"error": str(e)},
                notes=f"Error scanning IP block: {e}",
                severity="info"
            )


@register_technique("T1595.002")
class VulnerabilityScanning(TechniqueExecutor):
    """
    T1595.002 - Active Scanning: Vulnerability Scanning

    Escaneo de vulnerabilidades en sistemas identificados.
    """

    def __init__(self, technique_id: str = "T1595.002"):
        super().__init__(technique_id)
        self.scanner = nmap.PortScanner()

    def execute(self, target: str, **kwargs) -> TechniqueResult:
        """
        Ejecuta escaneo de vulnerabilidades.

        Args:
            target: Host o red objetivo
            scripts: Scripts NSE específicos (default: vuln)
            ports: Puertos a escanear
        """
        scripts = kwargs.get('scripts', 'vuln')
        ports = kwargs.get('ports', '21,22,23,25,80,443,445,3306,3389,8080')

        self.logger.info(f"[T1595.002] Escaneo de vulnerabilidades en: {target}")

        try:
            # Escaneo con scripts de vulnerabilidad
            arguments = f'-sV --script={scripts} -p {ports} -T4'

            self.scanner.scan(hosts=target, arguments=arguments)

            vulnerabilities = []
            hosts_scanned = []

            for host in self.scanner.all_hosts():
                host_vulns = {
                    "ip": host,
                    "hostname": self.scanner[host].hostname(),
                    "vulnerabilities": []
                }

                # Procesar resultados de scripts
                for proto in self.scanner[host].all_protocols():
                    for port in self.scanner[host][proto].keys():
                        port_data = self.scanner[host][proto][port]

                        # Buscar resultados de scripts
                        if 'script' in port_data:
                            for script_name, output in port_data['script'].items():
                                # Filtrar solo vulnerabilidades
                                if 'VULNERABLE' in output.upper() or 'CVE-' in output.upper():
                                    vuln_info = {
                                        "port": port,
                                        "protocol": proto,
                                        "service": port_data['name'],
                                        "script": script_name,
                                        "output": output[:500],  # Limitar tamaño
                                        "severity": self._determine_severity(output)
                                    }
                                    host_vulns["vulnerabilities"].append(vuln_info)
                                    vulnerabilities.append({
                                        "host": host,
                                        **vuln_info
                                    })

                hosts_scanned.append(host_vulns)

            result_data = {
                "target": target,
                "scripts_used": scripts,
                "ports_scanned": ports,
                "hosts_scanned": len(hosts_scanned),
                "total_vulnerabilities": len(vulnerabilities),
                "vulnerabilities": vulnerabilities,
                "hosts_detail": hosts_scanned
            }

            # Determinar severidad general
            max_severity = "info"
            for v in vulnerabilities:
                if v.get('severity') == 'critical':
                    max_severity = 'critical'
                    break
                elif v.get('severity') == 'high' and max_severity not in ['critical']:
                    max_severity = 'high'
                elif v.get('severity') == 'medium' and max_severity not in ['critical', 'high']:
                    max_severity = 'medium'

            return self._create_result(
                success=len(vulnerabilities) > 0,
                target=target,
                data=result_data,
                evidence=[
                    f"Scripts: {scripts}",
                    f"Vulnerabilities found: {len(vulnerabilities)}",
                    *[f"{v['host']}:{v['port']} - {v['script']}" for v in vulnerabilities[:5]]
                ],
                notes=f"Found {len(vulnerabilities)} potential vulnerabilities",
                severity=max_severity
            )

        except Exception as e:
            self.logger.error(f"[T1595.002] Error: {e}")
            return self._create_result(
                success=False,
                target=target,
                data={"error": str(e)},
                notes=f"Error in vulnerability scanning: {e}",
                severity="info"
            )

    def _determine_severity(self, output: str) -> str:
        """Determina severidad basada en el output del script"""
        output_upper = output.upper()

        if 'CRITICAL' in output_upper or 'CVE-2021' in output_upper or 'CVE-2022' in output_upper:
            return 'critical'
        elif 'HIGH' in output_upper or 'REMOTE CODE EXECUTION' in output_upper:
            return 'high'
        elif 'MEDIUM' in output_upper or 'DENIAL OF SERVICE' in output_upper:
            return 'medium'
        elif 'LOW' in output_upper:
            return 'low'
        return 'info'
