# -*- coding: UTF-8 -*-
"""
MITRE ATT&CK Techniques: Discovery

T1016 - System Network Configuration Discovery
T1018 - Remote System Discovery
T1046 - Network Service Discovery
T1082 - System Information Discovery
"""

import nmap
import json
import socket
import platform
import subprocess
from typing import Dict, Any, List, Optional

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.technique_base import TechniqueExecutor, TechniqueResult, register_technique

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


@register_technique("T1016")
class SystemNetworkConfigDiscovery(TechniqueExecutor):
    """
    T1016 - System Network Configuration Discovery

    Descubre la configuración de red del sistema local.
    Equivalente a: ifconfig, ipconfig, route, netstat
    """

    def __init__(self, technique_id: str = "T1016"):
        super().__init__(technique_id)
        self.system = platform.system()

    def execute(self, target: str = "localhost", **kwargs) -> TechniqueResult:
        """
        Descubre configuración de red del sistema.

        Args:
            target: Generalmente 'localhost' para esta técnica
            include_routes: Incluir tabla de rutas
            include_connections: Incluir conexiones activas
        """
        include_routes = kwargs.get('include_routes', True)
        include_connections = kwargs.get('include_connections', True)

        self.logger.info(f"[T1016] Descubriendo configuración de red local")

        network_config = {
            "hostname": socket.gethostname(),
            "system": self.system,
            "interfaces": [],
            "routes": [],
            "dns_servers": [],
            "active_connections": []
        }

        try:
            # Obtener interfaces de red
            if NETIFACES_AVAILABLE:
                network_config["interfaces"] = self._get_interfaces_netifaces()
            else:
                network_config["interfaces"] = self._get_interfaces_fallback()

            # Obtener gateway
            network_config["default_gateway"] = self._get_default_gateway()

            # Obtener rutas
            if include_routes:
                network_config["routes"] = self._get_routes()

            # Obtener servidores DNS
            network_config["dns_servers"] = self._get_dns_servers()

            # Obtener conexiones activas
            if include_connections:
                network_config["active_connections"] = self._get_active_connections()

            # Guardar resultados
            with open('network_config.json', 'w') as f:
                json.dump(network_config, f, indent=2)

            return self._create_result(
                success=True,
                target=target,
                data=network_config,
                evidence=[
                    f"Hostname: {network_config['hostname']}",
                    f"Interfaces: {len(network_config['interfaces'])}",
                    f"Gateway: {network_config['default_gateway']}",
                    f"DNS: {', '.join(network_config['dns_servers'][:3])}"
                ],
                notes="Network configuration discovered successfully",
                severity="info"
            )

        except Exception as e:
            self.logger.error(f"[T1016] Error: {e}")
            return self._create_result(
                success=False,
                target=target,
                data={"error": str(e)},
                notes=f"Error discovering network config: {e}",
                severity="info"
            )

    def _get_interfaces_netifaces(self) -> List[Dict]:
        """Obtiene interfaces usando netifaces"""
        ifaces = []
        ignore_list = ['lo', 'lo0', 'docker0', 'br-', 'veth', 'virbr']

        for iface_name in interfaces():
            if any(ignore in iface_name for ignore in ignore_list):
                continue

            iface_info = {
                "name": iface_name,
                "ipv4": [],
                "mac": None
            }

            addrs = ifaddresses(iface_name)

            # IPv4
            if AF_INET in addrs:
                for addr in addrs[AF_INET]:
                    ip = addr.get('addr')
                    netmask = addr.get('netmask')
                    if ip and not ip.startswith('127.'):
                        ip_info = {"address": ip, "netmask": netmask}
                        if IPADDRESS_AVAILABLE and netmask:
                            try:
                                iface = IPv4Interface(f"{ip}/{netmask}")
                                ip_info["network"] = str(iface.network)
                            except:
                                pass
                        iface_info["ipv4"].append(ip_info)

            # MAC
            if AF_LINK in addrs:
                for addr in addrs[AF_LINK]:
                    mac = addr.get('addr')
                    if mac and mac != '00:00:00:00:00:00':
                        iface_info["mac"] = mac
                        break

            if iface_info["ipv4"]:
                ifaces.append(iface_info)

        return ifaces

    def _get_interfaces_fallback(self) -> List[Dict]:
        """Fallback para obtener interfaces sin netifaces"""
        ifaces = []
        try:
            hostname = socket.gethostname()
            ip = socket.gethostbyname(hostname)
            ifaces.append({
                "name": "primary",
                "ipv4": [{"address": ip, "netmask": "unknown"}],
                "mac": None
            })
        except:
            pass
        return ifaces

    def _get_default_gateway(self) -> Optional[str]:
        """Obtiene gateway por defecto"""
        try:
            if self.system == "Linux":
                with open("/proc/net/route") as f:
                    for line in f:
                        fields = line.strip().split()
                        if fields[1] == '00000000':
                            return socket.inet_ntoa(bytes.fromhex(fields[2])[::-1])
            elif self.system == "Windows":
                result = subprocess.run(['ipconfig'], capture_output=True, text=True, timeout=10)
                for line in result.stdout.split('\n'):
                    if 'Default Gateway' in line or 'Puerta de enlace' in line:
                        parts = line.split(':')
                        if len(parts) > 1:
                            gw = parts[1].strip()
                            if gw:
                                return gw
            elif self.system == "Darwin":
                result = subprocess.run(['route', '-n', 'get', 'default'],
                                       capture_output=True, text=True, timeout=10)
                for line in result.stdout.split('\n'):
                    if 'gateway:' in line:
                        return line.split(':')[1].strip()
        except:
            pass
        return None

    def _get_routes(self) -> List[Dict]:
        """Obtiene tabla de rutas"""
        routes = []
        try:
            if self.system == "Linux":
                result = subprocess.run(['ip', 'route'], capture_output=True, text=True, timeout=10)
                for line in result.stdout.strip().split('\n'):
                    if line:
                        routes.append({"raw": line})
            elif self.system == "Windows":
                result = subprocess.run(['route', 'print'], capture_output=True, text=True, timeout=10)
                # Simplificar salida
                routes.append({"raw": "See route print output"})
        except:
            pass
        return routes[:20]  # Limitar

    def _get_dns_servers(self) -> List[str]:
        """Obtiene servidores DNS"""
        dns_servers = []
        try:
            if self.system == "Linux":
                with open('/etc/resolv.conf') as f:
                    for line in f:
                        if line.startswith('nameserver'):
                            dns_servers.append(line.split()[1])
            elif self.system == "Windows":
                result = subprocess.run(['ipconfig', '/all'], capture_output=True, text=True, timeout=10)
                for line in result.stdout.split('\n'):
                    if 'DNS Servers' in line or 'Servidores DNS' in line:
                        parts = line.split(':')
                        if len(parts) > 1:
                            dns_servers.append(parts[1].strip())
        except:
            pass
        return dns_servers

    def _get_active_connections(self) -> List[Dict]:
        """Obtiene conexiones de red activas"""
        connections = []
        try:
            if self.system in ["Linux", "Darwin"]:
                result = subprocess.run(['netstat', '-tuln'], capture_output=True, text=True, timeout=10)
            else:
                result = subprocess.run(['netstat', '-an'], capture_output=True, text=True, timeout=10)

            for line in result.stdout.strip().split('\n')[2:15]:  # Primeras 13 conexiones
                connections.append({"raw": line.strip()})
        except:
            pass
        return connections


@register_technique("T1018")
class RemoteSystemDiscovery(TechniqueExecutor):
    """
    T1018 - Remote System Discovery

    Identifica sistemas remotos en la red.
    """

    def __init__(self, technique_id: str = "T1018"):
        super().__init__(technique_id)
        self.scanner = nmap.PortScanner()

    def execute(self, target: str, **kwargs) -> TechniqueResult:
        """
        Descubre sistemas remotos.

        Args:
            target: Red objetivo (CIDR)
            method: Método de descubrimiento ('ping', 'arp', 'tcp')
        """
        method = kwargs.get('method', 'ping')

        self.logger.info(f"[T1018] Descubriendo sistemas remotos en: {target}")

        try:
            if method == 'ping':
                arguments = '-sn -PE -T4'
            elif method == 'arp':
                arguments = '-sn -PR -T4'
            elif method == 'tcp':
                arguments = '-sn -PS22,80,443 -T4'
            else:
                arguments = '-sn -T4'

            self.scanner.scan(hosts=target, arguments=arguments)

            remote_systems = []
            for host in self.scanner.all_hosts():
                if self.scanner[host].state() == 'up':
                    system_info = {
                        "ip": host,
                        "hostname": self.scanner[host].hostname() or "unknown",
                        "state": "up",
                        "mac": None,
                        "vendor": None
                    }

                    # MAC y vendor si disponibles
                    if 'mac' in self.scanner[host].get('addresses', {}):
                        system_info['mac'] = self.scanner[host]['addresses']['mac']
                    if self.scanner[host].get('vendor'):
                        vendors = self.scanner[host]['vendor']
                        if vendors:
                            system_info['vendor'] = list(vendors.values())[0]

                    remote_systems.append(system_info)

            result_data = {
                "target_network": target,
                "discovery_method": method,
                "systems_found": len(remote_systems),
                "systems": remote_systems
            }

            return self._create_result(
                success=len(remote_systems) > 0,
                target=target,
                data=result_data,
                evidence=[
                    f"Method: {method}",
                    f"Systems found: {len(remote_systems)}",
                    *[f"{s['ip']} ({s['hostname']})" for s in remote_systems[:5]]
                ],
                notes=f"Discovered {len(remote_systems)} remote systems",
                severity="low" if remote_systems else "info"
            )

        except Exception as e:
            self.logger.error(f"[T1018] Error: {e}")
            return self._create_result(
                success=False,
                target=target,
                data={"error": str(e)},
                notes=f"Error: {e}",
                severity="info"
            )


@register_technique("T1046")
class NetworkServiceDiscovery(TechniqueExecutor):
    """
    T1046 - Network Service Discovery

    Descubre servicios de red mediante escaneo de puertos.
    """

    def __init__(self, technique_id: str = "T1046"):
        super().__init__(technique_id)
        self.scanner = nmap.PortScanner()

    def execute(self, target: str, **kwargs) -> TechniqueResult:
        """
        Descubre servicios de red.

        Args:
            target: Host o red objetivo
            ports: Puertos a escanear
            version_detection: Detectar versiones de servicios
        """
        ports = kwargs.get('ports', '21,22,23,25,53,80,110,139,143,443,445,993,995,1433,3306,3389,5432,8080,8443')
        version_detection = kwargs.get('version_detection', True)

        self.logger.info(f"[T1046] Descubriendo servicios en: {target}")

        try:
            arguments = f'-p {ports} -T4'
            if version_detection:
                arguments += ' -sV'

            self.scanner.scan(hosts=target, arguments=arguments)

            services_found = []
            hosts_data = []

            for host in self.scanner.all_hosts():
                host_services = {
                    "ip": host,
                    "hostname": self.scanner[host].hostname(),
                    "services": []
                }

                for proto in self.scanner[host].all_protocols():
                    for port in sorted(self.scanner[host][proto].keys()):
                        port_data = self.scanner[host][proto][port]
                        if port_data['state'] == 'open':
                            service = {
                                "port": port,
                                "protocol": proto,
                                "state": port_data['state'],
                                "service": port_data['name'],
                                "product": port_data.get('product', ''),
                                "version": port_data.get('version', ''),
                                "extrainfo": port_data.get('extrainfo', '')
                            }
                            host_services["services"].append(service)
                            services_found.append({
                                "host": host,
                                **service
                            })

                if host_services["services"]:
                    hosts_data.append(host_services)

            # Guardar servicios para otras técnicas
            with open('services.json', 'w') as f:
                json.dump(hosts_data, f, indent=2)

            result_data = {
                "target": target,
                "ports_scanned": ports,
                "version_detection": version_detection,
                "hosts_with_services": len(hosts_data),
                "total_services": len(services_found),
                "services": services_found,
                "hosts_detail": hosts_data
            }

            return self._create_result(
                success=len(services_found) > 0,
                target=target,
                data=result_data,
                evidence=[
                    f"Hosts with services: {len(hosts_data)}",
                    f"Total open ports: {len(services_found)}",
                    *[f"{s['host']}:{s['port']} - {s['service']}" for s in services_found[:10]]
                ],
                notes=f"Discovered {len(services_found)} services on {len(hosts_data)} hosts",
                severity="low" if services_found else "info"
            )

        except Exception as e:
            self.logger.error(f"[T1046] Error: {e}")
            return self._create_result(
                success=False,
                target=target,
                data={"error": str(e)},
                notes=f"Error: {e}",
                severity="info"
            )


@register_technique("T1082")
class SystemInformationDiscovery(TechniqueExecutor):
    """
    T1082 - System Information Discovery

    Obtiene información detallada del sistema operativo.
    """

    def __init__(self, technique_id: str = "T1082"):
        super().__init__(technique_id)
        self.scanner = nmap.PortScanner()

    def execute(self, target: str, **kwargs) -> TechniqueResult:
        """
        Descubre información del sistema.

        Args:
            target: Host objetivo
            os_detection: Realizar detección de OS con Nmap
        """
        os_detection = kwargs.get('os_detection', True)

        self.logger.info(f"[T1082] Descubriendo información del sistema: {target}")

        try:
            system_info = {
                "target": target,
                "os_matches": [],
                "ports_used_for_detection": [],
                "device_type": None,
                "os_cpe": []
            }

            if os_detection:
                # Requiere privilegios root
                arguments = '-O -T4 --osscan-guess'
                self.scanner.scan(hosts=target, arguments=arguments)

                if target in self.scanner.all_hosts():
                    host_data = self.scanner[target]

                    # OS matches
                    if 'osmatch' in host_data:
                        for match in host_data['osmatch']:
                            os_info = {
                                "name": match.get('name', 'Unknown'),
                                "accuracy": match.get('accuracy', '0'),
                                "line": match.get('line', ''),
                                "osclass": []
                            }

                            if 'osclass' in match:
                                for osclass in match['osclass']:
                                    os_info['osclass'].append({
                                        "type": osclass.get('type', ''),
                                        "vendor": osclass.get('vendor', ''),
                                        "osfamily": osclass.get('osfamily', ''),
                                        "osgen": osclass.get('osgen', ''),
                                        "accuracy": osclass.get('accuracy', '')
                                    })

                            system_info["os_matches"].append(os_info)

                    # CPE
                    if 'osmatch' in host_data and host_data['osmatch']:
                        for match in host_data['osmatch']:
                            if 'osclass' in match:
                                for osclass in match['osclass']:
                                    if 'cpe' in osclass:
                                        system_info['os_cpe'].extend(osclass['cpe'])

            # Determinar el OS más probable
            most_likely_os = "Unknown"
            if system_info["os_matches"]:
                most_likely_os = system_info["os_matches"][0]["name"]

            result_data = system_info

            return self._create_result(
                success=len(system_info["os_matches"]) > 0,
                target=target,
                data=result_data,
                evidence=[
                    f"Most likely OS: {most_likely_os}",
                    f"OS matches: {len(system_info['os_matches'])}",
                    *[f"{m['name']} ({m['accuracy']}%)" for m in system_info['os_matches'][:3]]
                ],
                notes=f"OS Detection: {most_likely_os}",
                severity="low" if system_info["os_matches"] else "info"
            )

        except Exception as e:
            self.logger.error(f"[T1082] Error: {e}")
            return self._create_result(
                success=False,
                target=target,
                data={"error": str(e), "note": "OS detection requires root/admin privileges"},
                notes=f"Error (may need root): {e}",
                severity="info"
            )
