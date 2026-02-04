# -*- coding: UTF-8 -*-
"""
MITRE ATT&CK Framework Integration for TezcAI

Este módulo define las tácticas y técnicas de MITRE ATT&CK
y proporciona la estructura base para mapear las acciones del simulador.

Referencia: https://attack.mitre.org/
"""

from enum import Enum
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Any
from datetime import datetime
import json


class Tactic(Enum):
    """Tácticas de MITRE ATT&CK (Enterprise)"""
    RECONNAISSANCE = ("TA0043", "Reconnaissance", "Recopilación de información sobre el objetivo")
    RESOURCE_DEVELOPMENT = ("TA0042", "Resource Development", "Desarrollo de recursos para el ataque")
    INITIAL_ACCESS = ("TA0001", "Initial Access", "Obtener acceso inicial al sistema")
    EXECUTION = ("TA0002", "Execution", "Ejecutar código malicioso")
    PERSISTENCE = ("TA0003", "Persistence", "Mantener acceso al sistema")
    PRIVILEGE_ESCALATION = ("TA0004", "Privilege Escalation", "Obtener mayores privilegios")
    DEFENSE_EVASION = ("TA0005", "Defense Evasion", "Evitar detección")
    CREDENTIAL_ACCESS = ("TA0006", "Credential Access", "Robar credenciales")
    DISCOVERY = ("TA0007", "Discovery", "Descubrir información del entorno")
    LATERAL_MOVEMENT = ("TA0008", "Lateral Movement", "Moverse a través de la red")
    COLLECTION = ("TA0009", "Collection", "Recopilar datos de interés")
    COMMAND_AND_CONTROL = ("TA0011", "Command and Control", "Comunicación con infraestructura C2")
    EXFILTRATION = ("TA0010", "Exfiltration", "Extraer datos del objetivo")
    IMPACT = ("TA0040", "Impact", "Manipular, interrumpir o destruir sistemas")

    def __init__(self, tactic_id: str, name: str, description: str):
        self.tactic_id = tactic_id
        self.tactic_name = name
        self.description = description


class PentestPhase(Enum):
    """Fases de metodología de Pentesting (basado en PTES/SANS)"""
    PRE_ENGAGEMENT = ("P1", "Pre-engagement", "Definición de alcance y reglas")
    RECONNAISSANCE = ("P2", "Reconnaissance", "Recopilación de información")
    SCANNING = ("P3", "Scanning & Enumeration", "Escaneo y enumeración de servicios")
    VULNERABILITY_ANALYSIS = ("P4", "Vulnerability Analysis", "Análisis de vulnerabilidades")
    EXPLOITATION = ("P5", "Exploitation", "Explotación de vulnerabilidades")
    POST_EXPLOITATION = ("P6", "Post-Exploitation", "Acciones post-explotación")
    REPORTING = ("P7", "Reporting", "Documentación y reporte")

    def __init__(self, phase_id: str, name: str, description: str):
        self.phase_id = phase_id
        self.phase_name = name
        self.description = description


@dataclass
class Technique:
    """Representa una técnica de MITRE ATT&CK"""
    technique_id: str
    name: str
    tactic: Tactic
    description: str
    pentest_phase: PentestPhase
    detection: str = ""
    platforms: List[str] = field(default_factory=lambda: ["Linux", "Windows", "macOS"])
    data_sources: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tactic": {
                "id": self.tactic.tactic_id,
                "name": self.tactic.tactic_name
            },
            "description": self.description,
            "pentest_phase": {
                "id": self.pentest_phase.phase_id,
                "name": self.pentest_phase.phase_name
            },
            "detection": self.detection,
            "platforms": self.platforms,
            "data_sources": self.data_sources,
            "references": self.references
        }


@dataclass
class TechniqueResult:
    """Resultado de la ejecución de una técnica"""
    technique: Technique
    success: bool
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    target: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    evidence: List[str] = field(default_factory=list)
    notes: str = ""
    severity: str = "info"  # info, low, medium, high, critical

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique": self.technique.to_dict(),
            "execution": {
                "success": self.success,
                "timestamp": self.timestamp,
                "target": self.target,
                "severity": self.severity,
                "notes": self.notes
            },
            "data": self.data,
            "evidence": self.evidence
        }


# =============================================================================
# Catálogo de Técnicas MITRE ATT&CK implementadas
# =============================================================================

TECHNIQUES_CATALOG = {
    # -------------------------------------------------------------------------
    # RECONNAISSANCE (TA0043)
    # -------------------------------------------------------------------------
    "T1595": Technique(
        technique_id="T1595",
        name="Active Scanning",
        tactic=Tactic.RECONNAISSANCE,
        description="Escaneo activo de infraestructura del objetivo",
        pentest_phase=PentestPhase.SCANNING,
        detection="Network IDS, Firewall logs",
        data_sources=["Network Traffic", "Packet Capture"]
    ),
    "T1595.001": Technique(
        technique_id="T1595.001",
        name="Active Scanning: Scanning IP Blocks",
        tactic=Tactic.RECONNAISSANCE,
        description="Escaneo de bloques de direcciones IP para identificar hosts activos",
        pentest_phase=PentestPhase.SCANNING,
        detection="Network IDS, Firewall logs",
        data_sources=["Network Traffic"]
    ),
    "T1595.002": Technique(
        technique_id="T1595.002",
        name="Active Scanning: Vulnerability Scanning",
        tactic=Tactic.RECONNAISSANCE,
        description="Escaneo de vulnerabilidades en sistemas identificados",
        pentest_phase=PentestPhase.VULNERABILITY_ANALYSIS,
        detection="Network IDS, Vulnerability Scanner logs",
        data_sources=["Network Traffic", "Application Log"]
    ),
    "T1592": Technique(
        technique_id="T1592",
        name="Gather Victim Host Information",
        tactic=Tactic.RECONNAISSANCE,
        description="Recopilar información sobre hosts del objetivo",
        pentest_phase=PentestPhase.RECONNAISSANCE,
        detection="Web logs, DNS logs",
        data_sources=["Network Traffic"]
    ),
    "T1592.002": Technique(
        technique_id="T1592.002",
        name="Gather Victim Host Information: Software",
        tactic=Tactic.RECONNAISSANCE,
        description="Identificar software instalado en sistemas objetivo",
        pentest_phase=PentestPhase.SCANNING,
        detection="Web Application Firewall",
        data_sources=["Network Traffic", "Web Logs"]
    ),

    # -------------------------------------------------------------------------
    # DISCOVERY (TA0007)
    # -------------------------------------------------------------------------
    "T1046": Technique(
        technique_id="T1046",
        name="Network Service Discovery",
        tactic=Tactic.DISCOVERY,
        description="Descubrimiento de servicios de red mediante escaneo de puertos",
        pentest_phase=PentestPhase.SCANNING,
        detection="Network IDS, Host-based firewall",
        data_sources=["Network Traffic", "Process Monitoring"]
    ),
    "T1082": Technique(
        technique_id="T1082",
        name="System Information Discovery",
        tactic=Tactic.DISCOVERY,
        description="Obtener información detallada del sistema operativo",
        pentest_phase=PentestPhase.SCANNING,
        detection="Process monitoring, Command-line logging",
        data_sources=["Process", "Command"]
    ),
    "T1016": Technique(
        technique_id="T1016",
        name="System Network Configuration Discovery",
        tactic=Tactic.DISCOVERY,
        description="Descubrir configuración de red del sistema",
        pentest_phase=PentestPhase.RECONNAISSANCE,
        detection="Process monitoring",
        data_sources=["Process", "Command"]
    ),
    "T1018": Technique(
        technique_id="T1018",
        name="Remote System Discovery",
        tactic=Tactic.DISCOVERY,
        description="Identificar sistemas remotos en la red",
        pentest_phase=PentestPhase.SCANNING,
        detection="Network IDS, Process monitoring",
        data_sources=["Network Traffic", "Process"]
    ),
    "T1083": Technique(
        technique_id="T1083",
        name="File and Directory Discovery",
        tactic=Tactic.DISCOVERY,
        description="Enumerar archivos y directorios del sistema",
        pentest_phase=PentestPhase.POST_EXPLOITATION,
        detection="File monitoring, Process monitoring",
        data_sources=["File", "Process"]
    ),
    "T1087": Technique(
        technique_id="T1087",
        name="Account Discovery",
        tactic=Tactic.DISCOVERY,
        description="Obtener lista de cuentas de usuario del sistema",
        pentest_phase=PentestPhase.POST_EXPLOITATION,
        detection="Process monitoring, Windows Event logs",
        data_sources=["Process", "Command", "Windows Event Logs"]
    ),

    # -------------------------------------------------------------------------
    # CREDENTIAL ACCESS (TA0006)
    # -------------------------------------------------------------------------
    "T1110": Technique(
        technique_id="T1110",
        name="Brute Force",
        tactic=Tactic.CREDENTIAL_ACCESS,
        description="Intentar obtener credenciales mediante fuerza bruta",
        pentest_phase=PentestPhase.EXPLOITATION,
        detection="Authentication logs, Account lockout alerts",
        data_sources=["Authentication Logs", "User Account"]
    ),
    "T1110.001": Technique(
        technique_id="T1110.001",
        name="Brute Force: Password Guessing",
        tactic=Tactic.CREDENTIAL_ACCESS,
        description="Adivinar contraseñas comunes o basadas en información del usuario",
        pentest_phase=PentestPhase.EXPLOITATION,
        detection="Authentication logs, Failed login monitoring",
        data_sources=["Authentication Logs"]
    ),
    "T1110.003": Technique(
        technique_id="T1110.003",
        name="Brute Force: Password Spraying",
        tactic=Tactic.CREDENTIAL_ACCESS,
        description="Probar contraseñas comunes contra múltiples cuentas",
        pentest_phase=PentestPhase.EXPLOITATION,
        detection="Authentication logs, Correlation of failed logins",
        data_sources=["Authentication Logs", "User Account"]
    ),
    "T1078": Technique(
        technique_id="T1078",
        name="Valid Accounts",
        tactic=Tactic.CREDENTIAL_ACCESS,
        description="Usar credenciales válidas obtenidas",
        pentest_phase=PentestPhase.EXPLOITATION,
        detection="Anomaly detection, Unusual login patterns",
        data_sources=["Authentication Logs", "Logon Session"]
    ),

    # -------------------------------------------------------------------------
    # INITIAL ACCESS (TA0001)
    # -------------------------------------------------------------------------
    "T1190": Technique(
        technique_id="T1190",
        name="Exploit Public-Facing Application",
        tactic=Tactic.INITIAL_ACCESS,
        description="Explotar vulnerabilidades en aplicaciones expuestas",
        pentest_phase=PentestPhase.EXPLOITATION,
        detection="WAF, Application logs, IDS",
        data_sources=["Application Log", "Network Traffic"]
    ),
    "T1133": Technique(
        technique_id="T1133",
        name="External Remote Services",
        tactic=Tactic.INITIAL_ACCESS,
        description="Usar servicios remotos externos para acceso inicial",
        pentest_phase=PentestPhase.EXPLOITATION,
        detection="VPN logs, Remote access logs",
        data_sources=["Authentication Logs", "Logon Session"]
    ),

    # -------------------------------------------------------------------------
    # LATERAL MOVEMENT (TA0008)
    # -------------------------------------------------------------------------
    "T1021": Technique(
        technique_id="T1021",
        name="Remote Services",
        tactic=Tactic.LATERAL_MOVEMENT,
        description="Usar servicios remotos para moverse lateralmente",
        pentest_phase=PentestPhase.POST_EXPLOITATION,
        detection="Authentication logs, Network monitoring",
        data_sources=["Authentication Logs", "Network Traffic"]
    ),
    "T1021.001": Technique(
        technique_id="T1021.001",
        name="Remote Services: Remote Desktop Protocol",
        tactic=Tactic.LATERAL_MOVEMENT,
        description="Usar RDP para acceder a sistemas remotos",
        pentest_phase=PentestPhase.POST_EXPLOITATION,
        detection="RDP logs, Network monitoring",
        data_sources=["Authentication Logs", "Network Traffic"],
        platforms=["Windows"]
    ),
    "T1021.004": Technique(
        technique_id="T1021.004",
        name="Remote Services: SSH",
        tactic=Tactic.LATERAL_MOVEMENT,
        description="Usar SSH para acceder a sistemas remotos",
        pentest_phase=PentestPhase.POST_EXPLOITATION,
        detection="SSH logs, Network monitoring",
        data_sources=["Authentication Logs", "Network Traffic"],
        platforms=["Linux", "macOS"]
    ),
}


def get_technique(technique_id: str) -> Optional[Technique]:
    """Obtiene una técnica por su ID"""
    return TECHNIQUES_CATALOG.get(technique_id)


def get_techniques_by_tactic(tactic: Tactic) -> List[Technique]:
    """Obtiene todas las técnicas de una táctica específica"""
    return [t for t in TECHNIQUES_CATALOG.values() if t.tactic == tactic]


def get_techniques_by_phase(phase: PentestPhase) -> List[Technique]:
    """Obtiene todas las técnicas de una fase de pentesting"""
    return [t for t in TECHNIQUES_CATALOG.values() if t.pentest_phase == phase]


def export_catalog_json(filepath: str = "techniques_catalog.json"):
    """Exporta el catálogo de técnicas a JSON"""
    catalog = {
        "version": "1.0",
        "framework": "MITRE ATT&CK",
        "techniques": [t.to_dict() for t in TECHNIQUES_CATALOG.values()]
    }
    with open(filepath, 'w') as f:
        json.dump(catalog, f, indent=2)
    return filepath
