# -*- coding: UTF-8 -*-
"""
Base class for MITRE ATT&CK Techniques

Todas las técnicas implementadas heredan de esta clase base.
Proporciona estructura común para ejecución, logging y reporting.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional
from datetime import datetime
import json
import logging

from core.mitre_attack import Technique, TechniqueResult, get_technique


class TechniqueExecutor(ABC):
    """
    Clase base abstracta para ejecutores de técnicas MITRE ATT&CK.

    Cada técnica implementada debe heredar de esta clase e implementar
    el método execute().
    """

    def __init__(self, technique_id: str):
        self.technique = get_technique(technique_id)
        if not self.technique:
            raise ValueError(f"Técnica {technique_id} no encontrada en el catálogo")

        self.logger = logging.getLogger(f"tezcai.{technique_id}")
        self.results: List[TechniqueResult] = []

    @abstractmethod
    def execute(self, target: str, **kwargs) -> TechniqueResult:
        """
        Ejecuta la técnica contra el objetivo especificado.

        Args:
            target: IP, hostname o identificador del objetivo
            **kwargs: Parámetros adicionales específicos de la técnica

        Returns:
            TechniqueResult con los resultados de la ejecución
        """
        pass

    def _create_result(
        self,
        success: bool,
        target: str,
        data: Dict[str, Any] = None,
        evidence: List[str] = None,
        notes: str = "",
        severity: str = "info"
    ) -> TechniqueResult:
        """Helper para crear resultados de técnicas"""
        result = TechniqueResult(
            technique=self.technique,
            success=success,
            target=target,
            data=data or {},
            evidence=evidence or [],
            notes=notes,
            severity=severity
        )
        self.results.append(result)
        return result

    def get_all_results(self) -> List[Dict[str, Any]]:
        """Retorna todos los resultados como lista de diccionarios"""
        return [r.to_dict() for r in self.results]


class TechniqueRegistry:
    """
    Registro central de técnicas implementadas.
    Permite descubrir y ejecutar técnicas dinámicamente.
    """

    _instance = None
    _techniques: Dict[str, type] = {}

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    @classmethod
    def register(cls, technique_id: str):
        """Decorador para registrar técnicas implementadas"""
        def decorator(technique_class: type):
            cls._techniques[technique_id] = technique_class
            return technique_class
        return decorator

    @classmethod
    def get_executor(cls, technique_id: str) -> Optional[TechniqueExecutor]:
        """Obtiene un ejecutor de técnica por su ID"""
        technique_class = cls._techniques.get(technique_id)
        if technique_class:
            return technique_class(technique_id)
        return None

    @classmethod
    def list_implemented(cls) -> List[str]:
        """Lista las técnicas implementadas"""
        return list(cls._techniques.keys())

    @classmethod
    def is_implemented(cls, technique_id: str) -> bool:
        """Verifica si una técnica está implementada"""
        return technique_id in cls._techniques


# Alias para el decorador
register_technique = TechniqueRegistry.register


@dataclass
class SimulationSession:
    """
    Representa una sesión de simulación completa.
    Agrupa múltiples ejecuciones de técnicas.
    """
    session_id: str
    name: str
    description: str = ""
    start_time: str = field(default_factory=lambda: datetime.now().isoformat())
    end_time: Optional[str] = None
    targets: List[str] = field(default_factory=list)
    results: List[TechniqueResult] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def add_result(self, result: TechniqueResult):
        """Agrega un resultado a la sesión"""
        self.results.append(result)
        if result.target and result.target not in self.targets:
            self.targets.append(result.target)

    def end_session(self):
        """Marca el fin de la sesión"""
        self.end_time = datetime.now().isoformat()

    def to_dict(self) -> Dict[str, Any]:
        """Convierte la sesión a diccionario"""
        return {
            "session_id": self.session_id,
            "name": self.name,
            "description": self.description,
            "time": {
                "start": self.start_time,
                "end": self.end_time
            },
            "targets": self.targets,
            "results": [r.to_dict() for r in self.results],
            "summary": self.get_summary(),
            "metadata": self.metadata
        }

    def get_summary(self) -> Dict[str, Any]:
        """Genera resumen estadístico de la sesión"""
        techniques_used = set()
        tactics_covered = set()
        successful = 0
        failed = 0
        severity_counts = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}

        for result in self.results:
            techniques_used.add(result.technique.technique_id)
            tactics_covered.add(result.technique.tactic.tactic_id)
            if result.success:
                successful += 1
            else:
                failed += 1
            severity_counts[result.severity] = severity_counts.get(result.severity, 0) + 1

        return {
            "total_executions": len(self.results),
            "successful": successful,
            "failed": failed,
            "success_rate": f"{(successful / len(self.results) * 100):.1f}%" if self.results else "0%",
            "unique_techniques": len(techniques_used),
            "tactics_covered": len(tactics_covered),
            "techniques_list": list(techniques_used),
            "tactics_list": list(tactics_covered),
            "severity_distribution": severity_counts
        }

    def save(self, filepath: str):
        """Guarda la sesión en archivo JSON"""
        with open(filepath, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)
