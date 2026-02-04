# -*- coding: UTF-8 -*-
"""
TezcAI Core Module

Provides base classes and MITRE ATT&CK integration.
"""

from .mitre_attack import (
    Tactic,
    PentestPhase,
    Technique,
    TechniqueResult,
    TECHNIQUES_CATALOG,
    get_technique,
    get_techniques_by_tactic,
    get_techniques_by_phase
)

from .technique_base import (
    TechniqueExecutor,
    TechniqueRegistry,
    SimulationSession,
    register_technique
)

__all__ = [
    'Tactic',
    'PentestPhase',
    'Technique',
    'TechniqueResult',
    'TECHNIQUES_CATALOG',
    'get_technique',
    'get_techniques_by_tactic',
    'get_techniques_by_phase',
    'TechniqueExecutor',
    'TechniqueRegistry',
    'SimulationSession',
    'register_technique'
]
