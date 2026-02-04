# -*- coding: UTF-8 -*-
"""
Report Generator for TezcAI

Genera reportes en múltiples formatos:
- JSON estructurado (para APIs/web)
- ATT&CK Navigator Layer (visualización en MITRE Navigator)
- HTML (reporte ejecutivo)
- Markdown (documentación)
"""

import json
import os
from datetime import datetime
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, asdict

import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.mitre_attack import Tactic, TECHNIQUES_CATALOG
from core.technique_base import SimulationSession, TechniqueResult


@dataclass
class NavigatorLayer:
    """
    Representa un layer de ATT&CK Navigator.
    Formato compatible con https://mitre-attack.github.io/attack-navigator/
    """
    name: str
    description: str
    domain: str = "enterprise-attack"
    version: str = "4.5"
    techniques: List[Dict[str, Any]] = None
    gradient: Dict[str, Any] = None
    legendItems: List[Dict[str, Any]] = None
    metadata: List[Dict[str, Any]] = None

    def __post_init__(self):
        if self.techniques is None:
            self.techniques = []
        if self.gradient is None:
            self.gradient = {
                "colors": ["#ff6666", "#ffe766", "#8ec843"],
                "minValue": 0,
                "maxValue": 100
            }
        if self.legendItems is None:
            self.legendItems = [
                {"label": "Ejecutada exitosamente", "color": "#8ec843"},
                {"label": "Ejecutada con fallos", "color": "#ff6666"},
                {"label": "No ejecutada", "color": "#ffffff"}
            ]
        if self.metadata is None:
            self.metadata = []

    def add_technique(
        self,
        technique_id: str,
        score: int = 0,
        color: str = "",
        comment: str = "",
        enabled: bool = True,
        metadata: List[Dict] = None
    ):
        """Agrega una técnica al layer"""
        technique_entry = {
            "techniqueID": technique_id,
            "score": score,
            "enabled": enabled
        }
        if color:
            technique_entry["color"] = color
        if comment:
            technique_entry["comment"] = comment
        if metadata:
            technique_entry["metadata"] = metadata

        self.techniques.append(technique_entry)

    def to_dict(self) -> Dict[str, Any]:
        """Convierte a diccionario compatible con Navigator"""
        return {
            "name": self.name,
            "versions": {
                "attack": "14",
                "navigator": self.version,
                "layer": "4.5"
            },
            "domain": self.domain,
            "description": self.description,
            "techniques": self.techniques,
            "gradient": self.gradient,
            "legendItems": self.legendItems,
            "metadata": self.metadata,
            "showTacticRowBackground": True,
            "tacticRowBackground": "#dddddd",
            "selectTechniquesAcrossTactics": True,
            "selectSubtechniquesWithParent": True
        }

    def save(self, filepath: str):
        """Guarda el layer en formato JSON"""
        with open(filepath, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)


class ReportGenerator:
    """Generador de reportes multi-formato"""

    SEVERITY_COLORS = {
        "critical": "#ff0000",
        "high": "#ff6600",
        "medium": "#ffcc00",
        "low": "#99cc00",
        "info": "#00ccff"
    }

    SUCCESS_COLOR = "#8ec843"
    FAILURE_COLOR = "#ff6666"
    NOT_EXECUTED_COLOR = "#ffffff"

    def __init__(self, session: SimulationSession):
        self.session = session
        self.output_dir = "output"
        os.makedirs(self.output_dir, exist_ok=True)

    def generate_all(self, base_filename: str = None) -> Dict[str, str]:
        """Genera todos los formatos de reporte"""
        if not base_filename:
            base_filename = f"tezcai_report_{self.session.session_id}"

        files = {}
        files['json'] = self.generate_json(f"{base_filename}.json")
        files['navigator'] = self.generate_navigator_layer(f"{base_filename}_navigator.json")
        files['html'] = self.generate_html(f"{base_filename}.html")
        files['markdown'] = self.generate_markdown(f"{base_filename}.md")

        return files

    def generate_json(self, filename: str) -> str:
        """Genera reporte JSON estructurado"""
        filepath = os.path.join(self.output_dir, filename)

        report = {
            "report_type": "tezcai_simulation_report",
            "version": "2.0",
            "generated_at": datetime.now().isoformat(),
            "session": self.session.to_dict(),
            "mitre_mapping": self._generate_mitre_mapping()
        }

        with open(filepath, 'w') as f:
            json.dump(report, f, indent=2)

        return filepath

    def generate_navigator_layer(self, filename: str) -> str:
        """Genera layer compatible con ATT&CK Navigator"""
        filepath = os.path.join(self.output_dir, filename)

        layer = NavigatorLayer(
            name=f"TezcAI - {self.session.name}",
            description=f"Simulación: {self.session.description}"
        )

        # Agregar metadata de la sesión
        layer.metadata = [
            {"name": "session_id", "value": self.session.session_id},
            {"name": "start_time", "value": self.session.start_time},
            {"name": "targets", "value": ", ".join(self.session.targets)}
        ]

        # Mapear resultados a técnicas
        technique_results = {}
        for result in self.session.results:
            tid = result.technique.technique_id
            if tid not in technique_results:
                technique_results[tid] = {"success": 0, "fail": 0, "comments": []}

            if result.success:
                technique_results[tid]["success"] += 1
            else:
                technique_results[tid]["fail"] += 1

            technique_results[tid]["comments"].append(
                f"[{result.timestamp}] Target: {result.target} - {'OK' if result.success else 'FAIL'}"
            )

        # Agregar técnicas al layer
        for tid, results in technique_results.items():
            total = results["success"] + results["fail"]
            score = int((results["success"] / total) * 100) if total > 0 else 0

            if results["success"] > 0 and results["fail"] == 0:
                color = self.SUCCESS_COLOR
            elif results["success"] > 0:
                color = "#ffcc00"  # Parcialmente exitoso
            else:
                color = self.FAILURE_COLOR

            layer.add_technique(
                technique_id=tid,
                score=score,
                color=color,
                comment="\n".join(results["comments"][-5:]),  # Últimos 5 comentarios
                metadata=[
                    {"name": "executions", "value": str(total)},
                    {"name": "success_rate", "value": f"{score}%"}
                ]
            )

        layer.save(filepath)
        return filepath

    def generate_html(self, filename: str) -> str:
        """Genera reporte HTML ejecutivo"""
        filepath = os.path.join(self.output_dir, filename)
        summary = self.session.get_summary()

        html = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TezcAI Report - {self.session.name}</title>
    <style>
        :root {{
            --bg-dark: #1a1a2e;
            --bg-card: #16213e;
            --accent: #0f3460;
            --highlight: #e94560;
            --text: #eaeaea;
            --success: #8ec843;
            --warning: #ffcc00;
            --danger: #ff6666;
        }}
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: var(--bg-dark);
            color: var(--text);
            line-height: 1.6;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        header {{
            background: linear-gradient(135deg, var(--bg-card), var(--accent));
            padding: 40px;
            border-radius: 10px;
            margin-bottom: 30px;
            border-left: 5px solid var(--highlight);
        }}
        h1 {{ font-size: 2.5em; margin-bottom: 10px; }}
        h2 {{ color: var(--highlight); margin: 20px 0 15px; }}
        h3 {{ color: var(--text); margin: 15px 0 10px; }}
        .meta {{ opacity: 0.8; font-size: 0.9em; }}
        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }}
        .card {{
            background: var(--bg-card);
            padding: 25px;
            border-radius: 10px;
            border: 1px solid var(--accent);
        }}
        .stat-value {{
            font-size: 2.5em;
            font-weight: bold;
            color: var(--highlight);
        }}
        .stat-label {{ opacity: 0.8; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid var(--accent);
        }}
        th {{ background: var(--accent); }}
        tr:hover {{ background: rgba(233, 69, 96, 0.1); }}
        .badge {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: bold;
        }}
        .badge-success {{ background: var(--success); color: #000; }}
        .badge-warning {{ background: var(--warning); color: #000; }}
        .badge-danger {{ background: var(--danger); color: #000; }}
        .badge-info {{ background: #00ccff; color: #000; }}
        .progress-bar {{
            height: 10px;
            background: var(--accent);
            border-radius: 5px;
            overflow: hidden;
        }}
        .progress-fill {{
            height: 100%;
            background: linear-gradient(90deg, var(--highlight), var(--success));
            transition: width 0.5s;
        }}
        .technique-item {{
            background: var(--bg-card);
            padding: 15px;
            margin: 10px 0;
            border-radius: 8px;
            border-left: 4px solid var(--highlight);
        }}
        .mitre-tag {{
            background: var(--accent);
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.85em;
            margin-right: 5px;
        }}
        footer {{
            text-align: center;
            padding: 30px;
            opacity: 0.7;
            margin-top: 40px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🎯 TezcAI Simulation Report</h1>
            <p class="meta">Session: {self.session.session_id}</p>
            <p class="meta">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </header>

        <section class="card">
            <h2>📋 Session Information</h2>
            <p><strong>Name:</strong> {self.session.name}</p>
            <p><strong>Description:</strong> {self.session.description or 'N/A'}</p>
            <p><strong>Start:</strong> {self.session.start_time}</p>
            <p><strong>End:</strong> {self.session.end_time or 'In progress'}</p>
            <p><strong>Targets:</strong> {', '.join(self.session.targets) or 'N/A'}</p>
        </section>

        <div class="grid">
            <div class="card">
                <div class="stat-value">{summary['total_executions']}</div>
                <div class="stat-label">Total Executions</div>
            </div>
            <div class="card">
                <div class="stat-value" style="color: var(--success)">{summary['successful']}</div>
                <div class="stat-label">Successful</div>
            </div>
            <div class="card">
                <div class="stat-value" style="color: var(--danger)">{summary['failed']}</div>
                <div class="stat-label">Failed</div>
            </div>
            <div class="card">
                <div class="stat-value">{summary['success_rate']}</div>
                <div class="stat-label">Success Rate</div>
                <div class="progress-bar" style="margin-top: 10px;">
                    <div class="progress-fill" style="width: {summary['success_rate']}"></div>
                </div>
            </div>
        </div>

        <section class="card">
            <h2>🗺️ MITRE ATT&CK Coverage</h2>
            <div class="grid">
                <div>
                    <h3>Techniques Used: {summary['unique_techniques']}</h3>
                    <p>{', '.join(summary['techniques_list'])}</p>
                </div>
                <div>
                    <h3>Tactics Covered: {summary['tactics_covered']}</h3>
                    <p>{', '.join(summary['tactics_list'])}</p>
                </div>
            </div>
        </section>

        <section class="card">
            <h2>📊 Severity Distribution</h2>
            <div class="grid">
                {self._generate_severity_cards(summary['severity_distribution'])}
            </div>
        </section>

        <section class="card">
            <h2>🔍 Detailed Results</h2>
            <table>
                <thead>
                    <tr>
                        <th>Technique</th>
                        <th>Target</th>
                        <th>Status</th>
                        <th>Severity</th>
                        <th>Timestamp</th>
                    </tr>
                </thead>
                <tbody>
                    {self._generate_results_table()}
                </tbody>
            </table>
        </section>

        <footer>
            <p>Generated by TezcAI - Adversary Simulator based on BDI Agents</p>
            <p>MITRE ATT&CK® is a registered trademark of The MITRE Corporation</p>
        </footer>
    </div>
</body>
</html>"""

        with open(filepath, 'w') as f:
            f.write(html)

        return filepath

    def _generate_severity_cards(self, severity_dist: Dict[str, int]) -> str:
        """Genera cards de severidad para HTML"""
        cards = []
        for severity, count in severity_dist.items():
            color = self.SEVERITY_COLORS.get(severity, "#999")
            cards.append(f"""
                <div class="card" style="border-left: 4px solid {color};">
                    <div class="stat-value" style="color: {color}">{count}</div>
                    <div class="stat-label">{severity.upper()}</div>
                </div>
            """)
        return ''.join(cards)

    def _generate_results_table(self) -> str:
        """Genera filas de tabla de resultados"""
        rows = []
        for result in self.session.results:
            status_class = "badge-success" if result.success else "badge-danger"
            status_text = "Success" if result.success else "Failed"

            severity_class = {
                "critical": "badge-danger",
                "high": "badge-danger",
                "medium": "badge-warning",
                "low": "badge-info",
                "info": "badge-info"
            }.get(result.severity, "badge-info")

            rows.append(f"""
                <tr>
                    <td>
                        <span class="mitre-tag">{result.technique.technique_id}</span>
                        {result.technique.name}
                    </td>
                    <td>{result.target}</td>
                    <td><span class="badge {status_class}">{status_text}</span></td>
                    <td><span class="badge {severity_class}">{result.severity.upper()}</span></td>
                    <td>{result.timestamp}</td>
                </tr>
            """)
        return ''.join(rows)

    def generate_markdown(self, filename: str) -> str:
        """Genera reporte en Markdown"""
        filepath = os.path.join(self.output_dir, filename)
        summary = self.session.get_summary()

        md = f"""# TezcAI Simulation Report

## Session Information

| Field | Value |
|-------|-------|
| Session ID | `{self.session.session_id}` |
| Name | {self.session.name} |
| Description | {self.session.description or 'N/A'} |
| Start Time | {self.session.start_time} |
| End Time | {self.session.end_time or 'In progress'} |
| Targets | {', '.join(self.session.targets) or 'N/A'} |

## Executive Summary

- **Total Executions:** {summary['total_executions']}
- **Successful:** {summary['successful']}
- **Failed:** {summary['failed']}
- **Success Rate:** {summary['success_rate']}

## MITRE ATT&CK Coverage

### Techniques Used ({summary['unique_techniques']})

{self._generate_technique_list_md()}

### Tactics Covered ({summary['tactics_covered']})

{', '.join(summary['tactics_list'])}

## Severity Distribution

| Severity | Count |
|----------|-------|
{self._generate_severity_table_md(summary['severity_distribution'])}

## Detailed Results

{self._generate_detailed_results_md()}

---

*Generated by TezcAI - Adversary Simulator based on BDI Agents*

*MITRE ATT&CK® is a registered trademark of The MITRE Corporation*
"""

        with open(filepath, 'w') as f:
            f.write(md)

        return filepath

    def _generate_technique_list_md(self) -> str:
        """Genera lista de técnicas en Markdown"""
        techniques = set()
        for result in self.session.results:
            t = result.technique
            techniques.add(f"- **{t.technique_id}** - {t.name} ({t.tactic.tactic_name})")
        return '\n'.join(sorted(techniques))

    def _generate_severity_table_md(self, severity_dist: Dict[str, int]) -> str:
        """Genera tabla de severidad en Markdown"""
        rows = []
        for severity, count in severity_dist.items():
            rows.append(f"| {severity.upper()} | {count} |")
        return '\n'.join(rows)

    def _generate_detailed_results_md(self) -> str:
        """Genera resultados detallados en Markdown"""
        sections = []
        for result in self.session.results:
            status = "✅ Success" if result.success else "❌ Failed"
            section = f"""
### {result.technique.technique_id} - {result.technique.name}

- **Target:** {result.target}
- **Status:** {status}
- **Severity:** {result.severity.upper()}
- **Timestamp:** {result.timestamp}
- **Notes:** {result.notes or 'N/A'}

<details>
<summary>Evidence & Data</summary>

```json
{json.dumps(result.data, indent=2)}
```

</details>
"""
            sections.append(section)
        return '\n'.join(sections)

    def _generate_mitre_mapping(self) -> Dict[str, Any]:
        """Genera mapeo estructurado de MITRE ATT&CK"""
        mapping = {
            "tactics": {},
            "techniques": {}
        }

        for result in self.session.results:
            tactic_id = result.technique.tactic.tactic_id
            technique_id = result.technique.technique_id

            # Mapear tácticas
            if tactic_id not in mapping["tactics"]:
                mapping["tactics"][tactic_id] = {
                    "name": result.technique.tactic.tactic_name,
                    "techniques_used": []
                }
            if technique_id not in mapping["tactics"][tactic_id]["techniques_used"]:
                mapping["tactics"][tactic_id]["techniques_used"].append(technique_id)

            # Mapear técnicas
            if technique_id not in mapping["techniques"]:
                mapping["techniques"][technique_id] = {
                    "name": result.technique.name,
                    "tactic": tactic_id,
                    "executions": 0,
                    "successful": 0,
                    "targets": []
                }

            mapping["techniques"][technique_id]["executions"] += 1
            if result.success:
                mapping["techniques"][technique_id]["successful"] += 1
            if result.target not in mapping["techniques"][technique_id]["targets"]:
                mapping["techniques"][technique_id]["targets"].append(result.target)

        return mapping
