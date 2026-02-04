// ============================================================================
// AGENTE: reportAgent.asl
// VERSIÓN: 2.0.0
// ============================================================================
//
// DESCRIPCIÓN:
//   Agente especializado en generación de reportes para el simulador TezcAI.
//   Implementa la fase P7 (Reporting) de la metodología PTES y genera
//   múltiples formatos de salida web-ready.
//
// ============================================================================
// FORMATOS DE REPORTE GENERADOS
// ============================================================================
//
//   1. JSON Estructurado
//      ├── Formato completo para APIs REST
//      ├── Incluye todos los resultados de técnicas
//      └── Ideal para integración con frontends web
//
//   2. ATT&CK Navigator Layer
//      ├── Compatible con MITRE ATT&CK Navigator
//      ├── Visualización de técnicas ejecutadas
//      ├── Colores por éxito/fallo
//      └── Exportable a https://mitre-attack.github.io/attack-navigator/
//
//   3. HTML Executive Report
//      ├── Reporte visual con CSS moderno
//      ├── Gráficos y estadísticas
//      ├── Tabla de hallazgos
//      └── Listo para presentación
//
//   4. Markdown
//      ├── Documentación técnica
//      ├── Compatible con GitHub/GitLab
//      └── Fácil de versionar
//
// ============================================================================
// ARQUITECTURA BDI DE ESTE AGENTE
// ============================================================================
//
// BELIEFS (Creencias):
//   - Resultados de todas las técnicas ejecutadas
//   - Sesión actual de simulación
//   - Estado de generación de reportes
//
// DESIRES (Deseos):
//   - Documentar todos los hallazgos
//   - Generar reportes en todos los formatos
//   - Proporcionar visualizaciones útiles
//
// INTENTIONS (Intenciones):
//   - Planes para cada formato de reporte
//   - Agregación de datos de múltiples fuentes
//   - Cálculo de métricas y estadísticas
//
// ============================================================================
// FLUJO DE GENERACIÓN DE REPORTES
// ============================================================================
//
//   tezcaiCoordinator
//         │
//         │ ── achieve(generate_reports(SessionID)) ──►┐
//         │                                            │
//         │                                    ┌───────┴───────┐
//         │                                    │ Recopilar     │
//         │                                    │ resultados    │
//         │                                    └───────┬───────┘
//         │                                            │
//         │                                    ┌───────┴───────┐
//         │                                    │ Calcular      │
//         │                                    │ métricas      │
//         │                                    └───────┬───────┘
//         │                                            │
//         │                                    ┌───────┴───────┐
//         │                                    │ Generar       │
//         │                                    │ formatos      │
//         │                                    │ (paralelo)    │
//         │                                    └───────┬───────┘
//         │                                            │
//         │ ◄── achieve(reports_generated(true, files))┤
//
// ============================================================================

// ============================================================================
// BELIEFS INICIALES
// ============================================================================

// Estado del agente
agent_type(reporting).
agent_ready(true).

// Sesión actual
current_session(none).

// Resultados de técnicas (se cargan desde session_results.json)
technique_results([]).
results_loaded(false).

// Métricas calculadas
metrics(none).

// Formatos a generar
output_formats([json, navigator, html, markdown]).

// Estado de generación
reports_generated(false).
generated_files([]).


// ============================================================================
// PLAN: !generate_reports(SessionID)
// ============================================================================
//
// Plan principal para generar todos los reportes de una sesión.
//
// ============================================================================
// LÓGICA DEL PLAN
// ============================================================================
//
// ENTRADA:
//   - SessionID: Identificador único de la sesión de simulación
//
// PROCESO:
//
//   1. CARGAR RESULTADOS
//      ├── Lee session_results.json
//      ├── Parsea resultados de todas las técnicas
//      └── Actualiza belief technique_results
//
//   2. CALCULAR MÉTRICAS
//      ├── Total de ejecuciones
//      ├── Tasa de éxito
//      ├── Técnicas únicas
//      ├── Tácticas cubiertas
//      └── Distribución de severidad
//
//   3. GENERAR REPORTES (en paralelo conceptualmente)
//      ├── !generate_json_report
//      ├── !generate_navigator_layer
//      ├── !generate_html_report
//      └── !generate_markdown_report
//
//   4. NOTIFICAR COMPLETITUD
//      └── Envía lista de archivos generados
//
// ============================================================================

+!generate_reports(SessionID)[source(tezcaiCoordinator)] <-
    .print("");
    .print("┌──────────────────────────────────────────────────────────────┐");
    .print("│ AGENTE: reportAgent                                         │");
    .print("│ FASE: P7 - Reporting (PTES)                                 │");
    .print("└──────────────────────────────────────────────────────────────┘");
    .print("");

    // Guardar sesión actual
    -+current_session(SessionID);

    .print("[reportAgent] Generando reportes para sesión:", SessionID);

    // ─────────────────────────────────────────────────────────────────────
    // PASO 1: Cargar todos los resultados de técnicas
    // ─────────────────────────────────────────────────────────────────────
    // La acción .load_session_results carga:
    //   - Resultados de técnicas ejecutadas
    //   - Metadata de la sesión
    //   - Targets analizados
    //
    .print("[reportAgent] Cargando resultados de la sesión...");
    Results = .load_session_results(SessionID);

    -+technique_results(Results);
    -+results_loaded(true);

    // ─────────────────────────────────────────────────────────────────────
    // PASO 2: Calcular métricas y estadísticas
    // ─────────────────────────────────────────────────────────────────────
    // Las métricas incluyen:
    //   - total_executions: Número total de ejecuciones de técnicas
    //   - successful: Técnicas exitosas
    //   - failed: Técnicas fallidas
    //   - success_rate: Porcentaje de éxito
    //   - unique_techniques: Técnicas únicas ejecutadas
    //   - tactics_covered: Tácticas MITRE cubiertas
    //   - severity_distribution: Conteo por severidad
    //
    .print("[reportAgent] Calculando métricas...");
    Metrics = .calculate_metrics(Results);
    -+metrics(Metrics);

    // Mostrar resumen de métricas
    .extract_field(Metrics, "total_executions", TotalExec);
    .extract_field(Metrics, "successful", Successful);
    .extract_field(Metrics, "failed", Failed);
    .extract_field(Metrics, "success_rate", SuccessRate);
    .extract_field(Metrics, "unique_techniques", UniqueTech);
    .extract_field(Metrics, "tactics_covered", TacticsCovered);

    .print("[reportAgent] ═══ Métricas de la Sesión ═══");
    .print("[reportAgent]   Total ejecuciones:", TotalExec);
    .print("[reportAgent]   Exitosas:", Successful);
    .print("[reportAgent]   Fallidas:", Failed);
    .print("[reportAgent]   Tasa de éxito:", SuccessRate);
    .print("[reportAgent]   Técnicas únicas:", UniqueTech);
    .print("[reportAgent]   Tácticas cubiertas:", TacticsCovered);

    // ─────────────────────────────────────────────────────────────────────
    // PASO 3: Generar cada formato de reporte
    // ─────────────────────────────────────────────────────────────────────
    .print("[reportAgent] Generando reportes...");

    // Generar todos los formatos
    !generate_json_report(SessionID);
    !generate_navigator_layer(SessionID);
    !generate_html_report(SessionID);
    !generate_markdown_report(SessionID);

    // ─────────────────────────────────────────────────────────────────────
    // PASO 4: Finalizar y notificar
    // ─────────────────────────────────────────────────────────────────────
    ?generated_files(FilesList);

    .print("");
    .print("[reportAgent] ═══ Reportes Generados ═══");
    .print_file_list(FilesList);

    -+reports_generated(true);

    // Notificar al coordinador
    .send(tezcaiCoordinator, achieve, reports_generated(true, FilesList)).


// ============================================================================
// PLAN: !generate_json_report(SessionID)
// ============================================================================
//
// Genera el reporte JSON estructurado para consumo por APIs web.
//
// ============================================================================
// ESTRUCTURA DEL JSON
// ============================================================================
//
// {
//   "report_type": "tezcai_simulation_report",
//   "version": "2.0",
//   "generated_at": "ISO8601 timestamp",
//   "session": {
//     "session_id": "...",
//     "name": "...",
//     "start_time": "...",
//     "end_time": "...",
//     "targets": [...],
//     "results": [...],
//     "summary": {...}
//   },
//   "mitre_mapping": {
//     "tactics": {...},
//     "techniques": {...}
//   }
// }
//
// ============================================================================

+!generate_json_report(SessionID) <-
    .print("[reportAgent] Generando reporte JSON...");

    ?technique_results(Results);
    ?metrics(Metrics);

    // La acción .generate_json genera el archivo y retorna la ruta
    JsonFile = .generate_json_report(SessionID, Results, Metrics);

    .print("[reportAgent]   ✓ JSON:", JsonFile);

    // Agregar a lista de archivos generados
    ?generated_files(CurrentFiles);
    .list_add(CurrentFiles, JsonFile, UpdatedFiles);
    -+generated_files(UpdatedFiles).


// ============================================================================
// PLAN: !generate_navigator_layer(SessionID)
// ============================================================================
//
// Genera un layer compatible con MITRE ATT&CK Navigator.
//
// ============================================================================
// ESTRUCTURA DEL LAYER
// ============================================================================
//
// El formato Navigator permite visualizar:
//   - Técnicas ejecutadas (coloreadas)
//   - Éxito (verde) vs Fallo (rojo)
//   - Puntuación por técnica
//   - Comentarios de ejecución
//
// Para usar:
//   1. Abrir https://mitre-attack.github.io/attack-navigator/
//   2. Click "Open Existing Layer"
//   3. Upload el archivo JSON generado
//
// ============================================================================
// CAMPOS DEL LAYER
// ============================================================================
//
// {
//   "name": "TezcAI - Session Name",
//   "versions": {
//     "attack": "14",
//     "navigator": "4.5",
//     "layer": "4.5"
//   },
//   "domain": "enterprise-attack",
//   "techniques": [
//     {
//       "techniqueID": "T1595",
//       "score": 100,           // 0-100 basado en éxito
//       "color": "#8ec843",     // Verde=éxito, Rojo=fallo
//       "comment": "...",       // Notas de ejecución
//       "enabled": true
//     }
//   ],
//   "gradient": {...},
//   "legendItems": [...]
// }
//
// ============================================================================

+!generate_navigator_layer(SessionID) <-
    .print("[reportAgent] Generando ATT&CK Navigator Layer...");

    ?technique_results(Results);

    // Generar layer
    NavFile = .generate_navigator_layer(SessionID, Results);

    .print("[reportAgent]   ✓ Navigator:", NavFile);

    // Agregar a lista
    ?generated_files(CurrentFiles);
    .list_add(CurrentFiles, NavFile, UpdatedFiles);
    -+generated_files(UpdatedFiles).


// ============================================================================
// PLAN: !generate_html_report(SessionID)
// ============================================================================
//
// Genera reporte HTML ejecutivo con diseño moderno.
//
// ============================================================================
// CARACTERÍSTICAS DEL HTML
// ============================================================================
//
// - Diseño responsive (mobile-friendly)
// - Tema oscuro profesional
// - Cards con estadísticas
// - Tabla de resultados ordenable
// - Badges de severidad
// - Gráficos CSS (sin JS externo)
// - Print-friendly
//
// ============================================================================
// SECCIONES DEL REPORTE
// ============================================================================
//
// 1. Header
//    ├── Logo y título
//    └── Metadata de sesión
//
// 2. Executive Summary
//    ├── Cards de métricas
//    └── Barra de progreso de éxito
//
// 3. MITRE ATT&CK Coverage
//    ├── Técnicas usadas
//    └── Tácticas cubiertas
//
// 4. Severity Distribution
//    └── Cards por nivel de severidad
//
// 5. Detailed Results
//    └── Tabla con todas las ejecuciones
//
// 6. Footer
//    └── Créditos y timestamp
//
// ============================================================================

+!generate_html_report(SessionID) <-
    .print("[reportAgent] Generando reporte HTML ejecutivo...");

    ?technique_results(Results);
    ?metrics(Metrics);

    // Generar HTML
    HtmlFile = .generate_html_report(SessionID, Results, Metrics);

    .print("[reportAgent]   ✓ HTML:", HtmlFile);

    // Agregar a lista
    ?generated_files(CurrentFiles);
    .list_add(CurrentFiles, HtmlFile, UpdatedFiles);
    -+generated_files(UpdatedFiles).


// ============================================================================
// PLAN: !generate_markdown_report(SessionID)
// ============================================================================
//
// Genera reporte en formato Markdown para documentación técnica.
//
// ============================================================================
// ESTRUCTURA DEL MARKDOWN
// ============================================================================
//
// # TezcAI Simulation Report
//
// ## Session Information
// | Field | Value |
// |-------|-------|
// | Session ID | ... |
// | Start Time | ... |
//
// ## Executive Summary
// - Total Executions: X
// - Success Rate: X%
//
// ## MITRE ATT&CK Coverage
// ### Techniques Used
// - **T1595** - Active Scanning
//
// ## Detailed Results
// ### T1595 - Active Scanning
// - Target: ...
// - Status: Success/Failed
//
// ============================================================================

+!generate_markdown_report(SessionID) <-
    .print("[reportAgent] Generando reporte Markdown...");

    ?technique_results(Results);
    ?metrics(Metrics);

    // Generar Markdown
    MdFile = .generate_markdown_report(SessionID, Results, Metrics);

    .print("[reportAgent]   ✓ Markdown:", MdFile);

    // Agregar a lista
    ?generated_files(CurrentFiles);
    .list_add(CurrentFiles, MdFile, UpdatedFiles);
    -+generated_files(UpdatedFiles).


// ============================================================================
// PLANES AUXILIARES
// ============================================================================

// Plan para regenerar un formato específico
+!regenerate(Format, SessionID)[source(Requester)] <-
    .print("[reportAgent] Regenerando formato:", Format);

    if (Format == json) {
        !generate_json_report(SessionID)
    };
    if (Format == navigator) {
        !generate_navigator_layer(SessionID)
    };
    if (Format == html) {
        !generate_html_report(SessionID)
    };
    if (Format == markdown) {
        !generate_markdown_report(SessionID)
    };

    .send(Requester, tell, report_regenerated(Format)).


// Plan para obtener métricas actuales
+!get_metrics[source(Requester)] <-
    ?metrics(M);
    .send(Requester, tell, current_metrics(M)).


// Plan para listar archivos generados
+!get_generated_files[source(Requester)] <-
    ?generated_files(Files);
    .send(Requester, tell, report_files(Files)).


// ============================================================================
// PLANES DE MANEJO DE ERRORES
// ============================================================================

-!generate_reports(SessionID)[source(Requester)] <-
    .print("[reportAgent] ERROR: No se pudieron generar los reportes");
    .print("[reportAgent] Posibles causas:");
    .print("[reportAgent]   - No hay resultados de técnicas");
    .print("[reportAgent]   - Error de escritura en disco");
    .send(Requester, achieve, reports_generated(false, [])).

-!generate_json_report(SessionID) <-
    .print("[reportAgent] ERROR: Falló generación de JSON").

-!generate_navigator_layer(SessionID) <-
    .print("[reportAgent] ERROR: Falló generación de Navigator layer").

-!generate_html_report(SessionID) <-
    .print("[reportAgent] ERROR: Falló generación de HTML").

-!generate_markdown_report(SessionID) <-
    .print("[reportAgent] ERROR: Falló generación de Markdown").
