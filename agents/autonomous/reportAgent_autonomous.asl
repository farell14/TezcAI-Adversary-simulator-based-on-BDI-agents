// ============================================================================
// AGENTE AUTÓNOMO: reportAgent_autonomous.asl
// VERSIÓN: 3.0.0
// ============================================================================
//
// COMPORTAMIENTO AUTÓNOMO DE REPORTING
// ============================================================================
//
// Este agente NO espera que le digan "genera el reporte".
// En cambio, OBSERVA el estado de la simulación y DECIDE cuándo generar
// reportes basándose en sus propias reglas.
//
// Triggers autónomos:
//   1. Cuando hay suficientes resultados acumulados
//   2. Cuando la simulación parece completa
//   3. Periódicamente (reportes incrementales)
//   4. Cuando otro agente solicita un reporte
//
// ============================================================================

// ============================================================================
// BELIEFS INICIALES
// ============================================================================

// Umbrales para decisiones autónomas
min_results_for_report(3).          // Mínimo de técnicas para generar reporte
report_interval(60000).             // Intervalo para reportes periódicos (ms)

// Estado del conocimiento
collected_results([]).
results_count(0).
last_report_time(0).

// Estado de agentes observados
recon_complete(false).
discovery_complete(false).

// Mi propósito
my_purpose(document_findings).
actively_collecting(true).


// ============================================================================
// GOAL INICIAL
// ============================================================================

!start_autonomous_reporting.


// ============================================================================
// PLAN: !start_autonomous_reporting
// ============================================================================
//
// El agente de reporting opera en un ciclo continuo:
//   1. Recolecta resultados de técnicas
//   2. Decide si es momento de generar reporte
//   3. Genera reportes cuando es apropiado
//   4. Vuelve a monitorear
//
// ============================================================================

+!start_autonomous_reporting
    <-
    .print("═══════════════════════════════════════════════════════════");
    .print("[reportAgent] MODO AUTÓNOMO INICIADO");
    .print("[reportAgent]   Propósito: Documentar hallazgos");
    .print("[reportAgent]   Estrategia: Observar, decidir, generar");
    .print("═══════════════════════════════════════════════════════════");

    // Iniciar ciclo de monitoreo
    !monitor_and_collect.


// ============================================================================
// PLAN: !monitor_and_collect
// ============================================================================
//
// CICLO PRINCIPAL DE OBSERVACIÓN
//
// El agente continuamente:
//   1. Verifica si hay nuevos resultados
//   2. Escucha broadcasts de otros agentes
//   3. Decide si generar reporte
//
// ============================================================================

+!monitor_and_collect
    : actively_collecting(true)
    <-
    // Cargar resultados del entorno
    Results = .load_session_results("current");
    NewCount = .list_length(Results);

    ?results_count(OldCount);

    if (NewCount > OldCount) {
        .print("[reportAgent] Nuevos resultados detectados:", NewCount - OldCount);
        -+collected_results(Results);
        -+results_count(NewCount);

        // Evaluar si generar reporte
        !evaluate_report_need
    };

    // Esperar antes del siguiente ciclo
    .wait(5000);
    !monitor_and_collect.


// ============================================================================
// PLAN: !evaluate_report_need
// ============================================================================
//
// DECISIÓN AUTÓNOMA: ¿Debo generar un reporte ahora?
//
// Criterios:
//   1. ¿Hay suficientes resultados?
//   2. ¿Ha pasado suficiente tiempo desde el último reporte?
//   3. ¿La simulación parece completa?
//
// ============================================================================

+!evaluate_report_need
    <-
    ?results_count(Count);
    ?min_results_for_report(MinResults);
    ?recon_complete(ReconDone);
    ?discovery_complete(DiscoveryDone);

    .print("[reportAgent] EVALUANDO necesidad de reporte:");
    .print("[reportAgent]   Resultados:", Count);
    .print("[reportAgent]   Recon completo:", ReconDone);
    .print("[reportAgent]   Discovery completo:", DiscoveryDone);

    // Criterio 1: Simulación completa
    if (ReconDone & DiscoveryDone) {
        .print("[reportAgent]   DECISIÓN: Simulación completa → Generar reporte final");
        !generate_final_report
    } else {
        // Criterio 2: Suficientes resultados para reporte incremental
        if (Count >= MinResults) {
            .print("[reportAgent]   DECISIÓN: Suficientes resultados → Reporte incremental");
            !generate_incremental_report
        } else {
            .print("[reportAgent]   DECISIÓN: Insuficientes datos → Continuar recolectando")
        }
    }.


// ============================================================================
// PLAN: !generate_final_report
// ============================================================================

+!generate_final_report
    <-
    .print("");
    .print("[reportAgent] ══ GENERANDO REPORTE FINAL (Decisión Autónoma) ══");

    ?collected_results(Results);
    Metrics = .calculate_metrics(Results);

    SessionID = .generate_session_id;

    // Generar todos los formatos
    JsonFile = .generate_json_report(SessionID, Results, Metrics);
    NavFile = .generate_navigator_layer(SessionID, Results);
    HtmlFile = .generate_html_report(SessionID, Results, Metrics);
    MdFile = .generate_markdown_report(SessionID, Results, Metrics);

    .print("[reportAgent] Reportes generados:");
    .print("[reportAgent]   →", JsonFile);
    .print("[reportAgent]   →", NavFile);
    .print("[reportAgent]   →", HtmlFile);
    .print("[reportAgent]   →", MdFile);

    // Notificar (broadcast) que los reportes están listos
    .broadcast(tell, reports_available(SessionID, [JsonFile, NavFile, HtmlFile, MdFile]));

    // Actualizar estado
    .current_time(Now);
    -+last_report_time(Now);
    -+actively_collecting(false).


// ============================================================================
// PLAN: !generate_incremental_report
// ============================================================================

+!generate_incremental_report
    <-
    .print("");
    .print("[reportAgent] ══ GENERANDO REPORTE INCREMENTAL ══");

    ?collected_results(Results);
    Metrics = .calculate_metrics(Results);

    SessionID = .generate_session_id;

    // Solo JSON para reportes incrementales
    JsonFile = .generate_json_report(SessionID, Results, Metrics);

    .print("[reportAgent] Reporte incremental:", JsonFile);

    .current_time(Now);
    -+last_report_time(Now).


// ============================================================================
// REACCIONES A EVENTOS DE OTROS AGENTES
// ============================================================================
//
// COMUNICACIÓN ENTRE PARES (no jerárquica)
//

// Cuando reconAgent completa
+reconnaissance_data(IP, Network, Hosts)[source(Sender)]
    <-
    .print("[reportAgent] Detecté que", Sender, "completó reconocimiento");
    -+recon_complete(true);
    !evaluate_report_need.


// Cuando discoveryAgent completa
+discovery_complete(Services, OSInfo)[source(Sender)]
    <-
    .print("[reportAgent] Detecté que", Sender, "completó discovery");
    -+discovery_complete(true);
    !evaluate_report_need.


// Responder a solicitudes de reporte
+!generate_report_now[source(Requester)]
    <-
    .print("[reportAgent] Agente", Requester, "solicitó reporte");
    !generate_final_report.


// Responder a consultas sobre estado
+?report_status(LastTime, Count)[source(Requester)]
    <-
    ?last_report_time(LastTime);
    ?results_count(Count).


// ============================================================================
// AUTO-RECUPERACIÓN
// ============================================================================

-!generate_final_report
    <-
    .print("[reportAgent] FALLO generando reporte. Reintentando...");
    .wait(5000);
    !generate_final_report.

-!monitor_and_collect
    <-
    .print("[reportAgent] Error en monitoreo. Reiniciando...");
    .wait(5000);
    !monitor_and_collect.
