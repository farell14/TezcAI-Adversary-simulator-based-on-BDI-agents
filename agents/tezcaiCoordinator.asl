// ============================================================================
// AGENTE: tezcaiCoordinator.asl
// VERSIÓN: 2.0.0
// ============================================================================
//
// DESCRIPCIÓN:
//   Agente coordinador principal del simulador TezcAI. Implementa el patrón
//   BDI (Belief-Desire-Intention) para orquestar la simulación de adversario
//   siguiendo el framework MITRE ATT&CK y la metodología PTES.
//
// ============================================================================
// ARQUITECTURA BDI
// ============================================================================
//
// BELIEFS (Creencias):
//   - Estado actual de la simulación
//   - Información descubierta sobre el objetivo
//   - Resultados de técnicas ejecutadas
//   - Fase actual del pentesting
//
// DESIRES (Deseos):
//   - Completar la simulación exitosamente
//   - Descubrir información del objetivo
//   - Ejecutar técnicas MITRE ATT&CK
//   - Generar reportes
//
// INTENTIONS (Intenciones):
//   - Planes concretos para lograr cada deseo
//   - Coordinación con agentes especializados
//   - Secuenciación de fases de pentesting
//
// ============================================================================
// FLUJO DE EJECUCIÓN
// ============================================================================
//
//   [INICIO]
//       │
//       ▼
//   !start ──────────────────────────────────────────┐
//       │                                            │
//       ▼                                            │
//   !init_session ───► Crea sesión de simulación     │
//       │                                            │
//       ▼                                            │
//   !phase_reconnaissance ───► Delega a reconAgent   │
//       │                                            │
//       ▼                                            │
//   !phase_discovery ───► Delega a discoveryAgent    │
//       │                                            │
//       ▼                                            │
//   !phase_reporting ───► Delega a reportAgent       │
//       │                                            │
//       ▼                                            │
//   [FIN]
//
// ============================================================================

// ============================================================================
// BELIEFS INICIALES
// ============================================================================
//
// Las creencias iniciales definen el estado base del agente antes de comenzar.
// En BDI, los beliefs representan el conocimiento del agente sobre su entorno.
//

// Estado de la simulación: pendiente, en_progreso, completado, error
simulation_state(pending).

// Fase actual del pentesting según metodología PTES
current_phase(none).

// Objetivo de la simulación (se actualiza dinámicamente)
target(unknown).

// Sesión actual (se genera al iniciar)
session_id(none).

// Técnicas MITRE ATT&CK disponibles por táctica
// Formato: available_technique(TechniqueID, TacticID, Name)
available_technique("T1595", "TA0043", "Active Scanning").
available_technique("T1595.001", "TA0043", "Scanning IP Blocks").
available_technique("T1595.002", "TA0043", "Vulnerability Scanning").
available_technique("T1016", "TA0007", "System Network Configuration Discovery").
available_technique("T1018", "TA0007", "Remote System Discovery").
available_technique("T1046", "TA0007", "Network Service Discovery").
available_technique("T1082", "TA0007", "System Information Discovery").

// Fases del pentesting según PTES/SANS
pentest_phase("P1", "Pre-engagement").
pentest_phase("P2", "Reconnaissance").
pentest_phase("P3", "Scanning").
pentest_phase("P4", "Vulnerability Analysis").
pentest_phase("P5", "Exploitation").
pentest_phase("P6", "Post-Exploitation").
pentest_phase("P7", "Reporting").


// ============================================================================
// GOAL INICIAL: !start
// ============================================================================
//
// El goal inicial se activa automáticamente cuando el agente inicia.
// Representa el DESEO principal: ejecutar una simulación completa.
//
// LÓGICA BDI:
//   - Desire: Completar simulación de adversario
//   - Intention: Ejecutar secuencia de fases de pentesting
//
!start.

+!start <-
    .print("╔══════════════════════════════════════════════════════════════╗");
    .print("║  TezcAI Coordinator - Adversary Simulator                    ║");
    .print("║  Framework: MITRE ATT&CK | Methodology: PTES                 ║");
    .print("╚══════════════════════════════════════════════════════════════╝");
    .print("");
    .print("[Coordinator] Iniciando simulación de adversario...");

    // Actualizar belief de estado
    -+simulation_state(in_progress);

    // Iniciar sesión de simulación
    !init_session.


// ============================================================================
// PLAN: !init_session
// ============================================================================
//
// Inicializa una nueva sesión de simulación. Genera un ID único y prepara
// el entorno para la ejecución de técnicas.
//
// LÓGICA BDI:
//   - Belief Update: Establece session_id y target
//   - Este plan es un SUB-GOAL del goal principal !start
//

+!init_session <-
    .print("[Coordinator] Inicializando sesión de simulación...");

    // Llamar a acción externa para crear sesión
    // La acción .create_session genera un ID único y prepara archivos
    SessionID = .create_session("TezcAI Adversary Simulation");

    // Actualizar belief con el ID de sesión
    -+session_id(SessionID);
    .print("[Coordinator] Sesión creada:", SessionID);

    // Iniciar fase de reconocimiento
    !phase_reconnaissance.


// ============================================================================
// PLAN: !phase_reconnaissance
// ============================================================================
//
// Ejecuta la fase de RECONNAISSANCE (TA0043) del framework MITRE ATT&CK.
// Esta fase corresponde a P2 en la metodología PTES.
//
// TÉCNICAS EJECUTADAS:
//   - T1016: System Network Configuration Discovery (identificar ubicación)
//
// LÓGICA BDI:
//   - Desire: Obtener información inicial sobre el entorno
//   - Intention: Delegar a reconAgent la ejecución de técnicas
//   - Belief Update: Actualiza current_phase y espera resultados
//
// COMUNICACIÓN INTER-AGENTE:
//   - Envía mensaje 'achieve' a reconAgent para ejecutar técnicas
//   - Espera respuesta con resultados vía mensaje 'tell'
//

+!phase_reconnaissance <-
    .print("");
    .print("═══════════════════════════════════════════════════════════════");
    .print("[Coordinator] FASE: Reconnaissance (MITRE ATT&CK TA0043)");
    .print("[Coordinator] Metodología PTES: P2 - Reconnaissance");
    .print("═══════════════════════════════════════════════════════════════");

    // Actualizar belief de fase actual
    -+current_phase(reconnaissance);

    // Delegar al agente de reconocimiento
    // El mensaje 'achieve' indica que queremos que el agente logre un goal
    .print("[Coordinator] Delegando a reconAgent...");
    .send(reconAgent, achieve, identify_location).


// ============================================================================
// PLAN: Recibir ubicación del reconAgent
// ============================================================================
//
// Este plan se activa cuando reconAgent envía la ubicación identificada.
// Es un TRIGGER reactivo que responde a la comunicación inter-agente.
//
// PATRÓN BDI:
//   +!goal[source(Agent)] <- plan
//   - Se activa cuando Agent envía un 'achieve' para este goal
//
// LÓGICA:
//   - Recibe IP del agente
//   - Actualiza belief del target
//   - Continúa con el escaneo de red
//

+!location_identified(IP)[source(reconAgent)] <-
    .print("[Coordinator] Ubicación recibida de reconAgent:", IP);

    // Actualizar belief del objetivo
    -+target(IP);

    // Solicitar escaneo de red al reconAgent
    .print("[Coordinator] Solicitando escaneo de red...");
    .send(reconAgent, achieve, scan_network(IP)).


// ============================================================================
// PLAN: Recibir resultados del escaneo de red
// ============================================================================
//
// Se activa cuando reconAgent completa el escaneo de red.
// Transiciona a la siguiente fase (Discovery).
//
// LÓGICA BDI:
//   - Belief: network_scanned(true/false, HostCount)
//   - Desire: Si exitoso, continuar con Discovery
//   - Intention: Ejecutar !phase_discovery
//

+!network_scan_complete(Success, HostCount)[source(reconAgent)] <-
    .print("[Coordinator] Escaneo de red completado");
    .print("[Coordinator] Éxito:", Success, "| Hosts encontrados:", HostCount);

    // Agregar belief sobre el resultado
    +network_scanned(Success, HostCount);

    // Si fue exitoso y hay hosts, continuar con discovery
    if (Success == true & HostCount > 0) {
        .print("[Coordinator] Continuando con fase de Discovery...");
        !phase_discovery
    } else {
        .print("[Coordinator] No se encontraron hosts. Finalizando...");
        !phase_reporting
    }.


// ============================================================================
// PLAN: !phase_discovery
// ============================================================================
//
// Ejecuta la fase de DISCOVERY (TA0007) del framework MITRE ATT&CK.
// Corresponde a P3 (Scanning & Enumeration) en PTES.
//
// TÉCNICAS EJECUTADAS:
//   - T1046: Network Service Discovery
//   - T1082: System Information Discovery
//
// LÓGICA BDI:
//   - Desire: Enumerar servicios y sistemas en la red
//   - Intention: Delegar a discoveryAgent
//

+!phase_discovery <-
    .print("");
    .print("═══════════════════════════════════════════════════════════════");
    .print("[Coordinator] FASE: Discovery (MITRE ATT&CK TA0007)");
    .print("[Coordinator] Metodología PTES: P3 - Scanning & Enumeration");
    .print("═══════════════════════════════════════════════════════════════");

    // Actualizar belief de fase
    -+current_phase(discovery);

    // Delegar al agente de descubrimiento
    .print("[Coordinator] Delegando a discoveryAgent...");
    .send(discoveryAgent, achieve, discover_services).


// ============================================================================
// PLAN: Recibir resultados de Discovery
// ============================================================================
//
// Se activa cuando discoveryAgent completa el descubrimiento de servicios.
//

+!discovery_complete(Success, ServiceCount)[source(discoveryAgent)] <-
    .print("[Coordinator] Descubrimiento completado");
    .print("[Coordinator] Éxito:", Success, "| Servicios:", ServiceCount);

    // Agregar belief
    +services_discovered(Success, ServiceCount);

    // Solicitar detección de OS
    .print("[Coordinator] Solicitando detección de OS...");
    .send(discoveryAgent, achieve, detect_os).


// ============================================================================
// PLAN: Recibir resultados de detección de OS
// ============================================================================

+!os_detection_complete(Success)[source(discoveryAgent)] <-
    .print("[Coordinator] Detección de OS completada:", Success);

    // Agregar belief
    +os_detected(Success);

    // Pasar a fase de reporting
    !phase_reporting.


// ============================================================================
// PLAN: !phase_reporting
// ============================================================================
//
// Ejecuta la fase de REPORTING (P7 en PTES).
// Genera reportes en múltiples formatos para visualización.
//
// LÓGICA BDI:
//   - Desire: Documentar todos los hallazgos
//   - Intention: Delegar a reportAgent para generar reportes
//

+!phase_reporting <-
    .print("");
    .print("═══════════════════════════════════════════════════════════════");
    .print("[Coordinator] FASE: Reporting");
    .print("[Coordinator] Metodología PTES: P7 - Reporting");
    .print("═══════════════════════════════════════════════════════════════");

    // Actualizar fase
    -+current_phase(reporting);

    // Obtener session_id actual
    ?session_id(SID);

    // Delegar generación de reportes
    .print("[Coordinator] Delegando a reportAgent...");
    .send(reportAgent, achieve, generate_reports(SID)).


// ============================================================================
// PLAN: Recibir confirmación de reportes
// ============================================================================

+!reports_generated(Success, Files)[source(reportAgent)] <-
    .print("[Coordinator] Reportes generados:", Success);
    .print("[Coordinator] Archivos creados:", Files);

    // Finalizar simulación
    !finalize_simulation.


// ============================================================================
// PLAN: !finalize_simulation
// ============================================================================
//
// Finaliza la sesión de simulación y muestra resumen.
//

+!finalize_simulation <-
    .print("");
    .print("╔══════════════════════════════════════════════════════════════╗");
    .print("║  SIMULACIÓN COMPLETADA                                       ║");
    .print("╚══════════════════════════════════════════════════════════════╝");

    // Actualizar estado final
    -+simulation_state(completed);
    -+current_phase(finished);

    // Obtener sesión para mostrar
    ?session_id(SID);
    .print("[Coordinator] Sesión:", SID);
    .print("[Coordinator] Los reportes están disponibles en /output");
    .print("");

    // Llamar a acción para finalizar sesión
    .finalize_session(SID).


// ============================================================================
// PLANES DE MANEJO DE ERRORES
// ============================================================================
//
// En BDI, es importante manejar fallos en los planes.
// Estos planes se activan cuando un goal no puede ser alcanzado.
//

// Error en reconocimiento
-!phase_reconnaissance <-
    .print("[Coordinator] ERROR: Falló la fase de reconocimiento");
    -+simulation_state(error);
    !phase_reporting.

// Error en discovery
-!phase_discovery <-
    .print("[Coordinator] ERROR: Falló la fase de discovery");
    -+simulation_state(error);
    !phase_reporting.

// Error general
-!G <-
    .print("[Coordinator] ERROR: No se pudo completar el goal:", G);
    -+simulation_state(error).
