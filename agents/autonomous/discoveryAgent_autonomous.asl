// ============================================================================
// AGENTE AUTÓNOMO: discoveryAgent_autonomous.asl
// VERSIÓN: 3.0.0
// ============================================================================
//
// PRINCIPIO DE AUTONOMÍA
// ============================================================================
//
// Este agente NO espera que alguien le diga "ahora haz discovery".
// En cambio:
//   1. OBSERVA el entorno (¿hay targets disponibles?)
//   2. RAZONA (¿tengo la información que necesito para operar?)
//   3. ACTÚA cuando las condiciones son apropiadas
//
// La "inteligencia" está en las REGLAS DE CONTEXTO de cada plan.
//
// ============================================================================

// ============================================================================
// BELIEFS INICIALES
// ============================================================================

// Estado del conocimiento
targets_available(false).
targets_list([]).

// Estado de mis tareas
services_discovered(false).
os_detected(false).

// Mi propósito
my_purpose(discover_network_details).
ready_to_work(true).


// ============================================================================
// GOAL INICIAL - Se activa solo, sin órdenes
// ============================================================================

!fulfill_my_purpose.


// ============================================================================
// PLAN: !fulfill_my_purpose
// ============================================================================
//
// RAZONAMIENTO AUTÓNOMO:
//   "Mi propósito es descubrir detalles de la red. Para hacerlo,
//    necesito targets. Voy a verificar si hay targets disponibles."
//
// ============================================================================

+!fulfill_my_purpose
    : ready_to_work(true)
    & targets_available(false)
    <-
    .print("═══════════════════════════════════════════════════════════");
    .print("[discoveryAgent] RAZONAMIENTO AUTÓNOMO:");
    .print("[discoveryAgent]   Mi propósito: Descubrir detalles de red");
    .print("[discoveryAgent]   Estado: No tengo targets");
    .print("[discoveryAgent]   Decisión: Buscar targets disponibles");
    .print("═══════════════════════════════════════════════════════════");

    !acquire_targets.


// Tengo targets, pero no he descubierto servicios
+!fulfill_my_purpose
    : targets_available(true)
    & services_discovered(false)
    <-
    .print("[discoveryAgent] RAZONAMIENTO:");
    .print("[discoveryAgent]   Tengo targets, servicios no descubiertos");
    .print("[discoveryAgent]   Decisión: Ejecutar T1046");

    !discover_services_autonomously.


// Servicios descubiertos, pero no OS
+!fulfill_my_purpose
    : targets_available(true)
    & services_discovered(true)
    & os_detected(false)
    <-
    .print("[discoveryAgent] RAZONAMIENTO:");
    .print("[discoveryAgent]   Servicios conocidos, OS desconocido");
    .print("[discoveryAgent]   Decisión: Ejecutar T1082");

    !detect_os_autonomously.


// Todo completado
+!fulfill_my_purpose
    : services_discovered(true)
    & os_detected(true)
    <-
    .print("[discoveryAgent] RAZONAMIENTO:");
    .print("[discoveryAgent]   Discovery completo");
    .print("[discoveryAgent]   Decisión: Compartir y monitorear");

    !share_discovery_knowledge;
    !monitor_for_changes.


// ============================================================================
// PLAN: !acquire_targets
// ============================================================================
//
// INTERACCIÓN AUTÓNOMA CON OTROS AGENTES:
//   No pido permiso a un jefe. Busco el conocimiento donde esté disponible.
//
// ============================================================================

+!acquire_targets
    <-
    .print("[discoveryAgent] Buscando targets...");

    // Opción 1: Verificar si existe archivo de targets (del entorno)
    Targets = .load_targets;
    Count = .list_length(Targets);

    if (Count > 0) {
        .print("[discoveryAgent]   Encontré", Count, "targets en el entorno");
        -+targets_list(Targets);
        -+targets_available(true);
        !fulfill_my_purpose
    } else {
        // Opción 2: Preguntar a otros agentes si tienen conocimiento
        .print("[discoveryAgent]   No hay targets. Consultando otros agentes...");
        .broadcast(askOne, reconnaissance_data(_, _, Hosts));

        // Esperar respuesta
        .wait(3000);

        // Verificar si alguien respondió
        if (reconnaissance_data(_, _, ReceivedHosts)[source(_)]) {
            .print("[discoveryAgent]   Recibí datos de reconocimiento");
            -+targets_list(ReceivedHosts);
            -+targets_available(true);
            !fulfill_my_purpose
        } else {
            .print("[discoveryAgent]   Sin targets disponibles. Esperando...");
            .wait(5000);
            !acquire_targets
        }
    }.


// ============================================================================
// PLAN: !discover_services_autonomously (T1046)
// ============================================================================

+!discover_services_autonomously
    : targets_available(true)
    <-
    .print("");
    .print("[discoveryAgent] ══ EJECUTANDO T1046 (Decisión Autónoma) ══");

    ?targets_list(Targets);
    .print("[discoveryAgent] Analizando", .list_length(Targets), "targets");

    ServiceResult = .service_scan_t1046("all");

    .extract_field(ServiceResult, "success", Success);
    .extract_field(ServiceResult, "total_services", Count);
    .extract_field(ServiceResult, "services", Services);

    // Actualizar beliefs
    -+services_discovered(true);
    -+discovered_services(Services);
    -+service_count(Count);

    .print("[discoveryAgent] Beliefs actualizados:");
    .print("[discoveryAgent]   services_discovered = true");
    .print("[discoveryAgent]   service_count =", Count);

    .log_technique_result("T1046", "autonomous", Success, ServiceResult, "low");

    // Continuar razonamiento
    !fulfill_my_purpose.


// ============================================================================
// PLAN: !detect_os_autonomously (T1082)
// ============================================================================

+!detect_os_autonomously
    : services_discovered(true)
    <-
    .print("");
    .print("[discoveryAgent] ══ EJECUTANDO T1082 (Decisión Autónoma) ══");

    OSResult = .os_detect_t1082;

    .extract_field(OSResult, "success", Success);
    .extract_field(OSResult, "os_detected", Count);
    .extract_field(OSResult, "results", Results);

    // Actualizar beliefs
    -+os_detected(true);
    -+os_results(Results);

    .print("[discoveryAgent] Beliefs actualizados:");
    .print("[discoveryAgent]   os_detected = true");

    .log_technique_result("T1082", "autonomous", Success, OSResult, "low");

    // Continuar razonamiento
    !fulfill_my_purpose.


// ============================================================================
// PLAN: !share_discovery_knowledge
// ============================================================================

+!share_discovery_knowledge
    <-
    .print("[discoveryAgent] Compartiendo conocimiento de discovery...");

    ?discovered_services(Services);
    ?os_results(OSInfo);

    // Broadcast - cualquiera puede usar esta información
    .broadcast(tell, discovery_complete(Services, OSInfo)).


// ============================================================================
// PLAN: !monitor_for_changes
// ============================================================================

+!monitor_for_changes
    <-
    .print("[discoveryAgent] Monitoreando cambios en la red...");
    .wait(30000);  // Cada 30 segundos

    // Verificar si hay nuevos targets
    NewTargets = .load_targets;
    ?targets_list(OldTargets);

    if (.list_length(NewTargets) > .list_length(OldTargets)) {
        .print("[discoveryAgent] ¡Nuevos targets detectados!");
        -+targets_list(NewTargets);
        -+services_discovered(false);  // Re-escanear
        !fulfill_my_purpose
    } else {
        !monitor_for_changes
    }.


// ============================================================================
// REACCIONES A EVENTOS
// ============================================================================

// Cuando reconAgent comparte nuevos datos
+reconnaissance_data(IP, Network, Hosts)[source(Sender)]
    : Sender \== self
    <-
    .print("[discoveryAgent] Recibí datos de", Sender);
    -+targets_list(Hosts);
    -+targets_available(true);

    // Si estaba esperando targets, continuar
    !fulfill_my_purpose.


// Responder a consultas de otros agentes
+?discovery_data(Services, OS)[source(Requester)]
    <-
    ?discovered_services(Services);
    ?os_results(OS).


// ============================================================================
// AUTO-RECUPERACIÓN
// ============================================================================

-!discover_services_autonomously
    <-
    .print("[discoveryAgent] FALLO en T1046. Reintentando...");
    .wait(5000);
    !discover_services_autonomously.

-!detect_os_autonomously
    <-
    .print("[discoveryAgent] FALLO en T1082 (¿privilegios root?)");
    .print("[discoveryAgent] Continuando sin detección de OS");
    -+os_detected(true);  // Marcar como intentado
    -+os_results([]);
    !fulfill_my_purpose.
