// ============================================================================
// AGENTE AUTÓNOMO: reconAgent_autonomous.asl
// VERSIÓN: 3.0.0
// ============================================================================
//
// FILOSOFÍA BDI AUTÓNOMA
// ============================================================================
//
// Este agente implementa el paradigma BDI de forma AUTÓNOMA:
//
//   1. NO espera instrucciones de un coordinador
//   2. OBSERVA el entorno continuamente
//   3. RAZONA sobre qué hacer basándose en sus beliefs
//   4. ACTÚA cuando las condiciones son apropiadas
//   5. COMPARTE conocimiento con otros agentes (no recibe órdenes)
//
// La "inteligencia" emerge de:
//   - Reglas de contexto (cuándo activar cada plan)
//   - Beliefs que se actualizan del entorno
//   - Goals que surgen de la situación, no de comandos
//
// ============================================================================
// CICLO DE RAZONAMIENTO AUTÓNOMO
// ============================================================================
//
//   ┌─────────────────────────────────────────────────────────┐
//   │                    CICLO BDI                            │
//   │                                                         │
//   │  ┌─────────┐    ┌─────────┐    ┌─────────┐             │
//   │  │ PERCIBIR│───▶│ RAZONAR │───▶│  ACTUAR │             │
//   │  │         │    │         │    │         │             │
//   │  │Actualiza│    │Selecciona    │Ejecuta  │             │
//   │  │beliefs  │    │intención│    │plan     │             │
//   │  └─────────┘    └─────────┘    └─────────┘             │
//   │       ▲                              │                  │
//   │       └──────────────────────────────┘                  │
//   │              (nuevo ciclo)                              │
//   └─────────────────────────────────────────────────────────┘
//
// ============================================================================

// ============================================================================
// BELIEFS INICIALES - Estado del mundo conocido por el agente
// ============================================================================
//
// Los beliefs representan lo que el agente CREE que es verdad.
// Se actualizan mediante:
//   1. Percepción del entorno (sensores)
//   2. Comunicación de otros agentes
//   3. Inferencia de sus propias acciones
//

// Mi ubicación en la red (inicialmente desconocida)
my_location(unknown).
location_known(false).

// Estado del reconocimiento
network_scanned(false).
hosts_discovered([]).

// Estado de la misión
mission_active(true).
mission_phase(initial).

// Conocimiento compartido (puede venir de otros agentes)
// Formato: shared_knowledge(Source, Type, Data)


// ============================================================================
// DESIRES (GOALS DECLARATIVOS)
// ============================================================================
//
// Los desires son estados que el agente QUIERE alcanzar.
// No son instrucciones - son objetivos propios del agente.
//
// En AgentSpeak, los desires se expresan como goals iniciales
// que el agente intentará alcanzar autónomamente.
//

// DESIRE PRINCIPAL: Conocer completamente mi entorno de red
// Este goal se activa automáticamente al iniciar
!know_my_environment.


// ============================================================================
// PLAN: !know_my_environment
// ============================================================================
//
// GOAL AUTÓNOMO: Conocer el entorno de red
//
// LÓGICA DE ACTIVACIÓN:
//   - Se activa al inicio del agente
//   - NO requiere mensaje de ningún coordinador
//   - El agente DECIDE por sí mismo que necesita conocer su entorno
//
// RAZONAMIENTO:
//   "Soy un agente de reconocimiento. Mi propósito es conocer el entorno.
//    Para cumplir mi propósito, primero debo saber dónde estoy."
//
// ============================================================================

+!know_my_environment
    : mission_active(true)          // Contexto: misión está activa
    & location_known(false)         // Contexto: aún no sé dónde estoy
    <-
    .print("═══════════════════════════════════════════════════════════");
    .print("[reconAgent] RAZONAMIENTO AUTÓNOMO:");
    .print("[reconAgent]   Belief: No conozco mi ubicación");
    .print("[reconAgent]   Desire: Conocer mi entorno");
    .print("[reconAgent]   Intention: Primero, identificar mi ubicación");
    .print("═══════════════════════════════════════════════════════════");

    // Adoptar sub-goal de forma autónoma
    !identify_my_location.


// Plan alternativo: Ya conozco mi ubicación, continuar con escaneo
+!know_my_environment
    : mission_active(true)
    & location_known(true)          // Ya sé dónde estoy
    & network_scanned(false)        // Pero no he escaneado la red
    <-
    .print("[reconAgent] RAZONAMIENTO:");
    .print("[reconAgent]   Belief: Conozco mi ubicación, red no escaneada");
    .print("[reconAgent]   Intention: Escanear la red");

    ?my_location(MyIP);
    !scan_my_network(MyIP).


// Plan: Misión completada
+!know_my_environment
    : location_known(true)
    & network_scanned(true)
    <-
    .print("[reconAgent] RAZONAMIENTO:");
    .print("[reconAgent]   Beliefs: Ubicación conocida, red escaneada");
    .print("[reconAgent]   Conclusión: Reconocimiento básico completo");

    // Compartir conocimiento con quien lo necesite (no reportar a un jefe)
    !share_reconnaissance_results.


// ============================================================================
// PLAN: !identify_my_location (T1016)
// ============================================================================
//
// AUTONOMÍA: Este plan se ejecuta porque el agente DECIDIÓ que lo necesita,
// no porque alguien se lo ordenó.
//
// ============================================================================

+!identify_my_location
    : location_known(false)
    <-
    .print("");
    .print("[reconAgent] ══ EJECUTANDO T1016 (Decisión Autónoma) ══");
    .print("[reconAgent] Razón: Necesito conocer mi posición para operar");

    // Ejecutar técnica
    NetworkInfo = .whoami_t1016;

    // Extraer información
    .extract_field(NetworkInfo, "ip", IP);
    .extract_field(NetworkInfo, "network", Network);
    .extract_field(NetworkInfo, "gateway", Gateway);

    // ACTUALIZAR MIS BELIEFS basado en lo que percibí
    -+my_location(IP);
    -+my_network(Network);
    -+my_gateway(Gateway);
    -+location_known(true);

    .print("[reconAgent] Beliefs actualizados:");
    .print("[reconAgent]   my_location =", IP);
    .print("[reconAgent]   my_network =", Network);

    // Registrar para reporting (auto-documentación, no reporte a jefe)
    .log_technique_result("T1016", "self", true, NetworkInfo, "info");

    // CONTINUAR RAZONANDO - el ciclo BDI continúa automáticamente
    // Al actualizar location_known(true), el agente re-evaluará sus goals
    !know_my_environment.


// ============================================================================
// PLAN: !scan_my_network (T1595.001)
// ============================================================================
//
// CONTEXTO DE ACTIVACIÓN:
//   - Solo se activa si location_known(true) Y network_scanned(false)
//   - El agente llegó aquí por su propio razonamiento
//
// ============================================================================

+!scan_my_network(BaseIP)
    : network_scanned(false)
    & location_known(true)
    <-
    .print("");
    .print("[reconAgent] ══ EJECUTANDO T1595.001 (Decisión Autónoma) ══");
    .print("[reconAgent] Razón: Conozco mi ubicación, debo mapear la red");

    // Ejecutar escaneo
    ScanResult = .network_scan_t1595_001(BaseIP);

    .extract_field(ScanResult, "success", Success);
    .extract_field(ScanResult, "count", HostCount);
    .extract_field(ScanResult, "hosts", Hosts);

    // ACTUALIZAR BELIEFS
    -+network_scanned(true);
    -+hosts_discovered(Hosts);
    -+hosts_count(HostCount);

    .print("[reconAgent] Beliefs actualizados:");
    .print("[reconAgent]   network_scanned = true");
    .print("[reconAgent]   hosts_count =", HostCount);

    .log_technique_result("T1595.001", BaseIP, Success, ScanResult, "low");

    // Continuar ciclo de razonamiento
    !know_my_environment.


// ============================================================================
// PLAN: !share_reconnaissance_results
// ============================================================================
//
// COMPARTIR vs REPORTAR:
//   - En arquitectura centralizada: "Reporto al jefe"
//   - En arquitectura autónoma: "Comparto conocimiento disponible"
//
// La diferencia es que CUALQUIER agente puede pedir el conocimiento,
// no solo un "coordinador". El conocimiento es un recurso compartido.
//
// ============================================================================

+!share_reconnaissance_results
    <-
    .print("");
    .print("[reconAgent] ══ COMPARTIENDO CONOCIMIENTO ══");
    .print("[reconAgent] Mis beliefs están disponibles para otros agentes");

    ?my_location(IP);
    ?my_network(Network);
    ?hosts_discovered(Hosts);

    // Broadcast de conocimiento (cualquiera puede escuchar)
    .broadcast(tell, reconnaissance_data(IP, Network, Hosts));

    // El agente puede ahora:
    // 1. Esperar nuevos eventos
    // 2. Re-evaluar si hay más que hacer
    // 3. Responder a solicitudes de otros agentes

    !monitor_environment.


// ============================================================================
// PLAN: !monitor_environment (Ciclo Continuo)
// ============================================================================
//
// AUTONOMÍA CONTINUA:
//   Un agente verdaderamente autónomo no "termina" - continúa monitoreando
//   y reaccionando a cambios en el entorno.
//
// ============================================================================

+!monitor_environment
    : mission_active(true)
    <-
    .print("[reconAgent] Entrando en modo de monitoreo autónomo...");

    // Esperar un tiempo antes de re-evaluar
    .wait(5000);

    // Verificar si hay cambios en el entorno
    !check_environment_changes.


+!check_environment_changes
    <-
    // Verificar si la red cambió
    CurrentInfo = .whoami_t1016;
    .extract_field(CurrentInfo, "ip", CurrentIP);

    ?my_location(StoredIP);

    if (CurrentIP \== StoredIP) {
        .print("[reconAgent] ¡CAMBIO DETECTADO! Mi IP cambió");
        .print("[reconAgent]   Anterior:", StoredIP);
        .print("[reconAgent]   Actual:", CurrentIP);

        // Reiniciar reconocimiento
        -+location_known(false);
        -+network_scanned(false);
        !know_my_environment
    } else {
        // Sin cambios, continuar monitoreando
        !monitor_environment
    }.


// ============================================================================
// REACCIÓN A EVENTOS EXTERNOS
// ============================================================================
//
// Los agentes autónomos también REACCIONAN a eventos del entorno.
// Esto es diferente a recibir órdenes - es percibir y responder.
//
// ============================================================================

// Reaccionar cuando otro agente solicita información
+?reconnaissance_data(IP, Network, Hosts)[source(Requester)]
    <-
    .print("[reconAgent] Agente", Requester, "solicita mis datos");
    ?my_location(IP);
    ?my_network(Network);
    ?hosts_discovered(Hosts).


// Reaccionar cuando se detecta un nuevo host (evento del entorno)
+new_host_detected(IP)[source(percept)]
    : network_scanned(true)
    <-
    .print("[reconAgent] ¡Nuevo host detectado!", IP);
    .print("[reconAgent] Actualizando beliefs...");

    ?hosts_discovered(CurrentHosts);
    .list_add(CurrentHosts, IP, UpdatedHosts);
    -+hosts_discovered(UpdatedHosts).


// ============================================================================
// MANEJO DE FALLOS (Auto-recuperación)
// ============================================================================
//
// Un agente autónomo debe manejar sus propios fallos sin depender
// de un coordinador que le diga qué hacer.
//
// ============================================================================

-!identify_my_location
    <-
    .print("[reconAgent] FALLO: No pude identificar mi ubicación");
    .print("[reconAgent] DECISIÓN AUTÓNOMA: Reintentar en 10 segundos");
    .wait(10000);
    !identify_my_location.


-!scan_my_network(IP)
    <-
    .print("[reconAgent] FALLO: Escaneo de red falló");
    .print("[reconAgent] DECISIÓN AUTÓNOMA: Intentar con método alternativo");
    // Podría intentar ARP scan en lugar de ping sweep
    !try_alternative_scan(IP).


+!try_alternative_scan(IP)
    <-
    .print("[reconAgent] Intentando escaneo ARP...");
    // Implementar método alternativo
    ScanResult = .network_scan_arp(IP);
    // ... continuar lógica
    .
