// ============================================================================
// AGENTE: discoveryAgent.asl
// VERSIÓN: 2.0.0
// ============================================================================
//
// DESCRIPCIÓN:
//   Agente especializado en técnicas de DISCOVERY (TA0007) del framework
//   MITRE ATT&CK. Este agente opera en la fase post-acceso inicial,
//   enumerando servicios, sistemas operativos y configuraciones.
//
// ============================================================================
// TÉCNICAS MITRE ATT&CK IMPLEMENTADAS
// ============================================================================
//
//   T1046 - Network Service Discovery
//   ├── Escanea puertos para identificar servicios
//   ├── Detecta versiones de software
//   └── Equivalente a: nmap -sV
//
//   T1082 - System Information Discovery
//   ├── Identifica sistema operativo del objetivo
//   ├── Obtiene información de versión y arquitectura
//   └── Equivalente a: nmap -O
//
//   T1018 - Remote System Discovery
//   ├── Enumera sistemas adicionales en la red
//   ├── Identifica relaciones entre sistemas
//   └── Complementa T1595.001
//
// ============================================================================
// ARQUITECTURA BDI DE ESTE AGENTE
// ============================================================================
//
// BELIEFS (Creencias):
//   - Lista de targets a analizar (heredada de reconAgent)
//   - Servicios descubiertos por host
//   - Sistemas operativos identificados
//   - Puertos abiertos y sus estados
//
// DESIRES (Deseos):
//   - Mapear completamente la superficie de ataque
//   - Identificar servicios vulnerables
//   - Determinar tipos de sistemas para selección de exploits
//
// INTENTIONS (Intenciones):
//   - Planes para cada técnica de discovery
//   - Iteración sobre múltiples targets
//   - Agregación de resultados
//
// ============================================================================
// FLUJO DE EJECUCIÓN
// ============================================================================
//
//   tezcaiCoordinator
//         │
//         │ ── achieve(discover_services) ──►┐
//         │                                  │
//         │                          ┌──────┴──────┐
//         │                          │ Cargar      │
//         │                          │ targets.json│
//         │                          └──────┬──────┘
//         │                                  │
//         │                          ┌──────┴──────┐
//         │                          │ Para cada   │
//         │                          │ target:     │
//         │                          │ T1046       │
//         │                          └──────┬──────┘
//         │                                  │
//         │ ◄── achieve(discovery_complete) ─┤
//         │                                  │
//         │ ── achieve(detect_os) ──────────►│
//         │                                  │
//         │                          ┌──────┴──────┐
//         │                          │ T1082 para  │
//         │                          │ cada target │
//         │                          └──────┬──────┘
//         │                                  │
//         │ ◄── achieve(os_detection_complete)
//
// ============================================================================

// ============================================================================
// BELIEFS INICIALES
// ============================================================================

// Estado del agente
agent_type(discovery).
agent_ready(true).

// Lista de targets (se carga desde targets.json)
targets([]).
targets_loaded(false).

// Resultados de descubrimiento
services_by_host([]).
os_by_host([]).

// Contadores
total_services(0).
total_hosts_analyzed(0).


// ============================================================================
// PLAN: !discover_services
// ============================================================================
//
// TÉCNICA: T1046 - Network Service Discovery
// TÁCTICA: Discovery (TA0007)
// FASE PTES: P3 - Scanning & Enumeration
//
// ============================================================================
// LÓGICA DEL PLAN
// ============================================================================
//
// Este plan implementa T1046 que identifica servicios de red ejecutándose
// en los hosts objetivo mediante escaneo de puertos.
//
// PROCESO DETALLADO:
//
//   1. CARGAR TARGETS
//      ├── Lee targets.json generado por reconAgent
//      ├── Parsea lista de IPs
//      └── Actualiza belief targets([...])
//
//   2. VALIDAR TARGETS
//      ├── Verifica que hay hosts para analizar
//      └── Si no hay targets, termina con éxito vacío
//
//   3. ESCANEO DE SERVICIOS
//      ├── Para cada target en la lista:
//      │   ├── Ejecuta nmap -sV -sC
//      │   ├── Detecta puertos abiertos
//      │   ├── Identifica servicios (HTTP, SSH, etc.)
//      │   └── Obtiene versiones de software
//      └── Agrega resultados incrementalmente
//
//   4. GUARDAR RESULTADOS
//      ├── Escribe services.json
//      └── Actualiza beliefs con totales
//
//   5. NOTIFICAR COORDINADOR
//      └── Envía mensaje con resumen de hallazgos
//
// ============================================================================
// INFORMACIÓN RECOPILADA
// ============================================================================
//
// Por cada servicio descubierto:
//   - Puerto y protocolo (TCP/UDP)
//   - Estado (open, filtered, closed)
//   - Nombre del servicio (http, ssh, mysql, etc.)
//   - Producto (Apache, OpenSSH, MariaDB, etc.)
//   - Versión exacta
//   - Información adicional (OS type, CPE, etc.)
//
// ============================================================================
// DETECCIÓN (Blue Team)
// ============================================================================
//
// Indicadores de esta técnica:
//   - Conexiones TCP SYN a múltiples puertos
//   - Banner grabbing en servicios
//   - Patrones de escaneo de puertos comunes
//
// Detección en logs:
//   - Firewall: múltiples conexiones rechazadas
//   - IDS: alertas de port scanning
//   - Servicios: conexiones sin completar handshake
//
// ============================================================================

+!discover_services[source(tezcaiCoordinator)] <-
    .print("");
    .print("┌──────────────────────────────────────────────────────────────┐");
    .print("│ TÉCNICA: T1046 - Network Service Discovery                  │");
    .print("│ TÁCTICA: Discovery (TA0007)                                 │");
    .print("└──────────────────────────────────────────────────────────────┘");
    .print("");

    // ─────────────────────────────────────────────────────────────────────
    // PASO 1: Cargar lista de targets
    // ─────────────────────────────────────────────────────────────────────
    // Los targets fueron guardados por reconAgent en targets.json
    // La acción .load_targets lee el archivo y retorna una lista
    //
    .print("[discoveryAgent] Cargando lista de targets...");
    TargetList = .load_targets;
    TargetCount = .list_length(TargetList);

    // Actualizar beliefs
    -+targets(TargetList);
    -+targets_loaded(true);

    .print("[discoveryAgent] Targets cargados:", TargetCount);

    // ─────────────────────────────────────────────────────────────────────
    // PASO 2: Validar que hay targets
    // ─────────────────────────────────────────────────────────────────────
    if (TargetCount == 0) {
        .print("[discoveryAgent] No hay targets para analizar");
        .send(tezcaiCoordinator, achieve, discovery_complete(true, 0))
    } else {
        // ─────────────────────────────────────────────────────────────────
        // PASO 3: Ejecutar escaneo de servicios
        // ─────────────────────────────────────────────────────────────────
        // La acción .service_scan_t1046 realiza:
        //   - Escaneo de puertos comunes (top 1000)
        //   - Detección de versiones (-sV)
        //   - Scripts por defecto (-sC)
        //   - Guarda en services.json
        //
        .print("[discoveryAgent] Ejecutando escaneo de servicios...");
        .print("[discoveryAgent] Esto puede tomar varios minutos...");

        ServiceResult = .service_scan_t1046("all");

        // ─────────────────────────────────────────────────────────────────
        // PASO 4: Procesar resultados
        // ─────────────────────────────────────────────────────────────────
        .extract_field(ServiceResult, "success", Success);
        .extract_field(ServiceResult, "total_services", ServiceCount);
        .extract_field(ServiceResult, "hosts_analyzed", HostsAnalyzed);
        .extract_field(ServiceResult, "services", ServicesList);

        // Actualizar beliefs con resultados
        -+services_by_host(ServicesList);
        -+total_services(ServiceCount);
        -+total_hosts_analyzed(HostsAnalyzed);

        .print("[discoveryAgent] ✓ Escaneo de servicios completado");
        .print("[discoveryAgent] ✓ Hosts analizados:", HostsAnalyzed);
        .print("[discoveryAgent] ✓ Servicios descubiertos:", ServiceCount);

        // ─────────────────────────────────────────────────────────────────
        // PASO 5: Registrar técnica para reporte
        // ─────────────────────────────────────────────────────────────────
        // Severidad basada en cantidad de servicios expuestos
        if (ServiceCount > 20) {
            Severity = "medium"
        } else {
            if (ServiceCount > 0) {
                Severity = "low"
            } else {
                Severity = "info"
            }
        };

        .log_technique_result("T1046", "all_targets", Success, ServiceResult, Severity);

        // ─────────────────────────────────────────────────────────────────
        // PASO 6: Notificar al coordinador
        // ─────────────────────────────────────────────────────────────────
        .print("[discoveryAgent] Notificando al coordinador...");
        .send(tezcaiCoordinator, achieve, discovery_complete(Success, ServiceCount))
    }.


// ============================================================================
// PLAN: !detect_os
// ============================================================================
//
// TÉCNICA: T1082 - System Information Discovery
// TÁCTICA: Discovery (TA0007)
// FASE PTES: P3 - Scanning
//
// ============================================================================
// LÓGICA DEL PLAN
// ============================================================================
//
// Este plan implementa T1082 para identificar el sistema operativo
// de los hosts objetivo mediante fingerprinting de red.
//
// PROCESO:
//   1. Verificar que hay targets cargados
//   2. Ejecutar detección de OS con Nmap (-O)
//   3. Analizar respuestas TCP/IP para identificar OS
//   4. Guardar resultados en results.json
//
// NOTA IMPORTANTE:
//   La detección de OS con Nmap requiere privilegios de root/admin
//   debido a que necesita crear paquetes raw.
//
// ============================================================================
// MÉTODOS DE FINGERPRINTING
// ============================================================================
//
// Nmap utiliza varios métodos para identificar el OS:
//
//   - TCP ISN Sampling: Analiza números de secuencia inicial
//   - IP ID Sampling: Examina el campo ID del header IP
//   - TCP Timestamp: Analiza opciones de timestamp
//   - TCP Options: Examina opciones y su orden
//   - Window Size: Tamaño inicial de ventana TCP
//   - Don't Fragment: Comportamiento del bit DF
//
// ============================================================================

+!detect_os[source(tezcaiCoordinator)] <-
    .print("");
    .print("┌──────────────────────────────────────────────────────────────┐");
    .print("│ TÉCNICA: T1082 - System Information Discovery               │");
    .print("│ TÁCTICA: Discovery (TA0007)                                 │");
    .print("└──────────────────────────────────────────────────────────────┘");
    .print("");
    .print("[discoveryAgent] Ejecutando T1082: Detección de sistemas operativos");
    .print("[discoveryAgent] NOTA: Requiere privilegios de root/admin");

    // ─────────────────────────────────────────────────────────────────────
    // PASO 1: Verificar targets
    // ─────────────────────────────────────────────────────────────────────
    ?targets(TargetList);
    TargetCount = .list_length(TargetList);

    if (TargetCount == 0) {
        .print("[discoveryAgent] No hay targets para detección de OS");
        .send(tezcaiCoordinator, achieve, os_detection_complete(false))
    } else {
        // ─────────────────────────────────────────────────────────────────
        // PASO 2: Ejecutar detección de OS
        // ─────────────────────────────────────────────────────────────────
        // La acción .os_detect_t1082 ejecuta:
        //   - nmap -O para cada target
        //   - Análisis de respuestas TCP/IP
        //   - Matching contra base de datos de firmas
        //
        .print("[discoveryAgent] Iniciando fingerprinting de OS...");

        OSResult = .os_detect_t1082;

        // ─────────────────────────────────────────────────────────────────
        // PASO 3: Procesar resultados
        // ─────────────────────────────────────────────────────────────────
        .extract_field(OSResult, "success", Success);
        .extract_field(OSResult, "os_detected", OSCount);
        .extract_field(OSResult, "results", OSList);

        // Actualizar beliefs
        -+os_by_host(OSList);

        .print("[discoveryAgent] ✓ Detección de OS completada");
        .print("[discoveryAgent] ✓ Sistemas identificados:", OSCount);

        // ─────────────────────────────────────────────────────────────────
        // PASO 4: Mostrar resumen de OS detectados
        // ─────────────────────────────────────────────────────────────────
        .print_os_summary(OSList);

        // ─────────────────────────────────────────────────────────────────
        // PASO 5: Registrar técnica
        // ─────────────────────────────────────────────────────────────────
        .log_technique_result("T1082", "all_targets", Success, OSResult, "low");

        // ─────────────────────────────────────────────────────────────────
        // PASO 6: Notificar al coordinador
        // ─────────────────────────────────────────────────────────────────
        .print("[discoveryAgent] Notificando al coordinador...");
        .send(tezcaiCoordinator, achieve, os_detection_complete(Success))
    }.


// ============================================================================
// PLAN: !discover_remote_systems
// ============================================================================
//
// TÉCNICA: T1018 - Remote System Discovery
// TÁCTICA: Discovery (TA0007)
//
// ============================================================================
// LÓGICA DEL PLAN
// ============================================================================
//
// Complementa T1595.001 buscando sistemas adicionales que podrían
// no haber respondido al ping sweep inicial, usando métodos alternativos.
//
// MÉTODOS:
//   - ARP scan (red local)
//   - TCP SYN a puertos comunes
//   - Análisis de tráfico broadcast
//
// ============================================================================

+!discover_remote_systems[source(Requester)] <-
    .print("");
    .print("┌──────────────────────────────────────────────────────────────┐");
    .print("│ TÉCNICA: T1018 - Remote System Discovery                    │");
    .print("│ TÁCTICA: Discovery (TA0007)                                 │");
    .print("└──────────────────────────────────────────────────────────────┘");
    .print("");
    .print("[discoveryAgent] Ejecutando T1018: Descubrimiento de sistemas remotos");

    // Obtener red desde beliefs del coordinador o usar default
    ?targets(CurrentTargets);

    if (.list_length(CurrentTargets) > 0) {
        // Usar el primer target como base para la red
        .list_first(CurrentTargets, FirstTarget);
        .extract_field(FirstTarget, "ip", BaseIP)
    } else {
        // Usar red local por defecto
        BaseIP = "192.168.1.0/24"
    };

    .print("[discoveryAgent] Escaneando red:", BaseIP);

    // Ejecutar descubrimiento con métodos alternativos
    RemoteResult = .remote_discovery_t1018(BaseIP);

    .extract_field(RemoteResult, "success", Success);
    .extract_field(RemoteResult, "systems_found", SystemCount);

    .print("[discoveryAgent] ✓ Sistemas remotos encontrados:", SystemCount);

    // Registrar técnica
    .log_technique_result("T1018", BaseIP, Success, RemoteResult, "info");

    // Notificar
    .send(Requester, achieve, remote_discovery_complete(Success, SystemCount)).


// ============================================================================
// PLAN: !enumerate_host(IP)
// ============================================================================
//
// Sub-plan para enumerar un host específico.
// Combina múltiples técnicas para obtener información completa.
//
// ============================================================================

+!enumerate_host(IP)[source(Requester)] <-
    .print("[discoveryAgent] Enumerando host:", IP);

    // Ejecutar escaneo completo del host
    HostInfo = .enumerate_single_host(IP);

    .extract_field(HostInfo, "success", Success);
    .extract_field(HostInfo, "services", Services);
    .extract_field(HostInfo, "os", OS);

    .print("[discoveryAgent] ✓ Host enumerado:", IP);
    .print("[discoveryAgent]   Servicios:", .list_length(Services));
    .print("[discoveryAgent]   OS:", OS);

    // Retornar resultados
    .send(Requester, tell, host_enumerated(IP, HostInfo)).


// ============================================================================
// PLANES DE MANEJO DE ERRORES
// ============================================================================

// Error en descubrimiento de servicios
-!discover_services[source(Requester)] <-
    .print("[discoveryAgent] ERROR: Falló el descubrimiento de servicios");
    .print("[discoveryAgent] Posibles causas:");
    .print("[discoveryAgent]   - targets.json no existe o está vacío");
    .print("[discoveryAgent]   - Nmap no instalado");
    .print("[discoveryAgent]   - Hosts no alcanzables");
    .send(Requester, achieve, discovery_complete(false, 0)).

// Error en detección de OS
-!detect_os[source(Requester)] <-
    .print("[discoveryAgent] ERROR: Falló la detección de OS");
    .print("[discoveryAgent] Causa probable: Se requieren privilegios de root");
    .send(Requester, achieve, os_detection_complete(false)).

// Error genérico
-!G[source(Requester)] <-
    .print("[discoveryAgent] ERROR en goal:", G).


// ============================================================================
// PLANES AUXILIARES Y CONSULTAS
// ============================================================================

// Consultar servicios descubiertos
+!get_services[source(Requester)] <-
    ?services_by_host(Services);
    ?total_services(Count);
    .send(Requester, tell, services_info(Services, Count)).

// Consultar información de OS
+!get_os_info[source(Requester)] <-
    ?os_by_host(OSInfo);
    .send(Requester, tell, os_info(OSInfo)).

// Consultar estado completo del agente
+!get_status[source(Requester)] <-
    ?targets_loaded(Loaded);
    ?total_services(Services);
    ?total_hosts_analyzed(Hosts);
    ?os_by_host(OSInfo);

    Status = discovery_status(Loaded, Services, Hosts, OSInfo);
    .send(Requester, tell, discovery_agent_status(Status)).
