// ============================================================================
// AGENTE: reconAgent.asl
// VERSIÓN: 2.0.0
// ============================================================================
//
// DESCRIPCIÓN:
//   Agente especializado en técnicas de RECONNAISSANCE (TA0043) del framework
//   MITRE ATT&CK. Ejecuta las primeras fases de un ataque simulado:
//   identificación de ubicación en la red y descubrimiento de hosts.
//
// ============================================================================
// TÉCNICAS MITRE ATT&CK IMPLEMENTADAS
// ============================================================================
//
//   T1016 - System Network Configuration Discovery
//   ├── Identifica la configuración de red local del agente
//   ├── Obtiene: IP, máscara, gateway, interfaces
//   └── Equivalente a: ifconfig, ipconfig, ip addr
//
//   T1595.001 - Active Scanning: Scanning IP Blocks
//   ├── Escanea bloques de IPs para encontrar hosts activos
//   ├── Utiliza ping sweep con Nmap
//   └── Equivalente a: nmap -sn <network>/24
//
// ============================================================================
// ARQUITECTURA BDI DE ESTE AGENTE
// ============================================================================
//
// BELIEFS (Creencias):
//   - Ubicación actual en la red (IP, subred)
//   - Lista de hosts descubiertos
//   - Estado de cada técnica ejecutada
//
// DESIRES (Deseos):
//   - Identificar la posición del agente en la red
//   - Descubrir todos los hosts alcanzables
//   - Reportar hallazgos al coordinador
//
// INTENTIONS (Intenciones):
//   - Planes específicos para cada técnica MITRE
//   - Comunicación con el coordinador
//
// ============================================================================
// PATRÓN DE COMUNICACIÓN
// ============================================================================
//
//   tezcaiCoordinator                    reconAgent
//         │                                   │
//         │ ── achieve(identify_location) ──► │
//         │                                   ├── Ejecuta T1016
//         │                                   │
//         │ ◄── achieve(location_identified) ─┤
//         │                                   │
//         │ ── achieve(scan_network(IP)) ───► │
//         │                                   ├── Ejecuta T1595.001
//         │                                   │
//         │ ◄── achieve(network_scan_complete)┤
//         │                                   │
//
// ============================================================================

// ============================================================================
// BELIEFS INICIALES
// ============================================================================

// Estado del agente
agent_ready(true).

// Ubicación en la red (se actualiza al ejecutar T1016)
my_ip(unknown).
my_network(unknown).
my_gateway(unknown).

// Resultados de escaneo (se actualiza al ejecutar T1595.001)
hosts_discovered([]).
scan_completed(false).


// ============================================================================
// PLAN: !identify_location
// ============================================================================
//
// TÉCNICA: T1016 - System Network Configuration Discovery
// TÁCTICA: Reconnaissance (TA0043)
// FASE PTES: P2 - Reconnaissance
//
// ============================================================================
// LÓGICA DEL PLAN
// ============================================================================
//
// Este plan implementa la técnica T1016 que busca identificar la configuración
// de red del sistema donde se ejecuta el agente.
//
// PASO 1: Invocar acción externa .whoami_t1016
//         Esta acción Python:
//         - Detecta la interfaz de red activa
//         - Obtiene IP, máscara, gateway
//         - Calcula la red CIDR
//         - Guarda resultados en network_info.json
//
// PASO 2: Actualizar beliefs con la información obtenida
//         - my_ip(IP) ← IP detectada
//         - my_network(Network) ← Red CIDR
//         - my_gateway(Gateway) ← Gateway por defecto
//
// PASO 3: Registrar resultado de la técnica
//         - Llama a .log_technique_result para el reporte
//
// PASO 4: Notificar al coordinador
//         - Envía mensaje con la IP identificada
//
// ============================================================================
// DETECCIÓN (Blue Team)
// ============================================================================
//
// Esta técnica puede ser detectada mediante:
//   - Monitoreo de ejecución de comandos: ipconfig, ifconfig, ip addr
//   - Análisis de comportamiento: acceso a /proc/net/route
//   - EDR: detección de enumeración de interfaces
//
// ============================================================================

+!identify_location[source(tezcaiCoordinator)] <-
    .print("");
    .print("┌──────────────────────────────────────────────────────────────┐");
    .print("│ TÉCNICA: T1016 - System Network Configuration Discovery     │");
    .print("│ TÁCTICA: Reconnaissance (TA0043)                            │");
    .print("└──────────────────────────────────────────────────────────────┘");
    .print("");
    .print("[reconAgent] Ejecutando T1016: Identificando ubicación en la red...");

    // ─────────────────────────────────────────────────────────────────────
    // PASO 1: Ejecutar acción externa para detectar configuración de red
    // ─────────────────────────────────────────────────────────────────────
    // La acción .whoami_t1016 es una función Python que:
    //   1. Usa socket UDP para detectar interfaz activa
    //   2. Enumera interfaces con netifaces
    //   3. Filtra loopback y virtuales
    //   4. Obtiene IP, máscara, gateway, MAC
    //   5. Retorna estructura con toda la información
    //
    NetworkInfo = .whoami_t1016;

    // ─────────────────────────────────────────────────────────────────────
    // PASO 2: Extraer información y actualizar beliefs
    // ─────────────────────────────────────────────────────────────────────
    // Extraemos los componentes de la información de red
    //
    .extract_field(NetworkInfo, "ip", IP);
    .extract_field(NetworkInfo, "network", Network);
    .extract_field(NetworkInfo, "gateway", Gateway);
    .extract_field(NetworkInfo, "interface", Interface);

    // Actualizamos nuestras creencias (beliefs) con la nueva información
    // El operador -+ primero elimina cualquier belief anterior y luego agrega el nuevo
    -+my_ip(IP);
    -+my_network(Network);
    -+my_gateway(Gateway);

    .print("[reconAgent] ✓ Interfaz activa:", Interface);
    .print("[reconAgent] ✓ IP Local:", IP);
    .print("[reconAgent] ✓ Red:", Network);
    .print("[reconAgent] ✓ Gateway:", Gateway);

    // ─────────────────────────────────────────────────────────────────────
    // PASO 3: Registrar resultado de la técnica para el reporte
    // ─────────────────────────────────────────────────────────────────────
    // Esta información se usará para generar el reporte MITRE ATT&CK
    //
    .log_technique_result("T1016", "localhost", true, NetworkInfo, "info");

    // ─────────────────────────────────────────────────────────────────────
    // PASO 4: Notificar al coordinador con el resultado
    // ─────────────────────────────────────────────────────────────────────
    // Enviamos un mensaje 'achieve' para que el coordinador
    // actualice sus beliefs y continúe con el flujo
    //
    .print("[reconAgent] Notificando al coordinador...");
    .send(tezcaiCoordinator, achieve, location_identified(IP)).


// ============================================================================
// PLAN: !scan_network(IP)
// ============================================================================
//
// TÉCNICA: T1595.001 - Active Scanning: Scanning IP Blocks
// TÁCTICA: Reconnaissance (TA0043)
// FASE PTES: P3 - Scanning
//
// ============================================================================
// LÓGICA DEL PLAN
// ============================================================================
//
// Este plan implementa T1595.001 que realiza un escaneo activo de la red
// para identificar hosts alcanzables.
//
// ENTRADA:
//   - IP: Dirección IP base para el escaneo (se convierte a /24)
//
// PROCESO:
//   1. Calcular rango de red a escanear
//   2. Ejecutar ping sweep con Nmap
//   3. Recopilar lista de hosts activos
//   4. Guardar resultados en targets.json
//   5. Actualizar beliefs y notificar
//
// SALIDA:
//   - Lista de hosts activos con IP, hostname, MAC
//   - Archivo targets.json para uso por otros agentes
//
// ============================================================================
// DETECCIÓN (Blue Team)
// ============================================================================
//
// Esta técnica genera tráfico de red detectable:
//   - ICMP Echo Request a múltiples destinos
//   - Patrones de escaneo secuencial de IPs
//   - Puede activar alertas en IDS/IPS
//
// Contramedidas:
//   - Bloqueo de ICMP en firewall
//   - Rate limiting de conexiones
//   - Monitoreo de anomalías de tráfico
//
// ============================================================================

+!scan_network(IP)[source(tezcaiCoordinator)] <-
    .print("");
    .print("┌──────────────────────────────────────────────────────────────┐");
    .print("│ TÉCNICA: T1595.001 - Active Scanning: Scanning IP Blocks    │");
    .print("│ TÁCTICA: Reconnaissance (TA0043)                            │");
    .print("└──────────────────────────────────────────────────────────────┘");
    .print("");
    .print("[reconAgent] Ejecutando T1595.001: Escaneando red desde", IP);

    // ─────────────────────────────────────────────────────────────────────
    // PASO 1: Ejecutar escaneo de red
    // ─────────────────────────────────────────────────────────────────────
    // La acción .network_scan_t1595_001 realiza:
    //   1. Convierte IP a notación CIDR (/24 por defecto)
    //   2. Ejecuta nmap -sn (ping sweep)
    //   3. Recopila hosts que responden
    //   4. Guarda en targets.json
    //   5. Retorna: {success: bool, hosts: [...], count: int}
    //
    .print("[reconAgent] Iniciando ping sweep...");
    ScanResult = .network_scan_t1595_001(IP);

    // ─────────────────────────────────────────────────────────────────────
    // PASO 2: Procesar resultados
    // ─────────────────────────────────────────────────────────────────────
    .extract_field(ScanResult, "success", Success);
    .extract_field(ScanResult, "count", HostCount);
    .extract_field(ScanResult, "hosts", HostsList);

    // Actualizar beliefs con los resultados
    -+hosts_discovered(HostsList);
    -+scan_completed(true);

    .print("[reconAgent] ✓ Escaneo completado");
    .print("[reconAgent] ✓ Hosts descubiertos:", HostCount);

    // ─────────────────────────────────────────────────────────────────────
    // PASO 3: Registrar resultado para reporte
    // ─────────────────────────────────────────────────────────────────────
    // Determinar severidad basada en cantidad de hosts
    if (HostCount > 10) {
        Severity = "medium"
    } else {
        if (HostCount > 0) {
            Severity = "low"
        } else {
            Severity = "info"
        }
    };

    .log_technique_result("T1595.001", IP, Success, ScanResult, Severity);

    // ─────────────────────────────────────────────────────────────────────
    // PASO 4: Notificar al coordinador
    // ─────────────────────────────────────────────────────────────────────
    .print("[reconAgent] Notificando resultados al coordinador...");
    .send(tezcaiCoordinator, achieve, network_scan_complete(Success, HostCount)).


// ============================================================================
// PLAN: !vulnerability_scan(Target)
// ============================================================================
//
// TÉCNICA: T1595.002 - Active Scanning: Vulnerability Scanning
// TÁCTICA: Reconnaissance (TA0043)
// FASE PTES: P4 - Vulnerability Analysis
//
// ============================================================================
// LÓGICA DEL PLAN
// ============================================================================
//
// Ejecuta scripts de detección de vulnerabilidades de Nmap (NSE)
// contra los objetivos especificados.
//
// ENTRADA:
//   - Target: IP del objetivo o "all" para todos los descubiertos
//
// PROCESO:
//   1. Cargar lista de targets si es necesario
//   2. Ejecutar nmap --script=vuln
//   3. Parsear resultados buscando CVEs
//   4. Clasificar por severidad
//
// ============================================================================

+!vulnerability_scan(Target)[source(Requester)] <-
    .print("");
    .print("┌──────────────────────────────────────────────────────────────┐");
    .print("│ TÉCNICA: T1595.002 - Vulnerability Scanning                 │");
    .print("│ TÁCTICA: Reconnaissance (TA0043)                            │");
    .print("└──────────────────────────────────────────────────────────────┘");
    .print("");
    .print("[reconAgent] Ejecutando T1595.002: Escaneo de vulnerabilidades");
    .print("[reconAgent] Objetivo:", Target);

    // Ejecutar escaneo de vulnerabilidades
    VulnResult = .vuln_scan_t1595_002(Target);

    .extract_field(VulnResult, "success", Success);
    .extract_field(VulnResult, "vuln_count", VulnCount);

    .print("[reconAgent] ✓ Vulnerabilidades encontradas:", VulnCount);

    // Determinar severidad
    if (VulnCount > 5) {
        Severity = "high"
    } else {
        if (VulnCount > 0) {
            Severity = "medium"
        } else {
            Severity = "info"
        }
    };

    .log_technique_result("T1595.002", Target, Success, VulnResult, Severity);

    // Notificar al solicitante
    .send(Requester, achieve, vuln_scan_complete(Success, VulnCount)).


// ============================================================================
// PLANES DE MANEJO DE ERRORES
// ============================================================================
//
// En BDI, cuando un plan falla, se puede definir un plan alternativo
// usando el prefijo -! en lugar de +!
//
// Estos planes capturan fallos y permiten recuperación graceful.
//

// Fallo en identificación de ubicación
-!identify_location[source(Requester)] <-
    .print("[reconAgent] ERROR: No se pudo identificar ubicación en la red");
    .print("[reconAgent] Posibles causas:");
    .print("[reconAgent]   - Sin conectividad de red");
    .print("[reconAgent]   - Interfaces no configuradas");

    // Notificar fallo al coordinador
    .send(Requester, achieve, location_identified("0.0.0.0")).

// Fallo en escaneo de red
-!scan_network(IP)[source(Requester)] <-
    .print("[reconAgent] ERROR: Falló el escaneo de red para", IP);
    .print("[reconAgent] Posibles causas:");
    .print("[reconAgent]   - Nmap no instalado");
    .print("[reconAgent]   - Permisos insuficientes");
    .print("[reconAgent]   - Firewall bloqueando");

    // Notificar fallo
    .send(Requester, achieve, network_scan_complete(false, 0)).

// Fallo genérico
-!G[source(Requester)] <-
    .print("[reconAgent] ERROR: No se pudo completar:", G).


// ============================================================================
// PLANES AUXILIARES
// ============================================================================

// Plan para consultar el estado actual del agente
+!get_status[source(Requester)] <-
    ?my_ip(IP);
    ?my_network(Network);
    ?scan_completed(Scanned);
    ?hosts_discovered(Hosts);

    Status = status(IP, Network, Scanned, Hosts);
    .send(Requester, tell, recon_status(Status)).
