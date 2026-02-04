# Arquitectura BDI en TezcAI

## Análisis Crítico: Coordinador vs Autonomía

### El Debate Académico

En la teoría de agentes BDI, la **autonomía** es un principio fundamental. Un agente autónomo debe:

1. **Percibir** su entorno por sí mismo
2. **Razonar** sobre qué hacer basándose en sus beliefs
3. **Decidir** cuándo actuar sin necesidad de instrucciones externas
4. **Actuar** de forma independiente

Si un agente solo actúa cuando recibe órdenes de un "coordinador", la pregunta válida es: **¿Es realmente inteligente o solo es un ejecutor de comandos?**

---

## Dos Enfoques Implementados

### Enfoque 1: Coordinador Central (agents/*.asl)

```
        ┌─────────────────────┐
        │  tezcaiCoordinator  │  ← Decide todo
        │     (EL JEFE)       │
        └──────────┬──────────┘
                   │
     ┌─────────────┼─────────────┐
     │ "haz T1016" │ "haz T1046" │
     ▼             ▼             ▼
 reconAgent   discoveryAgent  reportAgent
 (ejecuta)      (ejecuta)      (ejecuta)
```

**Ventajas:**
- Fácil de entender y depurar
- Control predecible del flujo
- Garantiza orden de ejecución

**Desventajas:**
- No es verdaderamente BDI
- Agentes sin autonomía real
- Single point of failure
- Difícil de escalar

---

### Enfoque 2: Agentes Autónomos (agents/autonomous/*.asl)

```
     ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
     │ reconAgent  │     │discoveryAg. │     │ reportAgent │
     │             │     │             │     │             │
     │   OBSERVA ──┼─────┼── OBSERVA ──┼─────┼── OBSERVA   │
     │   RAZONA    │     │   RAZONA    │     │   RAZONA    │
     │   ACTÚA     │     │   ACTÚA     │     │   ACTÚA     │
     └──────┬──────┘     └──────┬──────┘     └──────┬──────┘
            │                   │                   │
            └───────── COMPARTEN CONOCIMIENTO ──────┘
                               │
                    ┌──────────▼──────────┐
                    │      ENTORNO        │
                    │  (archivos, red)    │
                    └─────────────────────┘
```

**Características:**
- Cada agente tiene goals propios
- Decisiones basadas en beliefs, no en órdenes
- Comunicación para compartir conocimiento (no comandos)
- Auto-recuperación de fallos

---

## Comparación de Código

### Coordinador (Pseudo-BDI)

```prolog
// tezcaiCoordinator.asl
+!start <-
    .send(reconAgent, achieve, identify_location).  // ORDEN

// reconAgent.asl
+!identify_location[source(tezcaiCoordinator)] <-  // ESPERA ORDEN
    // ejecutar...
    .send(tezcaiCoordinator, achieve, location_identified(IP)).  // REPORTA AL JEFE
```

**Problema:** reconAgent solo actúa cuando el coordinador le dice. No tiene autonomía.

---

### Autónomo (BDI Real)

```prolog
// reconAgent_autonomous.asl

// GOAL PROPIO - no viene de afuera
!know_my_environment.

// PLAN con CONTEXTO - el agente DECIDE cuándo aplicarlo
+!know_my_environment
    : mission_active(true)        // Condición 1
    & location_known(false)       // Condición 2
    <-
    // El agente RAZONA:
    // "Mi misión está activa Y no sé dónde estoy
    //  → Debo identificar mi ubicación"
    !identify_my_location.

// Otro contexto, otra decisión
+!know_my_environment
    : location_known(true)
    & network_scanned(false)
    <-
    // "Ya sé dónde estoy PERO no he escaneado
    //  → Debo escanear la red"
    ?my_location(IP);
    !scan_my_network(IP).
```

**La inteligencia está en:**
1. El agente tiene su propio goal inicial
2. Los planes tienen contextos (guardas)
3. El agente evalúa sus beliefs y selecciona el plan apropiado
4. No espera instrucciones

---

## El Ciclo de Razonamiento BDI

```
┌─────────────────────────────────────────────────────────────┐
│                      CICLO BDI                              │
│                                                             │
│  ┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐  │
│  │PERCIBIR │───▶│ACTUALIZAR───▶│DELIBERAR│───▶│  ACTUAR │  │
│  │         │    │ BELIEFS │    │         │    │         │  │
│  │Observar │    │         │    │Seleccionar   │Ejecutar │  │
│  │entorno  │    │Inferir  │    │intención│    │plan     │  │
│  └─────────┘    └─────────┘    └─────────┘    └─────────┘  │
│       ▲                                            │        │
│       └────────────────────────────────────────────┘        │
│                    (siguiente ciclo)                        │
└─────────────────────────────────────────────────────────────┘
```

### En los agentes autónomos:

1. **PERCIBIR:** `.whoami_t1016`, `.load_targets`, escuchar broadcasts
2. **ACTUALIZAR BELIEFS:** `-+my_location(IP)`, `-+network_scanned(true)`
3. **DELIBERAR:** Evaluar guardas de planes, seleccionar intención
4. **ACTUAR:** Ejecutar el plan seleccionado

---

## Comunicación Entre Pares

### Jerárquica (Coordinador)
```prolog
// Siempre hacia/desde el coordinador
.send(tezcaiCoordinator, achieve, task_complete(X)).
```

### Entre Pares (Autónoma)
```prolog
// Broadcast - cualquiera puede escuchar
.broadcast(tell, reconnaissance_data(IP, Network, Hosts)).

// Consulta entre pares
.broadcast(askOne, reconnaissance_data(_, _, Hosts)).
```

---

## Comportamiento Emergente

Con agentes autónomos, el comportamiento del sistema **emerge** de la interacción:

```
reconAgent                    discoveryAgent               reportAgent
    │                              │                            │
    ├── Detecta red               │                            │
    ├── Actualiza beliefs         │                            │
    ├── Broadcast: recon_data ────┼───────────────────────────▶│
    │                              │                            │
    │                              ├── Recibe datos             │
    │                              ├── Tiene targets!           │
    │                              ├── Ejecuta T1046            │
    │                              ├── Broadcast: discovery ───▶│
    │                              │                            │
    │                              │                            ├── Detecta eventos
    │                              │                            ├── Suficientes datos
    │                              │                            ├── DECIDE generar reporte
    │                              │                            │
```

**Nadie "coordina"** - cada agente reacciona a cambios en el entorno y decisiones de otros.

---

## Recomendación

Para un proyecto académico sobre agentes BDI, recomiendo usar la **arquitectura autónoma** porque:

1. Es más fiel al paradigma BDI teórico
2. Demuestra verdadera autonomía
3. Muestra razonamiento basado en beliefs
4. Ilustra comunicación entre pares
5. Permite comportamiento emergente

La arquitectura con coordinador es útil para:
- Prototipos rápidos
- Cuando se necesita control estricto del flujo
- Sistemas donde la predictibilidad es más importante que la autonomía

---

## Ejecutar Versión Autónoma

```bash
# Los agentes autónomos están en agents/autonomous/
python tezcai_bdi.py --autonomous
```

---

## Referencias Académicas

- Rao, A. S., & Georgeff, M. P. (1995). BDI Agents: From Theory to Practice.
- Wooldridge, M. (2009). An Introduction to MultiAgent Systems.
- Bordini, R. H., Hübner, J. F., & Wooldridge, M. (2007). Programming Multi-Agent Systems in AgentSpeak using Jason.
