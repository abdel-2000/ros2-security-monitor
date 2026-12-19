# ROS2 Security Monitor

[![tests](https://github.com/abdel-2000/ros2-security-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/abdel-2000/ros2-security-monitor/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue) ![ROS 2](https://img.shields.io/badge/ROS%202-Humble%20%7C%20Jazzy-22314E) ![license](https://img.shields.io/badge/license-MIT-green)

**A multi-agent intrusion detection and prevention system (IDS + IPS) for ROS 2 robots.** Each agent does one job. Five agents **detect**: the ROS 2 graph, publishers on safety-critical topics, message rates, message values and the DDS/SROS2 configuration. One agent **prevents**: a safety gate between the commands and the robot that only lets safe commands through. Findings show up in the terminal, in a JSON Lines log and on a live web dashboard.

🇮🇹 [Versione italiana più sotto](#-italiano)

![dashboard](docs/dashboard.png)

---

## 🇬🇧 English

### IDS vs IPS: what reaches the robot

Same simulated attack (`attack_demo`), measured on the topics the robot driver listens to:

| What the robot received | IDS only (`--no-gate`) | IDS + IPS (gate) |
|---|---|---|
| fastest velocity command | **3.50 m/s** | **0.50 m/s** (clamped, then STOP) |
| busiest second | **412 msg/s** | **29 msg/s** |
| gripper command at 2.6 rad (limit 1.75) | **delivered** | **dropped** |
| while the intruder is in the graph | its commands | **only STOP** (zero velocity) |

### Why
A ROS 2 robot trusts its topics by default. Any process on the same network and DDS domain can join the graph and publish on `/cmd_vel`. A crashed driver can go silent without anyone noticing. A bug can send a joint far outside its limits. For an assistive robot arm working next to a person, each of these is a safety problem. ROS2 Security Monitor watches for them and tells you as soon as they happen. As an IDS it only listens. With the gate it also **blocks** unsafe commands before they reach the robot.

### Architecture: one agent, one job

```mermaid
flowchart LR
    S[Source<br/>ROS 2 graph via rclpy<br/>or simulated scenario] --> C{Coordinator}
    C --> G[GraphAgent<br/>nodes/topics joined or left]
    C --> P[PolicyAgent<br/>allow-list, protected topics]
    C --> R[RateAgent<br/>flood / silence]
    C --> V[ValueAgent<br/>values outside limits]
    C --> D[DDSConfigAgent<br/>SROS2, domain, discovery, keys]
    C --> X[GateAgent - IPS<br/>lock / rate limit / clamp / drop]
    IN[/cmd_vel<br/>anyone/] --> X
    X -->|only safe commands, or STOP| OUT[/cmd_vel_safe<br/>robot driver/]
    G & P & R & V & D & X -->|findings| A[AlertAgent<br/>de-duplicate, terminal, JSONL]
    P -.->|critical finding locks the gate| X
    A --> W[DashboardAgent<br/>live web page]
    A -.->|optional| T[/secmon/alerts topic/]
```

| Agent | What it detects | Codes |
|---|---|---|
| **GraphAgent** | nodes and topics that appear or disappear | `NODE_JOINED`, `NODE_LEFT`, `TOPIC_NEW` |
| **PolicyAgent** | unknown nodes, **unauthorized publishers on protected topics** (e.g. `/cmd_vel`), unexpected topics | `UNKNOWN_NODE`, `UNAUTHORIZED_PUBLISHER`, `UNEXPECTED_TOPIC` |
| **RateAgent** | message floods (DoS, runaway node) and silences (crashed driver, lost heartbeat) | `FLOOD`, `SILENCE` |
| **ValueAgent** | values outside safe limits (speed, joint positions, NaN) | `VALUE_OUT_OF_RANGE` |
| **DDSConfigAgent** | SROS2 disabled or permissive, missing keystore, private keys readable by others, default domain ID, discovery open to the whole network | `SROS2_DISABLED`, `SROS2_PERMISSIVE`, `KEYSTORE_MISSING`, `KEY_PERMISSIONS`, `DEFAULT_DOMAIN_ID`, `OPEN_DISCOVERY` |
| **GateAgent (IPS)** | **blocks**: locks the route when an unauthorized publisher or a gate bypass appears (only STOP passes), drops messages above `max_hz`, drops NaN and out-of-range joint commands, clamps velocities | `GATE_LOCKED`, `GATE_BYPASS`, `GATE_RATE_LIMITED`, `GATE_DROPPED`, `GATE_CLAMPED`, `GATE_UNLOCKED`, `GATE_UNLOCK_REFUSED` |
| **AlertAgent** | de-duplicates findings, prints them in color, writes a JSON Lines log | — |
| **DashboardAgent** | live web page (standard library only) | — |

Severities: `info` → `low` → `medium` → `high` → `critical`. When a problem goes away, the agent reports an `info` finding (`..._GONE`, `..._RECOVERED`, `..._FIXED`).

### The gate (IPS) in detail

The robot driver no longer reads the raw topic (`/cmd_vel`) but a **safe copy** (`/cmd_vel_safe`) that only the gate publishes. For every message the gate decides, in this order:

1. **LOCKED** (unauthorized publisher on the topic, or somebody publishing directly on the safe topic) → nothing passes; **STOP** (zero velocity) is sent at 10 Hz.
2. **Rate** above `max_hz` → the extra messages are dropped (token bucket).
3. **Invalid** (NaN/inf, joint outside its limits) → dropped. Joint commands are dropped, not clamped: a clamped joint target is still a target nobody asked for.
4. **Clamp**: a velocity above its limit is cut to the limit.
5. **Pass**: forwarded unchanged (the original ROS message, not a copy).

Fail-safe rules, because the robot works next to a person:
- when in doubt the gate **stops**; it never invents a motion;
- a lock is released **by a person** (`unlock: manual`, the default) and **only when the cause is gone**: dashboard button, `ros2 topic pub --once /secmon/unlock std_msgs/msg/Empty`, or `unlock: auto` after N seconds;
- if the monitor itself stops, nothing reaches the safe topic: the driver must stop on its own command timeout (standard for `cmd_vel` drivers).

Connect the robot driver to the safe topic with a remap, no code change:

```bash
ros2 run <your_driver_pkg> <driver> --ros-args -r /cmd_vel:=/cmd_vel_safe
```

### Quick start: no ROS 2 needed (simulated attack)

```bash
git clone https://github.com/abdel-2000/ros2-security-monitor.git
cd ros2-security-monitor
pip install pyyaml
python -m ros2_secmon --scenario attack_demo --policy examples/carebot_policy.yaml --dashboard --realtime
# open http://127.0.0.1:8088
```

The `attack_demo` scenario simulates a small assistive arm (SO-101 CareBot style), then runs the attacks one after another:

| t | attack | detected as |
|---|---|---|
| 0 s | insecure DDS (no SROS2, domain 0, open discovery) | `SROS2_DISABLED` (high), `DEFAULT_DOMAIN_ID`, `OPEN_DISCOVERY` |
| 8 s | `/nmap_probe` joins the graph | `UNKNOWN_NODE` |
| 15 s | `/rogue_teleop` publishes on `/cmd_vel` at 400 msg/s, 3.5 m/s | `UNAUTHORIZED_PUBLISHER` (**critical**), `FLOOD`, `VALUE_OUT_OF_RANGE` |
| 25 s | `/debug/exfil` topic appears | `UNEXPECTED_TOPIC` |
| 35 s | the arm driver stops publishing `/joint_states` | `SILENCE` (high) |
| 40 s | gripper command 2.6 rad (limit 1.75) | `VALUE_OUT_OF_RANGE` |
| 50 s | orchestrator heartbeat lost | `SILENCE` (high) |

With `--scenario normal` the same robot runs without attacks: **0 findings** above `info`, and the gate forwards 100% of the commands unchanged. `--scenario bypass` shows an attacker publishing directly on `/cmd_vel_safe`: `GATE_BYPASS` (critical) and the gate locks. Add `--no-gate` to see the same attack with the IDS only: the program prints **what the robot received** in both cases.

### On a real ROS 2 system (Humble / Jazzy)

```bash
source /opt/ros/humble/setup.bash          # or jazzy
pip install pyyaml
python -m ros2_secmon --source ros2 --policy examples/carebot_policy.yaml --dashboard --log findings.jsonl
```

Or as a ROS 2 package:

```bash
mkdir -p ~/ros2_ws/src && cd ~/ros2_ws/src && git clone https://github.com/abdel-2000/ros2-security-monitor.git
cd ~/ros2_ws && colcon build --packages-select ros2_secmon && source install/setup.bash
ros2 run ros2_secmon secmon --source ros2 --policy src/ros2-security-monitor/examples/carebot_policy.yaml --publish-alerts
ros2 topic echo /secmon/alerts             # findings as JSON
```

Exit code: `2` if there were `high` or `critical` findings, otherwise `0`. This makes it usable in CI or in launch checks.

### Live test on ROS 2 Humble (18 Dec 2026)

Tested on a real ROS 2 Humble system (Ubuntu 22.04), not only in simulation:

![live test](docs/live_ros2_humble_gate_locked.png)

| Test | Command | Result |
|---|---|---|
| Attack | `ros2 topic pub -r 100 /cmd_vel geometry_msgs/msg/Twist "{linear: {x: 3.5}}"` (limit 0.5) | Gate **LOCKED in < 1 s**. 37,811 messages blocked, **0 forwarded**; only STOP (zero velocity) on `/cmd_vel_safe` |
| Unlock while attacking | `ros2 topic pub --once /secmon/unlock std_msgs/msg/Empty` | `GATE_UNLOCK_REFUSED`: the intruder is still in the graph |
| Unlock after the attack | same command, intruder stopped | Gate **OPEN** again, STOP no longer sent |
| Authorized, too fast | `/teleop` sends 0.8 m/s | `/cmd_vel_safe` receives **0.5** (clamped), gate stays open |

### The policy file

See [`examples/carebot_policy.yaml`](examples/carebot_policy.yaml). It has four sections:
- `policy`: `allowed_nodes`, `protected_topics` (topic → allowed publishers), `allowed_topics`. Shell wildcards are allowed (`/carebot/*`).
- `rate`: per topic `max_hz`, `timeout_s`.
- `value`: rules such as `{topic: /cmd_vel, field: linear.x, abs_max: 0.5}` or per-joint limits for `JointState` messages.
- `dds`: how often to re-check the configuration.

### Tests

```bash
pip install pyyaml pytest
python -m pytest -q tests        # 39 tests, no ROS 2 needed
```

### Limits (honest list)
- ROS 2 does not say *which* node sent a given message. The PolicyAgent detects an unauthorized **publisher in the graph**; the value and rate checks apply to the topic as a whole.
- The gate protects the topics it routes. A node that publishes directly on the safe topic is detected (`GATE_BYPASS`, critical) and the gate stops the robot, but it cannot stop that node's messages. Only **SROS2** with access control (`ROS_SECURITY_ENABLE=true`, `ROS_SECURITY_STRATEGY=Enforce`) blocks a node at the DDS level. The DDSConfigAgent tells you when it is off.
- Because ROS 2 does not tell which node sent each message, a locked gate blocks **the whole topic** (fail-safe), not only the intruder's messages.
- The graph is checked every 0.25 s with the gate (1 s without). Before the intruder shows up in the graph, rate limit and clamping already protect the robot (see the dashboard: 15.3 s clamped, 16.0 s locked).
- The live ROS 2 source (`--source ros2`) is written for rclpy (Humble/Jazzy). The automated tests run on the simulated source.

---

## 🇮🇹 Italiano

**Un sistema multi-agente di rilevamento e prevenzione delle intrusioni (IDS + IPS) per robot ROS 2.** Ogni agente fa una sola cosa. Cinque agenti **rilevano**: il grafo dei nodi, chi pubblica sui topic critici, la frequenza e i valori dei messaggi, la configurazione DDS/SROS2. Un agente **previene**: un cancello di sicurezza tra i comandi e il robot, che lascia passare solo i comandi sicuri. Gli allarmi compaiono nel terminale, in un file JSON Lines e in una dashboard web in tempo reale.

### IDS o IPS: cosa arriva al robot
| Cosa riceve il robot | Solo IDS (`--no-gate`) | IDS + IPS (cancello) |
|---|---|---|
| velocità massima | **3,50 m/s** | **0,50 m/s** (tagliata, poi STOP) |
| secondo più carico | **412 msg/s** | **29 msg/s** |
| comando della pinza a 2,6 rad (limite 1,75) | **arrivato** | **scartato** |
| mentre l'intruso è nel grafo | i suoi comandi | **solo STOP** (velocità zero) |

### Perché
Un robot ROS 2, di base, si fida dei suoi topic. Qualsiasi programma sulla stessa rete e nello stesso dominio DDS può entrare nel grafo e pubblicare su `/cmd_vel`. Un driver può bloccarsi senza che nessuno se ne accorga. Un errore può mandare un giunto fuori dai suoi limiti. Per un braccio assistivo che lavora vicino a una persona, ognuna di queste cose è un problema di sicurezza. ROS2 Security Monitor le controlla e avvisa subito. Come IDS ascolta e basta; con il cancello **blocca** i comandi pericolosi prima che arrivino al robot.

### Gli agenti (uno per compito)
| Agente | Cosa controlla |
|---|---|
| **GraphAgent** | nodi e topic che entrano o escono dal grafo |
| **PolicyAgent** | nodi sconosciuti, **publisher non autorizzati sui topic protetti** (es. `/cmd_vel`), topic inattesi |
| **RateAgent** | troppi messaggi (flood / DoS) o nessun messaggio (driver bloccato, heartbeat perso) |
| **ValueAgent** | valori fuori dai limiti sicuri (velocità, giunti, NaN) |
| **DDSConfigAgent** | SROS2 spento o permissivo, keystore mancante, chiavi private leggibili da altri, dominio di default, discovery aperta a tutta la rete |
| **AlertAgent** | toglie i doppioni, stampa a colori, scrive il registro JSON Lines |
| **DashboardAgent** | pagina web in tempo reale (solo libreria standard) |
| **GateAgent (IPS)** | **blocca**: con un publisher non autorizzato o un aggiramento passa solo STOP; scarta i messaggi oltre `max_hz`, i NaN e i comandi dei giunti fuori limite; taglia le velocità |

### Il cancello (IPS)
Il driver del robot non legge più `/cmd_vel` ma una copia sicura, `/cmd_vel_safe`, su cui pubblica solo il cancello. Per ogni messaggio, in quest'ordine: **bloccato** → passa solo STOP; **troppi messaggi** → scartati; **valori non validi** → scartati; **velocità troppo alta** → tagliata al limite; altrimenti **passa** invariato.

Regole di sicurezza, perché il robot lavora vicino a una persona:
- nel dubbio il cancello **ferma**, non inventa mai un movimento;
- lo sblocca **una persona** (dashboard, `/secmon/unlock`) e **solo se la causa non c'è più**;
- se il monitor si ferma, al topic sicuro non arriva più niente: il driver deve fermarsi da solo (timeout del comando).

Collegare il driver al topic sicuro, senza cambiare codice: `ros2 run <pacchetto> <driver> --ros-args -r /cmd_vel:=/cmd_vel_safe`.

### Prova veloce: senza ROS 2 (attacco simulato)
```bash
pip install pyyaml
python -m ros2_secmon --scenario attack_demo --policy examples/carebot_policy.yaml --dashboard --realtime
# apri http://127.0.0.1:8088
```
Lo scenario `attack_demo` simula un piccolo braccio assistivo (stile SO-101 CareBot) e poi gli attacchi, uno dopo l'altro: DDS non protetto, nodo sconosciuto, publisher non autorizzato su `/cmd_vel` a 400 msg/s e 3,5 m/s, topic inatteso, driver dei giunti silenzioso, comando della pinza fuori limite, heartbeat perso. Con `--scenario normal` lo stesso robot funziona senza attacchi: **0 allarmi** sopra `info`.

### Su un sistema ROS 2 vero (Humble / Jazzy)
```bash
source /opt/ros/humble/setup.bash          # oppure jazzy
python -m ros2_secmon --source ros2 --policy examples/carebot_policy.yaml --dashboard --log allarmi.jsonl
```
Oppure come pacchetto ROS 2, con `colcon build` (vedi la sezione inglese).

### Prova dal vivo su ROS 2 Humble (18 dic 2026)
- Attacco a 3,5 m/s (limite 0,5) da un nodo non autorizzato: cancello **chiuso in meno di 1 s**, 37.811 messaggi bloccati, **0 arrivati al robot**, solo STOP.
- Sblocco durante l'attacco: **rifiutato**. Sblocco dopo l'attacco: cancello di nuovo **aperto**.
- Nodo autorizzato `/teleop` a 0,8 m/s: al robot arriva **0,5** (tagliato), il cancello resta aperto.

### Limiti (detti chiaramente)
- ROS 2 non dice **quale** nodo ha mandato un singolo messaggio. Il PolicyAgent trova i publisher non autorizzati **nel grafo**; i controlli su valori e frequenza valgono per tutto il topic.
- Il cancello protegge i topic che passano da lui. Se un nodo scrive direttamente sul topic sicuro, viene scoperto (`GATE_BYPASS`, critico) e il cancello ferma il robot, ma non può fermare i messaggi di quel nodo. Per bloccare un nodo a livello di rete serve **SROS2** (`ROS_SECURITY_ENABLE=true`, `ROS_SECURITY_STRATEGY=Enforce`).
- ROS 2 non dice quale nodo ha mandato ogni messaggio: per questo il cancello bloccato ferma **tutto il topic** (scelta sicura), non solo i messaggi dell'intruso.
- La sorgente ROS 2 dal vivo (`--source ros2`) è scritta per rclpy (Humble/Jazzy). I test automatici usano la sorgente simulata.

---

## Author / Autore
**Abdellatif** — AI developer, robotics (SO-101 CareBot, assistive robot arms). [github.com/abdel-2000](https://github.com/abdel-2000)

License: MIT
