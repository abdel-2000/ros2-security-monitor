# ROS2 Security Monitor

[![tests](https://github.com/abdel-2000/ros2-security-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/abdel-2000/ros2-security-monitor/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue) ![ROS 2](https://img.shields.io/badge/ROS%202-Humble%20%7C%20Jazzy-22314E) ![license](https://img.shields.io/badge/license-MIT-green)

**A multi-agent security monitor for ROS 2 robots.** Each agent does one job: it watches the ROS 2 graph, the publishers on safety-critical topics, the message rates, the message values and the DDS/SROS2 configuration. Findings show up in the terminal, in a JSON Lines log and on a live web dashboard.

🇮🇹 [Versione italiana più sotto](#-italiano)

![dashboard](docs/dashboard.png)

---

## 🇬🇧 English

### Why
A ROS 2 robot trusts its topics by default. Any process on the same network and DDS domain can join the graph and publish on `/cmd_vel`. A crashed driver can go silent without anyone noticing. A bug can send a joint far outside its limits. For an assistive robot arm working next to a person, each of these is a safety problem. ROS2 Security Monitor watches for them and tells you as soon as they happen. It is **read-only**: it never publishes on the robot's topics.

### Architecture: one agent, one job

```mermaid
flowchart LR
    S[Source<br/>ROS 2 graph via rclpy<br/>or simulated scenario] --> C{Coordinator}
    C --> G[GraphAgent<br/>nodes/topics joined or left]
    C --> P[PolicyAgent<br/>allow-list, protected topics]
    C --> R[RateAgent<br/>flood / silence]
    C --> V[ValueAgent<br/>values outside limits]
    C --> D[DDSConfigAgent<br/>SROS2, domain, discovery, keys]
    G & P & R & V & D -->|findings| A[AlertAgent<br/>de-duplicate, terminal, JSONL]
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
| **AlertAgent** | de-duplicates findings, prints them in color, writes a JSON Lines log | — |
| **DashboardAgent** | live web page (standard library only) | — |

Severities: `info` → `low` → `medium` → `high` → `critical`. When a problem goes away, the agent reports an `info` finding (`..._GONE`, `..._RECOVERED`, `..._FIXED`).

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

With `--scenario normal` the same robot runs without attacks: **0 findings** above `info`.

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

### The policy file

See [`examples/carebot_policy.yaml`](examples/carebot_policy.yaml). It has four sections:
- `policy`: `allowed_nodes`, `protected_topics` (topic → allowed publishers), `allowed_topics`. Shell wildcards are allowed (`/carebot/*`).
- `rate`: per topic `max_hz`, `timeout_s`.
- `value`: rules such as `{topic: /cmd_vel, field: linear.x, abs_max: 0.5}` or per-joint limits for `JointState` messages.
- `dds`: how often to re-check the configuration.

### Tests

```bash
pip install pyyaml pytest
python -m pytest -q tests        # 22 tests, no ROS 2 needed
```

### Limits (honest list)
- ROS 2 does not say *which* node sent a given message. The PolicyAgent detects an unauthorized **publisher in the graph**; the value and rate checks apply to the topic as a whole.
- A monitor is not a protection. To actually **block** unauthorized nodes, enable **SROS2** (`ROS_SECURITY_ENABLE=true`, `ROS_SECURITY_STRATEGY=Enforce`) with access-control permissions. The DDSConfigAgent tells you when this is off.
- The live ROS 2 source (`--source ros2`) is written for rclpy (Humble/Jazzy). The automated tests run on the simulated source.

---

## 🇮🇹 Italiano

**Un monitor di sicurezza multi-agente per robot ROS 2.** Ogni agente fa una sola cosa: controlla il grafo dei nodi, chi pubblica sui topic critici, la frequenza e i valori dei messaggi, e la configurazione di sicurezza DDS/SROS2. Gli allarmi compaiono nel terminale, in un file JSON Lines e in una dashboard web in tempo reale.

### Perché
Un robot ROS 2, di base, si fida dei suoi topic. Qualsiasi programma sulla stessa rete e nello stesso dominio DDS può entrare nel grafo e pubblicare su `/cmd_vel`. Un driver può bloccarsi senza che nessuno se ne accorga. Un errore può mandare un giunto fuori dai suoi limiti. Per un braccio assistivo che lavora vicino a una persona, ognuna di queste cose è un problema di sicurezza. ROS2 Security Monitor le controlla e avvisa subito. È **in sola lettura**: non pubblica mai sui topic del robot.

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

### Limiti (detti chiaramente)
- ROS 2 non dice **quale** nodo ha mandato un singolo messaggio. Il PolicyAgent trova i publisher non autorizzati **nel grafo**; i controlli su valori e frequenza valgono per tutto il topic.
- Un monitor non è una protezione. Per **bloccare** davvero i nodi non autorizzati serve **SROS2** (`ROS_SECURITY_ENABLE=true`, `ROS_SECURITY_STRATEGY=Enforce`) con i permessi. Il DDSConfigAgent avvisa quando è spento.
- La sorgente ROS 2 dal vivo (`--source ros2`) è scritta per rclpy (Humble/Jazzy). I test automatici usano la sorgente simulata.

---

## Author / Autore
**Abdellatif** — AI developer, robotics (SO-101 CareBot, assistive robot arms). [github.com/abdel-2000](https://github.com/abdel-2000)

License: MIT
