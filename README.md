# 🌐 Nostr-Subnet: Private, Self-Defending & Off-Grid Relay (v4)

*[English version first / Versão em Português abaixo]*

**Nostr-Subnet** is an infrastructure solution designed for communication sovereignty and resilience in unstable network environments. While most protocols rely on vulnerable central servers, this node transforms your computer into a **"Modern Digital Walkie-Talkie"**, capable of operating autonomously and invisibly.

---

### 🛡️ Why is this an Elite solution?

Unlike conventional cloud-hosted relays, **Nostr-Subnet** applies layers of defensive security and traffic obfuscation that protect both the server and its users.

| Feature | Standard Cloud Relay | **Nostr-Subnet (v4)** |
| :--- | :--- | :--- |
| **Visibility** | Exposed and trackable via IP. | **Camouflaged.** Mimics a maintenance page to strangers. |
| **Defense** | Passive against attacks. | **Active.** Integrated Honeypots that ban intruders. |
| **Connection** | Depends on global backbones. | **Hybrid.** Syncs via Internet or Local Network (Mesh/Offline). |
| **Installation** | Complex manual setup. | **Auto-Bootstrap.** Self-configures the environment. |

---

### 🚀 Engineering & Privacy Pillars

#### 1. Protocol Camouflage (Stealth Mode)
To external observers or traffic analysis firewalls, the server appears as a harmless site under maintenance. The actual protocol is only accessible via a **Secret Path**. This prevents mass monitoring systems from identifying an active communication node on your IP.

#### 2. Active Defense: The "Honeypot"
The system monitors access attempts to sensitive directories (like `/admin` or `/.env`). If malicious behavior is detected, the relay:
* Identifies the intruder's signature.
* **Applies an automatic 24h ban** at the application level.
* Protects database integrity without administrator intervention.

#### 3. Silent Discovery (P2P Discovery)
Through the **UDP Multicast** protocol, nodes on the sub-network find each other automatically on Wi-Fi or local networks.
* **Gossip Protocol:** Computers perform periodic "gossiping," synchronizing messages between neighbors. Even if the global internet goes down, the social network remains alive between local nodes.

#### 4. Infrastructure Resilience (Auto-Bootstrap)
The script is OS-aware (Arch, Debian, Ubuntu). It detects security locks, creates its own isolated virtual environment (`.venv`), compiles Schnorr encryption libraries, and restarts in safe mode. **Zero manual configuration.**

---

### 🛠️ Technical Specifications
* **Core:** Python 3.10+ (High-performance AsyncIO).
* **Encryption:** Schnorr signature validation (Bitcoin Grade).
* **Persistence:** SQLite with WAL (Write-Ahead Logging) mode for data resilience.
* **Transport Security:** Native TLS (WSS) support with automatic certificate detection.

---

### 📦 How to Start Your Fortress

1.  **Clone the repository:**
    ```bash
    git clone [https://github.com/gavictorr/nostr-subnet.git](https://github.com/gavictorr/nostr-subnet.git)
    cd nostr-subnet
    ```

2.  **Run the script:**
    ```bash
    python nostr_relay_v4.py
    ```

3.  **Enable Encryption (Optional):**
    To run in `wss://` mode, generate your keys in the project folder:
    ```bash
    openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=localhost"
    ```

---

# 🇧🇷 Versão em Português

**Nostr-Subnet** é uma solução de infraestrutura desenhada para soberania de comunicação e resiliência em ambientes de rede instáveis. Enquanto a maioria dos protocolos depende de servidores centrais vulneráveis, este nó transforma seu computador em um **"Walkie-Talkie Digital Moderno"**, capaz de operar de forma autônoma e invisível.

### 🛡️ Por que esta é uma solução de Elite?

| Recurso | Relay Comum (Cloud) | **Nostr-Subnet (v4)** |
| :--- | :--- | :--- |
| **Visibilidade** | Exposto e rastreável via IP. | **Camuflado.** Finge ser um site em manutenção para estranhos. |
| **Defesa** | Passiva contra ataques. | **Ativa.** Honeypots integrados que banem invasores. |
| **Conexão** | Depende de cabos globais. | **Híbrida.** Sincroniza via Internet ou Rede Local (Mesh/Offline). |
| **Instalação** | Configuração manual complexa. | **Auto-Bootstrap.** Configura o ambiente sozinho. |

### 🚀 Pilares de Engenharia e Privacidade

1. **Camuflagem de Protocolo (Stealth Mode):** O servidor parece um site inofensivo em manutenção. O protocolo real só é acessível através de um **Secret Path**. 
2. **Defesa Ativa (Honeypot):** Monitora acessos a diretórios sensíveis e aplica um **banimento automático de 24h** no invasor.
3. **Descoberta Silenciosa (P2P Discovery):** Nós se encontram via **UDP Multicast** e sincronizam via **Gossip Protocol**, permitindo funcionamento totalmente **Off-Grid**.
4. **Resiliência (Auto-Bootstrap):** Cria ambiente isolado e compila bibliotecas de criptografia sozinho.

---

### 📄 Propósito / Purpose
Este projeto é uma prova de conceito para **Soberania Digital** e **Resiliência de Redes**. A privacidade é um direito fundamental. / This project is a proof of concept for **Digital Sovereignty** and **Network Resilience**. Privacy is a fundamental right.