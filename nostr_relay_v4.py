#!/usr/bin/env python3
"""
Nostr-Subnet Relay v4  —  Universal Linux & Elite Hardened
================================================================
Arquitetura de Defesa e Soberania Digital P2P

Melhorias exclusivas desta versão:
  [+] Auto-Venv Bootstrap: Cria ambiente isolado automaticamente (seguro para Arch/Ubuntu).
  [+] Honeypot Ativo: Varreduras em /admin ou /.env geram banimento IP de 24h.
  [+] Jitter P2P: Variação de tempo no Multicast para burlar análise estatística (DPI).
  [+] Rate Limiting & TLS: Blindagem contra flood de pacotes e criptografia de transporte.
"""

# ===========================================================================
# [0]  AUTO-BOOTSTRAP (VENV UNIVERSAL)
#      Roda antes de qualquer import externo. À prova de balas para Arch/Mint.
# ===========================================================================
import os
import sys
import subprocess

def auto_bootstrap_venv():
    # Verifica se já estamos dentro do ambiente isolado
    in_venv = sys.prefix != sys.base_prefix
    if in_venv:
        return

    print("========================================================")
    print("  Auto-Deploy: Preparando ambiente isolado (venv)...")
    print("========================================================")

    venv_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".venv")

    try:
        import venv
        if not os.path.exists(venv_dir):
            venv.create(venv_dir, with_pip=True)
            print("  [+] Venv criado com sucesso em .venv/")
    except Exception:
        print("\n  [X] ERRO CRÍTICO: Seu sistema bloqueou a criação do venv (Módulo ausente).")
        print("      Solução -> Rode no terminal: sudo apt install python3-venv")
        sys.exit(1)

    venv_python = os.path.join(venv_dir, "bin", "python")
    venv_pip    = os.path.join(venv_dir, "bin", "pip")

    print("  [+] Verificando e instalando dependências (websockets, secp256k1)...")
    result = subprocess.run([venv_pip, "install", "websockets", "secp256k1"])
    
    if result.returncode != 0:
        print("\n  [X] ERRO NA COMPILAÇÃO DA CRIPTOGRAFIA (secp256k1).")
        print("      O sistema precisa de compiladores C para construir o pacote.")
        print("      Ubuntu/Mint -> sudo apt install build-essential python3-dev")
        print("      Arch Linux  -> sudo pacman -S base-devel")
        sys.exit(1)

    print("  [+] Infraestrutura pronta. Reiniciando no modo seguro...\n")
    # Substitui o processo atual pelo executável protegido do venv
    os.execl(venv_python, venv_python, *sys.argv)

# Executa a blindagem do ambiente antes do script começar
auto_bootstrap_venv()

# ===========================================================================
# IMPORTS (Seguros após o Bootstrap)
# ===========================================================================
import asyncio
import hashlib
import json
import logging
import random
import socket
import sqlite3
import ssl
import websockets
from websockets.http11 import Response
from websockets.datastructures import Headers
import struct
import threading
import time
from collections import defaultdict, deque
from http import HTTPStatus
from typing import Any

try:
    import secp256k1  # type: ignore
    SCHNORR_AVAILABLE = True
except ImportError:
    SCHNORR_AVAILABLE = False

import websockets
from websockets.server import WebSocketServerProtocol

# ===========================================================================
# CONFIGURAÇÃO CENTRAL & HONEYPOT
# ===========================================================================

CONFIG: dict[str, Any] = {
    "WS_HOST":              "0.0.0.0",
    "WS_PORT":              6969,
    "WS_SECRET_PATH":       "/nostr",      

    "TLS_CERT":             "cert.pem",
    "TLS_KEY":              "key.pem",

    "UDP_MULTICAST_GROUP":  "239.255.255.250",
    "UDP_MULTICAST_PORT":   5555,
    "UDP_MULTICAST_TTL":    2,             
    "UDP_ANNOUNCE_BASE":    10.0,          
    "UDP_JITTER_FACTOR":    0.20,          

    "TCP_SYNC_PORT":        6970,
    "SYNC_EVENT_COUNT":     50,
    "GOSSIP_INTERVAL_SEC":  60,

    "ACCEPTED_KINDS":       {0, 1},        

    "RATE_MAX_EVENTS":      5,             
    "RATE_WINDOW_SEC":      1.0,           
    "RATE_BAN_SEC":         300,           

    "DB_PATH":              "nostr_relay.db",
    "LOG_LEVEL":            "INFO",
}

# [HONEYPOT] Caminhos que ativam o banimento automático
HONEYPOT_PATHS = {"/admin", "/login", "/config", "/.env", "/wp-admin"}

logging.basicConfig(
    level=getattr(logging, CONFIG["LOG_LEVEL"]),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("nostr-v4")

# ===========================================================================
# [1]  TLS — detecção automática de certificados
# ===========================================================================

def build_ssl_context() -> ssl.SSLContext | None:
    cert, key = CONFIG["TLS_CERT"], CONFIG["TLS_KEY"]
    if os.path.isfile(cert) and os.path.isfile(key):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=cert, keyfile=key)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            log.info("TLS ativado  →  wss://  (cert=%s, key=%s)", cert, key)
            return ctx
        except ssl.SSLError as exc:
            log.error("Falha ao carregar TLS: %s — rodando sem TLS", exc)
            return None
    else:
        log.warning("TLS desativado — gere chaves para WSS (inseguro na web).")
        return None

# ===========================================================================
# [2]  CAMUFLAGEM HTTP & WAF (Web Application Firewall)
# ===========================================================================

_DECOY_HTML = """\
<!DOCTYPE html>
<html lang="pt-BR">
<head><title>Manutenção</title></head>
<body><center><h1>&#128295; Em Manutenção</h1><p>Serviço indisponível.</p></center></body>
</html>""".encode("utf-8")

# A CORREÇÃO ESTÁ AQUI: Usando o objeto Headers oficial
_DECOY_HEADERS = Headers([
    ("Content-Type",   "text/html; charset=utf-8"),
    ("Content-Length", str(len(_DECOY_HTML))),
    ("Server",         "Apache/2.4.57"),
    ("Connection",     "close"),
    ("Cache-Control",  "no-store"),
])

async def process_request_camouflage(connection, request) -> Response | None:
    path    = getattr(request, "path", "/").split("?")[0]
    headers = getattr(request, "headers", {})
    src_ip  = connection.remote_address[0] if connection.remote_address else "0.0.0.0"

    # Defesa 1: HONEYPOT TRIGGER
    if path in HONEYPOT_PATHS:
        log.critical("HONEYPOT TRIGGER: Scan malicioso de %s em %s. Banido por 24h.", src_ip, path)
        _rate_limiter.ban_ip_immediately(src_ip, 86400)
        return Response(403, "Forbidden", _DECOY_HEADERS, _DECOY_HTML)

    # Defesa 2: Blacklist Ativa
    if _rate_limiter.ban_remaining(src_ip) > 0:
        return Response(403, "Forbidden", _DECOY_HEADERS, _DECOY_HTML)

    # Lógica de conexão legítima Nostr
    is_ws_upgrade = headers.get("Upgrade", "").lower() == "websocket"
    path_ok       = path.rstrip("/") == CONFIG["WS_SECRET_PATH"].rstrip("/")

    if is_ws_upgrade and path_ok:
        return None   # aceita — handshake WebSocket prossegue

    # Se não for pacote Nostr válido, devolve a camuflagem usando o objeto Response exigido
    return Response(200, "OK", _DECOY_HEADERS, _DECOY_HTML)

# ===========================================================================
# [5]  RATE LIMITING  —  Sliding Window por IP
# ===========================================================================

class RateLimiter:
    def __init__(self):
        self._window: dict[str, deque]  = defaultdict(deque)
        self._banned: dict[str, float]  = {}
        self._lock = threading.Lock()

    def is_limited(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            ban_end = self._banned.get(ip, 0.0)
            if now < ban_end:
                return True
            elif ban_end > 0.0:
                del self._banned[ip]

            dq      = self._window[ip]
            window  = CONFIG["RATE_WINDOW_SEC"]
            max_ev  = CONFIG["RATE_MAX_EVENTS"]

            while dq and (now - dq[0]) > window:
                dq.popleft()

            if len(dq) >= max_ev:
                self._banned[ip] = now + CONFIG["RATE_BAN_SEC"]
                dq.clear()
                log.warning("Rate limit: %s banido por %ds", ip, CONFIG["RATE_BAN_SEC"])
                return True

            dq.append(now)
            return False

    def ban_ip_immediately(self, ip: str, duration_sec: int):
        """Usado pelo Honeypot para aplicar banimentos severos."""
        with self._lock:
            self._banned[ip] = time.monotonic() + duration_sec

    def ban_remaining(self, ip: str) -> float:
        now = time.monotonic()
        with self._lock:
            return max(0.0, self._banned.get(ip, 0.0) - now)

_rate_limiter = RateLimiter()

# ===========================================================================
# BANCO DE DADOS  (SQLite + WAL)
# ===========================================================================

class Database:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self._create_schema()
        self._lock = threading.Lock()

    def _create_schema(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY, pubkey TEXT NOT NULL, created_at INTEGER NOT NULL,
                kind INTEGER NOT NULL, tags TEXT NOT NULL, content TEXT NOT NULL,
                sig TEXT NOT NULL, raw TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_kind   ON events(kind);
            CREATE INDEX IF NOT EXISTS idx_pubkey ON events(pubkey);
            CREATE INDEX IF NOT EXISTS idx_ts     ON events(created_at DESC);

            CREATE TABLE IF NOT EXISTS peers (
                ip TEXT PRIMARY KEY, ws_port INTEGER NOT NULL, sync_port INTEGER NOT NULL,
                last_seen INTEGER NOT NULL
            );
        """)
        self.conn.commit()

    def insert_event(self, event: dict) -> bool:
        with self._lock:
            try:
                self.conn.execute(
                    "INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                    (event["id"], event["pubkey"], event["created_at"],
                     event["kind"], json.dumps(event["tags"]),
                     event["content"], event["sig"], json.dumps(event)),
                )
                self.conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def event_exists(self, eid: str) -> bool:
        return self.conn.execute("SELECT 1 FROM events WHERE id=?", (eid,)).fetchone() is not None

    def get_recent_events(self, limit: int = 50) -> list[dict]:
        cur = self.conn.execute("SELECT raw FROM events ORDER BY created_at DESC LIMIT ?", (limit,))
        return [json.loads(r[0]) for r in cur.fetchall()]

    def get_events_since(self, since_ts: int, limit: int = 50) -> list[dict]:
        cur = self.conn.execute("SELECT raw FROM events WHERE created_at > ? ORDER BY created_at ASC LIMIT ?", (since_ts, limit))
        return [json.loads(r[0]) for r in cur.fetchall()]

    def query_events(self, filters: list[dict]) -> list[dict]:
        results: dict[str, dict] = {}
        for f in filters:
            conds, params = [], []
            if v := f.get("ids"): conds.append(f"id IN ({','.join('?'*len(v))})"); params.extend(v)
            if v := f.get("authors"): conds.append(f"pubkey IN ({','.join('?'*len(v))})"); params.extend(v)
            if v := f.get("kinds"): conds.append(f"kind IN ({','.join('?'*len(v))})"); params.extend(v)
            if v := f.get("since"): conds.append("created_at >= ?"); params.append(v)
            if v := f.get("until"): conds.append("created_at <= ?"); params.append(v)
            where = ("WHERE " + " AND ".join(conds)) if conds else ""
            lim   = min(int(f.get("limit", 100)), 500)
            cur   = self.conn.execute(f"SELECT raw FROM events {where} ORDER BY created_at DESC LIMIT {lim}", params)
            for row in cur.fetchall():
                e = json.loads(row[0]); results[e["id"]] = e
        return list(results.values())

    def get_latest_ts(self) -> int:
        cur = self.conn.execute("SELECT MAX(created_at) FROM events")
        v = cur.fetchone()[0]
        return v if v is not None else 0

    def upsert_peer(self, ip: str, ws_port: int, sync_port: int):
        with self._lock:
            self.conn.execute(
                "INSERT INTO peers (ip,ws_port,sync_port,last_seen) VALUES (?,?,?,?) "
                "ON CONFLICT(ip) DO UPDATE SET ws_port=excluded.ws_port, sync_port=excluded.sync_port, last_seen=excluded.last_seen",
                (ip, ws_port, sync_port, int(time.time())),
            )
            self.conn.commit()

    def get_peers(self) -> list[tuple]:
        return self.conn.execute("SELECT ip, ws_port, sync_port FROM peers").fetchall()

# ===========================================================================
# VALIDAÇÃO DE EVENTOS NOSTR
# ===========================================================================

def _compute_id(event: dict) -> str:
    payload = json.dumps([0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]], separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

def _verify_sig(event: dict) -> bool:
    if not SCHNORR_AVAILABLE: return True
    try:
        pub = secp256k1.PublicKey(b"\x02" + bytes.fromhex(event["pubkey"]), raw=True)
        return pub.schnorr_verify(bytes.fromhex(event["id"]), bytes.fromhex(event["sig"]), None, raw=True)
    except Exception:
        return False

def validate_event(event: dict, db: Database, src_ip: str) -> tuple[bool, str]:
    if not {"id", "pubkey", "created_at", "kind", "tags", "content", "sig"}.issubset(event): return False, "campos obrigatórios ausentes"
    if event["id"] != _compute_id(event): return False, "id inválido"
    if event["kind"] not in CONFIG["ACCEPTED_KINDS"]: return False, f"kind {event['kind']} não aceito"
    if _rate_limiter.is_limited(src_ip): return False, f"rate limit ativo"
    if not _verify_sig(event): return False, "assinatura inválida"
    if db.event_exists(event["id"]): return False, "evento duplicado"
    return True, "ok"

# ===========================================================================
# GERENCIADOR DE SUBSCRIPTIONS & WEBSOCKET
# ===========================================================================

class SubscriptionManager:
    def __init__(self):
        self._subs = {}
        self._lock = asyncio.Lock()

    async def add(self, ws, sub_id, filters):
        async with self._lock:
            self._subs[(id(ws), sub_id)] = (sub_id, filters, ws)

    async def remove(self, ws, sub_id):
        async with self._lock:
            self._subs.pop((id(ws), sub_id), None)

    async def remove_all(self, ws):
        async with self._lock:
            for k in list(self._subs.keys()):
                if k[0] == id(ws): del self._subs[k]

    def matching(self, event: dict):
        return [s for s in self._subs.values() if self._matches(event, s[1])]

    def _matches(self, event: dict, filters: list[dict]) -> bool:
        for f in filters:
            if "ids" in f and event["id"] not in f["ids"]: continue
            if "authors" in f and event["pubkey"] not in f["authors"]: continue
            if "kinds" in f and event["kind"] not in f["kinds"]: continue
            if "since" in f and event["created_at"] < f["since"]: continue
            if "until" in f and event["created_at"] > f["until"]: continue
            return True
        return False

class NostrRelay:
    def __init__(self, db: Database, ssl_ctx: ssl.SSLContext | None):
        self.db = db
        self.ssl_ctx = ssl_ctx
        self.subs = SubscriptionManager()

    async def handler(self, ws):
        src_ip = ws.remote_address[0] if ws.remote_address else "unknown"
        proto  = "wss" if self.ssl_ctx else "ws"
        log.info("Conectado [%s]: %s", proto, src_ip)
        try:
            async for raw in ws:
                await self._on_message(ws, raw, src_ip)
        except websockets.exceptions.ConnectionClosedError:
            pass
        finally:
            await self.subs.remove_all(ws)

    async def _on_message(self, ws, raw: str, src_ip: str):
        try: msg = json.loads(raw)
        except json.JSONDecodeError: return
        if not (isinstance(msg, list) and msg): return

        verb = msg[0]
        if verb == "EVENT" and len(msg) == 2:
            event = msg[1]
            valid, reason = validate_event(event, self.db, src_ip)
            if valid and self.db.insert_event(event):
                log.info("Evento aceito id=%s… kind=%d de=%s", event["id"][:8], event["kind"], src_ip)
                subs = self.subs.matching(event)
                if subs:
                    await asyncio.gather(*[s[2].send(json.dumps(["EVENT", s[0], event])) for s in subs], return_exceptions=True)
                await ws.send(json.dumps(["OK", event["id"], True, ""]))
            elif not valid:
                await ws.send(json.dumps(["OK", event.get("id", ""), False, reason]))

        elif verb == "REQ" and len(msg) >= 3:
            sub_id, filters = msg[1], msg[2:]
            await self.subs.add(ws, sub_id, filters)
            for evt in self.db.query_events(filters):
                await ws.send(json.dumps(["EVENT", sub_id, evt]))
            await ws.send(json.dumps(["EOSE", sub_id]))

        elif verb == "CLOSE" and len(msg) == 2:
            await self.subs.remove(ws, msg[1])

    async def start(self):
        log.info("Relay WebSocket em %s://0.0.0.0:%d%s", "wss" if self.ssl_ctx else "ws", CONFIG["WS_PORT"], CONFIG["WS_SECRET_PATH"])
        async with websockets.serve(self.handler, CONFIG["WS_HOST"], CONFIG["WS_PORT"], ssl=self.ssl_ctx, process_request=process_request_camouflage):
            await asyncio.Future()

# ===========================================================================
# [3]  DESCOBERTA P2P — UDP Multicast com Jitter
# ===========================================================================

class UDPDiscovery:
    MAGIC = "NOSTR_NODE"
    GROUP = CONFIG["UDP_MULTICAST_GROUP"]
    PORT  = CONFIG["UDP_MULTICAST_PORT"]

    def __init__(self, db: Database):
        self.db = db
        self._local_ips = {"127.0.0.1", "::1"}
        try: self._local_ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
        except Exception: pass

    def run(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try: listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except AttributeError: pass
        listener.bind(("", self.PORT))
        mreq = struct.pack("4s4s", socket.inet_aton(self.GROUP), socket.inet_aton("0.0.0.0"))
        listener.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        listener.settimeout(1.0)

        threading.Thread(target=self._sender_loop, daemon=True).start()

        while True:
            try:
                data, (src_ip, _) = listener.recvfrom(256)
                if src_ip in self._local_ips: continue
                parts = data.decode().split(":")
                if parts[0] == self.MAGIC and len(parts) == 3:
                    ws_port, sync_port = int(parts[1]), int(parts[2])
                    log.info("Peer descoberto: %s WS:%d", src_ip, ws_port)
                    self.db.upsert_peer(src_ip, ws_port, sync_port)
                    threading.Thread(target=TCPSync.pull, args=(src_ip, sync_port, self.db, 0), daemon=True).start()
            except Exception:
                continue

    def _sender_loop(self):
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, CONFIG["UDP_MULTICAST_TTL"])
        sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        payload = f"{self.MAGIC}:{CONFIG['WS_PORT']}:{CONFIG['TCP_SYNC_PORT']}".encode()
        
        while True:
            try: sender.sendto(payload, (self.GROUP, self.PORT))
            except Exception: pass
            
            # [Jitter] Quebra de padrão estatístico DPI
            interval = CONFIG["UDP_ANNOUNCE_BASE"] * (1.0 + random.uniform(-CONFIG["UDP_JITTER_FACTOR"], CONFIG["UDP_JITTER_FACTOR"]))
            time.sleep(interval)

# ===========================================================================
# SINCRONIZAÇÃO TCP & GOSSIP
# ===========================================================================

class TCPSyncServer:
    def __init__(self, db: Database): self.db = db
    def run(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", CONFIG["TCP_SYNC_PORT"]))
        srv.listen(10)
        while True:
            try:
                conn, addr = srv.accept()
                threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()
            except Exception: pass

    def _handle(self, conn, addr):
        if _rate_limiter.is_limited(addr[0]):
            conn.close(); return
        try:
            conn.settimeout(5.0)
            line = conn.recv(128).decode().strip()
            if line.startswith("SYNC:"):
                since_ts = int(line.split(":")[1]) if ":" in line else 0
                events = self.db.get_events_since(since_ts, CONFIG["SYNC_EVENT_COUNT"]) if since_ts > 0 else self.db.get_recent_events(CONFIG["SYNC_EVENT_COUNT"])
                for evt in events: conn.sendall((json.dumps(evt, separators=(",", ":")) + "\n").encode())
                conn.sendall(b"END\n")
        except Exception: pass
        finally: conn.close()

class TCPSync:
    @staticmethod
    def pull(peer_ip: str, sync_port: int, db: Database, since_ts: int = 0):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10.0)
            s.connect((peer_ip, sync_port))
            s.sendall(f"SYNC:{since_ts}\n".encode())
            buf, count = b"", 0
            while True:
                chunk = s.recv(4096)
                if not chunk: break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line == b"END": return
                    if line:
                        evt = json.loads(line)
                        if evt.get("id") == _compute_id(evt) and _verify_sig(evt) and db.insert_event(evt): count += 1
        except Exception: pass
        finally:
            try: s.close()
            except Exception: pass

def gossip_loop(db: Database):
    while True:
        time.sleep(CONFIG["GOSSIP_INTERVAL_SEC"])
        peers = db.get_peers()
        if peers:
            peer_ip, _, sync_port = random.choice(peers)
            TCPSync.pull(peer_ip, sync_port, db, db.get_latest_ts())

# ===========================================================================
# PONTO DE ENTRADA MAIN
# ===========================================================================

async def main():
    log.info("=" * 60)
    log.info("  Nostr-Subnet Relay  v4  —  Elite Hardened Edition")
    log.info("=" * 60)
    if not SCHNORR_AVAILABLE: log.warning("secp256k1 ausente — rodando em modo permissivo")

    db = Database(CONFIG["DB_PATH"])
    ssl_ctx = build_ssl_context()

    threading.Thread(target=UDPDiscovery(db).run, daemon=True, name="udp-multicast").start()
    threading.Thread(target=TCPSyncServer(db).run, daemon=True, name="tcp-sync-server").start()
    threading.Thread(target=gossip_loop, args=(db,), daemon=True, name="gossip").start()

    await NostrRelay(db, ssl_ctx).start()

if __name__ == "__main__":
    try: asyncio.run(main())
    except KeyboardInterrupt: log.info("Encerrado.")