import asyncio, ipaddress, json, socket, sqlite3, threading, time
from concurrent.futures import ThreadPoolExecutor
import geoip2.database, psutil, requests
from fastapi import FastAPI, WebSocket
from fastapi.staticfiles import StaticFiles
from scapy.all import sniff, IP, IPv6, TCP, UDP

city_db = geoip2.database.Reader("GeoLite2-City.mmdb")
try:
    asn_db = geoip2.database.Reader("GeoLite2-ASN.mmdb")
except FileNotFoundError:
    asn_db = None

app = FastAPI()
clients, seen, agg = set(), {}, {}
loop = queue = None
agg_lock, db_lock, conn_lock = threading.Lock(), threading.Lock(), threading.Lock()
pool = ThreadPoolExecutor(max_workers=8)

# ---------- SQLite log + first-seen memory ----------
db = sqlite3.connect("events.db", check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS events(ts REAL, org TEXT, data TEXT)")
db.commit()
known_orgs = {r[0] for r in db.execute("SELECT DISTINCT org FROM events WHERE org IS NOT NULL")}
first_run = db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
START = time.time()
LEARN_SECONDS = 600   # on a brand-new DB, don't flag anything for 10 minutes

def my_location():
    ip = requests.get("https://api.ipify.org").text
    r = city_db.city(ip)
    return r.location.latitude, r.location.longitude

HOME = my_location()

# ---------- process lookup (TCP only; UDP sockets have no remote address) ----------
conn_map, conn_ts, name_cache = {}, 0, {}

def proc_for(ip, port):
    global conn_map, conn_ts
    with conn_lock:
        if time.time() - conn_ts > 1.5:
            m = {}
            try:
                for c in psutil.net_connections(kind="inet"):
                    if c.raddr and c.pid:
                        m[(c.raddr.ip, c.raddr.port)] = c.pid
            except psutil.Error:
                pass
            conn_map, conn_ts = m, time.time()
        pid = conn_map.get((ip, port))
    if not pid:
        return None
    if pid not in name_cache:
        try: name_cache[pid] = psutil.Process(pid).name()
        except psutil.Error: return None
    return name_cache[pid]

# ---------- reverse DNS (cached, runs in worker threads) ----------
rdns_cache = {}
def rdns(ip):
    if ip not in rdns_cache:
        try: rdns_cache[ip] = socket.gethostbyaddr(ip)[0]
        except Exception: rdns_cache[ip] = None
    return rdns_cache[ip]

# ---------- enrichment (runs off the sniffing thread) ----------
def enrich(ip, port, proto, nbytes):
    try:
        r = city_db.city(ip)
    except Exception:
        return
    if r.location.latitude is None:
        return
    org = None
    if asn_db:
        try: org = asn_db.asn(ip).autonomous_system_organization
        except Exception: pass
    learning = first_run and (time.time() - START < LEARN_SECONDS)
    is_new = bool(org) and org not in known_orgs and not learning
    if org: known_orgs.add(org)
    evt = {"ts": time.time(),
           "startLat": HOME[0], "startLng": HOME[1],
           "endLat": r.location.latitude, "endLng": r.location.longitude,
           "ip": ip, "host": rdns(ip), "city": r.city.name,
           "country": r.country.iso_code, "org": org,
           "proc": proc_for(ip, port) if proto == "TCP" else None,
           "proto": proto, "port": port, "bytes": nbytes, "new": is_new}
    with db_lock:
        db.execute("INSERT INTO events VALUES (?,?,?)", (evt["ts"], org, json.dumps(evt)))
        db.commit()
    loop.call_soon_threadsafe(queue.put_nowait, evt)

# ---------- packet handler: cheap work only ----------
def handle(pkt):
    if IP in pkt: l3 = pkt[IP]
    elif IPv6 in pkt: l3 = pkt[IPv6]
    else: return
    l4 = pkt[TCP] if TCP in pkt else (pkt[UDP] if UDP in pkt else None)
    proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else "OTHER")
    remote = rport = None
    for addr, p in ((l3.dst, l4.dport if l4 else None), (l3.src, l4.sport if l4 else None)):
        try:
            if ipaddress.ip_address(addr).is_global:
                remote, rport = addr, p
                break
        except ValueError:
            pass
    if not remote:
        return
    with agg_lock:
        agg[remote] = agg.get(remote, 0) + len(pkt)
        now = time.time()
        if now - seen.get(remote, 0) < 5:
            return
        seen[remote] = now
        nbytes = agg.pop(remote)
    pool.submit(enrich, remote, rport, proto, nbytes)

@app.on_event("startup")
async def start():
    global loop, queue
    loop = asyncio.get_running_loop()
    queue = asyncio.Queue()
    threading.Thread(target=lambda: sniff(prn=handle, store=False, filter="ip or ip6"),
                     daemon=True).start()
    asyncio.create_task(broadcaster())

async def broadcaster():
    while True:
        evt = await queue.get()
        for ws_ in list(clients):
            try: await ws_.send_text(json.dumps(evt))
            except Exception: clients.discard(ws_)

@app.websocket("/ws")
async def ws(websocket: WebSocket):
    await websocket.accept()
    clients.add(websocket)
    try:
        while True: await websocket.receive_text()
    except Exception:
        clients.discard(websocket)

@app.get("/home")
def home(): return {"lat": HOME[0], "lng": HOME[1]}

@app.get("/history")
def history(minutes: int = 60):
    cutoff = time.time() - minutes * 60
    with db_lock:
        rows = db.execute("SELECT data FROM events WHERE ts > ? ORDER BY ts", (cutoff,)).fetchall()
    return [json.loads(r[0]) for r in rows]

app.mount("/", StaticFiles(directory="static", html=True), name="static")