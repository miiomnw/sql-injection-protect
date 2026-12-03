import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
import os
import re
import secrets
import sqlite3
import time
from typing import Optional
import urllib.parse

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
import httpx
import joblib
from pydantic import BaseModel

vectorizer = joblib.load("vectorizer.pkl")
model = joblib.load("sqli_model.pkl")
THRESHOLD = 0.50

TOR_NODES = set()
TOR_EXIT_LIST_URL = "https://check.torproject.org/torbulkexitlist"


async def sync_tor_nodes():
    global TOR_NODES
    try:
        async with httpx.AsyncClient() as client:
            res = await client.get(TOR_EXIT_LIST_URL, timeout=5.0)
            if res.status_code == 200:
                TOR_NODES = set(
                    line.strip()
                    for line in res.text.splitlines()
                    if line.strip()
                )
                print(
                    f"[*] Synced {len(TOR_NODES)} Tor exit nodes successfully."
                )
    except Exception as e:
        print(f"[!] Warning: Tor exit list sync failed ({e})")


@asynccontextmanager
async def lifespan(app: FastAPI):
    asyncio.create_task(sync_tor_nodes())
    yield


app = FastAPI(title="WAF-SENTINEL-X Multi-Site Inspection Service", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_FILE = "waf_logs.db"


def get_db_connection():
    conn = sqlite3.connect(DB_FILE, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    # Audit Logs Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            site_id TEXT DEFAULT 'default',
            client_ip TEXT,
            ip_type TEXT,
            endpoint TEXT,
            payload TEXT,
            confidence REAL,
            status TEXT
        )
    """)

    # Registered Sites Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sites (
            site_id TEXT PRIMARY KEY,
            site_name TEXT,
            target_url TEXT,
            api_key TEXT,
            created_at TEXT
        )
    """)

    cursor.execute("PRAGMA table_info(logs)")
    columns = [row["name"] for row in cursor.fetchall()]
    if "site_id" not in columns:
        cursor.execute(
            "ALTER TABLE logs ADD COLUMN site_id TEXT DEFAULT 'default'"
        )

    # Seed default websites if table is empty
    cursor.execute("SELECT COUNT(*) FROM sites")
    if cursor.fetchone()[0] == 0:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.executemany(
            "INSERT INTO sites (site_id, site_name, target_url, api_key, created_at) VALUES (?, ?, ?, ?, ?)",
            [
                ("nexus-corp", "NexusCorp Employee Portal", "http://127.0.0.1:5000", "KEY-NEXUS-5000", now),
                ("shop-portal", "CyberGear Storefront", "http://127.0.0.1:5001", "KEY-SHOP-5001", now),
            ],
        )

    conn.commit()
    conn.close()


init_db()


def log_event(
    site_id: str,
    client_ip: str,
    ip_type: str,
    endpoint: str,
    payload: str,
    confidence: float,
    status: str,
):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO logs (timestamp, site_id, client_ip, ip_type, endpoint, payload, confidence, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            site_id,
            client_ip,
            ip_type,
            endpoint,
            payload,
            round(confidence * 100, 2),
            status,
        ),
    )
    conn.commit()
    conn.close()


def classify_ip(ip: str) -> str:
    if ip in ("127.0.0.1", "localhost") or ip.startswith(
        ("10.", "192.168.", "172.16.")
    ):
        return "LOCAL"
    if ip in TOR_NODES:
        return "TOR-EXIT"
    return "PUBLIC-IP"


SUSPICIOUS_FUNCTIONS = ["sleep(", "benchmark(", "waitfor delay", "pg_sleep("]
SQLI_REGEX = re.compile(
    r"(\b(or|and)\b\s+['\"\d\w]+\s*=\s*['\"\d\w]+)|"
    r"(\bunion\b\s+(\ball\b\s+)?\bselect\b)|"
    r"(--|#|/\*)",
    re.IGNORECASE,
)


def inspect_text(text: str) -> tuple[bool, float]:
    if not text:
        return False, 0.0

    decoded = urllib.parse.unquote_plus(text).lower().strip()
    values_only = " ".join(
        part.split("=", 1)[1] if "=" in part else part
        for part in decoded.split("&")
        if part
    ).strip()

    if not values_only:
        return False, 0.0

    if any(
        fn in values_only for fn in SUSPICIOUS_FUNCTIONS
    ) or SQLI_REGEX.search(values_only):
        return True, 0.99

    vec = vectorizer.transform([values_only])
    prob = float(model.predict_proba(vec)[0][1])
    return (prob >= THRESHOLD), prob


# --- Site Configuration Models & Endpoints ---

class SiteCreateRequest(BaseModel):
    site_id: str
    site_name: str
    target_url: str


@app.get("/configure", response_class=FileResponse)
async def serve_configure_page():
    if os.path.exists("configure.html"):
        return FileResponse("configure.html")
    return HTMLResponse("<h2>configure.html not found</h2>", status_code=404)


@app.get("/api/sites")
async def list_sites():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM sites ORDER BY created_at DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]


@app.post("/api/sites")
async def register_site(data: SiteCreateRequest):
    clean_id = re.sub(r"[^a-zA-Z0-9_-]", "-", data.site_id.strip().lower())
    if not clean_id:
        return JSONResponse(status_code=400, content={"error": "Invalid Site ID"})

    generated_key = f"WAF-{clean_id.upper()}-{secrets.token_hex(6).upper()}"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO sites (site_id, site_name, target_url, api_key, created_at) VALUES (?, ?, ?, ?, ?)",
            (clean_id, data.site_name.strip(), data.target_url.strip().rstrip("/"), generated_key, now),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return JSONResponse(
            status_code=409,
            content={"error": f"Site ID '{clean_id}' already exists."},
        )
    conn.close()

    return {
        "status": "created",
        "site_id": clean_id,
        "site_name": data.site_name.strip(),
        "target_url": data.target_url.strip().rstrip("/"),
        "api_key": generated_key,
        "inspect_endpoint": "http://127.0.0.1:8000/api/inspect",
    }


@app.post("/api/sites/{site_id}/rotate-key")
async def rotate_site_key(site_id: str):
    new_key = f"WAF-{site_id.upper()}-{secrets.token_hex(6).upper()}"
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE sites SET api_key = ? WHERE site_id = ?", (new_key, site_id))
    if cursor.rowcount == 0:
        conn.close()
        return JSONResponse(status_code=404, content={"error": "Site not found"})
    conn.commit()
    conn.close()
    return {"status": "rotated", "site_id": site_id, "api_key": new_key}


@app.delete("/api/sites/{site_id}")
async def delete_site(site_id: str):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM sites WHERE site_id = ?", (site_id,))
    conn.commit()
    conn.close()
    return {"status": "deleted", "site_id": site_id}


# --- Inspection Pipeline ---

class InspectionRequest(BaseModel):
    site_id: str = "default"
    api_key: str = ""
    client_ip: str
    endpoint: str
    payload: str


@app.post("/api/inspect")
async def inspect_endpoint(data: InspectionRequest):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT api_key FROM sites WHERE site_id = ?", (data.site_id,))
    site_row = cursor.fetchone()
    conn.close()

    if not site_row or data.api_key != site_row["api_key"]:
        return JSONResponse(
            status_code=401,
            content={
                "status": "UNAUTHORIZED",
                "error": "Invalid site_id or api_key.",
            },
        )

    ip_type = classify_ip(data.client_ip)
    payload_text = data.payload.strip()

    if not payload_text:
        log_event(
            data.site_id,
            data.client_ip,
            ip_type,
            data.endpoint,
            "[EMPTY]",
            0.0,
            "ALLOWED",
        )
        return {"status": "ALLOWED", "site_id": data.site_id, "confidence": "0.00%"}

    is_attack, confidence = inspect_text(payload_text)
    if is_attack:
        log_event(
            data.site_id,
            data.client_ip,
            ip_type,
            data.endpoint,
            payload_text,
            confidence,
            "BLOCKED",
        )
        return JSONResponse(
            status_code=403,
            content={
                "status": "BLOCKED",
                "site_id": data.site_id,
                "error": "Access Denied: SQL Injection Detected by WAF",
                "confidence": f"{confidence * 100:.2f}%",
                "origin_type": ip_type,
            },
        )

    log_event(
        data.site_id,
        data.client_ip,
        ip_type,
        data.endpoint,
        payload_text,
        confidence,
        "ALLOWED",
    )
    return {
        "status": "ALLOWED",
        "site_id": data.site_id,
        "confidence": f"{confidence * 100:.2f}%",
    }


# --- Dashboard Telemetry APIs ---

@app.get("/dashboard", response_class=FileResponse)
async def serve_dashboard():
    if os.path.exists("index.html"):
        return FileResponse("index.html")
    return HTMLResponse("<h2>index.html not found</h2>", status_code=404)


@app.get("/api/dashboard/stats")
async def get_stats(site_id: Optional[str] = Query(None)):
    conn = get_db_connection()
    cursor = conn.cursor()

    if site_id and site_id != "all":
        cursor.execute("SELECT COUNT(*) FROM logs WHERE site_id = ?", (site_id,))
        total = cursor.fetchone()[0]
        cursor.execute(
            "SELECT COUNT(*) FROM logs WHERE site_id = ? AND status = 'BLOCKED'",
            (site_id,),
        )
        blocked = cursor.fetchone()[0]
        cursor.execute(
            "SELECT COUNT(*) FROM logs WHERE site_id = ? AND status = 'ALLOWED'",
            (site_id,),
        )
        allowed = cursor.fetchone()[0]
        cursor.execute(
            "SELECT COUNT(*) FROM logs WHERE site_id = ? AND ip_type = 'TOR-EXIT'",
            (site_id,),
        )
        tor_count = cursor.fetchone()[0]
    else:
        cursor.execute("SELECT COUNT(*) FROM logs")
        total = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM logs WHERE status = 'BLOCKED'")
        blocked = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM logs WHERE status = 'ALLOWED'")
        allowed = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM logs WHERE ip_type = 'TOR-EXIT'")
        tor_count = cursor.fetchone()[0]

    conn.close()
    return {
        "site_filter": site_id or "all",
        "total_requests": total,
        "blocked_attacks": blocked,
        "allowed_requests": allowed,
        "tor_detected": tor_count,
    }


@app.get("/api/dashboard/logs")
async def get_logs(limit: int = 50, site_id: Optional[str] = Query(None)):
    conn = get_db_connection()
    cursor = conn.cursor()
    if site_id and site_id != "all":
        cursor.execute(
            "SELECT * FROM logs WHERE site_id = ? ORDER BY id DESC LIMIT ?",
            (site_id, limit),
        )
    else:
        cursor.execute("SELECT * FROM logs ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]


@app.post("/api/dashboard/clear-logs")
async def clear_logs(site_id: Optional[str] = Query(None)):
    conn = get_db_connection()
    cursor = conn.cursor()
    if site_id and site_id != "all":
        cursor.execute("DELETE FROM logs WHERE site_id = ?", (site_id,))
    else:
        cursor.execute("DELETE FROM logs")
        cursor.execute("DELETE FROM sqlite_sequence WHERE name='logs'")
    conn.commit()
    conn.close()
    return {"status": "success", "message": "Logs cleared successfully."}


@app.get("/api/dashboard/target-health")
async def get_target_health(site_id: Optional[str] = Query(None)):
    conn = get_db_connection()
    cursor = conn.cursor()
    if site_id and site_id != "all":
        cursor.execute("SELECT * FROM sites WHERE site_id = ?", (site_id,))
    else:
        cursor.execute("SELECT * FROM sites")
    site_rows = cursor.fetchall()
    conn.close()

    results = []
    async with httpx.AsyncClient() as client:
        for row in site_rows:
            start_time = time.time()
            try:
                res = await client.get(row["target_url"], timeout=1.5)
                latency = round((time.time() - start_time) * 1000, 2)
                results.append(
                    {
                        "site_id": row["site_id"],
                        "target_url": row["target_url"],
                        "status": "ONLINE" if res.status_code < 500 else "DEGRADED",
                        "status_code": res.status_code,
                        "latency_ms": latency,
                    }
                )
            except Exception:
                results.append(
                    {
                        "site_id": row["site_id"],
                        "target_url": row["target_url"],
                        "status": "OFFLINE",
                        "status_code": None,
                        "latency_ms": 0.0,
                    }
                )

    primary = results[0] if results else {}
    return {
        "target_url": primary.get("target_url", "No sites configured"),
        "status": primary.get("status", "OFFLINE"),
        "status_code": primary.get("status_code"),
        "latency_ms": primary.get("latency_ms", 0.0),
        "sites": results,
    }


@app.get("/api/dashboard/chart-data")
async def get_chart_data(site_id: Optional[str] = Query(None)):
    conn = get_db_connection()
    cursor = conn.cursor()

    if site_id and site_id != "all":
        cursor.execute(
            """
            SELECT strftime('%H:00', timestamp) as hour,
                   SUM(CASE WHEN status = 'ALLOWED' THEN 1 ELSE 0 END) as allowed_count,
                   SUM(CASE WHEN status = 'BLOCKED' THEN 1 ELSE 0 END) as blocked_count
            FROM logs
            WHERE site_id = ?
            GROUP BY hour
            ORDER BY hour DESC
            LIMIT 8
        """,
            (site_id,),
        )
    else:
        cursor.execute("""
            SELECT strftime('%H:00', timestamp) as hour,
                   SUM(CASE WHEN status = 'ALLOWED' THEN 1 ELSE 0 END) as allowed_count,
                   SUM(CASE WHEN status = 'BLOCKED' THEN 1 ELSE 0 END) as blocked_count
            FROM logs
            GROUP BY hour
            ORDER BY hour DESC
            LIMIT 8
        """)

    rows = cursor.fetchall()
    conn.close()
    rows.reverse()
    return {
        "labels": [r["hour"] for r in rows] if rows else ["Now"],
        "allowed": [r["allowed_count"] for r in rows] if rows else [0],
        "blocked": [r["blocked_count"] for r in rows] if rows else [0],
    }