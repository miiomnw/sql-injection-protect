import sqlite3
from fastapi import FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
import httpx

target_app = FastAPI(title="NexusCorp Employee Portal")

WAF_INSPECT_URL = "http://127.0.0.1:8000/api/inspect"
SITE_ID = "nexus-corp"
API_KEY = "KEY-NEXUS-5000"


@target_app.middleware("http")
async def waf_inspection_middleware(request: Request, call_next):
    if request.url.path == "/favicon.ico":
        return await call_next(request)

    client_ip = (
        request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        or (request.client.host if request.client else "127.0.0.1")
    )

    query_string = request.url.query
    body_bytes = await request.body()
    body_text = body_bytes.decode(errors="ignore")
    combined_payload = f"{query_string} {body_text}".strip()

    try:
        async with httpx.AsyncClient() as client:
            waf_res = await client.post(
                WAF_INSPECT_URL,
                json={
                    "site_id": SITE_ID,
                    "api_key": API_KEY,
                    "client_ip": client_ip,
                    "endpoint": request.url.path,
                    "payload": combined_payload,
                },
                timeout=3.0,
            )

            if waf_res.status_code == 403:
                return JSONResponse(
                    status_code=403,
                    content={
                        "status": "blocked",
                        "message": "Security Policy Violation: Suspicious request blocked.",
                    },
                )

            if waf_res.status_code == 401:
                return JSONResponse(
                    status_code=502,
                    content={
                        "status": "error",
                        "message": "WAF Authentication Failed: Invalid site credentials.",
                    },
                )

    except httpx.RequestError:
        return JSONResponse(
            status_code=503,
            content={
                "status": "error",
                "message": "Security inspection service unavailable.",
            },
        )

    return await call_next(request)


conn = sqlite3.connect(":memory:", check_same_thread=False)
cursor = conn.cursor()
cursor.execute(
    "CREATE TABLE users (id INT, username TEXT, password TEXT, role TEXT, department TEXT)"
)
cursor.execute(
    """
    INSERT INTO users VALUES 
    (1, 'admin', 'admin123', 'System Administrator', 'IT Security'),
    (2, 'alice', 'alice2026', 'Frontend Engineer', 'Product Engineering'),
    (3, 'bob', 'bobpass', 'DevOps Specialist', 'Cloud Infrastructure')
    """
)
conn.commit()


@target_app.get("/", response_class=HTMLResponse)
def home():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>NexusCorp Portal — Sign In & Directory</title>
        <script src="https://cdn.tailwindcss.com"></script>
    </head>
    <body class="bg-slate-100 text-slate-800 min-h-screen flex flex-col font-sans">
        <header class="bg-white border-b border-slate-200 px-6 py-4 shadow-sm">
            <div class="max-w-5xl mx-auto flex items-center justify-between">
                <div class="flex items-center gap-2.5">
                    <div class="w-8 h-8 rounded-lg bg-indigo-600 flex items-center justify-center text-white font-bold text-lg">
                        N
                    </div>
                    <span class="font-bold text-lg tracking-tight text-slate-900">NexusCorp</span>
                </div>
                <nav class="text-sm text-slate-500 flex gap-6">
                    <span class="text-indigo-600 font-medium">Employee Portal</span>
                    <span>Support</span>
                </nav>
            </div>
        </header>

        <main class="flex-1 max-w-5xl w-full mx-auto p-6 grid grid-cols-1 md:grid-cols-2 gap-8 items-start mt-6">
            <section class="bg-white border border-slate-200 rounded-xl p-6 shadow-sm space-y-5">
                <div>
                    <h2 class="text-xl font-bold text-slate-900">Sign in to your account</h2>
                    <p class="text-sm text-slate-500 mt-1">Access internal tools and HR resources.</p>
                </div>

                <form id="login-form" class="space-y-4">
                    <div>
                        <label class="block text-sm font-medium text-slate-700 mb-1">Username</label>
                        <input id="login-username" type="text" required placeholder="e.g., alice"
                               class="w-full border border-slate-300 rounded-lg px-3.5 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-indigo-500">
                    </div>

                    <div>
                        <label class="block text-sm font-medium text-slate-700 mb-1">Password</label>
                        <input id="login-password" type="password" required placeholder="••••••••"
                               class="w-full border border-slate-300 rounded-lg px-3.5 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-indigo-500">
                    </div>

                    <button type="submit" class="w-full bg-indigo-600 hover:bg-indigo-700 text-white font-medium py-2.5 rounded-lg text-sm transition shadow-sm">
                        Sign In
                    </button>
                </form>

                <div id="login-alert" class="hidden rounded-lg p-3.5 text-sm"></div>
            </section>

            <section class="bg-white border border-slate-200 rounded-xl p-6 shadow-sm space-y-5">
                <div>
                    <h2 class="text-xl font-bold text-slate-900">Staff Directory</h2>
                    <p class="text-sm text-slate-500 mt-1">Search colleagues by username to view role and department.</p>
                </div>

                <form id="search-form" class="flex gap-2">
                    <input id="query-input" type="text" placeholder="Search username (e.g., bob)..."
                           class="flex-1 border border-slate-300 rounded-lg px-3.5 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-indigo-500">
                    <button type="submit" class="bg-slate-800 hover:bg-slate-900 text-white font-medium px-4 py-2 rounded-lg text-sm transition">
                        Search
                    </button>
                </form>

                <div id="directory-results" class="border border-slate-200 rounded-lg bg-slate-50 p-4 min-h-[140px] flex items-center justify-center text-sm text-slate-400">
                    Enter a username above to search the directory.
                </div>
            </section>
        </main>

        <footer class="text-center text-xs text-slate-400 py-6">
            &copy; 2026 NexusCorp Internal Systems. All rights reserved.
        </footer>

        <script>
            const loginForm = document.getElementById('login-form');
            const loginAlert = document.getElementById('login-alert');

            loginForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                const username = document.getElementById('login-username').value;
                const password = document.getElementById('login-password').value;

                loginAlert.className = "rounded-lg p-3.5 text-sm bg-slate-100 text-slate-600";
                loginAlert.textContent = "Authenticating...";
                loginAlert.classList.remove('hidden');

                try {
                    const formData = new URLSearchParams();
                    formData.append('username', username);
                    formData.append('password', password);

                    const res = await fetch('/login', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                        body: formData.toString()
                    });
                    const data = await res.json();

                    if (res.status === 403) {
                        loginAlert.className = "rounded-lg p-3.5 text-sm bg-red-50 border border-red-200 text-red-700 font-medium";
                        loginAlert.textContent = "Access Denied: Your request was blocked by security policy.";
                    } else if (res.ok && data.status === "success") {
                        loginAlert.className = "rounded-lg p-3.5 text-sm bg-emerald-50 border border-emerald-200 text-emerald-800";
                        loginAlert.innerHTML = `<strong>Welcome back, ${data.user.username}!</strong><br><span class="text-xs">Role: ${data.user.role} (${data.user.department})</span>`;
                    } else {
                        loginAlert.className = "rounded-lg p-3.5 text-sm bg-amber-50 border border-amber-200 text-amber-800";
                        loginAlert.textContent = data.message || "Invalid username or password.";
                    }
                } catch (err) {
                    loginAlert.className = "rounded-lg p-3.5 text-sm bg-red-50 border border-red-200 text-red-700";
                    loginAlert.textContent = "Unable to connect to authentication service.";
                }
            });

            const searchForm = document.getElementById('search-form');
            const queryInput = document.getElementById('query-input');
            const resultsBox = document.getElementById('directory-results');

            searchForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                const q = queryInput.value;
                resultsBox.innerHTML = `<span class="text-slate-500">Searching...</span>`;

                try {
                    const res = await fetch(`/search?q=${encodeURIComponent(q)}`);
                    const data = await res.json();

                    if (res.status === 403) {
                        resultsBox.innerHTML = `<div class="text-red-600 font-medium text-center">Request blocked by security policy.</div>`;
                        return;
                    }

                    if (data.data && data.data.length > 0) {
                        resultsBox.innerHTML = `
                            <div class="w-full divide-y divide-slate-200">
                                ${data.data.map(u => `
                                    <div class="py-2.5 flex justify-between items-center">
                                        <div>
                                            <p class="font-semibold text-slate-900">${u[0]}</p>
                                            <p class="text-xs text-slate-500">${u[2]}</p>
                                        </div>
                                        <span class="text-xs font-medium bg-indigo-50 text-indigo-700 px-2.5 py-1 rounded-full">${u[1]}</span>
                                    </div>
                                `).join('')}
                            </div>
                        `;
                    } else {
                        resultsBox.innerHTML = `<span class="text-slate-500">No employee found matching "${q}".</span>`;
                    }
                } catch (err) {
                    resultsBox.innerHTML = `<span class="text-red-600">Search error occurred.</span>`;
                }
            });
        </script>
    </body>
    </html>
    """


@target_app.post("/login")
def login(username: str = Form(""), password: str = Form("")):
    query = f"SELECT username, role, department FROM users WHERE username = '{username}' AND password = '{password}'"
    try:
        cursor.execute(query)
        row = cursor.fetchone()
        if row:
            return {
                "status": "success",
                "user": {
                    "username": row[0],
                    "role": row[1],
                    "department": row[2],
                },
            }
        return JSONResponse(
            status_code=401,
            content={"status": "failed", "message": "Invalid username or password."},
        )
    except Exception as e:
        return JSONResponse(
            status_code=500, content={"status": "error", "message": str(e)}
        )


@target_app.get("/search")
def search(q: str = Query("")):
    query = f"SELECT username, role, department FROM users WHERE username = '{q}'"
    try:
        cursor.execute(query)
        rows = cursor.fetchall()
        return {"status": "success", "data": rows}
    except Exception as e:
        return JSONResponse(
            status_code=500, content={"status": "error", "message": str(e)}
        )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(target_app, host="127.0.0.1", port=5000)