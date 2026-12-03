import sqlite3
from fastapi import FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
import httpx

shop_app = FastAPI(title="CyberGear Storefront (Port 5001)")

WAF_INSPECT_URL = "http://127.0.0.1:8000/api/inspect"
SITE_ID = "billing-api"
API_KEY = "WAF-BILLING-API-7463D53E3EF6"



@shop_app.middleware("http")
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
                        "message": "Security Policy Violation: Malicious input blocked by WAF.",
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


# In-memory Storefront SQLite Database
conn = sqlite3.connect(":memory:", check_same_thread=False)
cursor = conn.cursor()
cursor.execute(
    "CREATE TABLE products (id INT, name TEXT, category TEXT, price REAL, stock INT)"
)
cursor.execute(
    """
    INSERT INTO products VALUES
    (1, 'Mechanical Keyboard Pro', 'Peripherals', 129.99, 24),
    (2, 'Wireless Ergonomic Mouse', 'Peripherals', 59.50, 42),
    (3, 'USB-C Hardware Security Key', 'Security', 45.00, 15),
    (4, '27-Inch 4K IPS Monitor', 'Displays', 349.00, 9)
    """
)
cursor.execute(
    "CREATE TABLE promo_codes (code TEXT, discount_percent INT, secret_note TEXT)"
)
cursor.execute(
    """
    INSERT INTO promo_codes VALUES
    ('WELCOME10', 10, 'Public new-user discount'),
    ('CYBER20', 20, 'Seasonal promotion'),
    ('VIPSTAFF90', 90, 'INTERNAL ADMIN ONLY - DO NOT LEAK')
    """
)
conn.commit()


@shop_app.get("/", response_class=HTMLResponse)
def home():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>CyberGear Store — Hardware & Peripherals</title>
        <script src="https://cdn.tailwindcss.com"></script>
    </head>
    <body class="bg-slate-900 text-slate-100 min-h-screen flex flex-col font-sans">
        <header class="bg-slate-950 border-b border-slate-800 px-6 py-4">
            <div class="max-w-5xl mx-auto flex items-center justify-between">
                <div class="flex items-center gap-2.5">
                    <div class="w-8 h-8 rounded-lg bg-emerald-500 flex items-center justify-center text-slate-950 font-extrabold text-lg">
                        C
                    </div>
                    <span class="font-bold text-lg tracking-tight text-white">CyberGear Store</span>
                </div>
                <span class="text-xs font-mono text-slate-400">store.cybergear.local</span>
            </div>
        </header>

        <main class="flex-1 max-w-5xl w-full mx-auto p-6 grid grid-cols-1 md:grid-cols-3 gap-8 items-start mt-6">
            <!-- Left 2 Columns: Product Catalog Search -->
            <section class="md:col-span-2 bg-slate-950 border border-slate-800 rounded-xl p-6 space-y-5">
                <div>
                    <h2 class="text-xl font-bold text-white">Hardware Catalog</h2>
                    <p class="text-sm text-slate-400 mt-1">Search available developer gear and security hardware.</p>
                </div>

                <form id="product-form" class="flex gap-2">
                    <input id="product-query" type="text" placeholder="Search products (e.g., Keyboard, Security, Monitor)..."
                           class="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-3.5 py-2 text-sm text-white focus:outline-none focus:border-emerald-500">
                    <button type="submit" class="bg-emerald-600 hover:bg-emerald-500 text-white font-medium px-4 py-2 rounded-lg text-sm transition">
                        Search
                    </button>
                </form>

                <div id="product-results" class="space-y-2.5 min-h-[180px]">
                    <p class="text-sm text-slate-500">Loading catalog...</p>
                </div>
            </section>

            <!-- Right Column: Promo Code Validator -->
            <section class="bg-slate-950 border border-slate-800 rounded-xl p-6 space-y-5">
                <div>
                    <h2 class="text-xl font-bold text-white">Promo Code Check</h2>
                    <p class="text-sm text-slate-400 mt-1">Verify discount codes before checkout.</p>
                </div>

                <form id="promo-form" class="space-y-3">
                    <div>
                        <label class="block text-xs font-medium text-slate-400 uppercase mb-1">Coupon Code</label>
                        <input id="promo-code" type="text" required placeholder="e.g., WELCOME10"
                               class="w-full bg-slate-900 border border-slate-700 rounded-lg px-3.5 py-2 text-sm text-white font-mono focus:outline-none focus:border-emerald-500">
                    </div>
                    <button type="submit" class="w-full bg-slate-800 hover:bg-slate-700 text-white font-medium py-2.5 rounded-lg text-sm transition">
                        Validate Coupon
                    </button>
                </form>

                <div id="promo-alert" class="hidden rounded-lg p-3.5 text-sm"></div>
            </section>
        </main>

        <footer class="text-center text-xs text-slate-500 py-6">
            &copy; 2026 CyberGear E-Commerce Platform.
        </footer>

        <script>
            const productForm = document.getElementById('product-form');
            const productQuery = document.getElementById('product-query');
            const productResults = document.getElementById('product-results');

            async function loadProducts(q = "") {
                try {
                    const res = await fetch(`/products?q=${encodeURIComponent(q)}`);
                    const data = await res.json();

                    if (res.status === 403) {
                        productResults.innerHTML = `<div class="p-4 rounded-lg bg-rose-950/50 border border-rose-800 text-rose-300 text-sm font-medium">Request blocked by security policy.</div>`;
                        return;
                    }

                    if (data.items && data.items.length > 0) {
                        productResults.innerHTML = data.items.map(item => `
                            <div class="p-3.5 rounded-lg bg-slate-900 border border-slate-800 flex justify-between items-center">
                                <div>
                                    <p class="font-semibold text-white text-sm">${item[1]}</p>
                                    <p class="text-xs text-slate-400">${item[2]} • ${item[4]} in stock</p>
                                </div>
                                <span class="font-mono text-sm font-bold text-emerald-400">$${Number(item[3]).toFixed(2)}</span>
                            </div>
                        `).join('');
                    } else {
                        productResults.innerHTML = `<p class="text-sm text-slate-500">No products found matching "${q}".</p>`;
                    }
                } catch (err) {
                    productResults.innerHTML = `<p class="text-sm text-rose-400">Error loading catalog.</p>`;
                }
            }

            productForm.addEventListener('submit', (e) => {
                e.preventDefault();
                loadProducts(productQuery.value);
            });

            // Load initial catalog on page open
            loadProducts();

            // Handle Promo Code Validation (POST /apply-promo)
            const promoForm = document.getElementById('promo-form');
            const promoCode = document.getElementById('promo-code');
            const promoAlert = document.getElementById('promo-alert');

            promoForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                promoAlert.className = "rounded-lg p-3.5 text-sm bg-slate-900 text-slate-400";
                promoAlert.textContent = "Checking code...";
                promoAlert.classList.remove('hidden');

                try {
                    const formData = new URLSearchParams();
                    formData.append('code', promoCode.value);

                    const res = await fetch('/apply-promo', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                        body: formData.toString()
                    });
                    const data = await res.json();

                    if (res.status === 403) {
                        promoAlert.className = "rounded-lg p-3.5 text-sm bg-rose-950/60 border border-rose-800 text-rose-300 font-medium";
                        promoAlert.textContent = "Access Denied: Request blocked by security policy.";
                    } else if (res.ok && data.status === "valid") {
                        promoAlert.className = "rounded-lg p-3.5 text-sm bg-emerald-950/60 border border-emerald-800 text-emerald-300";
                        promoAlert.innerHTML = `<strong>Code Applied: ${data.code}</strong><br><span class="text-xs">${data.discount}% discount (${data.note})</span>`;
                    } else {
                        promoAlert.className = "rounded-lg p-3.5 text-sm bg-amber-950/60 border border-amber-800 text-amber-300";
                        promoAlert.textContent = data.message || "Invalid promo code.";
                    }
                } catch (err) {
                    promoAlert.className = "rounded-lg p-3.5 text-sm bg-rose-950/60 border border-rose-800 text-rose-300";
                    promoAlert.textContent = "Error validating coupon.";
                }
            });
        </script>
    </body>
    </html>
    """


@shop_app.get("/products")
def search_products(q: str = Query("")):
    # Intentionally vulnerable LIKE query to demonstrate WAF protection
    query = f"SELECT id, name, category, price, stock FROM products WHERE name LIKE '%{q}%' OR category LIKE '%{q}%'"
    try:
        cursor.execute(query)
        rows = cursor.fetchall()
        return {"status": "success", "items": rows}
    except Exception as e:
        return JSONResponse(
            status_code=500, content={"status": "error", "message": str(e)}
        )


@shop_app.post("/apply-promo")
def apply_promo(code: str = Form("")):
    # Intentionally vulnerable query to demonstrate WAF protection on POST forms
    query = f"SELECT code, discount_percent, secret_note FROM promo_codes WHERE code = '{code}'"
    try:
        cursor.execute(query)
        row = cursor.fetchone()
        if row:
            return {
                "status": "valid",
                "code": row[0],
                "discount": row[1],
                "note": row[2],
            }
        return JSONResponse(
            status_code=404,
            content={"status": "invalid", "message": "Promo code not found."},
        )
    except Exception as e:
        return JSONResponse(
            status_code=500, content={"status": "error", "message": str(e)}
        )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(shop_app, host="127.0.0.1", port=5001)