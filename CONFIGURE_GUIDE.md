# Protecting Your Website with WAF-SENTINEL-X

Connect your web application to the central **WAF-SENTINEL-X** inspection service so incoming requests are checked before reaching your endpoints.

## 1. Register Your Site in `/configure`
1. Open `http://<waf-host>:8000/configure` in your browser.
2. Fill in:
   - **Site Identifier (Slug):** Lowercase ID such as `billing-api` or `shop-portal`.
   - **Display Name:** Readable name such as `Billing Portal`.
   - **Target Website URL:** Base URL of your app (for example, `http://127.0.0.1:5002`).
3. Click **Generate API Endpoint & Key** and copy your generated `site_id` and `api_key`.

## 2. Add Inspection Middleware (FastAPI Example)
Forward request query strings and bodies to `/api/inspect` with your `site_id` and `api_key`:

```python
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()

WAF_INSPECT_URL = "[http://127.0.0.1:8000/api/inspect](http://127.0.0.1:8000/api/inspect)"
SITE_ID = "your-site-id"
API_KEY = "your-generated-api-key"


@app.middleware("http")
async def waf_middleware(request: Request, call_next):
    if request.url.path == "/favicon.ico":
        return await call_next(request)

    client_ip = (
        request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        or (request.client.host if request.client else "127.0.0.1")
    )
    body_text = (await request.body()).decode(errors="ignore")
    payload = f"{request.url.query} {body_text}".strip()

    try:
        async with httpx.AsyncClient() as client:
            res = await client.post(
                WAF_INSPECT_URL,
                json={
                    "site_id": SITE_ID,
                    "api_key": API_KEY,
                    "client_ip": client_ip,
                    "endpoint": request.url.path,
                    "payload": payload,
                },
                timeout=3.0,
            )
        if res.status_code == 403:
            return JSONResponse(status_code=403, content={"detail": "Blocked by WAF policy."})
        if res.status_code == 401:
            return JSONResponse(status_code=502, content={"detail": "Invalid WAF site credentials."})
    except httpx.RequestError:
        return JSONResponse(status_code=503, content={"detail": "WAF inspection unavailable."})

    return await call_next(request)