"""TraceMap HTTP API + dashboard.  Run: uvicorn tracemap.api:app --port 8404"""

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse

from . import __version__
from .graph import TraceError, analyze

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"
MAX_BODY = 50_000_000

app = FastAPI(title="TraceMap", version=__version__, description="Service dependency risks from distributed traces.")


@app.middleware("http")
async def guard(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BODY:
        return JSONResponse({"detail": "request is too large (max 50 MB)"}, status_code=413)
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path == "/":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:"
        )
    return response


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/api/samples")
def samples() -> list[str]:
    return [p.stem for p in sorted(SAMPLES.glob("*.json"))]


@app.get("/api/samples/{name}")
def sample(name: str) -> dict:
    path = SAMPLES / f"{name}.json"
    if not name.replace("-", "").isalnum() or not path.exists():
        raise HTTPException(404, "unknown sample")
    return analyze(path.read_text(encoding="utf-8"))


@app.post("/api/analyze")
async def post_analyze(request: Request) -> dict:
    body = await request.body()
    if len(body) > MAX_BODY:
        raise HTTPException(413, "request is too large")
    try:
        return analyze(body.decode("utf-8", errors="replace"))
    except TraceError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(HERE / "static" / "index.html")
