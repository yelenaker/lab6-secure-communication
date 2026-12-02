import os

from fastapi import APIRouter, Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from shared.crypto import RsaService, AesService
from server.app.auth import require_access_token
from server.app.storage.memory_storage import MemoryStorage
from server.app.api import crypto_keys, secure
from server.app.models.schemas import HealthResponse

app = FastAPI(
    title="Lab 8 – Secure Communication API protected by OpenID Connect",
    description=(
        "Web API with RSA key management and an RSA+AES secure channel. "
        "All application routes require a Keycloak access token with audience lab-api."
    ),
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("CORS_ORIGINS", "http://localhost:4200").split(","),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "x-rsa-id", "x-session-id", "x-hash"],
    expose_headers=["Content-Type", "Content-Length", "Date", "Server", "WWW-Authenticate"],
)

storage = MemoryStorage(session_lifetime_seconds=int(os.environ.get("SESSION_LIFETIME_SECONDS", "60")))
rsa_service = RsaService()
aes_service = AesService()

for _ in range(10):
    storage.store_rsa_keys(rsa_service.generate_crypto_keys())

crypto_keys.init_crypto_keys(storage, rsa_service)
secure.init_secure(storage, rsa_service, aes_service)

protected = APIRouter(dependencies=[Depends(require_access_token)])
protected.include_router(crypto_keys.router)
protected.include_router(secure.router)
protected.add_api_route("/api/sessions", secure.list_sessions, methods=["GET"], tags=["Secure Communication"])
app.include_router(protected)


@app.get("/health", response_model=HealthResponse, tags=["Health"])
def health():
    return HealthResponse()


@app.get("/", tags=["Health"])
def root():
    return {
        "message": "Lab 8 Secure Communication API is running",
        "docs": "/docs",
        "health": "/health",
    }
