#!/usr/bin/env python3
import json
import os
import sys
import time
import uuid
import hashlib
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from shared.crypto import RsaService, AesService, AesKey


SERVER_URL = os.environ.get("SERVER_URL", "http://localhost:8000")
KEYCLOAK_TOKEN_URL = os.environ.get(
    "KEYCLOAK_TOKEN_URL",
    "http://localhost:8080/realms/oidc-lab/protocol/openid-connect/token",
)
CLIENT_ID = os.environ.get("LAB_CONSOLE_CLIENT_ID", "lab-console")


class SessionExpiredError(Exception):
    pass


class TokenError(Exception):
    pass


class TokenProvider:
    def __init__(self, client_id: str, client_secret: str):
        self.client_id = client_id
        self.client_secret = client_secret
        self.access_token = None
        self.expires_at = 0.0

    def fetch(self) -> str:
        resp = requests.post(
            KEYCLOAK_TOKEN_URL,
            data={"grant_type": "client_credentials"},
            auth=(self.client_id, self.client_secret),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=10,
        )
        if resp.status_code != 200:
            body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
            raise TokenError(f"{resp.status_code} {body.get('error', resp.text)}")
        data = resp.json()
        self.access_token = data["access_token"]
        self.expires_at = time.time() + int(data.get("expires_in", 60))
        print(f"[OK] Отримано access token (Bearer [приховано]), expires_in={data.get('expires_in')} c")
        return self.access_token

    def token(self) -> str:
        if self.access_token is None or time.time() > self.expires_at - 30:
            return self.fetch()
        return self.access_token


class ApiClient:
    def __init__(self, tokens: TokenProvider):
        self.tokens = tokens
        self.http = requests.Session()

    def request(self, method: str, path: str, **kwargs) -> requests.Response:
        headers = dict(kwargs.pop("headers", {}) or {})
        headers["Authorization"] = f"Bearer {self.tokens.token()}"
        resp = self.http.request(method, f"{SERVER_URL}{path}", headers=headers, timeout=15, **kwargs)
        if resp.status_code == 401:
            headers["Authorization"] = f"Bearer {self.tokens.fetch()}"
            resp = self.http.request(method, f"{SERVER_URL}{path}", headers=headers, timeout=15, **kwargs)
        print(f"  {method} {path} -> {resp.status_code}")
        return resp


def get_rsa_public_key(api: ApiClient) -> tuple[int, str]:
    resp = api.request("POST", "/api/crypto-keys/generate/rsa-keys")
    resp.raise_for_status()
    key_id = resp.json()["id"]
    resp = api.request("GET", f"/api/crypto-keys/rsa-public-key/{key_id}")
    resp.raise_for_status()
    return key_id, resp.json()["public_key"]


def establish_session(api: ApiClient, rsa_service: RsaService, aes_service: AesService) -> tuple[str, AesKey]:
    key_id, public_key = get_rsa_public_key(api)
    print(f"[OK] Отримано RSA public key (id={key_id})")
    aes_key = aes_service.generate_secret_key()
    session_id = str(uuid.uuid4())
    payload = json.dumps({"session_id": session_id, "aes_key": aes_key.key, "aes_iv": aes_key.iv})
    resp = api.request(
        "POST",
        "/api/secure/session",
        json={"encrypted_payload": rsa_service.encrypt(public_key, payload)},
        headers={"x-rsa-id": str(key_id)},
    )
    resp.raise_for_status()
    print(f"[OK] Сесію встановлено. Session ID: {session_id}")
    return session_id, aes_key


def send_message(api: ApiClient, aes_service: AesService, session_id: str, aes_key: AesKey, message: str) -> str:
    encrypted = aes_service.encrypt(aes_key, message)
    resp = api.request(
        "POST",
        "/api/secure/message",
        json={"encrypted_message": encrypted},
        headers={
            "x-session-id": session_id,
            "x-hash": hashlib.sha256(message.encode("utf-8")).hexdigest(),
        },
    )
    if resp.status_code == 440:
        raise SessionExpiredError("Session expired")
    resp.raise_for_status()
    print(f"  encrypted_message  : {encrypted}")
    print(f"  encrypted_response : {resp.json()['encrypted_response']}")
    return aes_service.decrypt(aes_key, resp.json()["encrypted_response"])


def show_sessions(api: ApiClient) -> None:
    resp = api.request("GET", "/api/sessions")
    resp.raise_for_status()
    for item in resp.json():
        state = "valid" if item["is_valid"] else "expired"
        print(f"  {item['session_id']}  {state:7}  expired_at={item['expired_at']}")


def main():
    print("=" * 60)
    print("  Lab 8 – Console client (OAuth 2.0 Client Credentials)")
    print("=" * 60)
    print(f"Сервер   : {SERVER_URL}")
    print(f"Keycloak : {KEYCLOAK_TOKEN_URL}")
    print(f"Client ID: {CLIENT_ID}")
    print("Команди: 'sessions' — список сесій, 'exit' — вихід.\n")

    client_secret = os.environ.get("LAB_CONSOLE_CLIENT_SECRET")
    if not client_secret:
        print("[ПОМИЛКА] Задайте змінну середовища LAB_CONSOLE_CLIENT_SECRET")
        sys.exit(1)

    api = ApiClient(TokenProvider(CLIENT_ID, client_secret))
    rsa_service = RsaService()
    aes_service = AesService()

    try:
        api.tokens.fetch()
        session_id, aes_key = establish_session(api, rsa_service, aes_service)
    except TokenError as e:
        print(f"[ПОМИЛКА] Keycloak відхилив запит токена: {e}")
        sys.exit(1)
    except requests.RequestException as e:
        print(f"[ПОМИЛКА] Не вдалося встановити з'єднання: {e}")
        sys.exit(1)

    while True:
        try:
            user_input = input("\nВаше повідомлення > ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nВихід.")
            break

        if not user_input:
            continue
        if user_input.lower() in ("exit", "quit", "q"):
            print("Вихід.")
            break

        try:
            if user_input.lower() == "sessions":
                show_sessions(api)
                continue
            try:
                response = send_message(api, aes_service, session_id, aes_key, user_input)
                suffix = ""
            except SessionExpiredError:
                print("[!] Сесія закінчилась (440). Створюю нову...")
                session_id, aes_key = establish_session(api, rsa_service, aes_service)
                response = send_message(api, aes_service, session_id, aes_key, user_input)
                suffix = " (нова)"
            print("-" * 50)
            print(f"Session ID        : {session_id}{suffix}")
            print(f"Ваше повідомлення : {user_input}")
            print(f"Відповідь сервера : {response}")
            print("-" * 50)
        except (requests.RequestException, TokenError) as e:
            print(f"[ПОМИЛКА] Помилка комунікації: {e}")


if __name__ == "__main__":
    main()
