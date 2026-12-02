# Лабораторна робота №8
## Інтеграція OpenID Connect у розподілену систему

**Дисципліна:** Архітектура, адміністрування та безпека інформаційних мереж
**Університет:** Харківський національний університет імені В.Н. Каразіна
**Кафедра:** Інтелектуальних програмних систем і технологій

Проєкт розширює систему з лабораторних робіт №6–7 (FastAPI Web API, RSA-OAEP + AES-256-CBC, перевірка цілісності SHA-256, термін дії сесії та код 440):

- браузерний клієнт (SPA) на **React + Vite** з **keycloak-js** (Authorization Code Flow + PKCE S256);
- **Keycloak 26.8.2** у Docker Compose, realm `oidc-lab` із самореєстрацією;
- усі прикладні маршрути Web API захищені **Bearer access token** (підпис за JWKS, `iss`, `aud=lab-api`, `exp`, `typ=Bearer`);
- панель **«HTTP-обмін із сервером»** у SPA;
- консольний клієнт через **OAuth 2.0 Client Credentials** (`lab-console`).

---

## Архітектура

```
lab8/
├── compose.yaml              # Keycloak + Web API (+ консольний клієнт, profile client)
├── .env.example              # KEYCLOAK_ADMIN_PASSWORD, LAB_CONSOLE_CLIENT_SECRET
├── keycloak/
│   └── oidc-lab-realm.json   # realm oidc-lab, клієнти lab-spa і lab-console, audience mappers
├── server/                   # FastAPI Web API
│   └── app/
│       ├── auth.py           # перевірка Bearer-токена (PyJWT + JWKS)
│       ├── main.py           # CORS, спільна політика для всіх /api маршрутів
│       ├── api/              # crypto_keys, secure
│       └── storage/
├── client/app/main.py        # консольний клієнт (client_credentials)
├── shared/crypto/            # RsaService, AesService
├── spa/                      # React SPA
│   ├── public/silent-check-sso.html
│   └── src/
│       ├── keycloak.js       # ініціалізація keycloak-js
│       ├── api.js            # централізований HTTP-клієнт + журнал
│       ├── crypto.js         # WebCrypto: RSA-OAEP SHA-256, AES-CBC, SHA-256
│       ├── secureChannel.js  # сесія, шифрування, обробка 440
│       ├── HttpPanel.jsx     # панель «HTTP-обмін із сервером»
│       └── App.jsx           # публічна сторінка, захищена сторінка /app
└── tests/                    # pytest (crypto, API, автентифікація)
```

| Компонент | Адреса |
|-----------|--------|
| Keycloak | http://localhost:8080 (консоль: http://localhost:8080/admin) |
| OIDC discovery | http://localhost:8080/realms/oidc-lab/.well-known/openid-configuration |
| Web API | http://localhost:8000 (Swagger: /docs) |
| SPA | http://localhost:4200 |

---

## Маршрути Web API

| Метод | Маршрут | Доступ |
|-------|---------|--------|
| `POST` | `/api/crypto-keys/generate/rsa-keys` | Bearer |
| `GET` | `/api/crypto-keys/rsa-public-key/{id}` | Bearer |
| `POST` | `/api/secure/session` (`x-rsa-id`) | Bearer |
| `POST` | `/api/secure/message` (`x-session-id`, `x-hash`) | Bearer |
| `GET` | `/api/sessions` (а також `/api/secure/sessions`) | Bearer |
| `GET` | `/health` | публічний |

Без токена, з недійсним токеном або з ID token маршрути повертають `401 Unauthorized` із заголовком `WWW-Authenticate: Bearer`. Запит `OPTIONS` (CORS preflight) обробляється `CORSMiddleware` до перевірки токена.

---

## Запуск

### 1. Keycloak

```powershell
copy .env.example .env
# задайте KEYCLOAK_ADMIN_PASSWORD у .env
docker compose up -d keycloak
```

Realm `oidc-lab` імпортується автоматично з `keycloak/oidc-lab-realm.json` (`start-dev --import-realm`).

### 2. Налаштування realm (що містить файл імпорту)

Те саме можна виконати вручну в консолі адміністратора:

1. **Realm** `oidc-lab` → *Realm settings → Login* → **User registration: On**.
2. **Клієнт `lab-spa`** (OpenID Connect): Client authentication **Off**, Standard flow **On**, Implicit flow і Direct access grants **Off**, PKCE method **S256**, Valid redirect URIs `http://localhost:4200/*`, Valid post logout redirect URIs `http://localhost:4200/*`, Web origins `http://localhost:4200`.
3. *Client scopes → lab-spa-dedicated* → mapper **Audience**: Included Custom Audience `lab-api`, Add to access token **On**, Add to ID token **Off**.
4. **Клієнт `lab-console`**: Client authentication **On**, Service account roles **On**, Standard/Implicit/Direct access grants **Off**, Credentials → Client Authenticator **Client Id and Secret**; mapper **Audience** `lab-api` так само, як для `lab-spa`.
5. *Clients → lab-console → Credentials* → скопіюйте **Client Secret** у `.env` як `LAB_CONSOLE_CLIENT_SECRET` (файл `.env` у `.gitignore`).

### 3. Web API

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
$env:PYTHONPATH="."
uvicorn server.app.main:app --host 127.0.0.1 --port 8000
```

Змінні середовища (значення за замовчуванням): `KEYCLOAK_ISSUER=http://localhost:8080/realms/oidc-lab`, `KEYCLOAK_JWKS_URL=<issuer>/protocol/openid-connect/certs`, `API_AUDIENCE=lab-api`, `CORS_ORIGINS=http://localhost:4200`, `SESSION_LIFETIME_SECONDS=60`.

Або в Docker: `docker compose up -d --build`.

### 4. SPA

```powershell
cd spa
npm install
npm run dev
```

Відкрийте http://localhost:4200 → **Зареєструватися** або **Увійти**.

### 5. Консольний клієнт (Client Credentials)

```powershell
$env:PYTHONPATH="."
$env:LAB_CONSOLE_CLIENT_SECRET="<секрет з Keycloak>"
python -m client.app.main
```

Команди: текст — надіслати зашифроване повідомлення, `sessions` — `GET /api/sessions`, `exit` — вихід. Перевірка токена вручну:

```powershell
curl.exe --user lab-console --data "grant_type=client_credentials" http://localhost:8080/realms/oidc-lab/protocol/openid-connect/token
```

У Docker: `docker compose run --rm client` (секрет береться з `.env`).

---

## Тести

```powershell
pytest -v
```

`tests/test_auth.py` перевіряє: 401 без токена для всіх маршрутів, відхилення токена з чужим підписом, ID token, неправильного `iss`, простроченого токена; 200 з валідним access token; CORS preflight без токена.

---

## Технології

Python 3.12+, FastAPI, PyJWT, cryptography · React 19, Vite, keycloak-js 26, WebCrypto API · Keycloak 26.8.2, Docker Compose · pytest
