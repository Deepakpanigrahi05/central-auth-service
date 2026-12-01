# Central Auth Service

**One login for all your apps (single sign-on).** Every app sends its users to this service's login page.
After signing in once, the user is sent back to the app's home page, and every other app lets them in
without a password.

- Sign in with **email + password** or **Google**, on one central login page (light and dark mode)
- **Roles managed in MongoDB** by admins in the Account portal; **invite-only sign-up** by default
- **One user per person** (one email), with linked sign-in methods, stored in **MongoDB**
- Standard **OAuth 2.0 / OpenID Connect** (Spring Authorization Server): any app or library that speaks OIDC works
- Apps get signed **JWT access tokens** with the user's roles; your other services check them with the public key

> Visual guide: open [docs/auth-flow.html](docs/auth-flow.html) in a browser for an animated explanation
> of every flow and concept.

---

## Tech stack

| Part | Technology |
|------|------------|
| Language / framework | Java 21, Spring Boot 3.5 |
| Central login (OIDC provider) | Spring Authorization Server |
| Google sign-in | Spring Security OAuth2 Client |
| Login pages | Thymeleaf (server-rendered), light / dark |
| Tokens | JWT signed with RS256, public key at `/oauth2/jwks` |
| Database | MongoDB (Docker) |
| Account portal | React 18 + Vite (separate project `account-management-portal`) |
| Monitoring | Spring Boot Actuator, Micrometer (Prometheus format), Micrometer Tracing (Brave) |
| API documentation | springdoc-openapi (Swagger UI + OpenAPI 3) |

---

## How it works

```
User opens an app (e.g. the Account portal at http://127.0.0.1:5173)
   │  no token → the app redirects the browser:
   ▼
http://localhost:8081/oauth2/authorize?client_id=account-portal&redirect_uri=http://127.0.0.1:5173/callback
                                      &code_challenge=…&state=…
   │  not signed in here yet → central login page /login
   │  user signs in (email + password / Google)  → SSO session cookie on localhost:8081
   ▼
302 → http://127.0.0.1:5173/callback?code=…&state=…        (only to a REGISTERED callback address)
   │  the app swaps the code for tokens (POST /oauth2/token with the PKCE verifier)
   ▼
App home page. API calls carry  Authorization: Bearer <access token>

The user opens a SECOND app → redirect to /oauth2/authorize → SSO session already there → straight back
with a code. No password.
```

| Concept | In this project |
|---------|-----------------|
| **Registered app (client)** | Each app has a `client-id` and allowed callback addresses in `application.yml`. Unknown apps or addresses are refused. |
| **SSO session** | A session cookie on the central login (8 h without activity, `SSO_SESSION_TIMEOUT`). It is what lets the next app in without a password. |
| **Authorization code + PKCE** | The app gets a one-time code in the browser and swaps it for tokens, proving with the PKCE verifier that it started the sign-in. |
| **Access token** | JWT for APIs: `sub` (MongoDB user id), `roles`, `email`, `name`, `login_method`, `typ: access`, `aud` (the app). 30 min for the portal. |
| **ID token** | JWT for the app: who signed in (email, name, picture). |
| **Refresh token** | Only for server-side apps with a secret (see the `orders-app` template). Browser apps sign in again quickly through the SSO session. |
| **Sign out** | `/connect/logout` ends the SSO session, so the user is signed out of every app. |

### Users, sign-in methods and roles

One person = one user = one email, with one or more sign-in methods (`identities`):

| Situation | Result |
|-----------|--------|
| Known sign-in method (same provider + id) | Same user |
| Google sign-in, email already used, Google says it is **verified** | Linked to that user |
| …and that user's email was never verified (email + password sign-up) | Linked; the unverified sign-in methods and password are removed |
| Google sign-in, email already used, **not verified** | Refused, with a message on the login page |
| Sign-up with an email that already exists | Refused: "already registered with Google, please sign in with Google" |
| Signed up with Google, wants a password too | Sign in with Google, then **Set a password** on the portal's Profile page: the same user gets an Email sign-in method |

**Set / change password** (`PUT /api/users/me/password`, any signed-in user, only for themselves):
no password yet (Google user) → the new password is enough, because the sign-in already proved who they are;
has a password → the current password is needed. At least 8 characters. Without email sending there is no
"forgot password" yet: a Google user signs in with Google and sets a new one.

### Roles (managed in MongoDB)

Roles live only in the user's MongoDB document (`roles`). They are read every time a token is issued,
so a change shows up in the user's next token (next sign-in, or when the 30-minute token expires).

| Who | How |
|-----|-----|
| Every user | Always has `ROLE_USER` |
| **First admin** | `ADMIN_EMAILS` (`app.admin-emails`): that person gets `ROLE_ADMIN` when signing in with **Google** (verified email), and **only while no admin exists**. A password sign-up with that email does not count. After that, the setting does nothing. |
| Other admins | An admin clicks **Make admin** / **Remove admin** on the portal's Users page (`PUT /api/users/{id}/roles`) |

Safety rules, checked by the backend (the portal only shows the buttons):

- Only admins can change roles (`ROLE_ADMIN` in the token, else 403). Nobody can make themselves admin.
- `ROLE_USER` is always kept; only roles from `APP_ROLES` (`app.roles`) are accepted.
- You cannot remove your own admin role, and the **last admin** cannot lose it, so you can never lock yourself out.
- Invited users who have not signed in yet cannot get roles.
- Every change is logged: `Roles of user … changed by …: [ROLE_USER] → [ROLE_USER, ROLE_ADMIN]`.

`ROLE_ADMIN` is needed for everything under `/api/users` except `/api/users/me`. A removed user gets no new tokens.

### Who can sign up (`SIGNUP_MODE`)

| Mode | Who can create an account (password or Google) |
|------|------------------------------------------------|
| `invite` (default) | Only emails an admin invited on the Users page (`POST /api/users/invitations`) |
| `domains` | Only emails ending in `SIGNUP_ALLOWED_DOMAINS`, e.g. `mycompany.com` |
| `open` | Anyone. New users are always `ROLE_USER`. |

The `ADMIN_EMAILS` people can always sign up. Existing users can always sign in, whatever the mode.
So on a cloud deploy, a stranger with a Google account is refused, and even in `open` mode they only get `ROLE_USER`.

---

## Project structure

```
central-auth-service
├── pom.xml
├── .env.example                           # template for .env (private settings, never committed)
├── docker-compose.yml                     # MongoDB + mongo-express UI
├── docs/auth-flow.html                    # animated visual guide
├── postman/central-auth-service.postman_collection.json
└── src
    ├── main
    │   ├── java/com/centralauth
    │   │   ├── CentralAuthServiceApplication.java
    │   │   ├── config
    │   │   │   ├── SecurityConfig.java          # 1. OIDC endpoints  2. /api/**  3. login pages
    │   │   │   ├── JwtConfig.java               # signing key + token checks for /api/**
    │   │   │   ├── OpenApiConfig.java           # Swagger: API description + "Authorize" options
    │   │   │   ├── SettingsCheck.java           # warns at startup about missing private settings
    │   │   │   └── PasswordConfig.java          # BCrypt
    │   │   ├── auth
    │   │   │   ├── TokenClaims.java             # what goes into access and ID tokens
    │   │   │   ├── LocalUserDetailsService.java # email + password sign-in
    │   │   │   └── FederatedUserService.java    # Google sign-in → our user
    │   │   ├── user
    │   │   │   ├── User.java, LinkedIdentity.java, ProviderLogin.java
    │   │   │   ├── UserRepository.java
    │   │   │   ├── UserService.java             # sign-up policy, account linking, invites, roles
    │   │   │   ├── AccountMerger.java           # merges duplicate users (migration)
    │   │   │   └── UserDataMigration.java       # data updates at startup
    │   │   ├── monitoring
    │   │   │   ├── AuthEvents.java              # auth metrics + AUDIT log, in one place
    │   │   │   └── TraceIdHeaderFilter.java     # X-Trace-Id header on every response
    │   │   └── web
    │   │       ├── LoginController.java         # /login, /register, /
    │   │       ├── UserController.java          # /api/users/**
    │   │       └── PublicController.java        # /api/public/**
    │   └── resources
    │       ├── application.yml                  # registered apps, Google, sign-up, roles, monitoring, logging
    │       ├── application-prod.yml             # production: JSON logs, 10% tracing, proxy headers
    │       ├── templates/login.html, register.html, home.html
    │       └── static/css/auth.css, static/js/theme.js   # light / dark theme
    └── test/java/com/centralauth
        ├── web/CentralLoginFlowTest.java        # the whole SSO flow, roles, 401 / 403
        ├── user/UserServiceTest.java, AccountMergerTest.java, UserMappingTest.java
        └── monitoring/MonitoringEndpointsTest.java   # who sees which /actuator endpoint, metrics, traceId
```

---

## Getting started

### 1. Start MongoDB

```bash
docker compose up -d
```

MongoDB: `mongodb://localhost:27017` · mongo-express: http://localhost:8082 (`admin` / `admin`).
Docker Desktop must be running.

### 2. Google sign-in

In Google Cloud Console → **APIs & Services → Credentials** → your OAuth client (type **Web application**):

- **Authorized redirect URIs**: `http://localhost:8081/login/oauth2/code/google`
- Copy the **Client ID** and **Client secret** into `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in `.env` (step 4).

### 3. First admin

Set `ADMIN_EMAILS` (in `.env`) to your Google address and sign in with **Google** once. You get `ROLE_ADMIN`
(only because no admin exists yet). From then on, invite people and give roles in the portal.

### 4. Private settings: `.env`

Secrets and personal values are **not** in `application.yml`. They live in a `.env` file next to `pom.xml`:

```bash
cp .env.example .env        # then fill in the values
```

| In `.env` | What |
|-----------|------|
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Google sign-in |
| `ADMIN_EMAILS` | First admin |
| `MONITORING_PASSWORD` | Prometheus user for `/actuator/prometheus` |
| `MONGODB_URI` | MongoDB (with user and password, when needed) |
| `MONGO_EXPRESS_USER`, `MONGO_EXPRESS_PASSWORD` | mongo-express UI login (docker compose) |

- **How it loads:** `application.yml` has `spring.config.import: optional:file:.env[.properties]`, so Spring Boot reads
  `.env` from the folder the app runs in (IntelliJ and `mvn spring-boot:run` use the project folder).
  `docker compose` reads the same file by itself.
- **Never commit it:** `.env` is in `.gitignore`; `.env.example` (no real values) is committed.
- **On a server:** don't copy `.env`; set the same names as environment variables or platform secrets.
  Real environment variables always win over `.env`.
- **Missing values:** the app still starts and logs a clear warning, e.g.
  `GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET are not set: "Continue with Google" will fail` (`SettingsCheck`).

### 5. All settings

Every setting below can go in `.env` or be an environment variable.

| Variable | Default | Description |
|----------|---------|-------------|
| `MONGODB_URI` | `mongodb://localhost:27017/central_auth` | MongoDB |
| `AUTH_ISSUER` | `http://localhost:8081` | Public address of the central login (`iss` of every token) |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | `set-in-.env` (startup warning) | Google OAuth client |
| `ADMIN_EMAILS` | empty | First admin (Google sign-in, only while there is no admin). Comma-separated |
| `SIGNUP_MODE` | `invite` | `invite`, `domains` or `open` (see *Who can sign up*) |
| `SIGNUP_ALLOWED_DOMAINS` | empty | For `domains` mode, e.g. `mycompany.com,partner.com` |
| `APP_ROLES` | `ROLE_USER,ROLE_ADMIN` | Roles an admin may give. Add your own, e.g. `ROLE_ORDERS_MANAGER` |
| `SSO_SESSION_TIMEOUT` | `8h` | How long the central sign-in lasts without activity |
| `CORS_ALLOWED_ORIGINS` | `http://127.0.0.1:5173,http://127.0.0.1:8081` | Browser apps that call `/oauth2/token` and `/api/**` |
| `PORTAL_URL` | `http://127.0.0.1:5173` | "Open the Account portal" link on the central home page |
| `MONITORING_PASSWORD` | empty | Password of the `monitoring` user for `/actuator/prometheus`. Empty = nobody can read it |
| `TRACING_SAMPLE_RATE` | `1.0` (`0.1` in prod) | Share of requests whose trace details are recorded. Every request still gets a traceId |
| `LOG_FILE` | empty | e.g. `logs/central-auth.log`: also write logs to a file (10 MB files, 7 kept) |
| `SPRING_PROFILES_ACTIVE` | empty | `prod`: JSON logs, 10% tracing, proxy headers on |
| `FORWARD_HEADERS_STRATEGY` | `none` (`framework` in prod) | Behind a load balancer: real client IP and `https://` |
| `SWAGGER_ENABLED` | `true` (`false` in prod) | Swagger UI and `/v3/api-docs` on or off |
| `SWAGGER_REDIRECT_URI` | `http://127.0.0.1:8081/swagger-ui/oauth2-redirect.html` | Swagger's sign-in return address; in production `https://<your domain>/swagger-ui/oauth2-redirect.html` |
| `MANAGEMENT_SERVER_PORT` | same as the app | Put `/actuator` on its own port, e.g. `8091`, that you don't open to the internet |

### 6. Run

```bash
mvn spring-boot:run                  # central login on http://localhost:8081
cd ../account-management-portal && npm install && npm run dev   # portal on http://127.0.0.1:5173
```

Open **http://127.0.0.1:5173** (use `127.0.0.1`, see below). You are sent to the central login,
then back to the portal.

> **Why 127.0.0.1?** Spring Authorization Server refuses `localhost` in app callback addresses
> (OAuth 2.1 rule). Apps on your machine use `http://127.0.0.1:<port>/callback`.

---

## Adding a new app

1. Register it in `application.yml` under `spring.security.oauth2.authorizationserver.client`:

   ```yaml
   orders-web:                                   # a browser app (React, Angular, …)
     registration:
       client-id: orders-web
       client-authentication-methods: none
       authorization-grant-types: authorization_code
       redirect-uris: http://127.0.0.1:5174/callback
       post-logout-redirect-uris: http://127.0.0.1:5174/
       scopes: openid,profile,email
     require-proof-key: true
   ```

   A server-side app (Spring Boot, Node, …) uses a secret and also gets refresh tokens: see the commented
   `orders-app` template in `application.yml`. Add browser apps' origins to `CORS_ALLOWED_ORIGINS`.

2. In the app:
   - **React**: copy `oidc.js`, `api.js`, `AuthContext.jsx` and `CallbackPage.jsx` from the Account portal and set its `client-id`.
   - **Spring Boot**:
     ```yaml
     spring.security.oauth2.client:
       registration.central:
         client-id: orders-app
         client-secret: change-me
         scope: openid,profile,email
       provider.central.issuer-uri: http://localhost:8081
     ```
     plus `http.oauth2Login(Customizer.withDefaults())`.

3. Restart the central login. Users already signed in reach the new app without a password.

---

## API reference

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/login`, `/register`, `/` | Browser | Central login, sign-up and home pages |
| GET | `/oauth2/authorize` | Browser | Start sign-in for an app (code + PKCE) |
| POST | `/oauth2/token` | App | Swap the code (or a refresh token) for tokens |
| GET | `/userinfo` | Token | OpenID Connect user info |
| GET | `/connect/logout` | Browser | Sign out everywhere, then back to the app |
| GET | `/oauth2/jwks` | No | Public signing key |
| GET | `/.well-known/openid-configuration` | No | Discovery document (all of the above) |
| GET | `/api/public/health`, `/api/public/providers` | No | Health, sign-in info |
| GET | `/api/users/me` | Token | Current user from MongoDB |
| PUT | `/api/users/me/password` | Token | Set or change my password, body `{"currentPassword":"…","newPassword":"…"}` (204; 400) |
| GET | `/api/users`, `/api/users/{id}` | Admin | All users / one user |
| DELETE | `/api/users/{id}` | Admin | Remove a user (204; 400 for yourself; 404) |
| GET | `/api/users/roles` | Admin | Roles an admin may give (`APP_ROLES`) |
| PUT | `/api/users/{id}/roles` | Admin | Set roles, body `{"roles":["ROLE_USER","ROLE_ADMIN"]}` (400 when a safety rule refuses) |
| POST | `/api/users/invitations` | Admin | Invite an email, body `{"email":"…"}` (201; 409 exists) |

No token / invalid token → **401**. Token without the needed role → **403**.

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/actuator/health`, `/health/liveness`, `/health/readiness` | No (details: admin) | UP / DOWN, MongoDB, disk |
| GET | `/actuator/info` | No | Name, version, build time, Java |
| GET | `/actuator/prometheus` | Basic `monitoring` | All metrics for Prometheus |
| GET | `/actuator/metrics`, `/actuator/metrics/{name}` | Admin | One metric, e.g. `auth.login?tag=result:failure` |
| GET / POST | `/actuator/loggers/{name}` | Admin | See / change a log level without restart |

---

## Your other services (APIs)

They check tokens themselves; no call to the central login per request.

```yaml
spring.security.oauth2.resourceserver.jwt.issuer-uri: http://localhost:8081
```

```java
http.oauth2ResourceServer(o -> o.jwt(j -> j.jwtAuthenticationConverter(rolesFromToken())));
// rolesFromToken(): JwtGrantedAuthoritiesConverter with claim name "roles" and prefix "" (see SecurityConfig)
```

In a controller, `@AuthenticationPrincipal Jwt jwt` gives `jwt.getSubject()` (user id), `email`, `roles`.

---

## Testing with Postman

Import `postman/central-auth-service.postman_collection.json`, then: collection → **Authorization** →
**Get New Access Token** → sign in in the browser that opens → **Use Token**. All requests then send the token.
The registered client `postman` (callback `https://oauth.pstmn.io/v1/callback`) is used for this.

Folders: **Public** (health, login page, discovery, keys), **Users** (profile, my password, admin APIs, roles, invite, userinfo),
**Checks** (no token 401, changed token 401, normal user 403 on admin APIs and role changes, unknown app refused) and
**Monitoring** (health, info, Prometheus with the `monitoringPassword` variable, metrics, log levels, 401 checks). Every request has tests.

The Monitoring folder uses the `managementUrl` variable (default: same as `baseUrl`). When the service runs with
`MANAGEMENT_SERVER_PORT=8091`, set `managementUrl` to `http://localhost:8091`; the last check then confirms `/actuator`
is no longer served on the public port.

---

## API documentation (Swagger)

Open **http://127.0.0.1:8081/swagger-ui.html** (use `127.0.0.1`, like the portal: the sign-in comes back there).
It lists every `/api/**` endpoint with its parameters, responses and who may call it. The raw OpenAPI 3 document is at
`/v3/api-docs` (import it into Postman, or generate clients from it).

**Try the endpoints:** click **Authorize** and choose one:

- **central-login**: click *Authorize*, sign in on the central login (or nothing, if you are already signed in),
  and Swagger UI gets an access token. It is a registered app like the portal (client `swagger-ui`, code + PKCE).
- **bearer-token**: paste an access token you already have (e.g. from Postman).

Admin endpoints answer 403 with a normal user's token. Swagger UI is on by default and **off with the `prod`
profile**; set `SWAGGER_ENABLED=true` to keep it in production, and then also `SWAGGER_REDIRECT_URI` and add your
domain to `CORS_ALLOWED_ORIGINS` if Swagger UI is served from a different address than `AUTH_ISSUER`.
The OAuth2 / OpenID Connect endpoints (`/oauth2/*`) are standard and described by `/.well-known/openid-configuration`.

---

## Monitoring and logging

### Health and info
`/actuator/health` answers `{"status":"UP"}` (or DOWN, e.g. when MongoDB is unreachable) for everyone; with an
admin token it shows the details. `/health/liveness` and `/health/readiness` are for Docker / Kubernetes restarts.

### Metrics
Spring measures requests (count, errors, response times per endpoint), JVM memory and threads, and the MongoDB
connection pool. `AuthEvents` adds the sign-in metrics. In Prometheus format:

| Metric | Labels | Tells you |
|--------|--------|-----------|
| `auth_login_total` | `method` (local, google), `result` (success, failure), `reason` (bad_credentials, signup_not_allowed, …) | Sign-ins; a spike of `bad_credentials` = someone guessing passwords |
| `auth_signup_total` | `method`, `result` (created, refused) | New accounts; refused = blocked by `SIGNUP_MODE` |
| `auth_tokens_issued_total` | `client` (account-portal, postman, …) | How much each app uses the central login |
| `auth_admin_actions_total` | `action` (role_change, invite, remove_user) | Admin activity |
| `auth_password_changes_total` | `type` (set, change), `result` | Password activity, wrong current passwords |

Every metric has `application="central-auth-service"`, so one Prometheus can collect all your services.
Prometheus reads `/actuator/prometheus` with user `monitoring` and `MONITORING_PASSWORD`:

```yaml
# prometheus.yml (in your future monitoring setup)
scrape_configs:
  - job_name: central-auth-service
    metrics_path: /actuator/prometheus
    basic_auth: { username: monitoring, password: <MONITORING_PASSWORD> }
    static_configs: [{ targets: ["auth.example.com:8081"] }]
```

### Logs with a traceId
Every request gets a **traceId**. It is in every log line of that request and in the `X-Trace-Id` response header:

```
2026-12-01T15:50:59 WARN --- [central-auth-service] [nio-8081-exec-3] [6b0e9f8bef8b7b03…-d3f790fd9661f672] AUDIT : login.failure method=local reason=bad_credentials email=nobody@example.com ip=127.0.0.1
```

When someone reports an error, ask for the `X-Trace-Id` (browser dev tools → Network) and search the logs for it.
Your other services pass the traceId on automatically (`traceparent` header) when they call each other with Spring's
`RestClient` / `WebClient`, so one id follows a request through all services.

### Audit log
Security events go to the `AUDIT` logger: `login.success`, `login.failure`, `signup.created`, `signup.refused`,
`admin.role_change`, `admin.invite`, `admin.remove_user`, `password.set`, `password.change`, `password.change.failure`.
Passwords, tokens, codes and secrets are never logged (a test checks this).

### Production
`SPRING_PROFILES_ACTIVE=prod` → one JSON object per log line (ECS format, with traceId) for log tools such as
Loki, Elastic or CloudWatch; trace details for 10% of requests; proxy headers on. Set `MONITORING_PASSWORD`,
and consider `MANAGEMENT_SERVER_PORT=8091` so `/actuator` is not reachable from the internet.
To show traces as timelines later, add `io.zipkin.reporter2:zipkin-reporter-brave` and
`MANAGEMENT_ZIPKIN_TRACING_ENDPOINT` (no code changes).

---

## Data at startup

`UserDataMigration` converts users from older formats, merges users that share an email, creates the unique
indexes (`email_unique`, `identity_unique`), removes old Keycloak sign-in methods (Keycloak is no longer used;
those users keep their roles and sign in with Google using the same email) and removes the old `refresh_tokens` collection.

## Running tests

```bash
mvn test
```

`CentralLoginFlowTest` runs the real sign-in flow: an app is sent to the login page; a signed-in user gets a code and
tokens with roles; the API answers 200 / 403 / 401; a removed user gets no token; sign-up signs the user in.
`UserServiceTest` covers the sign-up modes, the first admin, account linking, set / change password and the role safety rules;
`AccountMergerTest` and `UserMappingTest` cover merging and the stored data.
`MonitoringEndpointsTest` starts the whole app (MongoDB replaced): who may see which `/actuator` endpoint, the auth metrics
in Prometheus format, app users can't use their password on `/actuator`, and the traceId in the header and the audit log.

## Notes

- Sign-in sessions and issued refresh tokens are kept in memory, and the signing key is created at startup:
  after a restart users sign in again. Next steps: store authorizations in the database (JDBC / MongoDB),
  keep the key in a keystore, and use Spring Session for the SSO session when running several instances.
- In production use HTTPS, set `AUTH_ISSUER` to the public address, and register the apps' real callback URLs.
- Next features: email verification, "forgot password" by email, invitation emails, MFA.
