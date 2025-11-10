# AI SLOB ! DO NOT USE!
This repository is including the README - completely AI generated garbage. It's just there for a demonstration of how bad AIs work if you just let them create stuff.

# RustyACME


RustyACME ist ein ACME v2 Server, geschrieben in Rust mit dem Rocket-Framework. Er implementiert den HTTP-01 Challenge-Flow und dient als Test- und Lernprojekt für die ACME-Protokoll-Spezifikation (RFC 8555).

## Features
- ✅ ACME v2 Endpunkte (RFC 8555)
- ✅ HTTP-01 Challenge-Flow
- ✅ Konfigurierbar via YAML, ENV-Variablen und CLI
- ✅ Strukturiertes Logging (tracing)
- ✅ Error-Handling mit benutzerdefinierten Error-Typen
- ✅ Input-Validierung
- ✅ Async/Await mit Tokio
- ✅ CORS-Support
- ✅ Type-Safe IDs (OrderId, AuthzId, etc.)
- ✅ Modularisierte Code-Struktur
- ✅ Service- & Repository-Layer (Trennung von HTTP und Geschäftslogik)
- ✅ Status-Enums (OrderStatus, ChallengeStatus, AccountStatus) statt String-Magie
- ✅ RFC7807 Problem+JSON Error Responses (ACME-spezifische URNs)
- ✅ Correlation / Request IDs (X-Request-Id Fairing)
- ✅ Zeitstempel mit `DateTime<Utc>` (chrono)

## Projektstruktur
```
src/
├── main.rs              # Rocket-Setup, Fairings und Tests
├── config.rs            # Settings und CLI
├── error.rs             # Custom Error-Typen + Problem JSON Responder
├── state.rs             # Shared State (Stores, ID-basierte Maps)
├── utils.rs             # NewType IDs + FromParam Implementierungen
├── models/              # Datenmodelle
│   ├── mod.rs
│   ├── acme.rs         # Directory, Account, Order (mit Status & Expires)
│   ├── challenge.rs    # Challenge, Authorization (Status & Expires)
│   ├── status.rs       # Enums für Statuswerte
│   └── request.rs      # Request-Structs mit Validierung
├── repository.rs        # Repository-Traits & InMemory-Implementierungen
├── services.rs          # Service-Layer (Businesslogik)
└── routes/              # HTTP Endpoints (thin handlers)
    ├── mod.rs
    ├── index.rs        # / und /tos
    ├── acme.rs         # ACME-Kern-Endpoints
    └── challenge.rs    # Challenge-Handling
```

## Endpunkte
- `/` – Server-Info
- `/acme/directory` – Directory Endpoint
- `/acme/new-nonce` – Nonce generieren
- `/acme/new-acct` – Account anlegen
- `/acme/new-order` – Zertifikats-Order anlegen
- `/acme/authz/<authz_id>` – Authorization abfragen
- `/acme/chall/<challenge_id>` – Challenge beantworten
- `/.well-known/acme-challenge/<token>` – Challenge-Validierung
- `/acme/order/<order_id>/finalize` – Order finalisieren
- `/acme/cert/<order_id>` – Zertifikat abrufen
- `/tos` – Nutzungsbedingungen

## Installation

Voraussetzungen:
- Rust (https://rustup.rs)

```sh
# Projekt bauen
make build

# Server starten
make run
```

Alternativ direkt mit Cargo:
```sh
cargo run
```

## Konfiguration

### config.yaml
```yaml
server:
  url: "http://localhost:8000"
  host: "127.0.0.1"
  port: 8000
acme:
  directory_path: "/acme/directory"
  # ... weitere Pfade
```

### Umgebungsvariablen
```sh
RUSTYACME_SERVER_URL=http://localhost:8001 cargo run
RUSTYACME_SERVER_PORT=8001 cargo run
```

### CLI-Parameter
```sh
cargo run -- --config custom.yaml --port 8001 --url http://localhost:8001
```

### Logging
```sh
# Info-Level (Standard)
RUST_LOG=info cargo run

# Debug-Level für detaillierte Logs
RUST_LOG=debug cargo run

# Nur rustyacme-Logs
RUST_LOG=rustyacme=debug cargo run
```

## Testen

```sh
# Alle Tests
make test

# Mit Output
make test-verbose
```

## Beispiel-Flow
1. Account anlegen (`POST /acme/new-acct`)
2. Order anlegen (`POST /acme/new-order`)
3. Authorization abfragen (`GET /acme/authz/<authz_id>`)
4. Challenge beantworten (`POST /acme/chall/<challenge_id>`)
5. Order finalisieren (`POST /acme/order/<order_id>/finalize`)
6. Zertifikat abrufen (`GET /acme/cert/<order_id>`)

### Beispiel Problem+JSON Fehler

Bei einer ungültigen Order-ID:

```json
{
  "type": "urn:ietf:params:acme:error:orderNotFound",
  "title": "Order not found",
  "status": 404,
  "detail": "Order order_123 not found"
}
```

### Beispiel Correlation ID

Request senden mit eigener ID:

```sh
curl -H "X-Request-Id: my-trace-42" http://localhost:8000/acme/directory -s -D - | grep X-Request-Id
```

Server antwortet mit gleicher Header-ID und Logs enthalten das Feld `request_id`.

### Status-Enums

Serialisierung verwendet `lowercase` Variante:

```rust
OrderStatus::Pending // -> "pending"
ChallengeStatus::Valid // -> "valid"
```

### Zeitstempel

`expires` und `validated` Felder sind echte `DateTime<Utc>` Werte und werden RFC3339-ähnlich serialisiert, z.B. `2025-12-09T12:34:56Z`.

## Architekturübersicht

Schichten:

1. Routes (Rocket Handler) – Parsen von Parametern & Delegation an Services.
2. Services – Geschäftslogik (Erstellen von Orders, Validieren von Challenges, Mappen von Authorizations).
3. Repository – CRUD auf In-Memory Stores (HashMaps hinter RwLock).
4. Modelle – Reine Datenstrukturen + Enums + Konstruktor-Hilfsmethoden.
5. Infrastruktur – Fairings (Request ID), Config, Logging.

Vorteile:
- Testbarkeit: Services können separat getestet werden (aktuell über Integrationstests via Routes).
- Erweiterbarkeit: Austausch der Repository-Implementierung für Persistenz möglich ohne Änderung der Services.
- Klarere Verantwortlichkeiten und geringere Kopplung.

## Erweiterungsideen (Next Steps)
- Rate-Limiting pro Account / IP.
- Metrics / Prometheus Exporter.
- OpenAPI/Swagger Generierung.
- Persistente Speicherung (Postgres / SQLite).
- Weitere Challenge-Typen (dns-01 – explizit aktuell NICHT implementiert).
- ACME Nonce Management & JWS Validierung (aktuell Mock / kein Security-Layer).


## Technologie-Stack
- **rocket** - Web-Framework
- **tokio** - Async Runtime
- **tracing** - Strukturiertes Logging
- **serde** - Serialisierung
- **validator** - Input-Validierung
- **thiserror** - Error-Handling
- **clap** - CLI-Parsing
- **config** - Konfigurationsmanagement
- **rocket_cors** - CORS-Unterstützung
- **uuid** - UUID-Generierung

## Hinweise
- Die Zertifikate sind Dummy-Daten und dienen nur zu Testzwecken.
- Der Server ist nicht für den produktiven Einsatz geeignet.
- Alle Daten werden nur im Speicher gehalten (kein Persistence).

## Lizenz
MIT
