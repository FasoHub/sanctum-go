# FasoHub Sanctum for Laravel Go (`sanctum-go`)

> Authentification par tokens personnels (API) et sessions SPA pour **Laravel Go** — port idiomatique, sans dépendance externe, de `laravel/sanctum`.

[![Priorité](https://img.shields.io/badge/priorit%C3%A9-P0-blue)](https://github.com/FasoHub/ecosystem)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-green.svg)](LICENSE)

## Fonctionnalités

- **Personal Access Tokens** au format Laravel Sanctum (`<id>|<secret>`), générés via `crypto/rand` sans biais modulo, hachés en **SHA-256** au repos et vérifiés en **temps constant** (`crypto/subtle`).
- **Abilities / Scopes** (`*`, `Can`, `Cant`, `CanAll`, `CanAny`) et middlewares `RequireAbilities` (AND) / `RequireAnyAbility` (OR).
- **Expiration, révocation & purge par lots** (`PruneExpired`) + throttling configurable de `last_used_at` (60s par défaut) pour éviter la contention de verrous SQL.
- **Persistance modulaire** : `MemoryStore` (thread-safe) et `SQLStore` (`database/sql` 100 % paramétré) avec **migrations réversibles embarquées** (`postgres`, `mysql`, `sqlite`).
- **Authentification SPA stateful** : détection des domaines de confiance (`Origin`/`Referer`), validation CSRF double-submit en temps constant et délégation au `SessionGuard`.
- **Helpers de test** : `ActingAs` et `ActingAsContext` pour tester les handlers protégés sans base de données.

- Dépôt Rust frère : [`FasoHub/sanctum-rs`](https://github.com/FasoHub/sanctum-rs)
- Roadmap globale : [`FasoHub/ecosystem`](https://github.com/FasoHub/ecosystem)
- Suivi de parité : [`docs/parity.md`](docs/parity.md)

## Installation

```bash
go get github.com/fasohub/sanctum-go
```

## Exemple rapide

```go
package main

import (
	"context"
	"fmt"
	"net/http"
	"time"

	sanctum "github.com/fasohub/sanctum-go"
)

func main() {
	store := sanctum.NewMemoryStore()
	mgr, err := sanctum.NewManager(
		store,
		sanctum.WithTokenPrefix("fh_"),
		sanctum.WithLastUsedThrottle(60*time.Second),
	)
	if err != nil {
		panic(err)
	}

	user := sanctum.Tokenable{Type: "App\\Models\\User", ID: "42"}
	created, err := mgr.CreateToken(
		context.Background(),
		user,
		"mobile-app",
		sanctum.WithAbilities("orders:read", "orders:write"),
		sanctum.WithTTL(24*time.Hour),
	)
	if err != nil {
		panic(err)
	}
	fmt.Println("Token (affiché une seule fois) :", created.PlainTextToken)

	mux := http.NewServeMux()
	mux.Handle("GET /api/orders", mgr.Authenticate(
		mgr.RequireAbilities("orders:read")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, _ := sanctum.UserFromContext(r.Context())
			fmt.Fprintf(w, "Connecté en tant que %s", u.ID)
		})),
	))
}
```

### Migrations SQL embarquées

```go
upSQL, err := sanctum.MigrationUp(sanctum.DialectPostgres)
downSQL, err := sanctum.MigrationDown(sanctum.DialectPostgres)
// Dialects supportés : DialectPostgres, DialectMySQL, DialectSQLite
```

## Compatibilité

| `sanctum-go` | Laravel Go | Référence Laravel PHP |
|---|---|---|
| `0.1.0` | `0.4.x` (`net/http`) | `11.x`, `12.x` (`laravel/sanctum`) |

## Développement local

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
go test -bench=. -benchmem -run=^$ ./...
```

## Licence

Distribué sous licence [MIT](LICENSE).
