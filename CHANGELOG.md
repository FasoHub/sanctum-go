# Changelog

Toutes les modifications notables de `sanctum-go` sont documentées dans ce fichier.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et ce projet adhère au [Semantic Versioning](https://semver.org/lang/fr/).

## [0.1.0] - 2026-12-25

### Added
- Core token engine : génération CSPRNG base62 sans biais modulo, hachage SHA-256, vérification en temps constant (`crypto/subtle`), parsing `<id>|<secret>` et repli par hash.
- Gestion des abilities (`*`, `Can`, `Cant`, `CanAll`, `CanAny`), expiration, révocation individuelle/globale et purge par lots (`PruneExpired`).
- `MemoryStore` thread-safe et `SQLStore` (`database/sql` paramétré pour PostgreSQL, MySQL et SQLite) avec throttling configurable de `last_used_at`.
- Migrations SQL versionnées et réversibles (`up.sql` + `down.sql`) embarquées via `embed.FS`.
- Middlewares `net/http` : `Authenticate`, `RequireAbilities`, `RequireAnyAbility`, support SPA stateful (`Origin`/`Referer` + CSRF en temps constant) et helpers de test `ActingAs`.
- Suite de tests unitaires, HTTP, SQL, concurrence (`-race`) et benchmarks.
