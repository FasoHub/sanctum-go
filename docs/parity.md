# Parité fonctionnelle — Sanctum (Go)

Référence Laravel PHP : `laravel/sanctum`

| Fonctionnalité | Statut | Notes d’implémentation |
|---|---|---|
| Personal Access Tokens (création, hachage SHA-256, révocation) | Implémenté | Format `<id>\|<secret>`, CSPRNG sans biais modulo, préfixe optionnel, comparaison temps constant (`crypto/subtle`) |
| Token Abilities / Scopes (`Can`, `Cant`, `CanAll`, `CanAny`, middlewares) | Implémenté | Wildcard `*`, `RequireAbilities` (AND), `RequireAnyAbility` (OR) |
| Expiration des tokens (`expires_at` + purge par lots) | Implémenté | `WithExpiresAt`, `WithTTL`, `WithDefaultTTL`, `PruneExpired(ctx, before, batchSize)` |
| Authentification SPA basée sur cookies & CSRF | Implémenté | `WithStatefulDomains`, `IsStatefulRequest`, `ValidateCSRF` (temps constant), `SessionGuard` |
| Guard / Middleware d’authentification Laravel Go (`net/http`) | Implémenté | `Manager.Authenticate`, `UserFromContext`, `TokenFromContext`, `WithTokenExtractor`, `WithErrorHandler` |
| Persistance SQL paramétrée & migrations réversibles | Implémenté | `SQLStore` (`database/sql` — Postgres, MySQL, SQLite), `last_used_at` throttlé, migrations `up`/`down` embarquées |
| Helpers de test (`ActingAs`) | Implémenté | `ActingAs(req, user, abilities...)` et `ActingAsContext(ctx, user, abilities...)` |

> Ce tableau est mis à jour à chaque pull request ajoutant ou modifiant une fonctionnalité.
