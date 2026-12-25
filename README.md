# FasoHub Sanctum for Laravel Go (`sanctum-go`)

> Authentification par tokens personnels (API) et sessions SPA pour Laravel Go — port idiomatique de `laravel/sanctum`.

[![Priorité](https://img.shields.io/badge/priorit%C3%A9-P0-blue)](https://github.com/FasoHub/ecosystem)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-green.svg)](LICENSE)

## À propos

`sanctum-go` fait partie de l’écosystème [FasoHub](https://github.com/FasoHub/ecosystem). Il porte les fonctionnalités de `laravel/sanctum` vers **Laravel Go**.

- Dépôt Rust frère : [`FasoHub/sanctum-rs`](https://github.com/FasoHub/sanctum-rs)
- Roadmap globale : [`FasoHub/ecosystem`](https://github.com/FasoHub/ecosystem)
- Suivi de parité : [`docs/parity.md`](docs/parity.md)

## Installation

```bash
go get github.com/fasohub/sanctum-go
```

## Compatibilité

| `sanctum-go` | Laravel Go | Référence Laravel PHP |
|---|---|---|
| `0.1.x` (en préparation) | `0.4.x` | `11.x`, `12.x` (`laravel/sanctum`) |

## Développement local

```bash
gofmt -l .
go vet ./...
go test -race ./...
```

## Contribuer & Sécurité

Consulte [CONTRIBUTING.md](CONTRIBUTING.md) et [SECURITY.md](SECURITY.md).

## Licence

Distribué sous licence [MIT](LICENSE).
