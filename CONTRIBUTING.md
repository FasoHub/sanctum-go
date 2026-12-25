# Contribuer à FasoHub

Merci de ton intérêt pour l’écosystème **FasoHub** (ports Go et Rust des packages Laravel).

## Avant de commencer

1. Choisis le dépôt du package concerné (`go/<package>-go` ou `rust/<package>-rs`).
2. Vérifie les issues ouvertes et le fichier `docs/parity.md` du package.
3. Ouvre une issue avant un changement majeur afin d’aligner le design de l’API.

## Standards de qualité

### Packages Go (`*-go`)
- Respecter les conventions idiomatiques Go (`gofmt`, `go vet`, gestion explicite des erreurs).
- Vérifier avant toute PR :
  ```bash
  gofmt -l .
  go vet ./...
  go test -race ./...
  ```

### Packages Rust (`*-rs`)
- Respecter les conventions idiomatiques Rust (`rustfmt`, `clippy` sans warnings, pas de `unwrap()` en code de production).
- Vérifier avant toute PR :
  ```bash
  cargo fmt --all -- --check
  cargo clippy --all-targets -- -D warnings
  cargo test
  ```

## Checklist de Pull Request

- [ ] Tests unitaires et/ou d’intégration ajoutés et verts.
- [ ] `docs/parity.md` mis à jour si une fonctionnalité change d’état.
- [ ] `CHANGELOG.md` mis à jour dans la section `Unreleased`.
- [ ] Aucune donnée sensible, clé API ou secret dans le code ou les tests.
- [ ] Messages de commit clairs (Conventional Commits recommandés : `feat:`, `fix:`, `docs:`, `test:`, `chore:`).
