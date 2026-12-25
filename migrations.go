package sanctum

import (
	"embed"
	"fmt"
)

//go:embed migrations/*/*.sql
var migrationsFS embed.FS

// MigrationUp returns the versioned UP SQL migration for the given SQLDialect.
func MigrationUp(dialect SQLDialect) (string, error) {
	return readMigration(dialect, "0001_create_personal_access_tokens.up.sql")
}

// MigrationDown returns the reversible DOWN SQL migration for the given SQLDialect.
func MigrationDown(dialect SQLDialect) (string, error) {
	return readMigration(dialect, "0001_create_personal_access_tokens.down.sql")
}

func readMigration(dialect SQLDialect, filename string) (string, error) {
	switch dialect {
	case DialectPostgres, DialectMySQL, DialectSQLite:
	default:
		return "", fmt.Errorf("%w: unsupported SQL dialect %q", ErrInvalidInput, dialect)
	}
	path := fmt.Sprintf("migrations/%s/%s", dialect, filename)
	b, err := migrationsFS.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("sanctum: read migration %s: %w", path, err)
	}
	return string(b), nil
}
