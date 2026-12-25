package sanctum

import "testing"

func TestInfo(t *testing.T) {
	info := Info()

	if info.Name != "sanctum-go" {
		t.Fatalf("expected package name %q, got %q", "sanctum-go", info.Name)
	}
	if info.PHPReference != "laravel/sanctum" {
		t.Fatalf("expected PHP reference %q, got %q", "laravel/sanctum", info.PHPReference)
	}
	if info.Target != "laravel-go" {
		t.Fatalf("expected target %q, got %q", "laravel-go", info.Target)
	}
	if info.Version == "" {
		t.Fatal("expected non-empty version")
	}
}
