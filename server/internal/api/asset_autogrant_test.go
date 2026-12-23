package api

import (
	"path/filepath"
	"time"
	"testing"

	coreassets "github.com/neko233-com/jumpserver233/server/internal/core/assets"
	coreauth "github.com/neko233-com/jumpserver233/server/internal/core/auth"
	coregrants "github.com/neko233-com/jumpserver233/server/internal/core/grants"
)

func TestAssetRegistrationAutoGrantsAdministrators(t *testing.T) {
	dataDir := t.TempDir()
	identities, err := coreauth.OpenService(filepath.Join(dataDir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identities.Bootstrap("admin.user", bootstrapPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := identities.CreateUser("operator.one", "an-operator-password-1234", coreauth.RoleOperator); err != nil {
		t.Fatal(err)
	}
	assets := testAssetService(t)
	grantStore, err := coregrants.OpenStore(filepath.Join(dataDir, "grants.json"))
	if err != nil {
		t.Fatal(err)
	}
	asset, err := assets.Create(coreassets.Input{
		Name: "auto-grant-host", Host: "192.0.2.31", Username: "deploy", Password: "test-only",
		Port: 22, HostKeyFingerprint: validTestFingerprint(),
	})
	if err != nil {
		t.Fatal(err)
	}

	grantAssetToAdministrators(grantStore, identities, assets, asset)

	var adminID string
	for _, user := range identities.ListUsers() {
		if user.Role == "admin" {
			adminID = user.ID
		}
	}
	if adminID == "" {
		t.Fatal("administrator identity missing")
	}
	for _, action := range autoGrantActions {
		if !grantStore.Allows(adminID, asset.ID, "deploy", action, nowUTC()) {
			t.Fatalf("administrator missing %s on a newly registered asset", action)
		}
	}
	if len(grantStore.List()) != 1 {
		t.Fatalf("grants after first pass = %d, want 1", len(grantStore.List()))
	}

	grantAssetToAdministrators(grantStore, identities, assets, asset)
	if len(grantStore.List()) != 1 {
		t.Fatalf("grants after second pass = %d, want 1 (idempotent)", len(grantStore.List()))
	}
	for _, user := range identities.ListUsers() {
		if user.Role == "admin" {
			continue
		}
		if grantStore.Allows(user.ID, asset.ID, "deploy", "connect", nowUTC()) {
			t.Fatalf("non administrator %s received an automatic grant", user.Username)
		}
	}
}

func TestAutoGrantSkipsChildAssets(t *testing.T) {
	dataDir := t.TempDir()
	identities, err := coreauth.OpenService(filepath.Join(dataDir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identities.Bootstrap("admin.user", bootstrapPassword); err != nil {
		t.Fatal(err)
	}
	assets := testAssetService(t)
	grantStore, err := coregrants.OpenStore(filepath.Join(dataDir, "grants.json"))
	if err != nil {
		t.Fatal(err)
	}
	parent, err := assets.Create(coreassets.Input{
		Name: "parent-host", Host: "192.0.2.32", Username: "deploy", Password: "test-only",
		Port: 22, HostKeyFingerprint: validTestFingerprint(),
	})
	if err != nil {
		t.Fatal(err)
	}
	child := parent
	child.ID = "asset-child-synthetic"
	child.ParentAssetID = parent.ID
	grantStore.Delete("none")
	grantAssetToAdministrators(grantStore, identities, assets, child)
	if len(grantStore.List()) != 0 {
		t.Fatalf("child asset produced %d grants, want 0", len(grantStore.List()))
	}
}

func nowUTC() time.Time { return time.Now().UTC() }

func TestRevokeAssetGrantsClearsOnlyThatAsset(t *testing.T) {
	dataDir := t.TempDir()
	grantStore, err := coregrants.OpenStore(filepath.Join(dataDir, "grants.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"asset-one", "asset-two"} {
		if _, err := grantStore.Create(coregrants.Input{
			UserID: "user-one", AssetID: id, Account: "root", Actions: []string{"connect"},
		}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	revokeAssetGrants(grantStore, "asset-one")
	remaining := grantStore.List()
	if len(remaining) != 1 || remaining[0].AssetID != "asset-two" {
		t.Fatalf("remaining grants = %+v, want only asset-two", remaining)
	}
}