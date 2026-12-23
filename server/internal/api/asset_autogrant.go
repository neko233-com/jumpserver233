package api

import (
	"log/slog"
	"slices"

	coreassets "github.com/neko233-com/jumpserver233/server/internal/core/assets"
	coreauth "github.com/neko233-com/jumpserver233/server/internal/core/auth"
	coregrants "github.com/neko233-com/jumpserver233/server/internal/core/grants"
)

// autoGrantActions is the action set handed to administrators the moment an
// SSH asset is registered, so a recorded host is immediately usable through
// the native SSH gateway instead of waiting for a separate grant step.
var autoGrantActions = []string{"connect", "sftp", "view"}

// grantAssetToAdministrators records idempotent full-access grants for every
// administrator identity on a new or updated SSH parent asset.
func grantAssetToAdministrators(grants *coregrants.Store, identities *coreauth.Service, assets *coreassets.Service, asset coreassets.Asset) {
	if grants == nil || identities == nil || assets == nil {
		return
	}
	if asset.ParentAssetID != "" || !coreassets.IsSSH(asset) {
		return
	}
	accounts := make([]string, 0, 4)
	if asset.Username != "" {
		accounts = append(accounts, asset.Username)
	}
	if managed, err := assets.ManagedAccounts(asset.ID); err == nil {
		for _, account := range managed {
			if account.Username != "" && !slices.Contains(accounts, account.Username) {
				accounts = append(accounts, account.Username)
			}
		}
	}
	existing := grants.List()
	for _, user := range identities.ListUsers() {
		if user.Role != "admin" || user.Disabled {
			continue
		}
		for _, account := range accounts {
			if grantedWithFullAccess(existing, user.ID, asset.ID, account) {
				continue
			}
			grant, err := grants.Create(coregrants.Input{
				UserID:  user.ID,
				AssetID: asset.ID,
				Account: account,
				Actions: autoGrantActions,
			}, "system:auto-grant")
			if err != nil {
				slog.Warn("automatic administrator grant failed",
					"asset", asset.ID, "user", user.ID, "account", account, "error", err)
				continue
			}
			existing = append(existing, grant)
		}
	}
}

// revokeAssetGrants drops the grants that point at a deleted asset, so the
// access list never keeps entries for hosts that no longer exist.
func revokeAssetGrants(grants *coregrants.Store, assetID string) {
	if grants == nil || assetID == "" {
		return
	}
	for _, grant := range grants.List() {
		if grant.AssetID != assetID {
			continue
		}
		if err := grants.Delete(grant.ID); err != nil {
			slog.Warn("revoking grant for a deleted asset failed",
				"asset", assetID, "grant", grant.ID, "error", err)
		}
	}
}

func grantedWithFullAccess(grants []coregrants.Grant, userID, assetID, account string) bool {
	for _, grant := range grants {
		if grant.UserID != userID || grant.AssetID != assetID || grant.Account != account {
			continue
		}
		covered := map[string]bool{}
		for _, action := range grant.Actions {
			covered[action] = true
		}
		full := true
		for _, action := range autoGrantActions {
			full = full && covered[action]
		}
		if full {
			return true
		}
	}
	return false
}