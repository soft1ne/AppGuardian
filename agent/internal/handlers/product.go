package handlers

import (
	"maps"
	"slices"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/isolate"
	"github.com/soft1ne/appguardian/agent/internal/remediate"
	"github.com/soft1ne/appguardian/agent/internal/scan"
)

// product : sans connexion Git autorisée, rien à vérifier ; sans lanceur configuré, l'agent n'annonce pas savoir analyser.
func product(c config.Config, store scan.Storage) []executor.Handler {
	var out []executor.Handler
	if slices.ContainsFunc(c.Security.AllowedConnections, func(name string) bool { return c.Connections[name].Kind == config.Git }) {
		out = append(out, scan.Connection{Config: c})
	}
	if c.Sandbox.Socket != "" {
		out = append(out, scan.Repository{Config: c, Upload: store}, scan.Rescan{Config: c, Store: store})
	}
	return append(out, remediate.Handlers(c, store)...)
}

// Roles réunit les traitements isolés de l'agent.
func Roles() map[string]isolate.Role {
	out := scan.Roles()
	maps.Copy(out, remediate.Roles())
	return out
}
