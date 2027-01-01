// Package policy décide localement si une mission est acceptable. Le serveur ne peut pas l'assouplir.
package policy

import (
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
)

// Error est un échec classé. Detail est rédigé par nous et ne contient jamais de donnée de mission.
type Error struct {
	Code      string
	Detail    string
	Retryable bool
}

func (e *Error) Error() string { return e.Code + " : " + e.Detail }

var connectionKind = map[string]config.Kind{"repository.discover": config.Git, "repository.scan": config.Git, "image.scan": config.Registry}

// Check s'exécute avant start, donc avant tout accès réseau, fichier ou processus.
func Check(c config.Config, job contracts.Job) *Error {
	if !slices.Contains(c.Security.AllowedJobTypes, job.Type) {
		return &Error{Code: "LOCAL_POLICY_DENIED", Detail: "type de mission non autorisé par la configuration locale"}
	}
	if job.Limits.MaxInputBytes > c.Security.MaxInputBytes || job.Limits.MaxArtifactBytes > c.Security.MaxArtifactBytes {
		return &Error{Code: "LOCAL_POLICY_DENIED", Detail: "limites demandées supérieures aux limites locales"}
	}
	var p struct {
		ConnectionID string `json:"connection_id"`
		Repository   string `json:"repository"`
		Locator      struct {
			ProjectKey string `json:"project_key"`
			Ref        string `json:"ref"`
		} `json:"locator"`
	}
	if err := json.Unmarshal(job.Parameters, &p); err != nil {
		return &Error{Code: "INVALID_INPUT", Detail: "paramètres illisibles"}
	}
	for _, value := range []string{p.Repository, p.Locator.ProjectKey, p.Locator.Ref} {
		if value != "" && (path.IsAbs(value) || path.Clean(value) != value || value == ".." || strings.HasPrefix(value, "../") || strings.Contains(value, "..")) {
			return &Error{Code: "TARGET_FORBIDDEN", Detail: "chemin interdit dans la cible"}
		}
	}
	if p.ConnectionID != "" {
		conn, ok := c.Connection(p.ConnectionID)
		if want, typed := connectionKind[job.Type]; !ok || (typed && conn.Kind != want) {
			return &Error{Code: "TARGET_FORBIDDEN", Detail: "connexion ou hôte hors de la liste locale autorisée"}
		}
	}
	return nil
}
