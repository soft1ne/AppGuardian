// Package policy décide localement si une mission est acceptable. Le serveur ne peut pas l'assouplir.
package policy

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strconv"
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

var connectionKind = map[string]config.Kind{"repository.discover": config.Git, "repository.scan": config.Git, "image.scan": config.Registry,
	"remediation.resolve": config.Git, "remediation.verify": config.Git, "change.observe": config.Git, "change.publish": config.Git}

// Liste blanche appliquée à toute chaîne de paramètre, y compris un champ ajouté plus tard au contrat :
// ni URL, ni espace ou caractère de contrôle, ni encodage « % », ni chemin absolu.
var safe = regexp.MustCompile(`^[A-Za-z0-9_@][A-Za-z0-9_.:@+=~/-]*$`)

// Apply s'exécute avant start, donc avant tout accès réseau, fichier ou processus. La mission rendue
// porte le minimum des limites demandées et locales ; seule cette copie doit atteindre un handler.
func Apply(c config.Config, job contracts.Job) (contracts.Job, *Error) {
	if !slices.Contains(c.Security.AllowedJobTypes, job.Type) {
		return job, &Error{Code: "LOCAL_POLICY_DENIED", Detail: "type de mission non autorisé par la configuration locale"}
	}
	job.Limits.MaxInputBytes = min(job.Limits.MaxInputBytes, c.Security.MaxInputBytes)
	job.Limits.MaxArtifactBytes = min(job.Limits.MaxArtifactBytes, c.Security.MaxArtifactBytes)
	var parameters map[string]any
	if err := json.Unmarshal(job.Parameters, &parameters); err != nil {
		return job, &Error{Code: "INVALID_INPUT", Detail: "paramètres illisibles"}
	}
	if !allSafe(parameters) {
		return job, &Error{Code: "TARGET_FORBIDDEN", Detail: "valeur interdite dans les paramètres (chemin, URL ou caractère non autorisé)"}
	}
	want, needsConnection := connectionKind[job.Type]
	id, named := parameters["connection_id"].(string)
	if needsConnection || named {
		conn, ok := c.Connection(id)
		if !ok || (needsConnection && conn.Kind != want) {
			return job, &Error{Code: "TARGET_FORBIDDEN", Detail: "connexion ou hôte hors de la liste locale autorisée"}
		}
		// Un identifiant numérique n'est comparable qu'une fois le projet résolu : le handler refait ce contrôle
		// sur le nom rendu par l'hôte, avant de télécharger quoi que ce soit.
		if locator, ok := parameters["locator"].(map[string]any); ok {
			key, _ := locator["project_key"].(string)
			id, _ := strconv.ParseInt(key, 10, 64)
			if len(conn.Projects) == 0 || (id == 0 && !conn.Allows(0, key)) {
				return job, &Error{Code: "TARGET_FORBIDDEN", Detail: "dépôt hors de la liste locale autorisée"}
			}
		}
	}
	return job, nil
}

func allSafe(value any) bool {
	switch v := value.(type) {
	case string:
		return safe.MatchString(v) && !strings.Contains(v, "..") && path.Clean(v) == v
	case []any:
		return !slices.ContainsFunc(v, func(item any) bool { return !allSafe(item) })
	case map[string]any:
		for _, item := range v {
			if !allSafe(item) {
				return false
			}
		}
	}
	return true
}
