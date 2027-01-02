package remediate

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Codes de ce que le dépôt déclencherait si l'on y ouvrait une demande de modification. Le serveur et le publicateur décident ; ici, des faits.
const (
	PullRequestTarget = "github_pull_request_target"
	PushSecrets       = "github_push_with_secrets"
	RequestSecrets    = "github_pull_request_with_secrets"
	Unreadable        = "github_workflow_unreadable"
)

var secretUse = regexp.MustCompile(`secrets\s*(\.\s*([A-Za-z0-9_]+)|\[)|secrets:\s*inherit`)

func isWorkflow(path string) bool {
	rest, ok := strings.CutPrefix(path, ".github/workflows/")
	return ok && !strings.Contains(rest, "/") && (strings.HasSuffix(rest, ".yml") || strings.HasSuffix(rest, ".yaml"))
}

// Effects lit les workflows GitHub de la branche cible. Tout ce qui n'est pas compris est signalé, jamais supposé sans effet.
func Effects(files map[string][]byte) []string {
	found := map[string]bool{}
	for path, raw := range files {
		if !isWorkflow(path) {
			continue
		}
		var w map[string]yaml.Node
		on, ok := yaml.Node{}, false
		if yaml.Unmarshal(raw, &w) == nil {
			if on, ok = w["on"]; !ok {
				on, ok = w["true"] // YAML 1.1 lit « on » comme un booléen
			}
		}
		events := map[string]*yaml.Node{}
		switch {
		case !ok:
		case on.Kind == yaml.ScalarNode:
			events[on.Value] = nil
		case on.Kind == yaml.SequenceNode:
			for _, e := range on.Content {
				events[e.Value] = nil
			}
		case on.Kind == yaml.MappingNode:
			for i := 0; i+1 < len(on.Content); i += 2 {
				events[on.Content[i].Value] = on.Content[i+1]
			}
		}
		if len(events) == 0 {
			found[Unreadable] = true
			continue
		}
		secrets := slices.ContainsFunc(secretUse.FindAllStringSubmatch(string(raw), -1), func(m []string) bool { return m[2] != "GITHUB_TOKEN" })
		if _, ok := events["pull_request_target"]; ok {
			found[PullRequestTarget] = true
		}
		if _, ok := events["pull_request"]; ok && secrets {
			found[RequestSecrets] = true
		}
		if filter, ok := events["push"]; ok && secrets && reachesOurBranches(filter) {
			found[PushSecrets] = true
		}
	}
	return slices.AppendSeq([]string{}, slices.Values(slices.Sorted(maps.Keys(found))))
}

// reachesOurBranches : un filtre « branches » sans motif et sans notre préfixe écarte nos branches. Dans le doute, elles sont touchées.
func reachesOurBranches(filter *yaml.Node) bool {
	if filter == nil || filter.Kind != yaml.MappingNode {
		return true
	}
	for i := 0; i+1 < len(filter.Content); i += 2 {
		key, value := filter.Content[i].Value, filter.Content[i+1]
		names := []string{value.Value}
		if value.Kind == yaml.SequenceNode {
			names = nil
			for _, n := range value.Content {
				names = append(names, n.Value)
			}
		}
		if key == "tags" && len(filter.Content) == 2 {
			return false
		}
		if key == "branches" {
			return slices.ContainsFunc(names, func(n string) bool {
				return strings.ContainsAny(n, "*?[+") || strings.HasPrefix(n, "pereniq") || strings.HasPrefix(n, "appguardian")
			})
		}
	}
	return true
}
