package config

import (
	"strings"
	"testing"
)

const valid = `
server_url: https://guardian.internal.example
agent_name: zone-int-01
token_file: /var/lib/guardian/token
tls: {ca_file: /etc/guardian/ca.pem}
concurrency: 2
security:
  allowed_job_types: [connection.verify, repository.scan, image.scan]
  allowed_connections: [gitlab-int, artifactory-int]
  allowed_git_hosts: [gitlab.internal.example]
  allowed_registry_hosts: [artifactory.internal.example]
  allow_code_execution: false
network: {offline: true}
connections:
  gitlab-int: {id: 01800000-0000-7000-8000-000000000006, kind: git, host: gitlab.internal.example, projects: [groupe/app, equipe/**, 42]}
  artifactory-int: {id: 01800000-0000-7000-8000-000000000007, kind: registry, host: artifactory.internal.example}
`

func TestValid(t *testing.T) {
	c, err := Parse([]byte(valid), false)
	if err != nil {
		t.Fatal(err)
	}
	if conn, ok := c.Connection("01800000-0000-7000-8000-000000000006"); !ok || conn.Kind != Git {
		t.Fatal("connexion autorisée introuvable")
	}
}

func TestRefusals(t *testing.T) {
	cases := map[string][2]string{
		"clé inconnue":           {"concurrency: 2", "concurrency: 2\nconcurency: 3"},
		"http":                   {"https://", "http://"},
		"identifiants dans url":  {"https://", "https://u:p@"},
		"chemin dans url":        {"internal.example\nagent", "internal.example/x\nagent"},
		"jeton relatif":          {"/var/lib/guardian/token", "token"},
		"exécution de code":      {"allow_code_execution: false", "allow_code_execution: true"},
		"écriture de dépôt":      {"allow_code_execution: false", "allow_repository_write: true"},
		"déploiement":            {"allow_code_execution: false", "allow_production_deploy: true"},
		"hôte hors allowlist":    {"allowed_git_hosts: [gitlab.internal.example]", "allowed_git_hosts: [autre.example]"},
		"connexion non déclarée": {"[gitlab-int, artifactory-int]", "[gitlab-int, inconnue]"},
		"http explicite en prod": {"concurrency: 2", "concurrency: 2\nallow_insecure_http: true"},
		"concurrence nulle":      {"concurrency: 2", "concurrency: 0"},
		"certificat sans clé":    {"{ca_file: /etc/guardian/ca.pem}", "{client_cert_file: /a}"},
		"toute l'instance":       {"equipe/**", "'**'"},
		"joker au milieu":        {"equipe/**", "equipe/*/x"},
		"projet avec traversée":  {"equipe/**", "equipe/../x"},
		"identifiant orphelin":   {"network:", "credentials: {inconnue: /x}\nnetwork:"},
		"socket relatif":         {"network:", "sandbox: {socket: s.sock}\nnetwork:"},
		"second document":        {"network:", "---\nnetwork:"},
	}
	for name, c := range cases {
		if !strings.Contains(valid, c[0]) {
			t.Fatalf("%s : motif absent", name)
		}
		if _, err := Parse([]byte(strings.Replace(valid, c[0], c[1], 1)), false); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
}

func TestInsecureHTTPNeedsDevelopmentBuildAndExplicitFlag(t *testing.T) {
	http := strings.Replace(valid, "https://", "http://", 1)
	if _, err := Parse([]byte(http), true); err == nil {
		t.Error("http accepté sans option explicite")
	}
	if _, err := Parse([]byte(http+"allow_insecure_http: true\n"), true); err != nil {
		t.Error(err)
	}
}

func TestProjectsAreMatchedAsNamedByTheHost(t *testing.T) {
	c, err := Parse([]byte(valid), false)
	if err != nil {
		t.Fatal(err)
	}
	conn := c.Connections["gitlab-int"]
	for _, p := range []struct {
		id   int64
		path string
		want bool
	}{{1, "groupe/app", true}, {1, "Groupe/App", true}, {1, "groupe/app2", false}, {1, "groupe/app/x", false}, {1, "equipe/a/b", true}, {1, "equipe", false},
		{1, "equipe-rivale/a", false}, {42, "ailleurs/x", true}, {4, "ailleurs/x", false}, {0, "42", true}} {
		if conn.Allows(p.id, p.path) != p.want {
			t.Errorf("%d %s : attendu %v", p.id, p.path, p.want)
		}
	}
}

func TestThePublisherAndTheAgentCannotSwapRoles(t *testing.T) {
	const common = "server_url: https://s.example\nagent_name: a\ntoken_file: /t\ncredentials: {g: /k}\n"
	conn := func(extra string) string {
		return "connections: {g: {id: 01800000-0000-7000-8000-000000000006, kind: git, host: git.example, " + extra + "}}\n"
	}
	security := func(write, types string) string {
		return "security: {allow_repository_write: " + write + ", allowed_job_types: [" + types + "], allowed_connections: [g], allowed_git_hosts: [git.example]}\n"
	}
	good := conn("publish_targets: [{project: groupe/app, branch: main}]")
	c, err := parse([]byte(common+good+security("true", "change.publish")), false, true)
	if err != nil || !c.Connections["g"].Write || !c.Connections["g"].Allows(1, "groupe/app") {
		t.Fatal("témoin publicateur", err)
	}
	for name, raw := range map[string]string{
		"écriture non demandée": common + good + security("false", "change.publish"),
		"autre mission":         common + good + security("true", "change.publish, repository.scan"),
		"motif":                 common + conn("publish_targets: [{project: groupe/**, branch: main}]") + security("true", "change.publish"),
		"projects":              common + conn("projects: [groupe/app]") + security("true", "change.publish"),
		"branche":               common + conn("publish_targets: [{project: groupe/app, branch: ../x}]") + security("true", "change.publish"),
		"déploiement":           common + good + strings.Replace(security("true", "change.publish"), "{", "{allow_production_deploy: true, ", 1),
	} {
		if _, err := parse([]byte(raw), false, true); err == nil {
			t.Error(name, "accepté par le publicateur")
		}
	}
	for name, raw := range map[string]string{
		"écriture":             common + conn("projects: [groupe/app]") + security("true", "repository.scan"),
		"publication":          common + conn("projects: [groupe/app]") + security("false", "change.publish"),
		"cibles":               common + good + security("false", "repository.scan"),
		"app et motif":         common + conn("provider: github, projects: [groupe/**], github_app: {app_id: 1, installation_id: 2}") + security("false", "repository.scan"),
		"app et gitlab":        common + conn("projects: [groupe/app], github_app: {app_id: 1, installation_id: 2}") + security("false", "repository.scan"),
		"registre non chiffré": common + conn("projects: [groupe/app]") + security("false", "repository.scan") + "registries: {npm: ['http://r.example/']}\n",
	} {
		if _, err := Parse([]byte(raw), false); err == nil {
			t.Error(name, "accepté par l'agent")
		}
	}
	if _, err := Parse([]byte(common+conn("projects: [groupe/app]")+security("false", "repository.scan")), false); err != nil {
		t.Error("témoin agent", err)
	}
}
