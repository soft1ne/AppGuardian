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
  gitlab-int: {id: 01800000-0000-7000-8000-000000000006, kind: git, host: gitlab.internal.example}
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
