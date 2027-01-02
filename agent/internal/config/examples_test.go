package config

import (
	"os"
	"strings"
	"testing"
)

// Les fichiers d'exemple livrés sont lisibles par les programmes, et chacun est refusé par l'autre.
func TestShippedExamplesAreValid(t *testing.T) {
	agent, publisher := "../../../deploy/agent.example.yaml", "../../../deploy/publisher.example.yaml"
	if _, err := Load(agent, false); err != nil {
		t.Error(err)
	}
	p, err := LoadPublisher(publisher, false)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Connections["github"].Write || len(p.Connections["github"].Targets) != 1 {
		t.Error(p.Connections)
	}
	if _, err := LoadPublisher(agent, false); err == nil {
		t.Error("le publicateur accepte la configuration de l'agent")
	}
	if _, err := Load(publisher, false); err == nil {
		t.Error("l'agent accepte la configuration du publicateur")
	}
	// L'exemple de l'agent reste valide une fois ses options décommentées.
	raw, err := os.ReadFile(agent)
	if err != nil {
		t.Fatal(err)
	}
	head, tail, _ := strings.Cut(string(raw), "# connections:")
	full := strings.ReplaceAll(head+"connections:"+strings.ReplaceAll(tail, "\n# ", "\n"), "<identifiant serveur>", "01800000-0000-7000-8000-000000000006")
	if _, err := Parse([]byte(full), false); err != nil {
		t.Error(err)
	}
}
