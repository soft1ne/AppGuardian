package contracts

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

type schemaCase struct {
	Schema, Name string
	Valid        bool
	Document     json.RawMessage
}

func loadCases(t *testing.T) []schemaCase {
	t.Helper()
	raw, err := os.ReadFile("../../../contracts/fixtures/schema-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Cases []schemaCase }
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Cases) == 0 {
		t.Fatal("fixtures illisibles", err)
	}
	return f.Cases
}

// Les mêmes cas sont joués en PHP et en TypeScript.
func TestSharedFixtures(t *testing.T) {
	for _, c := range loadCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			if err := Validate(c.Schema, c.Document); (err == nil) != c.Valid {
				t.Fatalf("valide attendu=%v, erreur=%v", c.Valid, err)
			}
			if c.Schema == "job-envelope.v1.json" {
				if _, _, err := ParseJob(c.Document); (err == nil) != c.Valid {
					t.Fatalf("ParseJob : valide attendu=%v, erreur=%v", c.Valid, err)
				}
			}
		})
	}
}

func TestUnknownSchemaVersionIsRefusedButReportable(t *testing.T) {
	var doc map[string]any
	_ = json.Unmarshal(loadCases(t)[0].Document, &doc)
	doc["schema_version"] = 2
	doc["parameters"] = map[string]any{"command": "id"}
	raw, _ := json.Marshal(doc)
	_, ref, err := ParseJob(raw)
	if err == nil || ref == nil {
		t.Fatalf("refus signalable attendu : ref=%v err=%v", ref, err)
	}
}

func TestSecretsNeverPrint(t *testing.T) {
	r := Ref{LeaseToken: "lse_SYNTHETICcanary"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if strings.Contains(fmt.Sprintf(verb, r), "canary") {
			t.Fatalf("jeton visible avec %s", verb)
		}
	}
}
