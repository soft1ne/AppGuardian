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

func TestRescanIsOnlyUnderstoodInItsSecondVersion(t *testing.T) {
	id := "01800000-0000-7000-8000-000000000001"
	document := func(version int, parameters string) []byte {
		var doc map[string]any
		_ = json.Unmarshal(loadCases(t)[0].Document, &doc)
		doc["type"], doc["schema_version"], doc["parameters"], doc["required_capabilities"] = "sbom.rescan", version, json.RawMessage(parameters), []string{"trivy.sbom.v1"}
		raw, _ := json.Marshal(doc)
		return raw
	}
	good := `{"snapshot_id":"` + id + `","sbom_artifact_id":"` + id + `","sbom_sha256":"` + strings.Repeat("a", 64) + `","sbom_size_bytes":10,"profile":"sbom-rescan-v1","knowledge_bundle_id":"installed"}`
	if _, _, err := ParseJob(document(2, good)); err != nil {
		t.Error(err)
	}
	for name, raw := range map[string][]byte{
		"première version": document(1, `{"sbom_artifact_id":"`+id+`","profile":"sbom-rescan-v1","knowledge_bundle_id":"installed"}`),
		"version inconnue": document(3, good),
		"champ ajouté":     document(2, strings.Replace(good, "{", `{"command":"id",`, 1)),
		"champ manquant":   document(2, strings.Replace(good, `"sbom_size_bytes":10,`, "", 1)),
	} {
		if _, ref, err := ParseJob(raw); err == nil || ref == nil {
			t.Error(name, "accepté ou non signalable", err)
		}
	}
}
