package sandbox

import (
	"archive/tar"
	"bytes"
	"testing"
)

func stream(t *testing.T, pairs ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for i := 0; i < len(pairs); i += 2 {
		if err := w.WriteHeader(&tar.Header{Name: pairs[i], Typeflag: tar.TypeReg, Size: int64(len(pairs[i+1]))}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(pairs[i+1]))
	}
	_ = w.Close()
	return b.Bytes()
}

func TestOnlyACompleteAnswerIsRead(t *testing.T) {
	const ok = `{"profile":"source-standard-v1","tools":[{"name":"syft","version":"1","status":"ok"},{"name":"trivy","version":"1","status":"failed"}],"warnings":[]}`
	whole := stream(t, "syft.json", "{}", Summary, ok)
	if r, err := ReadResult(bytes.NewReader(whole), SourceStandard); err != nil || string(r.Tools[0].Report) != "{}" || r.Tools[1].Report != nil {
		t.Fatal("témoin", r, err)
	}
	for name, raw := range map[string][]byte{
		"vide": nil, "sans sommaire": stream(t, "syft.json", "{}"), "tronquée": whole[:1100], "rapport annoncé absent": stream(t, Summary, ok),
		"rapport d'un outil en échec": stream(t, "syft.json", "{}", "trivy.json", "{}", Summary, ok), "rapport inconnu": stream(t, "syft.json", "{}", "autre.json", "{}", Summary, ok),
		"doublon": stream(t, "syft.json", "{}", "syft.json", "[]", Summary, ok), "sommaire illisible": stream(t, "syft.json", "{}", Summary, "{"),
	} {
		if _, err := ReadResult(bytes.NewReader(raw), SourceStandard); err == nil {
			t.Error(name, ": acceptée")
		}
	}
	if _, err := ReadResult(bytes.NewReader(whole), "autre"); err == nil {
		t.Error("autre profil accepté")
	}
}
