package relay

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const token = "SYNTHETIC-registry-token"

func registryFor(t *testing.T, tokenSeen *bool) Config {
	t.Helper()
	old, fresh := time.Now().Add(-30*24*time.Hour).Format(time.RFC3339), time.Now().Add(-time.Hour).Format(time.RFC3339)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		*tokenSeen = q.Header.Get("Authorization") == "Bearer "+token
		switch q.URL.EscapedPath() {
		case "/npm/@s%2flib":
			v := func(n string) string {
				return `"` + n + `":{"version":"` + n + `","dist":{"tarball":"https://ailleurs.example/x/lib-` + n + `.tgz","integrity":"sha512-AA=="}}`
			}
			fmt.Fprintf(w, `{"name":"@s/lib","dist-tags":{"latest":"1.2.0","old":"1.0.0"},"versions":{%s,%s,%s},"time":{"1.0.0":%q,"1.2.0":%q}}`, v("1.0.0"), v("1.2.0"), v("1.1.0"), old, fresh)
		case "/npm/@s/lib/-/lib-1.0.0.tgz", "/npm/@s/lib/-/lib-1.2.0.tgz":
			_, _ = io.WriteString(w, "ARCHIVE")
		case "/npm/menteur":
			_, _ = io.WriteString(w, `{"name":"autre","versions":{}}`)
		case "/npm/redirige":
			http.Redirect(w, q, "https://ailleurs.example/", http.StatusFound)
		case "/php/p2/v/p.json":
			fmt.Fprintf(w, `{"minified":"composer/2.0","packages":{"v/p":[{"name":"v/p","version":"v2.0.0","time":%q,"require":{"a/b":"1"}},{"version":"v1.0.0","time":%q,"require":"__unset"}]}}`, fresh, old)
		default:
			http.NotFound(w, q)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ca, secret := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "token")
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	_ = os.WriteFile(secret, []byte(token+"\n"), 0o600)
	c := Defaults()
	c.NPM = Upstream{URL: srv.URL + "/npm/", CAFile: ca, TokenFile: secret, Canonical: "https://registry.npmjs.org/"}
	c.Composer = Upstream{URL: srv.URL + "/php/", CAFile: ca}
	return c
}

func TestTheRelayHidesRecentVersionsAndChoosesEveryAddress(t *testing.T) {
	var sent bool
	r, err := New(registryFor(t, &sent), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(waivers bool, method, target string) (int, string) {
		w := httptest.NewRecorder()
		q := httptest.NewRequest(method, "http://relay/", nil)
		q.URL.Path, q.URL.RawPath = "", ""
		if u, err := q.URL.Parse(target); err == nil {
			q.URL = u
		}
		r.Handler(waivers).ServeHTTP(w, q)
		return w.Code, w.Body.String()
	}
	code, body := ask(false, "GET", "/npm/@s%2flib")
	var doc struct {
		Tags     map[string]string `json:"dist-tags"`
		Versions map[string]struct{ Dist struct{ Tarball string } }
	}
	if code != 200 || json.Unmarshal([]byte(body), &doc) != nil || len(doc.Versions) != 1 || doc.Versions["1.0.0"].Dist.Tarball != "https://registry.npmjs.org/@s/lib/-/lib-1.0.0.tgz" || len(doc.Tags) != 1 {
		t.Fatal(code, body)
	}
	if !sent {
		t.Error("le jeton du miroir n'a pas été envoyé au miroir")
	}
	for target, want := range map[string]string{
		"/status/npm/@s/lib=1.0.0": Available, "/status/npm/@s/lib=1.2.0": TooRecent, "/status/npm/@s/lib=1.1.0": NoDate, "/status/npm/@s/lib=9.0.0": Absent,
		"/status/npm/inconnu=1.0.0": Absent, "/status/npm/menteur=1.0.0": Down, "/status/npm/redirige=1.0.0": Down,
		"/status/composer/v/p=1.0.0": Available, "/status/composer/v/p=2.0.0": TooRecent,
	} {
		if code, body := ask(false, "GET", target); code != 200 || !strings.Contains(body, `"`+want+`"`) {
			t.Error(target, code, body)
		}
	}
	// Ce que Composer lira : la version ancienne, sans ce qu'elle n'hérite pas.
	if _, body := ask(false, "GET", "/composer/p2/v/p.json"); strings.Contains(body, "2.0.0") || strings.Contains(body, "a/b") || !strings.Contains(body, "v1.0.0") {
		t.Error(body)
	}
	if code, body := ask(false, "GET", "/npm/@s/lib/-/lib-1.0.0.tgz"); code != 200 || body != "ARCHIVE" {
		t.Error("témoin archive", code)
	}
	if code, _ := ask(false, "GET", "/npm/@s/lib/-/lib-1.2.0.tgz"); code != 404 {
		t.Error("archive d'une version cachée servie", code)
	}
	for _, x := range [][2]string{{"POST", "/npm/@s%2flib"}, {"CONNECT", "/npm/x"}, {"GET", "/npm/@s%2flib?x=1"}, {"GET", "/npm/../php/p2/v/p.json"}, {"GET", "/npm/%2e%2e/x"}, {"GET", "/npm/-/user/token"},
		{"GET", "/npm/-/v1/search"}, {"GET", "/"}, {"GET", "/http://evil.example/"}, {"GET", "/composer/p2/a/../../x.json"}, {"GET", "/recent/npm/@s/lib=1.2.0/=/npm/@s/lib"}} {
		if code, _ := ask(false, x[0], x[1]); code != 403 {
			t.Error(x, code)
		}
	}
	// Socket des exceptions : la version nommée devient visible, et elle seule.
	if _, body := ask(true, "GET", "/recent/npm/@s/lib=1.2.0/=/npm/@s/lib"); !strings.Contains(body, `"1.2.0":{`) || strings.Contains(body, `"1.1.0":{`) {
		t.Error(body)
	}
	if _, body := ask(true, "GET", "/recent/npm/autre=1.2.0/=/status/npm/@s/lib=1.2.0"); !strings.Contains(body, TooRecent) {
		t.Error("exception étendue à un autre paquet", body)
	}
}

func TestAnUnsafeUpstreamIsRefused(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(file, []byte(token), 0o644)
	for _, u := range []Upstream{{URL: "http://registre.example/"}, {URL: "https://u:p@registre.example/"}, {URL: "https://registre.example"}, {URL: "https://registre.example/", TokenFile: file}, {URL: "https://registre.example/", CAFile: file}} {
		if _, err := open(u); err == nil {
			t.Errorf("%+v accepté", u)
		}
	}
}
