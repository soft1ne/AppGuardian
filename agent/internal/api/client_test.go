package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
)

func writePEM(t *testing.T, name, kind string, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func server(t *testing.T, mtls bool, h http.HandlerFunc) (*httptest.Server, config.Config) {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if mtls {
		s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, config.Config{ServerURL: s.URL, TLS: config.TLS{CAFile: writePEM(t, "ca.pem", "CERTIFICATE", s.Certificate().Raw)}}
}

func TestTLSIsVerifiedAgainstTheConfiguredCA(t *testing.T) {
	calls := 0
	_, conf := server(t, false, func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(204) })
	trusted, err := New(conf, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trusted.Claim(context.Background(), []string{"a.b"}, nil, 0); err != nil {
		t.Fatal(err)
	}
	conf.TLS.CAFile = ""
	unknown, _ := New(conf, false)
	if _, err := unknown.Claim(context.Background(), []string{"a.b"}, nil, 0); err == nil || calls != 1 {
		t.Fatal("certificat inconnu accepté")
	}
	conf.ServerURL = strings.Replace(conf.ServerURL, "https", "http", 1)
	if _, err := New(conf, false); err == nil {
		t.Fatal("http accepté")
	}
}

func TestMutualTLS(t *testing.T) {
	var peer string
	_, conf := server(t, true, func(w http.ResponseWriter, r *http.Request) {
		peer = r.TLS.PeerCertificates[0].Subject.CommonName
		w.WriteHeader(204)
	})
	anonymous, _ := New(conf, false)
	if _, err := anonymous.Claim(context.Background(), []string{"a.b"}, nil, 0); err == nil {
		t.Fatal("connexion sans certificat client acceptée")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SYNTHETIC-agent"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	conf.TLS.ClientCertFile, conf.TLS.ClientKeyFile = writePEM(t, "c.pem", "CERTIFICATE", der), writePEM(t, "k.pem", "PRIVATE KEY", k)
	c, err := New(conf, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Claim(context.Background(), []string{"a.b"}, nil, 0); err != nil || peer != "SYNTHETIC-agent" {
		t.Fatal(peer, err)
	}
}

func TestRedirectsAreNotFollowedAndTokenStaysHome(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer other.Close()
	_, conf := server(t, false, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 307) })
	c, _ := New(conf, false)
	c.SetToken("agt_SYNTHETIC")
	_, err := c.Claim(context.Background(), []string{"a.b"}, nil, 0)
	if err == nil || leaked {
		t.Fatal("redirection suivie")
	}
	if strings.Contains(err.Error(), "SYNTHETIC") {
		t.Fatal("jeton dans l'erreur")
	}
}

func TestErrorClassificationAndSizeLimit(t *testing.T) {
	status, body := 409, `{"code":"LEASE_LOST"}`
	_, conf := server(t, false, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); _, _ = w.Write([]byte(body)) })
	c, _ := New(conf, false)
	call := func() error { _, err := c.Claim(context.Background(), []string{"a.b"}, nil, 0); return err }
	for s, transient := range map[int]bool{400: false, 401: false, 404: false, 409: false, 422: false, 429: true, 500: true, 503: true} {
		status = s
		if err := call(); err == nil || Transient(err) != transient || Unauthorized(err) != (s == 401) {
			t.Errorf("%d : %v", s, err)
		}
	}
	status, body = 200, strings.Repeat("x", maxResponse+1)
	if err := call(); err == nil {
		t.Error("réponse démesurée acceptée")
	}
	if !Transient(context.DeadlineExceeded) || Transient(nil) {
		t.Error("classification réseau")
	}
}

func TestHostileServerValuesAreNotAdopted(t *testing.T) {
	status, body := 201, `{}`
	_, conf := server(t, false, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); _, _ = w.Write([]byte(body)) })
	c, _ := New(conf, false)
	for _, body = range []string{`{}`, `{"token":""}`, `{"token":"agt_x\r\nHost: evil"}`} {
		if token, err := c.Rotate(context.Background()); err == nil || token != "" {
			t.Errorf("jeton adopté : %s", body)
		}
	}
	body = `{"token":"agt_` + strings.Repeat("A", 43) + `"}`
	if _, err := c.Rotate(context.Background()); err != nil {
		t.Error("témoin positif", err)
	}
	status, body = 409, `{"code":"FAUX\nligne de journal"}`
	if _, err := c.Claim(context.Background(), []string{"a.b"}, nil, 0); err == nil || strings.Contains(err.Error(), "journal") {
		t.Error("texte du serveur recopié", err)
	}
}

// Chaque essai renvoie le contenu entier, lu depuis le disque, avec son empreinte.
func TestUploadStreamsAFileAndRetries(t *testing.T) {
	content := strings.Repeat("SYNTHETIC ligne\n", 200_000)
	path := filepath.Join(t.TempDir(), "x")
	_ = os.WriteFile(path, []byte(content), 0o600)
	calls, quota := 0, false
	_, conf := server(t, false, func(w http.ResponseWriter, r *http.Request) {
		calls++
		raw, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(raw)
		if string(raw) != content || r.Header.Get("X-Content-SHA256") != hex.EncodeToString(sum[:]) || r.ContentLength != int64(len(content)) || r.Header.Get("X-Content-Size") != strconv.Itoa(len(content)) {
			t.Error("contenu ou empreinte altérés")
		}
		switch {
		case quota:
			w.WriteHeader(409)
			_, _ = io.WriteString(w, `{"code":"STORAGE_QUOTA_EXCEEDED"}`)
		case calls == 1:
			w.WriteHeader(503)
		default:
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"artifact_id":"01800000-0000-7000-8000-00000000000a"}`)
		}
	})
	c, _ := New(conf, false)
	if id, err := c.Upload(context.Background(), contracts.Ref{}, "inventory.ndjson", path); err != nil || id == "" || calls != 2 {
		t.Error(id, err, calls)
	}
	quota, calls = true, 0
	if _, err := c.Upload(context.Background(), contracts.Ref{}, "inventory.ndjson", path); err == nil || Transient(err) || calls != 1 {
		t.Error("quota rejoué", err, calls)
	}
}
