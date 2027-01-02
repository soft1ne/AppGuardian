package source

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/contracts"
)

func denied(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "AUTH_INVALID")
}

// appRights : le strict nécessaire. « workflows », « administration » et « deployments » ne sont jamais demandés ;
// sans « workflows », GitHub refuse lui-même toute modification d'un fichier de .github/workflows.
var appRights = map[bool]map[string]string{
	false: {"contents": "read", "metadata": "read", "pull_requests": "read"},
	true:  {"contents": "write", "metadata": "read", "pull_requests": "write"},
}

// appToken signe la demande d'une GitHub App (RS256). Neuf minutes, une de recul pour une horloge en avance.
func appToken(key []byte, app int64, now time.Time) (string, error) {
	block, _ := pem.Decode(key)
	if block == nil {
		return "", fail("AUTH_INVALID", "clé privée de la GitHub App illisible", false)
	}
	private, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		other, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		var ok bool
		if private, ok = other.(*rsa.PrivateKey); err != nil || !ok {
			return "", fail("AUTH_INVALID", "clé privée de la GitHub App illisible", false)
		}
	}
	encode := base64.RawURLEncoding.EncodeToString
	unsigned := encode([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + encode(fmt.Appendf(nil, `{"iat":%d,"exp":%d,"iss":"%d"}`, now.Add(-time.Minute).Unix(), now.Add(8*time.Minute).Unix(), app))
	sum := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, sum[:])
	if err != nil {
		return "", fail("AUTH_INVALID", "clé privée de la GitHub App inutilisable", false)
	}
	return unsigned + "." + encode(signature), nil
}

// installationToken échange la clé contre un jeton d'une heure, limité aux dépôts de la configuration locale et à nos droits.
func (h *Host) installationToken(key []byte) error {
	signed, err := appToken(key, h.conn.App.ID, time.Now())
	if err != nil {
		return err
	}
	demand := map[string]any{"permissions": appRights[h.conn.Write]}
	var names []string
	var ids []int64
	for _, p := range h.conn.Projects {
		if id, err := strconv.ParseInt(p, 10, 64); err == nil {
			ids = append(ids, id)
		} else {
			_, name, _ := strings.Cut(p, "/")
			names = append(names, name)
		}
	}
	if len(names) > 0 {
		demand["repositories"] = names
	}
	if len(ids) > 0 {
		demand["repository_ids"] = ids
	}
	if len(names)+len(ids) == 0 {
		return fail("TARGET_FORBIDDEN", "aucun dépôt autorisé localement pour cette GitHub App", false)
	}
	raw, err := json.Marshal(demand)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.provider.base(h.conn.Host)+"/app/installations/"+strconv.FormatInt(h.conn.App.InstallationID, 10)+"/access_tokens", bytes.NewReader(raw))
	if err != nil {
		return fail("INVALID_INPUT", "requête impossible", false)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "guardian-agent")
	h.provider.authorize(req.Header, signed)
	resp, err := h.http.Do(req)
	if err != nil {
		return network(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnprocessableEntity || resp.StatusCode == http.StatusNotFound {
		return fail("AUTH_INVALID", "la GitHub App n'est pas installée sur ces dépôts, ou n'a pas les droits attendus", false)
	}
	if err := status(resp.StatusCode); err != nil {
		return err
	}
	var out struct {
		Token       string            `json:"token"`
		Permissions map[string]string `json:"permissions"`
	}
	if json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&out) != nil || !tokenFormat.MatchString(out.Token) {
		return fail("INVALID_INPUT", "réponse illisible de l'hôte Git", false)
	}
	h.token, h.permissions = contracts.Secret(out.Token), []string{}
	for name, right := range out.Permissions {
		// Un jeton plus puissant que demandé serait une anomalie : on ne s'en sert pas.
		if allowed := appRights[h.conn.Write][name]; allowed == "" || (right != allowed && right != "read") {
			return fail("AUTH_INVALID", "GitHub a rendu un jeton plus étendu que demandé", false)
		}
		h.permissions = append(h.permissions, name+":"+right)
	}
	slices.Sort(h.permissions)
	return nil
}
