package scan

import (
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const redacted = "redacted"

// Un fichier de verrouillage peut contenir une URL privée avec ses identifiants, que les outils recopient dans un nom, une version
// ou une purl. Ces motifs sont retirés de tout texte issu d'un dépôt avant qu'il ne quitte la zone.
var (
	userinfo = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]*@`)
	tokens   = regexp.MustCompile(`(?i:\b(?:access_|private_|auth_|oauth_)?(?:token|password|passwd|secret|api_?key)=)[^&\s#]+|` +
		`\b(?:gl[a-z]{2,8}-[A-Za-z0-9_-]{16,}|gh[a-z]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|npm_[A-Za-z0-9]{16,}|xox[a-z]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)`)
	ecosystemFormat = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,31}$`)
	separators      = regexp.MustCompile(`[-_.]+`)
	purlFormat      = regexp.MustCompile(`^pkg:[a-z0-9.+-]+/[A-Za-z0-9._~%@:+/-]+$`)
)

// scrub retire les secrets connus. changed permet de le signaler.
func scrub(s string) (clean string, changed bool) {
	clean = userinfo.ReplaceAllString(s, "${1}"+redacted+"@")
	clean = tokens.ReplaceAllString(clean, redacted)
	return clean, clean != s
}

// text contrôle la forme d'une valeur. Tronquer une identité fausserait le rapprochement : hors limites, le rapport entier est refusé.
func text(s string, limit int) bool {
	return s != "" && len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// identity réduit une purl à écosystème, nom et version. Qualificatifs et sous-chemin sont abandonnés : c'est là que Syft et Trivy
// recopient les adresses de téléchargement (download_url, vcs_url).
func identity(purl string) (ecosystem, name, version, canonical string, ok bool) {
	rest, found := strings.CutPrefix(purl, "pkg:")
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	kind, full, slash := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	kind = strings.ToLower(kind)
	if !found || !slash || !ecosystemFormat.MatchString(kind) {
		return "", "", "", "", false
	}
	rawVersion := ""
	if i := strings.LastIndex(full, "@"); i > 0 {
		full, rawVersion = full[:i], full[i+1:]
	}
	name, nameErr := url.PathUnescape(full)
	version, versionErr := url.PathUnescape(rawVersion)
	if nameErr != nil || versionErr != nil || name == "" {
		return "", "", "", "", false
	}
	if kind == "pypi" {
		// PyPI tient « zope.interface », « zope_interface » et « zope-interface » pour le même paquet.
		name = strings.ToLower(separators.ReplaceAllString(name, "-"))
		full = name
	}
	canonical = "pkg:" + kind + "/" + full
	if rawVersion != "" {
		canonical += "@" + rawVersion
	}
	if clean, changed := scrub(canonical + " " + name + " " + version); changed || !purlFormat.MatchString(canonical) || len(clean) > 2048 || len(canonical) > 1024 {
		canonical = ""
	}
	return kind, name, version, canonical, true
}

// location rend un chemin relatif au dépôt, sans préfixe propre à la sandbox.
func location(p string) string {
	p = strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(p, "/input/")), "/")
	return p
}
