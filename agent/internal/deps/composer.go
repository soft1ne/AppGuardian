package deps

import (
	"bytes"
	"crypto/md5" //nolint:gosec // empreinte imposée par le format de Composer, pas une protection
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

type composer struct{}

func (composer) names() (string, string) { return "composer.json", "composer.lock" }

var (
	composerName     = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)
	composerPlatform = regexp.MustCompile(`^(php(-64bit|-ipv6|-zts|-debug)?|hhvm|composer(-(plugin|runtime)-api)?|(ext|lib)-.+)$`)
	// Ni branche, ni alias « as » : une branche bouge, un alias ment sur la version.
	composerSpec = regexp.MustCompile(`^[0-9vxX*.^~<>=!|, -]+(-?(alpha|beta|RC|rc|patch|pl|p)[.-]?\d*)?(@stable)?([0-9vxX*.^~<>=!|, -]*)$`)
	reference    = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type composerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type"`
	Notify  string `json:"notification-url"`
	Dist    *struct {
		Type      string `json:"type"`
		URL       string `json:"url"`
		Reference string `json:"reference"`
		SHA       string `json:"shasum"`
	} `json:"dist"`
	Source *struct {
		Type      string `json:"type"`
		URL       string `json:"url"`
		Reference string `json:"reference"`
	} `json:"source"`
	Require map[string]string `json:"require"`
}

type composerLock struct {
	Hash string            `json:"content-hash"`
	Prod []composerPackage `json:"packages"`
	Dev  []composerPackage `json:"packages-dev"`
}

func (composer) manifest(raw []byte) (map[string]map[string]string, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, blocked(BadLock, "composer.json")
	}
	if r := bytes.TrimSpace(m["repositories"]); len(r) > 0 && string(r) != "[]" && string(r) != "{}" {
		return nil, blocked(BadSource, "repositories")
	}
	out := map[string]map[string]string{}
	for _, s := range []string{"require", "require-dev"} {
		section := map[string]string{}
		if r := bytes.TrimSpace(m[s]); len(r) > 0 && string(r) != "[]" && json.Unmarshal(r, &section) != nil {
			return nil, blocked(BadLock, "composer.json")
		}
		out[s] = section
	}
	return out, nil
}

// hosts d'où viennent les archives. Packagist ne publie que des adresses de forge ; le verrou de départ fixe les autres.
func distHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	return u.Host
}

func (e composer) read(p Pair, r Registries) (Tree, error) {
	sections, err := e.manifest(p.Manifest)
	if err != nil {
		return nil, err
	}
	for _, s := range []string{"require", "require-dev"} {
		for _, n := range slices.Sorted(maps.Keys(sections[s])) {
			if !composerPlatform.MatchString(n) && (!composerName.MatchString(strings.ToLower(n)) || !composerSpec.MatchString(sections[s][n])) {
				return nil, blocked(BadSource, n)
			}
		}
	}
	var lock composerLock
	if json.Unmarshal(p.Lock, &lock) != nil || lock.Hash == "" {
		return nil, blocked(BadLock, "composer.lock")
	}
	tree := Tree{}
	for _, x := range slices.Concat(lock.Prod, lock.Dev) {
		if !composerName.MatchString(x.Name) || tree[x.Name].Name != "" || strings.HasPrefix(x.Version, "dev-") || strings.HasSuffix(x.Version, "-dev") ||
			!slices.Contains(r.Composer, x.Notify) || x.Dist == nil || x.Dist.Type != "zip" || distHost(x.Dist.URL) == "" ||
			(x.Source != nil && (x.Source.Type != "git" || distHost(x.Source.URL) == "" || (x.Source.Reference != x.Dist.Reference && x.Dist.Reference != ""))) ||
			(distHost(x.Dist.URL) == "api.github.com" && (!reference.MatchString(x.Dist.Reference) || !strings.HasSuffix(x.Dist.URL, "/"+x.Dist.Reference))) {
			return nil, blocked(BadSource, x.Name)
		}
		origin := strings.Join([]string{x.Dist.URL, x.Dist.Reference, x.Dist.SHA}, "\x00")
		if x.Source != nil {
			origin += "\x00" + x.Source.URL + "\x00" + x.Source.Reference
		}
		tree[x.Name] = Entry{x.Name, strings.TrimPrefix(x.Version, "v"), origin, x.Type == "composer-plugin" || x.Type == "composer-installer"}
	}
	return tree, nil
}

func (e composer) constraint(raw []byte, name string) (string, bool, error) {
	sections, err := e.manifest(raw)
	if err != nil {
		return "", false, err
	}
	a, prod := sections["require"][name]
	b, dev := sections["require-dev"][name]
	if prod && dev {
		return "", true, blocked(Ambiguous, name)
	}
	return a + b, prod || dev, nil
}

func (composer) coherent(before, after Pair) []string {
	var out []string
	var a, b map[string]any
	if json.Unmarshal(before.Lock, &a) != nil || json.Unmarshal(after.Lock, &b) != nil {
		return []string{"lock_unreadable"}
	}
	hash, err := ContentHash(after.Manifest)
	if err != nil || b["content-hash"] != hash {
		out = append(out, "lock_differs_from_manifest")
	}
	hosts := map[string]bool{"api.github.com": true}
	var old, fresh composerLock
	_, _ = json.Unmarshal(before.Lock, &old), json.Unmarshal(after.Lock, &fresh)
	for _, x := range slices.Concat(old.Prod, old.Dev) {
		if x.Dist != nil {
			hosts[distHost(x.Dist.URL)] = true
		}
	}
	for _, x := range slices.Concat(fresh.Prod, fresh.Dev) {
		if x.Dist != nil && !hosts[distHost(x.Dist.URL)] {
			out = append(out, "archive_host_not_allowed")
		}
	}
	for _, d := range []map[string]any{a, b} {
		for _, k := range []string{"packages", "packages-dev", "content-hash"} {
			delete(d, k)
		}
	}
	if !reflect.DeepEqual(a, b) {
		out = append(out, "lock_changed_beyond_packages")
	}
	return out
}

func (composer) parents(raw []byte, name string) string {
	var lock composerLock
	_ = json.Unmarshal(raw, &lock)
	var out []string
	for _, x := range slices.Concat(lock.Prod, lock.Dev) {
		if _, ok := x.Require[name]; ok {
			out = append(out, x.Name+"@"+x.Version)
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// PHPVersion rend la version de PHP que le projet déclare, complétée à trois nombres. Elle décide de ce qui est installable.
func PHPVersion(manifest []byte) (string, error) {
	var m struct {
		Require json.RawMessage `json:"require"`
		Config  struct {
			Platform json.RawMessage `json:"platform"`
		} `json:"config"`
	}
	if json.Unmarshal(manifest, &m) != nil {
		return "", blocked(BadLock, "composer.json")
	}
	var require, platform map[string]any
	_, _ = json.Unmarshal(m.Require, &require), json.Unmarshal(m.Config.Platform, &platform)
	for _, from := range []map[string]any{platform, require} {
		spec, _ := from["php"].(string)
		if numbers := regexp.MustCompile(`\d+`).FindAllString(spec, 3); len(numbers) > 0 {
			return strings.Join(append(numbers, "0", "0")[:3], "."), nil
		}
	}
	return "", blocked(NoPlatform, "php")
}

// ContentHash recalcule « content-hash » comme Composer : empreinte des seules clés qui décident des dépendances.
func ContentHash(manifest []byte) (string, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(manifest, &m); err != nil {
		return "", err
	}
	relevant := map[string]string{}
	for _, k := range []string{"name", "version", "require", "require-dev", "conflict", "replace", "provide", "minimum-stability", "prefer-stable", "repositories", "extra"} {
		if m[k] != nil {
			v, err := phpJSON(m[k])
			if err != nil {
				return "", err
			}
			relevant[k] = v
		}
	}
	var config map[string]json.RawMessage
	if m["config"] != nil && json.Unmarshal(m["config"], &config) == nil && config["platform"] != nil {
		v, err := phpJSON(config["platform"])
		if err != nil {
			return "", err
		}
		relevant["config"] = `{"platform":` + v + `}`
	}
	var b strings.Builder
	for i, k := range slices.Sorted(maps.Keys(relevant)) {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + k + `":` + relevant[k])
	}
	sum := md5.Sum([]byte("{" + b.String() + "}")) //nolint:gosec // format de Composer
	return hex.EncodeToString(sum[:]), nil
}

// phpJSON réécrit une valeur comme json_encode(json_decode(…, true)) de PHP, en gardant l'ordre des clés.
func phpJSON(raw []byte) (string, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var b strings.Builder
	var value func() error
	value = func() error {
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch v := t.(type) {
		case json.Delim:
			if !d.More() { // PHP ne distingue pas un objet vide d'une liste vide
				b.WriteString("[]")
				_, err := d.Token()
				return err
			}
			b.WriteRune(rune(v))
			for i := 0; d.More(); i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				if v == '{' {
					if err := value(); err != nil {
						return err
					}
					b.WriteByte(':')
				}
				if err := value(); err != nil {
					return err
				}
			}
			b.WriteRune(map[json.Delim]rune{'{': '}', '[': ']'}[v])
			_, err := d.Token()
			return err
		case string:
			b.WriteString(phpString(v))
		case json.Number:
			if f, err := v.Float64(); err == nil && strings.ContainsAny(v.String(), ".eE") {
				b.WriteString(strconv.FormatFloat(f, 'f', -1, 64)) // PHP écrit 1 pour 1.0
			} else {
				b.WriteString(v.String())
			}
		case nil:
			b.WriteString("null")
		default:
			fmt.Fprint(&b, v)
		}
		return nil
	}
	err := value()
	return b.String(), err
}

func phpString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	short := map[rune]string{'"': `\"`, '\\': `\\`, '/': `\/`, '\b': `\b`, '\f': `\f`, '\n': `\n`, '\r': `\r`, '\t': `\t`}
	for _, r := range s {
		switch {
		case short[r] != "":
			b.WriteString(short[r])
		case r >= 0x20 && r < 0x7f:
			b.WriteRune(r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		case r == 0x7f:
			b.WriteRune(r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
