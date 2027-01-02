// Spike M0, jetable : fabrique des verrous SYNTHETIC à partir des failles de la base Trivy, et retire une faille pour simuler sa parution.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.etcd.io/bbolt"
)

type advisory struct{ VulnerableVersions, PatchedVersions []string }

var version = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var name = regexp.MustCompile(`^@?[A-Za-z0-9][A-Za-z0-9._/-]*$`)

// pick rend une version touchée par l'intervalle : sa borne basse, ou 0.0.1 sous « < x ».
func pick(ranges []string) string {
	for _, r := range ranges {
		parts := strings.Split(strings.ReplaceAll(r, " ", ""), ",")
		if low, ok := strings.CutPrefix(parts[0], ">="); ok && version.MatchString(low) {
			return low
		}
		if high, ok := strings.CutPrefix(parts[0], "<"); ok && len(parts) == 1 {
			high = strings.TrimPrefix(high, "=")
			if version.MatchString(high) && high != "0.0.0" && high != "0.0.1" {
				return "0.0.1"
			}
		}
	}
	return ""
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	db, err := bbolt.Open(os.Args[2], 0o600, &bbolt.Options{ReadOnly: os.Args[1] == "gen"})
	check(err)
	defer db.Close()
	if os.Args[1] == "forget" { // forget base paquet… : retire toutes les failles d'un paquet npm
		check(db.Update(func(tx *bbolt.Tx) error {
			return tx.ForEach(func(source []byte, b *bbolt.Bucket) error {
				if strings.HasPrefix(string(source), "npm::") {
					for _, p := range os.Args[3:] {
						if b.Bucket([]byte(p)) != nil {
							fmt.Println("retiré :", string(source), p)
							check(b.DeleteBucket([]byte(p)))
						}
					}
				}
				return nil
			})
		}))
		return
	}
	out := os.Args[3]
	picked := map[string][][2]string{}
	check(db.View(func(tx *bbolt.Tx) error {
		return tx.ForEach(func(source []byte, b *bbolt.Bucket) error {
			eco, _, ok := strings.Cut(string(source), "::")
			if !ok || b == nil {
				return nil
			}
			return b.ForEachBucket(func(p []byte) error {
				if len(picked[eco]) >= 400 || !name.MatchString(string(p)) {
					return nil
				}
				return b.Bucket(p).ForEach(func(_, v []byte) error {
					var a advisory
					if json.Unmarshal(v, &a) == nil {
						if at := pick(a.VulnerableVersions); at != "" && (len(picked[eco]) == 0 || picked[eco][len(picked[eco])-1][0] != string(p)) {
							picked[eco] = append(picked[eco], [2]string{string(p), at})
						}
					}
					return nil
				})
			})
		})
	}))
	write := func(path, content string) {
		check(os.MkdirAll(filepath.Dir(filepath.Join(out, path)), 0o755))
		check(os.WriteFile(filepath.Join(out, path), []byte(content), 0o644))
	}
	each := func(eco string, f func(n, v string) string) string {
		var b strings.Builder
		list := picked[eco]
		sort.Slice(list, func(i, j int) bool { return list[i][0] < list[j][0] })
		last := ""
		for _, p := range list {
			if p[0] != last {
				b.WriteString(f(p[0], p[1]))
			}
			last = p[0]
		}
		return b.String()
	}
	j := func(v any) string { raw, _ := json.Marshal(v); return string(raw) }
	comma := func(s string) string { return strings.TrimSuffix(s, ",") }
	npm := each("npm", func(n, v string) string { return fmt.Sprintf(`%s:{"version":%q,"resolved":"https://registry.npmjs.org/x.tgz"},`, j("node_modules/"+n), v) })
	write("npm/package-lock.json", `{"name":"s","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"s","version":"1.0.0"},`+comma(npm)+`}}`)
	write("composer/composer.lock", `{"packages":[`+comma(each("composer", func(n, v string) string { return fmt.Sprintf(`{"name":%q,"version":%q,"type":"library"},`, n, v) }))+`],"packages-dev":[]}`)
	write("pypi/poetry.lock", each("pip", func(n, v string) string { return fmt.Sprintf("[[package]]\nname = %q\nversion = %q\ndescription = \"\"\noptional = false\npython-versions = \"*\"\nfiles = []\n\n", n, v) })+"[metadata]\nlock-version = \"2.0\"\npython-versions = \"*\"\ncontent-hash = \"0\"\n")
	write("golang/go.mod", "module example.invalid/s\n\ngo 1.22\n\nrequire (\n"+each("go", func(n, v string) string {
		if strings.HasPrefix(n, "github.com/") && !regexp.MustCompile(`/v[0-9]+$`).MatchString(n) && !strings.HasPrefix(v, "0.") && !strings.HasPrefix(v, "1.") {
			v += "+incompatible"
		}
		if !strings.Contains(strings.Split(n, "/")[0], ".") || regexp.MustCompile(`/v[0-9]+$`).MatchString(n) {
			return ""
		}
		return fmt.Sprintf("\t%s v%s\n", n, v)
	})+")\n")
	write("gem/Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n"+each("rubygems", func(n, v string) string { return fmt.Sprintf("    %s (%s)\n", n, v) })+"\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n\nBUNDLED WITH\n   2.5.0\n")
	write("cargo/Cargo.lock", "version = 3\n\n"+each("cargo", func(n, v string) string { return fmt.Sprintf("[[package]]\nname = %q\nversion = %q\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n", n, v) }))
	write("nuget/packages.lock.json", `{"version":1,"dependencies":{"net8.0":{`+comma(each("nuget", func(n, v string) string { return fmt.Sprintf(`%s:{"type":"Direct","requested":"[%s, )","resolved":%q},`, j(n), v, v) }))+`}}}`)
	for eco, l := range picked {
		fmt.Println(eco, len(l))
	}
}
