// Spike M0, jetable. Deux rôles : « relay » lit les registres autorisés ; « bridge » l'expose dans le réseau isolé par un socket Unix.
// Le relais termine HTTP lui-même : aucun tunnel, aucune méthode autre que GET, aucun hôte choisi par le client.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	npmDoc  = regexp.MustCompile(`^/npm/(@[a-z0-9~-][a-z0-9._~-]*(/|%2[fF]))?[A-Za-z0-9~-][A-Za-z0-9._~-]*$`)
	npmTgz  = regexp.MustCompile(`^/npm/(@[a-z0-9~-][a-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*/-/[A-Za-z0-9._~+-]+\.tgz$`)
	phpMeta = regexp.MustCompile(`^/composer/p2/[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*(~dev)?\.json$`)
)

func main() {
	if os.Args[1] == "bridge" { // bridge :8080 /run/relay.sock
		l, err := net.Listen("tcp", os.Args[2])
		if err != nil {
			log.Fatal(err)
		}
		for {
			c, err := l.Accept()
			if err != nil {
				continue
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("unix", os.Args[3])
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c); _ = up.(*net.UnixConn).CloseWrite() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}
	client := &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	minAge := 7 * 24 * time.Hour
	if v := os.Getenv("MIN_AGE"); v != "" {
		minAge, _ = time.ParseDuration(v)
	}
	l, err := net.Listen("unix", os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	_ = os.Chmod(os.Args[2], 0o666)
	log.Fatal(http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, target := r.URL.EscapedPath(), ""
		switch {
		case r.Method != http.MethodGet || r.URL.RawQuery != "" || strings.Contains(path, ".."):
		case path == "/composer/packages.json":
			fmt.Println("OK  ", path)
			_, _ = io.WriteString(w, `{"packages":[],"metadata-url":"/composer/p2/%package%.json"}`)
			return
		case phpMeta.MatchString(path):
			target = "https://repo.packagist.org/" + strings.TrimPrefix(path, "/composer/")
		case npmTgz.MatchString(path), npmDoc.MatchString(path):
			target = "https://registry.npmjs.org/" + strings.TrimPrefix(path, "/npm/")
		}
		if target == "" {
			fmt.Println("REFUS", r.Method, path)
			w.WriteHeader(403)
			return
		}
		resp, err := client.Get(target)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer resp.Body.Close()
		fmt.Println("OK  ", path, resp.StatusCode)
		if resp.StatusCode != 200 {
			w.WriteHeader(resp.StatusCode)
			return
		}
		if npmDoc.MatchString(path) { // délai de prudence : une version trop récente n'existe pas pour le résolveur
			var doc map[string]any
			if json.NewDecoder(io.LimitReader(resp.Body, 100<<20)).Decode(&doc) != nil {
				w.WriteHeader(502)
				return
			}
			versions, _ := doc["versions"].(map[string]any)
			times, _ := doc["time"].(map[string]any)
			hidden := 0
			for v := range versions {
				at, err := time.Parse(time.RFC3339, fmt.Sprint(times[v]))
				if err != nil || time.Since(at) < minAge {
					delete(versions, v)
					hidden++
				}
			}
			if tags, _ := doc["dist-tags"].(map[string]any); tags != nil {
				for t, v := range tags {
					if versions[fmt.Sprint(v)] == nil {
						delete(tags, t)
					}
				}
			}
			if hidden > 0 {
				fmt.Println("RÉCENT", path, hidden, "version(s) masquée(s)")
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(doc)
			return
		}
		if phpMeta.MatchString(path) { // format réduit de Packagist : chaque entrée hérite de la précédente ; on le déplie avant de filtrer
			var doc struct {
				Packages map[string][]map[string]any `json:"packages"`
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 100<<20)).Decode(&doc) != nil {
				w.WriteHeader(502)
				return
			}
			hidden := 0
			for name, entries := range doc.Packages {
				full, kept := map[string]any{}, []map[string]any{}
				for _, e := range entries {
					for k, v := range e {
						if v == "__unset" {
							delete(full, k)
						} else {
							full[k] = v
						}
					}
					at, err := time.Parse(time.RFC3339, fmt.Sprint(full["time"]))
					if err != nil || time.Since(at) < minAge {
						hidden++
						continue
					}
					kept = append(kept, maps.Clone(full))
				}
				doc.Packages[name] = kept
			}
			if hidden > 0 {
				fmt.Println("RÉCENT", path, hidden, "version(s) masquée(s)")
			}
			_ = json.NewEncoder(w).Encode(doc)
			return
		}
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 100<<20))
	})))
}
