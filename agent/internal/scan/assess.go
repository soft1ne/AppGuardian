package scan

import (
	"cmp"
	"io"
	"slices"

	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// Assessment est ce que Trivy dit de quelques verrous. State vaut complete, partial ou error ; seul complete permet de conclure.
type Assessment struct {
	State     string     `json:"state"`
	Version   string     `json:"version"`
	Knowledge *Knowledge `json:"knowledge"`
	Findings  []Finding  `json:"-"`
}

// Assess lit les rapports du lanceur, comme Normalize, et exige que chaque verrou ait été lu.
func Assess(in io.Reader, bundle string, locks []string) (Assessment, error) {
	native, err := readNative(in, sandbox.SourceStandard, bundle)
	if err != nil {
		return Assessment{}, err
	}
	a := Assessment{State: failed}
	i := slices.IndexFunc(native.Tools, func(t sandbox.Tool) bool { return t.Name == "trivy" })
	if i < 0 || native.Tools[i].Status != sandbox.OK || native.Database == nil {
		return a, nil
	}
	a.Version = native.Tools[i].Version
	a.Knowledge = &Knowledge{native.Database.ID, native.Database.UpdatedAt.UTC(), native.Database.Stale}
	v := &inventory{index: map[Package]int{}, read: map[string]bool{}}
	if trivy(native.Tools[i].Report, v) != nil {
		return a, nil
	}
	a.State, a.Findings = complete, v.findings
	if slices.ContainsFunc(locks, func(l string) bool { return !v.read[l] }) {
		a.State = partial
	}
	slices.SortFunc(a.Findings, func(x, y Finding) int {
		return cmp.Or(cmp.Compare(x.RuleID, y.RuleID), cmp.Compare(x.Component.Name, y.Component.Name), cmp.Compare(x.Component.Version, y.Component.Version))
	})
	return a, nil
}
