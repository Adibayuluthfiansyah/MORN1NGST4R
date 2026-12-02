package scope_test

import (
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
)

func TestD91MatchedRuleIDForInclusionExclusionAndNoMatch(t *testing.T) {
	min := scope.DefaultPrefixMin()
	incID := "00000000-0000-4000-8000-000000000001"
	excID := "00000000-0000-4000-8000-000000000002"

	inc, err := scope.NewRule(scope.KindDomain, false, "app.example.com", "443", min)
	if err != nil {
		t.Fatal(err)
	}
	inc = inc.WithID(incID)

	exc, err := scope.NewRule(scope.KindWildcard, true, "*.example.com", "443", min)
	if err != nil {
		t.Fatal(err)
	}
	exc = exc.WithID(excID)

	tg, err := scope.ParseTarget("app.example.com", 443)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Inclusion match names inclusion rule ID.
	dec := (scope.RuleSet{inc}).Evaluate(tg)
	if !dec.Allowed || dec.MatchedRuleID != incID {
		t.Fatalf("inclusion match = %+v, want Allowed with MatchedRuleID=%s", dec, incID)
	}

	// 2. Exclusion overrides inclusion and names exclusion rule ID.
	dec = (scope.RuleSet{inc, exc}).Evaluate(tg)
	if dec.Allowed || dec.Reason != scope.ReasonExcluded || dec.MatchedRuleID != excID {
		t.Fatalf("exclusion match = %+v, want Excluded with MatchedRuleID=%s", dec, excID)
	}

	// 3. No matching rule leaves MatchedRuleID empty.
	other, _ := scope.ParseTarget("other.example.net", 443)
	dec = (scope.RuleSet{inc}).Evaluate(other)
	if dec.Allowed || dec.Reason != scope.ReasonNoMatchingRule || dec.MatchedRuleID != "" {
		t.Fatalf("no match = %+v, want empty MatchedRuleID", dec)
	}
}
