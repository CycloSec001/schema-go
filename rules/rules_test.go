package rules

import "testing"

func TestFrozenLimits(t *testing.T) {
	rules, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	if rules.IssueLimit != 100 || rules.Limits.NestingDepth != 32 || rules.Limits.BatchEvents != 500 || rules.Limits.BatchBytes != 20*1024*1024 {
		t.Fatalf("unexpected limits: %+v", rules)
	}
}
