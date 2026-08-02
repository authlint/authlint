package finding

import (
	"encoding/json"
	"testing"
)

func TestFindingJSONUsesStableFields(t *testing.T) {
	data, err := json.Marshal(Finding{RuleID: "JWT001", Severity: SeverityFailure, Title: "Invalid signature"})
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"rule_id":"JWT001","severity":"failure","title":"Invalid signature","message":"","why":"","remediation":""}` {
		t.Fatalf("unexpected JSON: %s", data)
	}
}
