package exitcode

import "testing"

func TestContract(t *testing.T) {
	if Success != 0 || Warnings != 1 || Failures != 2 || ConfigurationError != 3 {
		t.Fatal("exit-code contract changed")
	}
}
