package input

import "testing"

func TestFromStringTrimsInput(t *testing.T) {
	got, err := FromString("  token  ")
	if err != nil || got != "token" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestFromStringRejectsEmptyInput(t *testing.T) {
	if _, err := FromString(" \n "); err == nil {
		t.Fatal("expected empty input error")
	}
}
