package accounts

import "testing"

func TestMaskName(t *testing.T) {
	for in, want := range map[string]string{
		"Rahul Sharma":      "R**** Sharma",
		"Mary Jane D'Souza": "M*** J*** D'Souza",
		"Asha":              "A***",
		"  K.   Rao ":       "K* Rao",
		"":                  "",
	} {
		if got := MaskName(in); got != want {
			t.Errorf("MaskName(%q) = %q, want %q", in, got, want)
		}
	}
}
