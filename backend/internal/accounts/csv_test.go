package accounts

import "testing"

// A remark like =HYPERLINK("http://evil") is exported with a leading '.
func TestCSVCellBlocksFormulas(t *testing.T) {
	for in, want := range map[string]string{
		`=HYPERLINK("http://evil")`: `'=HYPERLINK("http://evil")`,
		"+1+1":                      "'+1+1",
		"-2+3":                      "'-2+3",
		"@SUM(A1:A9)":               "'@SUM(A1:A9)",
		"\t=1":                      "'\t=1",
		"\r=1":                      "'\r=1",
		"Rent for March":            "Rent for March",
		"a=b":                       "a=b",
		"1500.00":                   "1500.00",
		"":                          "",
	} {
		if got := csvCell(in); got != want {
			t.Errorf("csvCell(%q) = %q, want %q", in, got, want)
		}
	}
}
