package validate

import (
	"encoding/json"
	"os"
	"testing"
)

// The shared cases file maps field names to validator tags.
var tagFor = map[string]string{
	"customer_id": "customer_id",
	"amount":      "amount",
	"mobile":      "mobile",
	"name":        "name",
	"otp":         "otp6",
	"pin":         "pin6",
	"nickname":    "nickname",
	"text":        "text",
}

type sharedCases struct {
	Fields map[string]struct {
		Pattern string   `json:"pattern"`
		Valid   []string `json:"valid"`
		Invalid []string `json:"invalid"`
	} `json:"fields"`
}

func loadShared(t *testing.T) sharedCases {
	t.Helper()
	raw, err := os.ReadFile("../../../../contract/validation-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c sharedCases
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSharedValidationCases(t *testing.T) {
	cases := loadShared(t)
	if len(cases.Fields) != len(tagFor) {
		t.Fatalf("cases file has %d fields, test maps %d: map every field to a tag", len(cases.Fields), len(tagFor))
	}
	for field, fc := range cases.Fields {
		tag, ok := tagFor[field]
		if !ok {
			t.Fatalf("field %q in the cases file has no validator tag", field)
		}
		t.Run(field, func(t *testing.T) {
			if want, ok := Patterns[tag]; ok && fc.Pattern != want {
				t.Errorf("pattern drift: cases file has %q, server uses %q", fc.Pattern, want)
			}
			for _, s := range fc.Valid {
				if err := v.Var(s, tag); err != nil {
					t.Errorf("%q should be valid: %v", s, err)
				}
			}
			for _, s := range fc.Invalid {
				if err := v.Var(s, tag); err == nil {
					t.Errorf("%q should be invalid", s)
				}
			}
		})
	}
}

func TestStructReportsFieldsByJSONName(t *testing.T) {
	type transfer struct {
		CustomerID string `json:"customer_id" validate:"customer_id"`
		Amount     string `json:"amount" validate:"amount"`
		Remark     string `json:"remark" validate:"max=100"`
		PIN        string `json:"pin" validate:"required,pin6"`
	}

	if got := Struct(transfer{CustomerID: "SB12345678", Amount: "10.50", PIN: "482915"}); got != nil {
		t.Fatalf("valid struct reported errors: %v", got)
	}

	got := Struct(transfer{CustomerID: "sb1", Amount: "1e9", Remark: string(make([]byte, 101))})
	want := map[string]string{
		"customer_id": messages["customer_id"],
		"amount":      messages["amount"],
		"remark":      "This value is not valid.",
		"pin":         messages["required"],
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("fields[%q] = %q, want %q", k, got[k], w)
		}
	}
}
