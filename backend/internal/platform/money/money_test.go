package money

import (
	"errors"
	"math"
	"testing"
)

func TestParseValid(t *testing.T) {
	cases := map[string]Paise{
		"0":          0,
		"1":          100,
		"0.01":       1,
		"0.5":        50,
		"5000.5":     500050,
		"5000.05":    500005,
		"5000.00":    500000,
		"25000":      2500000,
		"0005.00":    500, // the pattern allows leading zeros; the value is still exact
		"9999999.99": 999999999,
	}
	for in, want := range cases {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	for _, in := range []string{
		"", "-500", "+5", "5000.123", "1e9", "999999999999999999", "10000000",
		" 100", "100 ", "100\n", "1,000", ".5", "5.", "5000.00.00",
		"１００", "٥٠٠", "0x10", "NaN", "Infinity", "5_000",
	} {
		if got, err := Parse(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) = %d, %v; want ErrInvalid", in, got, err)
		}
	}
}

func TestString(t *testing.T) {
	cases := map[Paise]string{
		0:             "0.00",
		1:             "0.01",
		50:            "0.50",
		500005:        "5000.05",
		-1:            "-0.01",
		-1205:         "-12.05",
		math.MaxInt64: "92233720368547758.07",
		math.MinInt64: "-92233720368547758.08",
	}
	for in, want := range cases {
		if got := in.String(); got != want {
			t.Errorf("Paise(%d).String() = %q, want %q", int64(in), got, want)
		}
	}
}

func TestCheckedArithmetic(t *testing.T) {
	ok := []struct {
		name    string
		fn      func(a, b Paise) (Paise, error)
		a, b, w Paise
	}{
		{"add", CheckedAdd, 100, 50, 150},
		{"add negative", CheckedAdd, 100, -150, -50},
		{"add up to max", CheckedAdd, math.MaxInt64 - 1, 1, math.MaxInt64},
		{"sub", CheckedSub, 100, 150, -50},
		{"sub down to min", CheckedSub, math.MinInt64 + 1, 1, math.MinInt64},
	}
	for _, tc := range ok {
		if got, err := tc.fn(tc.a, tc.b); err != nil || got != tc.w {
			t.Errorf("%s(%d, %d) = %d, %v; want %d", tc.name, tc.a, tc.b, got, err, tc.w)
		}
	}

	overflow := []struct {
		name string
		fn   func(a, b Paise) (Paise, error)
		a, b Paise
	}{
		{"add past max", CheckedAdd, math.MaxInt64, 1},
		{"add past min", CheckedAdd, math.MinInt64, -1},
		{"sub past min", CheckedSub, math.MinInt64, 1},
		{"sub past max", CheckedSub, math.MaxInt64, -1},
		{"sub min from zero", CheckedSub, 0, math.MinInt64},
	}
	for _, tc := range overflow {
		if got, err := tc.fn(tc.a, tc.b); !errors.Is(err, ErrOverflow) {
			t.Errorf("%s(%d, %d) = %d, %v; want ErrOverflow", tc.name, tc.a, tc.b, got, err)
		}
	}
}

// FuzzParse: anything Parse accepts is in range and round-trips exactly.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"0", "5000.5", "9999999.99", "-1", "1e9", "１"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse(s)
		if err != nil {
			return
		}
		if p < 0 || p > 999999999 {
			t.Fatalf("Parse(%q) = %d, out of range", s, p)
		}
		back, err := Parse(p.String())
		if err != nil || back != p {
			t.Fatalf("round trip %q -> %d -> %q -> %d, %v", s, p, p.String(), back, err)
		}
	})
}
