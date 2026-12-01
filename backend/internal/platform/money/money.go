// Package money handles amounts as int64 paise. Floats are never used.
package money

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Paise is an amount in paise (1 rupee = 100 paise). Negative values are
// debits or a treasury balance.
type Paise int64

var (
	ErrInvalid  = errors.New("amount must look like 5000 or 5000.50")
	ErrOverflow = errors.New("amount arithmetic overflow")
)

// pattern is the API's amount format: up to 7 rupee digits, optional 1–2 decimals.
var pattern = regexp.MustCompile(`^[0-9]{1,7}(\.[0-9]{1,2})?$`)

// Parse converts an API amount string such as "5000.5" into paise.
// It accepts only the strict pattern, so signs, exponents, spaces, commas and
// non-ASCII digits are all rejected. Checking that the amount is above zero
// and within limits is the caller's job.
func Parse(s string) (Paise, error) {
	if !pattern.MatchString(s) {
		return 0, ErrInvalid
	}
	whole, frac, _ := strings.Cut(s, ".")
	rupees, err := strconv.ParseInt(whole, 10, 64) // at most 7 digits: cannot overflow
	if err != nil {
		return 0, ErrInvalid
	}
	var paise int64
	if frac != "" {
		if len(frac) == 1 {
			frac += "0" // "5000.5" means 50 paise
		}
		if paise, err = strconv.ParseInt(frac, 10, 64); err != nil {
			return 0, ErrInvalid
		}
	}
	return Paise(rupees*100 + paise), nil
}

// String formats the amount with exactly two decimals, e.g. "5000.50" or "-12.05".
func (p Paise) String() string {
	whole, frac := int64(p)/100, int64(p)%100
	sign := ""
	if p < 0 {
		sign, whole, frac = "-", -whole, -frac // |p/100| < MaxInt64, so negating is safe
	}
	return fmt.Sprintf("%s%d.%02d", sign, whole, frac)
}

// CheckedAdd returns a+b, or ErrOverflow instead of wrapping around.
func CheckedAdd(a, b Paise) (Paise, error) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, ErrOverflow
	}
	return a + b, nil
}

// CheckedSub returns a-b, or ErrOverflow instead of wrapping around.
func CheckedSub(a, b Paise) (Paise, error) {
	if (b > 0 && a < math.MinInt64+b) || (b < 0 && a > math.MaxInt64+b) {
		return 0, ErrOverflow
	}
	return a - b, nil
}
