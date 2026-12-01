// Package validate checks decoded request structs against the API's field rules.
// Go's regexp (RE2) runs in linear time, so no pattern here can cause ReDoS.
package validate

import (
	"reflect"
	"regexp"
	"strings"

	"github.com/go-playground/validator/v10"

	"securebank/internal/platform/money"
)

// Patterns are the server's format rules, keyed by validator tag. The shared
// copy in contract/validation-cases.json must match (a test checks it).
var Patterns = map[string]string{
	"customer_id": `^SB[0-9]{8}$`,
	"mobile":      `^[6-9][0-9]{9}$`,
	"name":        `^[A-Za-z][A-Za-z .'-]{1,59}$`,
	"nickname":    `^[A-Za-z0-9 ]{1,30}$`,
	"otp6":        `^[0-9]{6}$`,
	"pin6":        `^[0-9]{6}$`,
	// Free text (remark, staff reasons): no control characters but a newline.
	// Postgres can't store NUL at all; the rest have no business in a remark.
	"text": `^[^\x00-\x09\x0B-\x1F\x7F-\x9F]*$`,
}

var messages = map[string]string{
	"required":    "This field is required.",
	"email":       "Enter a valid email address.",
	"customer_id": "Enter a Customer ID like SB12345678.",
	"amount":      "Enter an amount like 5000 or 5000.50.",
	"mobile":      "Enter a 10-digit mobile number starting with 6, 7, 8 or 9.",
	"name":        "Use 2 to 60 letters, spaces, dots, apostrophes or hyphens, starting with a letter.",
	"otp6":        "Enter the 6-digit code.",
	"nickname":    "Use 1 to 30 letters, digits or spaces.",
	"pin6":        "Enter a 6-digit PIN.",
	"text":        "Remove the control characters from this text.",
}

var v = newValidator()

func newValidator() *validator.Validate {
	val := validator.New(validator.WithRequiredStructEnabled())

	// Report fields by their JSON names, matching what the client sent.
	val.RegisterTagNameFunc(func(f reflect.StructField) string {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			return ""
		}
		return name
	})

	for tag, p := range Patterns {
		re := regexp.MustCompile(p)
		mustRegister(val, tag, func(fl validator.FieldLevel) bool { return re.MatchString(fl.Field().String()) })
	}
	// One source of truth for the amount format: the money parser.
	mustRegister(val, "amount", func(fl validator.FieldLevel) bool {
		_, err := money.Parse(fl.Field().String())
		return err == nil
	})
	return val
}

func mustRegister(val *validator.Validate, tag string, fn validator.Func) {
	if err := val.RegisterValidation(tag, fn); err != nil {
		panic("validate: register " + tag + ": " + err.Error()) // programming error at startup
	}
}

// Struct validates s and returns a message per invalid field (keyed by JSON
// name), or nil when everything is valid.
func Struct(s any) map[string]string {
	err := v.Struct(s)
	if err == nil {
		return nil
	}
	errs, ok := err.(validator.ValidationErrors)
	if !ok {
		panic("validate: " + err.Error()) // not a struct: programming error
	}
	fields := make(map[string]string, len(errs))
	for _, e := range errs {
		msg, ok := messages[e.Tag()]
		if !ok {
			msg = "This value is not valid."
		}
		fields[e.Field()] = msg
	}
	return fields
}
