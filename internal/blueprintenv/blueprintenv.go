// Package blueprintenv substitutes {{env.VAR}} placeholders in blueprint text.
package blueprintenv

import (
	"os"
	"regexp"
	"strings"
)

var placeholder = regexp.MustCompile(`\{\{([^}]+)\}\}`)

// Interpolate replaces each {{env.VAR}} placeholder with the value of VAR in
// this process's environment, or an empty string when VAR is not set.
// Placeholders that do not start with "env." are left unchanged.
func Interpolate(s string) string {
	return placeholder.ReplaceAllStringFunc(s, func(match string) string {
		inner := strings.TrimSpace(match[2 : len(match)-2])
		if name, ok := strings.CutPrefix(inner, "env."); ok {
			return os.Getenv(name)
		}
		return match
	})
}
