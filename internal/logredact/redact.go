package logredact

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const Redacted = "[REDACTED]"

var (
	secretAssignmentPattern = regexp.MustCompile(`(?i)(["']?(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|authorization|cookie|private[_-]?key|credential|refresh[_-]?token)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&]+)`)
	bearerPattern           = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]+=*`)
	urlCredentialsPattern   = regexp.MustCompile(`(?i)(https?://)[^/@\s]+@`)
	privateKeyPattern       = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----`)
)

func SensitiveKey(key string) bool {
	normalized := strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(key))
	for _, marker := range []string{
		"password", "passwd", "secret", "token", "apikey", "accesskey",
		"authorization", "cookie", "privatekey", "credential", "refresh",
	} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}

func String(input string) string {
	input = privateKeyPattern.ReplaceAllString(input, "[REDACTED PRIVATE KEY]")
	input = urlCredentialsPattern.ReplaceAllString(input, "${1}[REDACTED]@")
	input = bearerPattern.ReplaceAllString(input, "$1 "+Redacted)
	return secretAssignmentPattern.ReplaceAllStringFunc(input, func(match string) string {
		parts := secretAssignmentPattern.FindStringSubmatch(match)
		if len(parts) != 2 {
			return Redacted
		}
		prefix := parts[1]
		if strings.HasSuffix(match, `"`) || strings.HasSuffix(match, `'`) {
			return prefix + `"` + Redacted + `"`
		}
		return prefix + Redacted
	})
}

func JSONValue(value any) any {
	switch typed := value.(type) {
	case string:
		return String(typed)
	case []byte:
		return String(string(typed))
	case error:
		return String(typed.Error())
	case fmt.Stringer:
		return String(typed.String())
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, child := range typed {
			if SensitiveKey(key) {
				result[key] = Redacted
				continue
			}
			result[key] = JSONValue(child)
		}
		return result
	case []any:
		result := make([]any, len(typed))
		for index, child := range typed {
			result[index] = JSONValue(child)
		}
		return result
	default:
		encoded, err := json.Marshal(value)
		if err != nil {
			return Redacted
		}
		var decoded any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			return Redacted
		}
		switch decoded.(type) {
		case map[string]any, []any, string:
			return JSONValue(decoded)
		default:
			return decoded
		}
	}
}
