package protocol

import "strings"

func escapePart(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '~':
			b.WriteString("~t")
		case ':':
			b.WriteString("~c")
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func unescapePart(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '~' && i+1 < len(s) {
			switch s[i+1] {
			case 't':
				b.WriteByte('~')
				i++
				continue
			case 'c':
				b.WriteByte(':')
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// EncodeRuntimeEmail encodes (inboundTag, credentialEmail) into a colon-free,
// lossless, bijective Xray runtime email identifier.
func EncodeRuntimeEmail(inboundTag, credentialEmail string) string {
	tag := strings.TrimSpace(inboundTag)
	email := strings.TrimSpace(credentialEmail)
	if email == "" {
		return ""
	}
	decTag, decBase := DecodeRuntimeEmail(email)
	if strings.Contains(email, "~~") || strings.HasPrefix(email, "~0.") || strings.Contains(email, "::") {
		if decTag != "" && (tag == "" || tag == decTag) {
			tag = decTag
			email = decBase
		} else if decTag == "" && strings.HasPrefix(email, "~0.") {
			email = decBase
		}
	}
	if tag != "" {
		return escapePart(tag) + "~~" + escapePart(email)
	}
	if strings.ContainsAny(email, ":~") {
		return "~0." + escapePart(email)
	}
	return email
}

// DecodeRuntimeEmail decodes a colon-free runtime email identifier (or legacy
// "<inboundTag>::<baseEmail>" identifier) back into (inboundTag, baseEmail).
func DecodeRuntimeEmail(raw string) (inboundTag, baseEmail string) {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "~~"); idx > 0 {
		return unescapePart(s[:idx]), unescapePart(s[idx+2:])
	}
	if strings.HasPrefix(s, "~0.") {
		return "", unescapePart(s[3:])
	}
	if idx := strings.Index(s, "::"); idx > 0 {
		return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+2:])
	}
	return "", s
}
