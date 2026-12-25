package protocol

import (
	"strings"
	"testing"
)

func TestRuntimeEmailCodecRoundTripAndIdempotency(t *testing.T) {
	cases := []struct {
		name      string
		tag       string
		email     string
		wantEnc   string
		wantTag   string
		wantEmail string
	}{
		{
			name:      "empty email",
			tag:       "vless-1x",
			email:     "   ",
			wantEnc:   "",
			wantTag:   "",
			wantEmail: "",
		},
		{
			name:      "plain no tag",
			tag:       "",
			email:     "alice@subseek",
			wantEnc:   "alice@subseek",
			wantTag:   "",
			wantEmail: "alice@subseek",
		},
		{
			name:      "tagged simple",
			tag:       "masque-1x",
			email:     "alice@subseek",
			wantEnc:   "masque-1x~~alice@subseek",
			wantTag:   "masque-1x",
			wantEmail: "alice@subseek",
		},
		{
			name:      "colon and tilde in both",
			tag:       "in:1~a",
			email:     "u:2~b@subseek",
			wantEnc:   "in~c1~ta~~u~c2~tb@subseek",
			wantTag:   "in:1~a",
			wantEmail: "u:2~b@subseek",
		},
		{
			name:      "double tilde inside tag and email",
			tag:       "a~~b",
			email:     "c~~d@subseek",
			wantEnc:   "a~t~tb~~c~t~td@subseek",
			wantTag:   "a~~b",
			wantEmail: "c~~d@subseek",
		},
		{
			name:      "no tag with colon",
			tag:       "",
			email:     "u:1@subseek",
			wantEnc:   "~0.u~c1@subseek",
			wantTag:   "",
			wantEmail: "u:1@subseek",
		},
		{
			name:      "no tag with tilde char",
			tag:       "",
			email:     "~1.literal@subseek",
			wantEnc:   "~0.~t1.literal@subseek",
			wantTag:   "",
			wantEmail: "~1.literal@subseek",
		},
		{
			name:      "tag with double colon inside",
			tag:       "in::1",
			email:     "bob::2@subseek",
			wantEnc:   "in~c~c1~~bob~c~c2@subseek",
			wantTag:   "in::1",
			wantEmail: "bob::2@subseek",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc := EncodeRuntimeEmail(tc.tag, tc.email)
			if enc != tc.wantEnc {
				t.Fatalf("EncodeRuntimeEmail(%q, %q) = %q, want %q", tc.tag, tc.email, enc, tc.wantEnc)
			}
			if strings.Contains(enc, ":") {
				t.Fatalf("encoded runtime email must be colon-free: %q", enc)
			}
			gotTag, gotEmail := DecodeRuntimeEmail(enc)
			if gotTag != tc.wantTag || gotEmail != tc.wantEmail {
				t.Fatalf("DecodeRuntimeEmail(%q) = (%q, %q), want (%q, %q)", enc, gotTag, gotEmail, tc.wantTag, tc.wantEmail)
			}
			// Idempotency check.
			if re := EncodeRuntimeEmail(tc.tag, enc); re != enc {
				t.Fatalf("EncodeRuntimeEmail not idempotent with tag: first=%q second=%q", enc, re)
			}
			if re := EncodeRuntimeEmail("", enc); re != enc {
				t.Fatalf("EncodeRuntimeEmail not idempotent with empty tag: first=%q second=%q", enc, re)
			}
		})
	}

	// Already-encoded untagged sentinel "~0.<escaped>" is idempotent and strips on decode.
	if enc := EncodeRuntimeEmail("", "~0.u~c1@subseek"); enc != "~0.u~c1@subseek" {
		t.Fatalf("already-encoded ~0. idempotency failed: %q", enc)
	}
	if enc := EncodeRuntimeEmail("masque-1", "~0.u~c1@subseek"); enc != "masque-1~~u~c1@subseek" {
		t.Fatalf("re-tagging ~0. email failed: %q", enc)
	}
	if tag, base := DecodeRuntimeEmail("vless-1x::alice@subseek"); tag != "vless-1x" || base != "alice@subseek" {
		t.Fatalf("legacy :: decode failed: (%q, %q)", tag, base)
	}
	if tag, base := DecodeRuntimeEmail("::alice@subseek"); tag != "" || base != "::alice@subseek" {
		t.Fatalf("leading :: decode unexpected: (%q, %q)", tag, base)
	}
	if enc := EncodeRuntimeEmail("vless-1x", "vless-1x::alice@subseek"); enc != "vless-1x~~alice@subseek" {
		t.Fatalf("legacy :: re-encode mismatch: %q", enc)
	}
}
