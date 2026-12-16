package core

import "testing"

func TestParseSetCookiesPartialSkipsUnsupportedCookies(t *testing.T) {
	lines := []string{
		"access_token_web=a1; Path=/; Secure; HttpOnly",
		"tracker=x; Path=/; Secure; SameSite=None; Partitioned",
		`weird="a"b"; Path=/`,
	}
	cookies, rejected := parseSetCookiesPartial(lines)
	if rejected {
		t.Fatal("partitioned or non-standard non-credential cookies rejected the rotation")
	}
	if len(cookies) != 1 || cookies[0].Name != "access_token_web" {
		t.Fatalf("got %#v, want only access_token_web", cookies)
	}
}

func TestParseSetCookiesPartialStillRejectsGarbage(t *testing.T) {
	if _, rejected := parseSetCookiesPartial([]string{"not a cookie"}); !rejected {
		t.Fatal("a line that is not a cookie was accepted")
	}
}
