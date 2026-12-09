package invarity

// 0.15: Reguard is now Invarity. What a server set up before the rename keeps working with the new
// module, mirroring packages/node/test/v015.test.ts: the REGUARD_* variables, keys spelled rgk.…,
// x-reguard-* headers a visitor sends, and webhook secrets spelled rgwh_….

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"invarity.io/invarity/internal/sign"
)

// legacyKey is testKey spelled the way keys were before 0.15.
const legacyKey = "rgk.shop.v1." + testSecret

// unsetEnv unsets name for the rest of the test (t.Setenv puts it back afterwards).
func unsetEnv(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	_ = os.Unsetenv(name)
}

func TestKeysBefore015(t *testing.T) {
	t.Run("rgk.… reads as the same key as ivk.…", func(t *testing.T) {
		want := sign.SiteKey{Site: "shop", Version: 1, Secret: testSecret}
		for _, k := range []string{testKey, legacyKey, " " + legacyKey + "\n"} {
			if got := parseSiteKey(k); got == nil || *got != want {
				t.Errorf("%q: %+v", k, got)
			}
		}
		for _, bad := range []string{"rgk.shop.v1", "rgk..v1.secret", "rgk.shop.vx.secret", "RGK.shop.v1." + testSecret, "rgx.shop.v1." + testSecret} {
			if got := parseSiteKey(bad); got != nil {
				t.Errorf("%q: %+v", bad, got)
			}
		}
	})
	t.Run("the middleware takes it, and verifies and signs as with ivk.…", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{Key: legacyKey, Block: &Block{}, Collect: Collect{NoRequests: true}}, htmlPage(page))
		if rg.Site() != "shop" || rg.Status().KeyFingerprint != keyFingerprint(testSecret) {
			t.Errorf("site %q, %+v", rg.Site(), rg.Status())
		}
		if r := get(t, base+"/api/x", map[string]string{"cookie": flaggedCookie(t)}); r.status != 403 || !strings.Contains(r.body, `"code":"invarity.blocked"`) {
			t.Errorf("flagged: %d %q", r.status, r.body)
		}
		get(t, base+"/_s/sdk.js", nil)
		if seen := col.find("/_s/sdk.js"); len(seen) != 1 || seen[0].Header.Get("X-Invarity-Site") != "shop."+b64url(mac(testSecret, "prefix:shop"))[:16] {
			t.Errorf("site tag: %v", seen)
		}
	})
	t.Run("as PreviousKey, next to an ivk.… key", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{PreviousKey: "rgk.shop.v0." + oldSecret, Collect: Collect{NoRequests: true}}, func(w http.ResponseWriter, r *http.Request) {
			if v := FromRequest(r); v != nil {
				_, _ = w.Write([]byte(v.Sid))
			}
		})
		if r := get(t, base, map[string]string{"cookie": signedWith(t, oldSecret, sidA, []any{})}); r.body != sidA {
			t.Errorf("a verdict signed with the previous key: %q", r.body)
		}
	})
	t.Run("the visitors API sends it as it is", func(t *testing.T) {
		rt := apiAnswer(200, `{"visitor":{"id":"`+vidA+`","caught":false}}`)
		c, err := NewClient(ClientOptions{Key: legacyKey, Collector: "https://collector.example", HTTPClient: &http.Client{Transport: rt}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Visitor(context.Background(), vidA); err != nil || len(rt.calls()) != 1 || rt.calls()[0].Authorization != "Bearer "+legacyKey {
			t.Errorf("%v %+v", err, rt.calls())
		}
	})
}

func TestEnvironmentBefore015(t *testing.T) {
	names := []string{"KEY", "KEY_PREVIOUS", "COLLECTOR", "DEBUG", "ENV", "WEBHOOK_SECRET"}
	for _, n := range names {
		unsetEnv(t, "INVARITY_"+n)
		unsetEnv(t, "REGUARD_"+n)
	}
	t.Setenv("ENV", "")

	for _, c := range []struct {
		what             string
		env              string // the name after INVARITY_ and REGUARD_
		old, new         string
		wantOld, wantNew string
		read             func(t *testing.T) string // what the SDK made of the environment
	}{
		{"New", "KEY", legacyKey, "ivk.other.v2.another-secret", "shop", "other", func(t *testing.T) string {
			return mustNew(t, Options{Collect: Collect{NoRequests: true}}).Site()
		}},
		{"NewClient", "KEY", legacyKey, "ivk.other.v2.another-secret", "Bearer " + legacyKey, "Bearer ivk.other.v2.another-secret", func(t *testing.T) string {
			rt := apiAnswer(200, `{"visitor":{"id":"`+vidA+`"}}`)
			c, err := NewClient(ClientOptions{Collector: "https://collector.example", HTTPClient: &http.Client{Transport: rt}})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = c.Visitor(context.Background(), vidA)
			if calls := rt.calls(); len(calls) == 1 {
				return calls[0].Authorization
			}
			return ""
		}},
		{"New", "KEY_PREVIOUS", "rgk.shop.v0." + oldSecret, "ivk.shop.v9.another-secret", sidA, "", func(t *testing.T) string {
			rg := mustNew(t, Options{Key: testKey, Collect: Collect{NoRequests: true}})
			req := httptest.NewRequest("GET", "/", nil)
			req.Header.Set("Cookie", signedWith(t, oldSecret, sidA, []any{}))
			sid := ""
			rg.Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				if v := FromRequest(r); v != nil {
					sid = v.Sid
				}
			})).ServeHTTP(httptest.NewRecorder(), req)
			return sid
		}},
		{"collector", "COLLECTOR", "https://old.example/", "https://new.example", "https://old.example", "https://new.example", func(*testing.T) string {
			return collectorBase("")
		}},
		{"New", "DEBUG", "1", "0", "on", "off", func(t *testing.T) string {
			logs := &logSink{}
			mustNew(t, Options{Key: testKey, Collect: Collect{NoRequests: true}, Logger: logs.logger(slog.LevelDebug)})
			if strings.Contains(logs.String(), "invarity: on for site shop") {
				return "on"
			}
			return "off"
		}},
		{"production", "ENV", "production", "development", "production", "", func(*testing.T) string {
			if production() {
				return "production"
			}
			return ""
		}},
		{"VerifyWebhook", "WEBHOOK_SECRET", "rgwh_abc", "ivwh_abc", "ok", WebhookBadSignature, func(t *testing.T) string {
			body := []byte(`{"id":"evt_1","type":"ping","created":1800000000,"site":"shop","data":{}}`)
			header := whSign("1800000000", sign.WebhookMAC("rgwh_abc", 1_800_000_000, body)) // signed with the old one only
			_, err := VerifyWebhook(body, header, "", WithNow(time.Unix(1_800_000_000, 0)))
			var we *WebhookError
			switch {
			case errors.As(err, &we):
				return we.Code
			case err != nil:
				return err.Error()
			}
			return "ok"
		}},
	} {
		t.Run(c.env+" "+c.what, func(t *testing.T) {
			unsetEnv(t, "INVARITY_"+c.env)
			t.Setenv("REGUARD_"+c.env, c.old)
			if got := c.read(t); got != c.wantOld {
				t.Errorf("REGUARD_%s alone: %q, want %q", c.env, got, c.wantOld)
			}
			t.Setenv("INVARITY_"+c.env, "")
			if got := c.read(t); got != c.wantOld {
				t.Errorf("INVARITY_%s empty: %q, want %q", c.env, got, c.wantOld)
			}
			t.Setenv("INVARITY_"+c.env, c.new)
			if got := c.read(t); got != c.wantNew {
				t.Errorf("both set: %q, want %q (INVARITY_%s wins)", got, c.wantNew, c.env)
			}
		})
	}

	t.Run("only INVARITY_* names fall back", func(t *testing.T) {
		t.Setenv("REGUARD_ENV", "production")
		if got := envValue("ENV"); got != "" {
			t.Errorf("ENV: %q", got)
		}
	})
}

func TestHeadersBefore015(t *testing.T) {
	for _, c := range []struct {
		name     string
		reserved bool
	}{
		{"x-invarity-site", true}, {"x-invarity-visitor", true}, {"x-invarity-anything", true},
		{"x-reguard-site", true}, {"x-reguard-visitor", true}, {"x-reguard-anything", true},
		{"x-invarityx", false}, {"x-reguarded", false}, {"invarity-signature", false}, {"x-custom", false},
	} {
		if isReservedHeader(c.name) != c.reserved {
			t.Errorf("%s: reserved %v", c.name, !c.reserved)
		}
	}

	// What a visitor sends in either spelling stays here; Invarity gets only the server's own.
	rg := mustNew(t, Options{Key: testKey, Collect: Collect{NoRequests: true}})
	r := httptest.NewRequest("GET", "/_s/sdk.js", nil)
	r.Header = http.Header{
		"X-Invarity-Site":    {"forged"},
		"X-Invarity-Visitor": {"forged.forged"},
		"X-Reguard-Site":     {"forged"},
		"X-Reguard-Visitor":  {"forged.forged"},
		"x-REGUARD-debug":    {"1"}, // a name in any case is the same header
		"X-INVARITY-DEBUG":   {"1"},
		"X-Reguarded":        {"app-own"},
		"X-Custom":           {"app-own"},
		// An app's or proxy's own headers can carry the address or the person under any name (0.15.1).
		"X-Albie-Visitor": {"203.0.113.7"},
		"X-User-Email":    {"kid@example.com"},
		"Cf-Ray":          {"8a1b2c3d4e5f6789-EWR"},
		// What Invarity reads to tell a browser from a tool still goes.
		"Accept-Language":    {"en-US,en;q=0.9"},
		"Sec-Fetch-Mode":     {"cors"},
		"Sec-Ch-Ua-Platform": {`"macOS"`},
	}
	hash := visitorHash(testSecret, "203.0.113.7")
	want := http.Header{
		"X-Invarity-Site":    {"shop." + b64url(mac(testSecret, "prefix:shop"))[:16]},
		"X-Invarity-Visitor": {hash + "." + b64url(mac(testSecret, "visitor-header:"+hash))[:16]},
		"Accept-Language":    {"en-US,en;q=0.9"},
		"Sec-Fetch-Mode":     {"cors"},
		"Sec-Ch-Ua-Platform": {`"macOS"`},
		"User-Agent":         {""},
	}
	if got := rg.headersForInvarity(r, resolvedAddress{address: "203.0.113.7"}); !reflect.DeepEqual(got, want) {
		t.Errorf("passed on:\n got %v\nwant %v", got, want)
	}
}

func TestWebhooksBefore015(t *testing.T) {
	unsetEnv(t, "INVARITY_WEBHOOK_SECRET")
	unsetEnv(t, "REGUARD_WEBHOOK_SECRET")
	const ts = int64(1_800_000_000)
	at := time.Unix(ts, 0)
	body := []byte(`{"id":"evt_1","type":"ping","created":1800000000,"site":"shop","data":{}}`)
	// The collector signs each delivery with the secret in both spellings (and sends the header as
	// Invarity-Signature and Reguard-Signature), so an endpoint keeps the secret it was given.
	header := whSign("1800000000", sign.WebhookMAC("ivwh_abc", ts, body), sign.WebhookMAC("rgwh_abc", ts, body))
	for _, secret := range []string{"ivwh_abc", "rgwh_abc"} {
		if e, err := VerifyWebhook(body, header, secret, WithNow(at)); err != nil || e.ID != "evt_1" {
			t.Errorf("%s: %+v %v", secret, e, err)
		}
	}
	for _, c := range []struct{ header, secret, want string }{
		{header, "", "invarity: no webhook signing secret: pass it, or set INVARITY_WEBHOOK_SECRET"},
		{"", "ivwh_abc", "invarity: no Invarity-Signature header on this request"},
		{"nope", "ivwh_abc", "invarity: the Invarity-Signature header isn't in the form t=…,v1=…"},
	} {
		if _, err := VerifyWebhook(body, c.header, c.secret, WithNow(at)); err == nil || err.Error() != c.want {
			t.Errorf("%v, want %q", err, c.want)
		}
	}
}

// The key fingerprint is the Node SDK's from 0.15 on, so the same key shows the same fingerprint on
// every server, whichever SDK it runs.
func TestKeyFingerprintMatchesNode(t *testing.T) {
	if got := keyFingerprint(testSecret); got != "ms6YvDc5" { // keyFingerprint("test-secret_abc") in packages/node (label "reguard-key:", kept by the rename so fingerprints match across versions)
		t.Errorf("%q", got)
	}
}
