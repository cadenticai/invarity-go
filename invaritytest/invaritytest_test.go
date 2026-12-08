package invaritytest_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"invarity.io/invarity"
	"invarity.io/invarity/invaritytest"
)

type vectors struct {
	Key        string `json:"key"`
	TestCookie []struct {
		Sid      string           `json:"sid"`
		Claims   []invarity.Claim `json:"claims"`
		IssuedAt int64            `json:"issuedAt"`
		Visitor  string           `json:"visitor"`
		Out      string           `json:"out"`
	} `json:"testCookie"`
	WebhookSignature struct {
		Secret   string `json:"secret"`
		Previous string `json:"previous"`
		Cases    []struct {
			Name    string  `json:"name"`
			Payload string  `json:"payload"`
			Header  *string `json:"header"`
		} `json:"cases"`
	} `json:"webhookSignature"`
}

func loadVectors(t *testing.T) *vectors {
	t.Helper()
	raw, err := os.ReadFile("../testdata/vectors.json")
	if errors.Is(err, fs.ErrNotExist) {
		raw, err = os.ReadFile("../../conformance/vectors.json")
	}
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

// The same cookie from the same key, session, claims, time and visitor as the Node and Python
// helpers (vectors.json, testCookie).
func TestCookieMatchesTheVectors(t *testing.T) {
	v := loadVectors(t)
	if len(v.TestCookie) == 0 {
		t.Fatal("no testCookie vectors")
	}
	visitors := 0
	for _, c := range v.TestCookie {
		opts := []invaritytest.Option{invaritytest.IssuedAt(time.UnixMilli(c.IssuedAt))}
		if c.Sid != invaritytest.DefaultSID {
			opts = append(opts, invaritytest.WithSID(c.Sid))
		}
		if len(c.Claims) > 0 {
			opts = append(opts, invaritytest.WithClaims(c.Claims...))
		}
		if c.Visitor != "" {
			opts = append(opts, invaritytest.WithVisitor(c.Visitor))
			visitors++
		}
		got, err := invaritytest.Cookie(v.Key, opts...)
		if err != nil || got != c.Out {
			t.Errorf("%s:\n got %s (%v)\nwant %s", c.Sid, got, err, c.Out)
		}
	}
	if visitors == 0 {
		t.Error("no testCookie vector with a visitor")
	}
	// The vectors' first claim is what Claim makes.
	if c := invaritytest.Claim(invarity.LabelUnauthorizedExtraction, ""); c != v.TestCookie[1].Claims[0] {
		t.Errorf("Claim: %+v, want %+v", c, v.TestCookie[1].Claims[0])
	}
}

// The same Invarity-Signature header as the Node helper and the collector (vectors.json,
// webhookSignature), and one invarity.VerifyWebhook accepts.
func TestSignWebhookMatchesTheVectors(t *testing.T) {
	v := loadVectors(t)
	w := v.WebhookSignature
	header := func(name string) (string, []byte, time.Time) {
		t.Helper()
		for _, c := range w.Cases {
			if c.Name == name && c.Header != nil {
				ts, _, _ := strings.Cut(strings.TrimPrefix(*c.Header, "t="), ",")
				sec, err := strconv.ParseInt(ts, 10, 64)
				if err != nil {
					t.Fatalf("%s: %q", name, *c.Header)
				}
				return *c.Header, []byte(c.Payload), time.Unix(sec, 0)
			}
		}
		t.Fatalf("no webhookSignature case %q", name)
		return "", nil, time.Time{}
	}
	for _, name := range []string{"valid", "signed, but not an event"} {
		want, body, at := header(name)
		if got := invaritytest.SignWebhook(w.Secret, body, at); got != want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, want)
		}
	}
	// During a rotation the collector signs with each secret, the newest first.
	both, body, at := header("valid with the previous secret, during a rotation")
	newest, previous := invaritytest.SignWebhook(w.Secret, body, at), invaritytest.SignWebhook(w.Previous, body, at)
	if got := newest + ",v1=" + strings.SplitN(previous, ",v1=", 2)[1]; got != both {
		t.Errorf("rotation:\n got %s\nwant %s", got, both)
	}
	if e, err := invarity.VerifyWebhook(body, newest, w.Secret, invarity.WithNow(at)); err != nil || e.ID == "" {
		t.Errorf("VerifyWebhook: %+v %v", e, err)
	}
}

func TestHelpers(t *testing.T) {
	key := invaritytest.Key("shop")
	if !regexp.MustCompile(`^ivk\.shop\.v1\.[\w-]{32}$`).MatchString(key) || key == invaritytest.Key("shop") {
		t.Errorf("Key: %s", key)
	}
	if !strings.HasPrefix(invaritytest.Key(""), "ivk.test-site.v1.") {
		t.Error(`Key("") is for "test-site"`)
	}
	if c := invaritytest.Claim(invarity.LabelReverseEngineering, invarity.StageCandidate); c != (invarity.Claim{Rule: "test.claim.reverse_engineering", Label: invarity.LabelReverseEngineering, Stage: invarity.StageCandidate}) {
		t.Errorf("Claim: %+v", c)
	}
	for _, bad := range []string{"", "bare_secret", "ivk.site.v1"} {
		if _, err := invaritytest.Cookie(bad); err == nil {
			t.Errorf("Cookie(%q) should fail", bad)
		}
	}
	cookie, err := invaritytest.Cookie(key)
	if err != nil || !strings.HasPrefix(cookie, "_s="+invaritytest.DefaultSID+"; _sv=v1.") {
		t.Errorf("Cookie: %s %v", cookie, err)
	}
	issued := invaritytest.IssuedAt(time.Unix(1_800_000_000, 0))
	want, _ := invaritytest.Cookie(key, issued)
	if got, err := invaritytest.Cookie("rgk"+strings.TrimPrefix(key, "ivk"), issued); err != nil || got != want { // the spelling before 0.15
		t.Errorf("Cookie with an rgk.… key: %s %v", got, err)
	}
	if !regexp.MustCompile(`^t=\d+,v1=[0-9a-f]{64}$`).MatchString(invaritytest.SignWebhook("ivwh_test", []byte("{}"), time.Time{})) {
		t.Error("SignWebhook: not t=…,v1=…")
	}
	at := time.Unix(1_800_000_000, 999_000_000) // whole seconds, as the header carries them
	if got := invaritytest.SignWebhook("ivwh_test", []byte("{}"), at); !strings.HasPrefix(got, "t=1800000000,v1=") {
		t.Errorf("SignWebhook at %v: %s", at, got)
	}
}

// Your tests drive your app with a made-up verdict; the middleware verifies it like a real one.
func TestWithTheMiddleware(t *testing.T) {
	key := invaritytest.Key("shop")
	rg, err := invarity.New(invarity.Options{Key: key, Block: &invarity.Block{}, Collect: invarity.Collect{NoRequests: true}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rg.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := invarity.FromRequest(r); v != nil {
			_, _ = fmt.Fprintf(w, "%s %s %v", v.Sid, v.Source, v.IsFlagged())
			if v.Visitor != "" {
				_, _ = fmt.Fprintf(w, " %s", v.Visitor)
			}
		}
	})))
	defer srv.Close()
	get := func(cookie string) (int, string) {
		req, _ := http.NewRequest("GET", srv.URL+"/api/items", nil)
		req.Header.Set("Cookie", cookie)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	clean, _ := invaritytest.Cookie(key, invaritytest.WithSID("clean_session_1"))
	if status, body := get(clean); status != 200 || body != "clean_session_1 browser false" {
		t.Errorf("clean: %d %q", status, body)
	}
	named, _ := invaritytest.Cookie(key, invaritytest.WithSID("named_session_1"), invaritytest.WithVisitor("vis_AbCdEfGhIjKlMnOpQrStUv"))
	if status, body := get(named); status != 200 || body != "named_session_1 browser false vis_AbCdEfGhIjKlMnOpQrStUv" {
		t.Errorf("with a visitor: %d %q", status, body)
	}
	flagged, _ := invaritytest.Cookie(key, invaritytest.WithClaims(invaritytest.Claim(invarity.LabelUnauthorizedExtraction, invarity.StageAlert)))
	if status, body := get(flagged); status != 403 || !strings.Contains(body, `"code":"invarity.blocked"`) {
		t.Errorf("flagged: %d %q", status, body)
	}
	expired, _ := invaritytest.Cookie(key, invaritytest.WithSID("old_session_1"), invaritytest.IssuedAt(time.Now().Add(-11*time.Minute)))
	if status, body := get(expired); status != 200 || strings.Contains(body, "old_session_1") {
		t.Errorf("expired: %d %q", status, body)
	}
	other, _ := invaritytest.Cookie(invaritytest.Key("shop"), invaritytest.WithClaims(invaritytest.Claim(invarity.LabelReverseEngineering, "")))
	if status, _ := get(other); status != 200 {
		t.Errorf("signed with another key: %d", status)
	}
}

func ExampleCookie() {
	key := invaritytest.Key("shop") // pass it as invarity.Options{Key: key}
	cookie, err := invaritytest.Cookie(key,
		invaritytest.WithClaims(invaritytest.Claim(invarity.LabelUnauthorizedExtraction, invarity.StageAlert)))
	if err != nil {
		panic(err)
	}
	req := httptest.NewRequest("GET", "/api/items", nil)
	req.Header.Set("Cookie", cookie)
	fmt.Println(strings.HasPrefix(cookie, "_s="+invaritytest.DefaultSID+"; _sv=v1."))
	// Output: true
}

func ExampleSignWebhook() {
	body := []byte(`{"id":"evt_1","type":"visitor.caught","created":1800000000,"site":"shop","data":{}}`)
	req := httptest.NewRequest("POST", "/hooks/invarity", strings.NewReader(string(body)))
	req.Header.Set("Invarity-Signature", invaritytest.SignWebhook("ivwh_test", body, time.Time{})) // signed now

	// In your handler:
	raw, _ := io.ReadAll(req.Body)
	e, err := invarity.VerifyWebhook(raw, req.Header.Get("Invarity-Signature"), "ivwh_test")
	fmt.Println(e.ID, e.Type, err)
	// Output: evt_1 visitor.caught <nil>
}
