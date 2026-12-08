# invarity (Go)

Invarity for your Go server. Invarity spots tools that take your web app apart or copy it (REA, AI
browser agents, crawlers, scanners, site copiers, source-map downloaders) and tells your server,
so you can respond your way. Normal visitors see nothing.

Invarity was called Reguard before 0.15, and this module was `reguard.site/reguard` (which keeps working). Moving over: the [changelog](https://invarity.io/docs/changelog/#0-15-0).

```bash
go get invarity.io/invarity
```

Put your site key in the server's environment as `INVARITY_KEY` (it looks like
`ivk.your-site.v1.…`; copy it from https://invarity.io/app/, under API keys). Then wrap your handler:

```go
rg, err := invarity.New(invarity.Options{Key: os.Getenv("INVARITY_KEY")})
if err != nil {
	log.Fatal(err) // a *invarity.ConfigError names the option, e.g. "Block.MinStage"
}
srv := &http.Server{Addr: ":8080", Handler: rg.Handler(mux)}
go func() {
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}()

stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
defer cancel()
<-stop.Done()
ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
defer done()
_ = srv.Shutdown(ctx) // stop taking requests, finish the ones in flight
_ = rg.Close(ctx)     // then send the last summaries
```

Invarity runs on your server and in your visitors' browsers, and the middleware sets up both: it
serves `/_s/*` from your own domain, adds the Invarity script tag to your HTML pages,
puts each visitor's verdict on the request, and sends Invarity short request summaries: hashes and
shapes, never values. Addresses are sent only as a keyed hash. With no `INVARITY_KEY` it passes
everything through (and logs that once), so local development keeps working. Options are checked
first either way.

## Routers

Anything that is an `http.Handler` works:

```go
// chi
r := chi.NewRouter()
r.Use(rg.Middleware)

// gin: wrap the engine (c.Stream notices a client leaving through Invarity's writer)
r := gin.New()
srv := &http.Server{Handler: rg.Handler(r)}

// echo
e := echo.New()
srv := &http.Server{Handler: rg.Handler(e)}
```

With gorilla/mux, wrap the router too: its `Use` runs only on matched routes. fiber (fasthttp) is
not supported: it isn't `net/http`.

Check it, with your app running (needs Node 20+):

```bash
npx invarity check http://localhost:8080
```

## If a session is flagged

```go
v := invarity.FromRequest(r) // gin: c.Request, echo: c.Request(); nil when there is none
if v.IsFlagged() {          // nil-safe
	// your response here
}
v.Flagged([]invarity.Label{invarity.LabelUnauthorizedExtraction}, invarity.StageAlert) // narrower
// v.Source: SourceBrowser (signed cookie), SourceServer (claims pushed to your server) or SourceBoth
```

Invarity flags the session, not one request: every request from a flagged session carries it.

## Let Invarity answer for you

```go
rg, err := invarity.New(invarity.Options{Key: os.Getenv("INVARITY_KEY"), Block: &invarity.Block{
	MinStage: invarity.StageAlert, // default StageCandidate (rules still on trial count)
	Require:  []string{"/api/*"}, // these routes answer live pages only
	Allow:    []string{"/webhooks/*"},
	Respond:  func(w http.ResponseWriter, r *http.Request, d *invarity.Decision) { /* your response here */ },
}})
```

CORS preflights are never judged, and `Require` routes stay open while Invarity can't take your
summaries (see `rg.Status()`).

## Visitors and webhooks

Every verdict names its visitor: `v.Visitor` (`vis_…`, the same across its page loads; `""` from
collectors before 0.9). Ask Invarity what it knows about one:

```go
if v := invarity.FromRequest(r); v != nil && v.Visitor != "" {
	vs, err := rg.Visitor(r.Context(), v.Visitor) // outside the middleware: invarity.NewClient(invarity.ClientOptions{})
	if err == nil && vs.Caught {
		// vs.Labels, vs.Stage, vs.Catches, vs.Returns, vs.URL (the visitor on the dashboard)
	}
	// err is a *invarity.APIError: Status is the API's answer, 0 when there was none
}
```

Poll the event feed instead of receiving webhooks (keep `after` between polls):

```go
for {
	page, err := rg.Events(ctx, invarity.EventsQuery{After: after})
	if err != nil {
		break
	}
	for _, e := range page.Events { // oldest first
		handle(e) // e.Type: invarity.EventVisitorCaught, EventVisitorEscalated, EventVisitorReturned
	}
	after = page.Next
	if !page.HasMore {
		break
	}
}
```

Or verify each webhook delivery with the endpoint's signing secret (`INVARITY_WEBHOOK_SECRET`). Pass
the raw body: JSON decoded and encoded again no longer matches its signature.

```go
mux.HandleFunc("/webhooks/invarity", func(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "unreadable body", http.StatusBadRequest)
		return
	}
	e, err := invarity.VerifyWebhook(body, r.Header.Get("Invarity-Signature"), "") // "": INVARITY_WEBHOOK_SECRET
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest) // a *invarity.WebhookError; Code says why
		return
	}
	handle(*e) // a retried delivery carries the same e.ID: handle each event once
	w.WriteHeader(http.StatusNoContent)
})
```

A delivery signed more than 5 minutes off your clock is refused as a replay
(`invarity.WithTolerance`). With `Block`, list the webhook path in `Block.Allow`.

## Options

| Option | Default | |
|---|---|---|
| `Key`, `PreviousKey` | `$INVARITY_KEY`, `$INVARITY_KEY_PREVIOUS` | the previous key isn't needed: a replaced key works for 24 hours |
| `Collector` | `$INVARITY_COLLECTOR` or https://api.invarity.io | |
| `NoInject` | false | add the tag yourself with `rg.ScriptTag(nonce)` |
| `Block` | nil (off) | `Labels`, `Status` (403), `Contact`, `MinStage`, `DryRun`/`DryRunReasons`, `Allow`, `AllowIf`, `Respond`, `OnBlock`, `Require` and its `Require…` limits, `Pace`/`NoPace` |
| `SourceMaps` | deny while blocking enforces anything | `SourceMapsDeny`, `SourceMapsAllow` |
| `Ignore`, `IgnoreIf` | | paths and requests never summarized |
| `Collect` | masked pages, hashed addresses | `Pages`, `Addresses`, `NoBehavior`, `NoRequests`, `Skip`: https://invarity.io/docs/data-controls/ |
| `NoWatchSessionless` | false | |
| `ClientIP` | `ClientIPAuto` | `ClientIPSocket`, `{Header: "CloudFront-Viewer-Address"}`, `{Hops: 2}`, `{Proxies: […]}`, `{Func: …}` |
| `CookieDomain` | | e.g. `"example.com"`, so verdicts reach your API's subdomain |
| `Debug` | `$INVARITY_DEBUG=1` | the setup at startup and each decision |
| `Logger` | `slog.Default()` | a discard handler silences it |
| `Timeout` | 10s | each call to Invarity (summaries, `/_s/*`, `rg.Visitor`, `rg.Events`) |
| `HTTPClient`, `OnError`, `FlushInterval` | | advanced |

Block options whose zero value means the default take `invarity.None` for an explicit zero, e.g.
`RequireGraceRequests: invarity.None`.

`ClientIPAuto` uses your host's header (Fly, Vercel, Railway, Netlify, App Engine), else
X-Forwarded-For read from the right, past your own proxies and CloudFront, taking `cf-connecting-ip`
at a Cloudflare hop. A request with no public address in the chain is your own (server-side
rendering, health checks): never paced. If a load balancer or proxy rewrites `r.RemoteAddr` for you,
`ClientIPSocket` is enough.

`rg.Status()` reports the key fingerprint, the connection to Invarity and the blocking mode, for a
health endpoint. `Flush`, `Hijack` (WebSockets), `CloseNotify` and `http.ResponseController` work
through the middleware; a handler's panic is summarized as a 500 and goes on to `net/http`.

## Tests

`invarity.io/invarity/invaritytest` makes verdicts for your tests, without a browser:

```go
key := invaritytest.Key("shop") // invarity.Options{Key: key}
cookie, _ := invaritytest.Cookie(key, invaritytest.WithClaims(
	invaritytest.Claim(invarity.LabelUnauthorizedExtraction, invarity.StageAlert)))
req := httptest.NewRequest("GET", "/api/items", nil)
req.Header.Set("Cookie", cookie) // invarity.FromRequest(r).IsFlagged() is true
```

`invaritytest.WithVisitor("vis_…")` names the visitor on the verdict, and
`invaritytest.SignWebhook(secret, body, time.Time{})` signs a delivery (now) for your webhook
handler's tests.

Full guide, verdicts, blocking and privacy: https://invarity.io/docs/

Go 1.21 or newer. No dependencies.
