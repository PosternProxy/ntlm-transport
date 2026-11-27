package reverseproxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// TestCleanupClosesBoundConnectionsWithoutDeadlock stops the transport while a
// client-bound upstream connection sits idle in its pool, which is the state
// after any NTLM/Negotiate round trip. Cleanup closes that connection, and the
// connection's Close hook unbinds the client from the same map Cleanup is
// working on, so Cleanup must not hold the map lock while closing.
func TestCleanupClosesBoundConnectionsWithoutDeadlock(t *testing.T) {
	var upstreamConnsClosed atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			upstreamConnsClosed.Add(1)
		}
	}
	upstream.Start()
	defer upstream.Close()

	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	n := NTLMTransport{}.CaddyModule().New().(*NTLMTransport)
	if err := n.Provision(ctx); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// A request carrying NTLM/Negotiate credentials binds the client
	// connection (identified by RemoteAddr) to a dedicated upstream transport.
	// The dial hook of that transport reads the original request from the
	// context, as the reverse proxy provides it.
	req, err := http.NewRequest(http.MethodGet, upstream.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.RemoteAddr = "192.0.2.1:40000"
	req.Header.Set("Authorization", "Negotiate dGVzdA==")

	idle := make(chan struct{}, 1)
	trace := &httptrace.ClientTrace{
		PutIdleConn: func(error) { idle <- struct{}{} },
	}
	reqCtx := context.WithValue(req.Context(), caddyhttp.OriginalRequestCtxKey, *req)
	req = req.WithContext(httptrace.WithClientTrace(reqCtx, trace))

	resp, err := n.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("reading body: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("closing body: %v", err)
	}
	select {
	case <-idle:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream connection was not returned to the idle pool")
	}

	n.transportsMu.RLock()
	bound := len(n.transports)
	n.transportsMu.RUnlock()
	if bound != 1 {
		t.Fatalf("expected 1 bound transport before Cleanup, got %d", bound)
	}

	done := make(chan error, 1)
	go func() { done <- n.Cleanup() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Cleanup did not return within 5s: deadlock between Cleanup and unbinderConn.Close")
	}

	n.transportsMu.RLock()
	bound = len(n.transports)
	n.transportsMu.RUnlock()
	if bound != 0 {
		t.Fatalf("expected no bound transports after Cleanup, got %d", bound)
	}

	deadline := time.Now().Add(5 * time.Second)
	for upstreamConnsClosed.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("Cleanup did not close the idle upstream connection")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRoundTripReleasesLockWhenNewTransportFails(t *testing.T) {
	n := provisionNTLM(t)
	n.HTTPTransport.LocalAddress = "udp/127.0.0.1:9"

	if _, err := n.RoundTrip(authRequest(t, "http://127.0.0.1:9", "192.0.2.1:40001", "NTLM abc")); err == nil {
		t.Fatal("expected newTransport to fail")
	}

	done := make(chan error, 1)
	go func() {
		_, err := n.RoundTrip(authRequest(t, "http://127.0.0.1:9", "192.0.2.2:40002", "NTLM abc"))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected the second RoundTrip to fail")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second RoundTrip blocked: transportsMu was not released")
	}
	if got := transportCount(n); got != 0 {
		t.Fatalf("failed newTransport left %d map entries", got)
	}
}

func TestFailedAndCanceledRoundTripDoNotKeepTransports(t *testing.T) {
	n := provisionNTLM(t)
	n.HTTPTransport.DialTimeout = caddy.Duration(500 * time.Millisecond)

	refused := authRequest(t, "http://127.0.0.1:1", "192.0.2.10:41000", "NTLM abc")
	if _, err := n.RoundTrip(refused); err == nil {
		t.Fatal("expected dial to fail")
	}
	if got := transportCount(n); got != 0 {
		t.Fatalf("failed dial left %d map entries", got)
	}

	canceled := authRequest(t, "http://127.0.0.1:1", "192.0.2.11:41001", "Negotiate abc")
	ctx, cancel := context.WithCancel(canceled.Context())
	cancel()
	canceled = canceled.WithContext(context.WithValue(ctx, caddyhttp.OriginalRequestCtxKey, *canceled))
	if _, err := n.RoundTrip(canceled); err == nil {
		t.Fatal("expected canceled RoundTrip to fail")
	}
	if got := transportCount(n); got != 0 {
		t.Fatalf("canceled RoundTrip left %d map entries", got)
	}
}

func TestFailedOwnerWaitsForConcurrentUser(t *testing.T) {
	n := provisionNTLM(t)
	owned, err := n.newTransport()
	if err != nil {
		t.Fatal(err)
	}
	n.transports["192.0.2.20:42000"] = &clientTransport{rt: owned, inflight: 2}

	n.finishBound("192.0.2.20:42000", owned, true)
	n.transportsMu.RLock()
	entry := n.transports["192.0.2.20:42000"]
	n.transportsMu.RUnlock()
	if entry == nil || entry.rt != owned || !entry.abandon || entry.inflight != 1 {
		t.Fatalf("in-flight transport was removed or not marked: %+v", entry)
	}

	n.finishBound("192.0.2.20:42000", owned, false)
	if got := transportCount(n); got != 0 {
		t.Fatalf("abandoned transport remained after the last user, count %d", got)
	}
}

func TestNewTransportUsesOneUpstreamSocket(t *testing.T) {
	n := provisionNTLM(t)
	transport, err := n.newTransport()
	if err != nil {
		t.Fatal(err)
	}
	if transport.MaxConnsPerHost != 1 {
		t.Fatalf("MaxConnsPerHost = %d, want 1", transport.MaxConnsPerHost)
	}
}

func TestTransportKeyIsRemoteAddr(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(upstream.Close)

	n := provisionNTLM(t)
	first := roundTripOK(t, n, upstream.URL, "192.0.2.30:43000", "NTLM abc")
	second := roundTripOK(t, n, upstream.URL, "192.0.2.31:43001", "Negotiate abc")
	if first == second {
		t.Fatal("distinct RemoteAddr values shared one transport")
	}
	if got := transportCount(n); got != 2 {
		t.Fatalf("map size = %d, want 2", got)
	}

	again := roundTripOK(t, n, upstream.URL, "192.0.2.30:43000", "NTLM abc")
	if again != first {
		t.Fatal("same RemoteAddr did not reuse its transport")
	}
	if got := transportCount(n); got != 2 {
		t.Fatalf("reuse changed map size to %d", got)
	}

	plain, err := http.NewRequest(http.MethodGet, upstream.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	plain.RemoteAddr = "192.0.2.32:43002"
	plain = withOriginalRequest(plain)
	resp, err := n.RoundTrip(plain)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := transportCount(n); got != 2 {
		t.Fatalf("non-NTLM request changed map size to %d", got)
	}
}

func TestCleanupDuringRoundTrip(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var startedOnce sync.Once
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		startedOnce.Do(func() { close(started) })
		<-release
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(upstream.Close)

	n := provisionNTLM(t)
	done := make(chan error, 1)
	go func() {
		req := authRequest(t, upstream.URL, "192.0.2.40:44000", "NTLM abc")
		resp, err := n.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not reach the upstream")
	}

	cleaned := make(chan error, 1)
	go func() { cleaned <- n.Cleanup() }()
	select {
	case err := <-cleaned:
		if err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Cleanup blocked behind an in-flight RoundTrip")
	}
	if got := transportCount(n); got != 0 {
		t.Fatalf("Cleanup left %d map entries", got)
	}

	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RoundTrip did not return after Cleanup")
	}
}

func provisionNTLM(t *testing.T) *NTLMTransport {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	n := NTLMTransport{}.CaddyModule().New().(*NTLMTransport)
	if err := n.Provision(ctx); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	return n
}

func authRequest(t *testing.T, rawURL, remote, authorization string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.RemoteAddr = remote
	req.Header.Set("Authorization", authorization)
	return withOriginalRequest(req)
}

func withOriginalRequest(req *http.Request) *http.Request {
	ctx := context.WithValue(req.Context(), caddyhttp.OriginalRequestCtxKey, *req)
	return req.WithContext(ctx)
}

func roundTripOK(t *testing.T, n *NTLMTransport, rawURL, remote, authorization string) *http.Transport {
	t.Helper()
	resp, err := n.RoundTrip(authRequest(t, rawURL, remote, authorization))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	n.transportsMu.RLock()
	defer n.transportsMu.RUnlock()
	entry := n.transports[remote]
	if entry == nil {
		t.Fatalf("no transport for %s", remote)
	}
	return entry.rt
}

func transportCount(n *NTLMTransport) int {
	n.transportsMu.RLock()
	defer n.transportsMu.RUnlock()
	return len(n.transports)
}
