// Copyright 2015 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package reverseproxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
)

func init() {
	caddy.RegisterModule(NTLMTransport{})
}

// NTLMTransport proxies HTTP with NTLM authentication.
// It basically wraps HTTPTransport so that it is compatible with
// NTLM's HTTP-hostile requirements. Specifically, it will use
// HTTPTransport's single, default *http.Transport for all requests
// (unless the client's connection is already mapped to a different
// transport) until a request comes in with an Authorization header
// that has "NTLM" or "Negotiate"; when that happens, NTLMTransport
// maps the client's connection (by its address, req.RemoteAddr)
// to a new transport that is used only by that downstream conn.
// When the upstream connection is closed, the mapping is deleted.
// This preserves NTLM authentication contexts by ensuring that
// client connections use the same upstream connection. It does
// hurt performance a bit, but that's NTLM for you.
//
// This transport also forces HTTP/1.1 and Keep-Alives in order
// for NTLM to succeed.
//
// It is basically the same thing as
// [nginx's paid ntlm directive](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#ntlm)
// (but is free in Caddy!).
type NTLMTransport struct {
	*reverseproxy.HTTPTransport

	ctx caddy.Context

	transports   map[string]*clientTransport
	transportsMu *sync.RWMutex
}

// clientTransport is the upstream transport bound to one downstream address.
// inflight is the number of RoundTrips currently using it. abandon is set
// when the RoundTrip that created it fails or is canceled. The map entry
// stays until inflight reaches zero so a concurrent request is not removed
// while it is still using the transport.
type clientTransport struct {
	rt       *http.Transport
	inflight int
	abandon  bool
}

// CaddyModule returns the Caddy module information.
func (NTLMTransport) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "http.reverse_proxy.transport.http_ntlm",
		New: func() caddy.Module {
			m := new(NTLMTransport)
			m.HTTPTransport = new(reverseproxy.HTTPTransport)
			return m
		},
	}
}

// Provision sets up the transport module.
func (n *NTLMTransport) Provision(ctx caddy.Context) error {
	n.ctx = ctx
	n.transports = make(map[string]*clientTransport)
	n.transportsMu = new(sync.RWMutex)

	if n.HTTPTransport == nil {
		n.HTTPTransport = new(reverseproxy.HTTPTransport)
	}

	// NTLM requires HTTP/1.1
	n.HTTPTransport.Versions = []string{"1.1"}

	// NLTM requires keep-alive
	if n.HTTPTransport.KeepAlive != nil {
		enabled := true
		n.HTTPTransport.KeepAlive.Enabled = &enabled
	}

	// set up the underlying transport, since we
	// rely on it for the heavy lifting
	err := n.HTTPTransport.Provision(ctx)
	if err != nil {
		return err
	}

	return nil
}

// RoundTrip implements http.RoundTripper. It basically wraps
// the underlying HTTPTransport.Transport in a way that preserves
// NTLM context by mapping transports/connections. Note that this
// method does not call n.HTTPTransport.RoundTrip (our own method),
// but the underlying n.HTTPTransport.Transport.RoundTrip (standard
// library's method).
func (n *NTLMTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	n.HTTPTransport.SetScheme(req)

	transport, bound, created, err := n.acquireTransport(req)
	if err != nil {
		return nil, err
	}
	if bound {
		defer n.closeDownstreamIfUnbound(req)
	}

	resp, err := transport.RoundTrip(req)
	if bound {
		n.finishBound(req.RemoteAddr, transport, created && err != nil)
	}
	return resp, err
}

// acquireTransport returns the transport for req. The mutex is held only
// for the map lookup and insert, including the path where newTransport fails.
func (n *NTLMTransport) acquireTransport(req *http.Request) (transport *http.Transport, bound, created bool, err error) {
	n.transportsMu.Lock()
	defer n.transportsMu.Unlock()

	if existing, ok := n.transports[req.RemoteAddr]; ok {
		existing.inflight++
		return existing.rt, true, false, nil
	}

	if !requestHasAuth(req) {
		return n.HTTPTransport.Transport, false, false, nil
	}

	transport, err = n.newTransport()
	if err != nil {
		return nil, false, false, fmt.Errorf("making new transport for %s: %v", req.RemoteAddr, err)
	}
	n.transports[req.RemoteAddr] = &clientTransport{rt: transport, inflight: 1}
	return transport, true, true, nil
}

func (n *NTLMTransport) closeDownstreamIfUnbound(req *http.Request) {
	n.transportsMu.Lock()
	_, ok := n.transports[req.RemoteAddr]
	n.transportsMu.Unlock()
	if !ok {
		req.Close = true
	}
}

// finishBound drops one in-flight user. A failed creating call marks the
// entry abandoned. It is removed only when no RoundTrip is still using the
// same transport value.
func (n *NTLMTransport) finishBound(addr string, rt *http.Transport, failedOwner bool) {
	n.transportsMu.Lock()
	entry, ok := n.transports[addr]
	if !ok || entry.rt != rt {
		n.transportsMu.Unlock()
		return
	}
	if entry.inflight > 0 {
		entry.inflight--
	}
	if failedOwner {
		entry.abandon = true
	}
	if !entry.abandon || entry.inflight > 0 {
		n.transportsMu.Unlock()
		return
	}
	delete(n.transports, addr)
	n.transportsMu.Unlock()
	rt.CloseIdleConnections()
}

// newTransport makes an NTLM-compatible transport.
func (n *NTLMTransport) newTransport() (*http.Transport, error) {
	// start with a regular HTTP transport
	transport, err := n.HTTPTransport.NewTransport(n.ctx)
	if err != nil {
		return nil, err
	}

	// we need to wrap upstream connections so we can
	// clean up in two ways when that connection is
	// closed: 1) destroy the transport that housed
	// this connection, and 2) use that as a signal
	// to close the connection to the downstream.
	wrappedDialContext := transport.DialContext

	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn2, err := wrappedDialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		req := ctx.Value(caddyhttp.OriginalRequestCtxKey).(http.Request)
		conn := &unbinderConn{Conn: conn2, ntlm: n, clientAddr: req.RemoteAddr}
		return conn, nil
	}

	// One downstream connection keeps a single upstream socket. Distinct
	// downstream addresses still get distinct transports.
	transport.MaxConnsPerHost = 1

	return transport, nil
}

// TLSEnabled returns true if TLS is enabled.
func (n NTLMTransport) TLSEnabled() bool {
	return n.HTTPTransport.TLS != nil
}

// EnableTLS enables TLS on the transport.
func (n *NTLMTransport) EnableTLS(base *reverseproxy.TLSConfig) error {
	n.HTTPTransport.TLS = base
	return nil
}

// Cleanup implements caddy.CleanerUpper and closes any idle connections.
func (n *NTLMTransport) Cleanup() error {
	if err := n.HTTPTransport.Cleanup(); err != nil {
		return err
	}

	// Closing a connection runs unbinderConn.Close, which removes the
	// connection's client from n.transports under transportsMu. The lock
	// is therefore released before the connections are closed.
	n.transportsMu.Lock()
	transports := n.transports
	n.transports = make(map[string]*clientTransport)
	n.transportsMu.Unlock()

	for _, entry := range transports {
		entry.rt.CloseIdleConnections()
	}

	return nil
}

// deleteTransportsForClient deletes (unmaps) transports that are
// associated with clientAddr (a req.RemoteAddr value).
func (n *NTLMTransport) deleteTransportsForClient(clientAddr string) {
	n.transportsMu.Lock()
	for key := range n.transports {
		if key == clientAddr {
			delete(n.transports, key)
		}
	}
	n.transportsMu.Unlock()
}

// requestHasAuth returns true if req has an Authorization
// header with values "NTLM" or "Negotiate".
func requestHasAuth(req *http.Request) bool {
	for _, val := range req.Header["Authorization"] {
		if strings.HasPrefix(val, "NTLM") ||
			strings.HasPrefix(val, "Negotiate") {
			return true
		}
	}
	return false
}

// unbinderConn is used to wrap upstream connections
// so that we know when they are closed and can clean
// up after that.
type unbinderConn struct {
	net.Conn
	clientAddr string
	ntlm       *NTLMTransport
}

func (uc *unbinderConn) Close() error {
	uc.ntlm.deleteTransportsForClient(uc.clientAddr)
	return uc.Conn.Close()
}

// Interface guards
var (
	_ caddy.Provisioner         = (*NTLMTransport)(nil)
	_ http.RoundTripper         = (*NTLMTransport)(nil)
	_ caddy.CleanerUpper        = (*NTLMTransport)(nil)
	_ reverseproxy.TLSTransport = (*NTLMTransport)(nil)
)
