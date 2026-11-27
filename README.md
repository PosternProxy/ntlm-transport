NTLM transport module for Caddy's reverse proxy
===============================================

This plugin adds NTLM reverse proxying support to Caddy.

The `http_ntlm` transport is the `http` transport with two NTLM constraints:
upstream HTTP is always 1.1, and keep-alive stays enabled. Each downstream
connection that presents `NTLM` or `Negotiate` is pinned to its own upstream
transport, and that transport opens at most one upstream socket.

This module is a fork of [caddyserver/ntlm-transport](https://github.com/caddyserver/ntlm-transport).
The module ID is still `http.reverse_proxy.transport.http_ntlm`. See `NOTICE`
for the fork delta. The license is Apache-2.0.
