# Caddy for compose.ha.yml: automatic HTTPS for {$DOMAIN}, load-balanced over two OpenPassword server processes
# (web1, web2) that share one PostgreSQL database. Otherwise the same as docker/Caddyfile.
{
	http_port {$HTTP_PORT:80}
	https_port {$HTTPS_PORT:443}
	# Extra global options from .env, e.g. CADDY_GLOBAL_OPTIONS="local_certs" or "email you@example.com".
	{$CADDY_GLOBAL_OPTIONS}
}

{$DOMAIN:localhost} {
	# Attachments are up to 50 MB (encrypted); everything else is far smaller.
	request_body {
		max_size 64MB
	}

	header {
		-Server
		-Via
	}

	# HSTS only for real domains: on localhost it would pin HTTPS for every local dev server.
	@hsts not host localhost *.localhost 127.0.0.1
	header @hsts Strict-Transport-Security "max-age={$HSTS_MAX_AGE:31536000}"

	# Caddy sets X-Forwarded-For/-Proto/-Host itself and drops values sent by clients.
	reverse_proxy web1:3000 web2:3000 {
		# No sticky sessions: any process can answer any request (sign-in handshakes, rate limits and one-time
		# tokens are in the database).
		lb_policy round_robin
		# A process that is restarting (or down) is skipped: its health check fails, and a request that can't
		# connect to it is tried on the other one for up to 10 seconds. Only connection failures are retried, so a
		# request the app has started handling is never sent twice.
		lb_try_duration 10s
		lb_try_interval 250ms
		fail_duration 30s
		health_uri /api/health
		health_interval 5s
		health_timeout 3s
		header_down -Via
		# one id per request (replacing any the client sent), echoed by the app, so proxy and app logs line up
		header_up X-Request-Id {http.request.uuid}
	}
}

# HTTP → HTTPS (see docker/Caddyfile).
http://{$DOMAIN:localhost} {
	@default_https_port expression `"{$HTTPS_PORT:443}" == "443"`
	redir @default_https_port https://{host}{uri} 308
	redir https://{host}:{$HTTPS_PORT:443}{uri} 308
}
