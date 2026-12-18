---
title: Advanced
description: How to customize sish
keywords: [sish, advanced, custom, domains, load, balancing, allowlist, ip]
toc: true
---

# Choose your own subdomain

You can choose your own subdomain instead of relying on a randomly assigned one
by setting the `--bind-random-subdomains` option to `false` and then selecting a
subdomain by prepending it to the remote port specifier:

`ssh -p 2222 -R foo:80:localhost:8080 tuns.sh`

If the selected subdomain is not taken, it will be assigned to your connection.

Different connections can share a subdomain by binding different paths
(`foo/api`), or by binding the same path with their own basic auth credentials
(`user:pass@foo`). A subdomain is a single browser origin, so pages served by any
of those connections can read the others' responses, including ones behind
basic auth that a visitor has already logged into. Only share a subdomain
between connections that trust each other.

# Websocket Support

The service supports multiplexing connections over HTTP/HTTPS with WebSocket
support. Just assign a remote port as port `80` to proxy HTTP traffic and `443`
to proxy HTTPS traffic. If you use any other remote port, the server will listen
to the port for TCP connections, but only if that port is available.

# Allowlist IPs

Whitelisting IP ranges or countries is also possible. Whole CIDR ranges can be
specified with the `--whitelisted-ips` option that accepts a comma-separated
string like "192.30.252.0/22,185.199.108.0/22". If you want to whitelist a
single IP, use the `/32` range.

To whitelist countries, use `--whitelisted-countries` with a comma-separated
string of countries in ISO format (for example, "pt" for Portugal). You'll also
need to set `--geodb` to `true`.

If sish is behind a reverse proxy, set `--http-trusted-proxies` to the proxy's
addresses so HTTP filtering uses the visitor address from `X-Forwarded-For`.
Without it, sish ignores that header and filters on the connecting address.
sish also removes forwarding headers (`Forwarded`, `X-Forwarded-*` and
`X-Real-IP`) sent by anyone other than a trusted proxy before the request
reaches a tunnel, so apps behind a tunnel can trust the ones sish sets.

# Custom domains

sish supports allowing users to bring custom domains to the service, but SSH key
auth is required to be enabled. To use this feature, you must setup TXT and
CNAME/A records for the domain/subdomain you would like to use for your
forwarded connection. The CNAME/A record must point to the domain or IP that is
hosting sish. The TXT record must be for `_sish.customdomain` and contain an ssh key fingerprint.

You must use the fingerprint of the key used for logging into the server.
You can set multiple TXT records and sish will check all of them to
ensure at least one is a match. You can retrieve your key fingerprint by
running:

```bash
ssh-keygen -lf ~/.ssh/id_rsa | awk '{print $2}'
```

If you trust the users connecting to sish and would like to allow any domain to
be used with sish (bypassing verification), there are a few added flags to aid
in this. This is especially useful when adding multiple wildcard certificates to
sish in order to not need to automatically provision Let's Encrypt certs. To
disable verfication, set `--bind-any-host=true`, which will allow and
subdomain/domain combination to be used. To only allow subdomains of a certain
subset of domains, you can set `--bind-hosts` to a comma separated list of
domains that are allowed to be bound.

To add certficates for sish to use, configure the
`--https-certificate-directory` flag to point to a dir that is accessible by
sish. In the directory, sish will look for a combination of files that look like
`name.crt` and `name.key`. `name` can be arbitrary in either case, it just needs
to be unique to the cert and key pair to allow them to be loaded into sish.

# JSON client logs

Pass `log-format=json` to have sish send its messages to your SSH client as JSON
records, one per line, in place of colored text. Scripts and agents can parse
these directly.

```bash
ssh -R 80:localhost:3000 tuns.sh log-format=json
```

```
{"time":"2026-10-27T15:33:52.555Z","level":"INFO","msg":"option set","option":"log-format","value":"json"}
{"time":"2026-10-27T15:33:52.556Z","level":"INFO","msg":"forwarding started","forwardingType":"HTTPS","url":"https://example.tuns.sh"}
```

Every record has `time`, `level` and `msg`, plus fields that depend on the
message. When the server sends request logs to clients (`--log-to-client`),
they arrive as `http request` and `accepted connection` records.

# Load balancing

sish can load balance any type of forwarded connection, but this needs to be
enabled when starting sish using the `--http-load-balancer`,
`--tcp-load-balancer`, and `--alias-load-balancer` flags. Let's say you have a
few edge nodes (raspberry pis) that are running a service internally but you
want to be able to balance load across these devices from the outside world. By
enabling load balancing in sish, this happens automatically when a device with
the same forwarded TCP port, alias, or HTTP subdomain connects to sish.
Connections will then be evenly distributed to whatever nodes are connected to
sish that match the forwarded connection.

# Access client IP addresses

When an HTTP request is forwarded to your service, sish automatically appends the following standard headers:

* [`X-Forwarded-For`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Forwarded-For)
* [`X-Forwarded-Host`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Forwarded-Host)
* [`X-Forwarded-Proto`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Forwarded-Proto)

Here is an example request that came from `203.0.113.12`:

```
GET / HTTP/1.1
Host: example-project.tuns.sh
User-Agent: curl/8.7.1
Accept: */*
X-Forwarded-For: 198.51.100.10, 203.0.113.12
X-Forwarded-Host: example-project.tuns.sh
X-Forwarded-Port: 443
X-Forwarded-Proto: https
X-Forwarded-Server: oracle2
X-Real-Ip: 198.51.100.10
Accept-Encoding: gzip
```

Each proxy that the request passes through will add a new value to the right of `X-Forwarded-For`. In most cases, you can obtain the real client IP address by reading the right-most value of `X-Forwarded-For`.

Do not trust the `X-Real-Ip` header or the other values in `X-Forwarded-For` since those can be spoofed. Please read the [security and privacy concerns](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Forwarded-For#security_and_privacy_concerns) section for more details.

# Post-quantum SSH

`sish` uses the `mlkem768x25519-sha256` key exchange with any client that
supports it, which OpenSSH does since 9.9. It also supports
`ssh-mldsa44-ed25519` host and user keys, which need OpenSSH 10.6 or newer on the
client.

At startup `sish` creates a `ssh_key_mldsa44` host key in
`--private-keys-directory` if there isn't a key of that type already. Your
existing host keys stay in use. If the directory isn't writable, `sish` logs a
warning and runs without the new key.

> Careful: if several nodes share a hostname, copy the same `ssh_key_mldsa44` to
> all of them before they start, the same as your other host keys. Otherwise
> clients will see host key warnings.

OpenSSH clients with `UpdateHostKeys` enabled learn the new host key the next
time they connect. It's on by default for clients that use the default
`known_hosts` file. After that, a client can prefer it in `~/.ssh/config`:

```
Host tuns.sh
  HostKeyAlgorithms ^ssh-mldsa44-ed25519
```

Setting this before the client has learned the key makes OpenSSH report that the
host key changed.

To log in with a post-quantum key, generate one and add it to
`--authentication-keys-directory`:

```bash
ssh-keygen -t mldsa44-ed25519
cp ~/.ssh/id_mldsa44_ed25519.pub ~/sish/pubkeys
```

Remove your old public key once the new one works, since it can still be used to
log in. If you use `--authentication-key-request-url`, that service needs to
accept the new key type too.

Each connection logs its `kex`, `hostKey` and `clientVersion`, so you can see
which clients still need to upgrade.
