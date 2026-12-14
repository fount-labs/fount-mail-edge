# Plan: require the tunnel key, and stop tunnelling 8080

**Status: plan, not done.** This covers security review 2026-12-14, H4. v0.16.0 dropped
mail-front's 8443 (F5). Nothing below is in a release yet.

## What's open

- **No `shim.authenticated`.** Anyone can open tunnels to the edge. The 128 tunnel slots are
  per enclave and shared by both gateways, so a flood of keyless tunnels stops inbound mail.
- **mail-core's `8080:8080`.** Anyone with a tunnel reaches mail-core's 8080 as plain HTTP.
  That's every route the shim fronts, without the shim's path list, including `/operator/*`
  and the Device API. Each route checks its own signature, so this isn't a bypass. It is
  more surface than the shim's filter allows, though, and it's how the gateways check
  `/ready` (`gateway/template.yml`, `-L 127.0.0.1:2508:8080` and `check port 2508`).

## Where we're going

- The shim requires a `tk_` tunnel key. Only the two gateways hold it, in Secrets Manager
  (`TunnelKeySecret`, already a template parameter).
- The gateways tunnel exactly 2525 (SMTP) and 8088 (ACME), both behind mutual TLS.
- `/ready` is checked over the mutual TLS ACME tunnel, on mail-front:8088, instead of
  plain HTTP on mail-core:8080.
- mail-core publishes 8080 only if the shim needs it to (see "Unknowns").

## Checking `/ready` without the 8080 tunnel

mail-front's challenge responder on 8088 already sits behind gateway mutual TLS. It already
talks to core over the link (`CORE_LINK`), which serves `/operator/status` the same way. So:

- **Edge:** front's 8088 handler answers `GET /ready` by asking core over the link, with a
  short timeout. 503 when core is unreachable or not ready. It returns the status only, no
  body from core. An HTTP-01 token can never be `ready`, because tokens sit under
  `/.well-known/acme-challenge/`, so the paths don't collide.
- **Gateway** (`gateway/template.yml`, backend `edge`):

  ```
  backend edge
    option httpchk GET /ready
    http-check expect status 200
    server tunnel 127.0.0.1:2526 ssl ssl-min-ver TLSv1.3 crt /etc/haproxy/gateway-client.pem verify none check port 2580 check-ssl inter 5s rise 2
  ```

  `check-ssl` with the server's `crt` makes the check a mutual TLS client, as the
  `challenge` backend's is. Drop `-L 127.0.0.1:2508:8080` from `fount-tunnel`, and its line
  in the comment above it.
- **The `challenge` backend's check** stays `GET /`. It's what tells the edge a gateway can
  reach it, and starts issuance.
- `cmd/edge`'s `TestSplitConfigIsolatesFront` then expects two `-L` forwards, not three.

So the readiness signal comes only from a client that has both the tunnel key and the
gateway client certificate.

## Gateway changes

**`gateway/template.yml`:**

- the `edge` backend's check, as above;
- `fount-tunnel` drops the 2508 forward;
- `TunnelKeySecret` becomes required. Remove the empty default and the `if [ -n ... ]`
  around writing `/etc/fount-tunnel/env`, so a gateway without the key fails at boot
  rather than looping on 401s.

**`gateway/README.md`:**

- In ~187-201, the layers table: the tunnel key row stops saying "undocumented".
- In "Untested / before production":
  - the `shim.authenticated` bullet becomes a check: a keyless `CONNECT` gets `401` before
    it takes a slot;
  - the "real tunnel" bullet's `/ready` on 8080 becomes `/ready` on the ACME tunnel.
- Document creating the key: `tinfoil` tunnel key, stored as a `SecretString` named by
  `TunnelKeySecret`, one per gateway so either can be revoked alone.

## Rollout

Each step leaves mail flowing. The tunnel key and the forward list are both pinned per
gateway, so the edge must accept both the old and the new gateway for one release.

1. **Probe on the dev edge first** (see "Unknowns"). Settle what `shim.authenticated` gates
   before it's in a prod release.
2. **Edge release N (additive):** front serves `/ready` on 8088. 8080 is still published,
   and no `shim.authenticated` yet. Roll it out as BUILD.md does: hold, check
   `/operator/status`, promote, then both gateways on N.
3. **Make the keys:** one `tk_` key per gateway in the edge's Tinfoil account, each stored
   in that gateway's account as a Secrets Manager secret.
4. **Gateways on N with the new template:** `TunnelKeySecret` set, the check moved to 2580,
   no 2508 forward. Deploy `a`, wait for `220` on 25 and the backend up, then `b`. A
   keyless edge ignores the key, so this is safe before step 5.
5. **Edge release N+1:**
   - `shim.authenticated: true` in `tinfoil-config.yml`;
   - mail-core's `ports` drops `8080:8080` if the probe showed the shim doesn't need it;
   - the mail-core comment and `TestSplitConfigIsolatesFront` updated.
   Hold, check `/operator/status` *with* a key (`tinfoil http get ... ` with
   `TINFOIL_TUNNEL_API_KEY` set), promote, and then `gateway/deploy.sh a|b vN+1` in
   parallel, as for every release.
6. **Verify from outside:**
   - a keyless `tinfoil forward` gets `401`;
   - with a key, a forward to 8080 is refused;
   - 25 answers `220` through both gateways;
   - `/ready` is 200 in HAProxy's stats.

Rolling back from N+1 to N needs nothing on the gateways. They send a key N ignores, and
don't use 8080.

## Unknowns to settle on dev first

- **What `shim.authenticated` gates.** Tunnels only, or every request through the shim on
  443?
  - If it's every request, the Device API (the broker and Desktop), `edgectl` and
    `scripts/verify-release.sh` all need a key. That's a much larger change, and the plan
    would stop at step 4.
  - Probe with a dev release: a keyless `GET /health` over 443 and a keyless `CONNECT`.
- **Whether the shim needs `8080:8080` published to reach `mail-core:8080`.** The upstream
  is named by container and port, so maybe not.
  - If it does, the port stays. With the tunnel key it's reachable only by the gateways,
    which hold no operator or device key.
  - mail-core could also refuse non-shim paths on that listener, as the shim does.
- **Whether a forward still counts against the 128 before its 401.** This is the review's
  premise. Check it with 200 keyless CONNECTs against dev while a keyed gateway holds its
  tunnels.
- **The vaults' `8080:8080`** (review H4, last bullet) is the vault repos' to check. It isn't
  covered here.
