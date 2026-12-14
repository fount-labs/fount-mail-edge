# Trust model and release approval

This is the public excerpt of Fount Mail's design: who can read what, which keys exist, and
what it takes to get them. Code comments cite sections of the full design doc, which is
private, as `§N`. The headings below keep those numbers, and sections that aren't excerpted
are omitted.

## §3 Who sees what

```text
sender -> gateway VM -> attested tunnel -> edge (enclave) -> S3 (ciphertext)
                                             ^
                    Fount's broker, on the user's device: fetches, checks, decrypts
```

| Part | Runs on | Sees plaintext mail? |
|---|---|---|
| Gateway | An ordinary VM Fount runs | Not if it runs the published template, which forwards TLS untouched. Senders can't verify which it runs. It sees IPs, timing, and sizes |
| Edge | A Tinfoil enclave running a release of this repo | Briefly, while it encrypts each message |
| S3 | Fount's AWS account | No. AWS and Fount see ciphertext, sizes, and timing |
| Vaults | Tinfoil enclaves running `fount-mail-vault` | No mail. They hold the edge's long-lived keys |
| Broker | The user's device | Yes. It holds the only decryption keys |

Email isn't end-to-end encrypted. The sender's provider reads what they send, and Fount runs
the gateway and DNS that mail crosses, so Fount could end a sender's TLS before the enclave.
Strict MTA-STS and CAA make that visible in public logs afterwards. They don't prevent it.

## §4 What the server stores

| Stored | Where |
|---|---|
| Mailbox ID, a keyed hash of the address. It appears in S3 object keys | Routing data, S3 keys |
| Each address's public key, and the mailbox's request, owner-change, and passkey public keys | Routing data |
| Keyed hashes of each owner address, of a DKIM signer domain recorded for one, and of the license | Routing data |
| The sequence counter per mailbox | Routing data |
| Each message, sealed to the address's key | S3, until fetched or expired |
| Each mailbox key's hash, and each boot's signing key | The write-once log bucket |

Routing data is one object, encrypted with a key only the vaults and the edge hold. No
plaintext address is stored or logged. The edge does see addresses in memory: the recipient of
each SMTP session, the address on `POST /address`, and owner addresses on `PUT /routing`.

Fount can still link things it can compute. It holds the MAC key and the licenses, so it can
link a mailbox to a license and test guessed addresses. Owner hashes are unsalted. S3 also
shows per-mailbox grouping, near-exact sizes, message counts, and receive times.

## §5 Keys

| Key | Where it comes from | Who can get it |
|---|---|---|
| TLS, message signing, transfer | Made inside the enclave each boot. The public halves are in the attestation | Nobody outside the enclave |
| RSA STARTTLS key | Made by mail-front at its first start in each boot. `mail-tls` endorses it | Nobody outside mail-front |
| ACME account, address MAC, routing data, S3 credentials | A vault, after it verifies this release | A vault, and any approved release of this repo |
| Address decryption keys | Made on the user's device | Only that device |

No edge key can decrypt stored mail. The edge accepts only the keyset that `KEYSET_COMMITMENT`
in `tinfoil-config.yml` names, and there's no fallback to a Tinfoil-managed secret.

**The RSA STARTTLS key.** Microsoft 365 and Outlook.com send over TLS 1.2 with ECDHE_RSA
suites only, so they can't complete a handshake with the ECDSA `mail-tls` certificate.
Exchange Online then falls back to plaintext, which the edge refuses with `530`, so every
Microsoft sender bounced. Tinfoil's attested keys come in ecdsa-p256, ed25519 and x25519 only,
so mail-front makes an RSA-3072 key itself (`internal/rsatls`) and serves a second certificate
for it alongside the ECDSA one.

- *Lifetime.* One key per boot, like the attested keys. Front generates it at its first start
  in a boot and writes it 0600 to `/run/fount`, an in-memory volume only mail-front mounts
  (`tinfoil-config.yml`). A restart of front within the boot reuses it; a new boot starts with
  an empty volume and makes a new one. It is never written anywhere persistent, never cached
  in S3 (only the public chain is), and never leaves mail-front.
- *Endorsement.* The attestation doesn't name this key, so `mail-tls` signs for it: ECDSA
  P-256 with SHA-256, ASN.1 DER, over the statement
  `"fount-mail-edge rsa-tls v1\n" + hex(sha256(SPKI DER))`, the hash in lowercase hex. Core
  checks the endorsement against the `mail-tls` CSR's key before it orders the RSA certificate.
- *Verifying it.* Tinfoil has no container logs (front also logs `edge: rsa TLS
  spki(sha256)=… endorsement=…`), so the edge publishes the endorsement on `GET
  /operator/status` as `rsa_tls`: `spki_sha256`, `statement` and `endorsement` (base64). A
  verifier:
  1. Takes `mail-tls`'s public key from the verified attestation (`crypto_material`, id
     `mail-tls`), and fetches `/operator/status` over the attested channel (`tinfoil http get
     … --enclave …`, as for `acme_account`).
  2. Checks the signature: write `statement` to a file byte for byte (one newline, no
     trailing newline), base64-decode `endorsement`, and run `openssl dgst -sha256 -verify
     mail-tls.pub.pem -signature endorsement.der statement.txt`; or call `rsatls.Verify`.
  3. Checks the served certificate: `openssl s_client -connect mx1.fountbox.com:25 -starttls
     smtp -tls1_2 -cipher ECDHE-RSA-AES256-GCM-SHA384 </dev/null | openssl x509 -pubkey
     -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256` must print
     `spki_sha256`.
- *Certificates.* Core orders the RSA certificate for the same names, the boot name included,
  from front's second CSR, only after the ECDSA certificate is servable. Readiness waits on the
  ECDSA certificate alone: until the RSA one arrives, or if its order fails (retried with the
  same backoff), SMTP serves ECDSA alone, as it did before. That is one more order per boot for
  the boot's name set (2 of Let's Encrypt's 5 a week), plus renewals.
- *Later.* An `rsa` attested-key type has been requested from Tinfoil. If it ships, this key
  moves into `attested-keys`, the attestation names it directly, and the endorsement goes away.
- *No session tickets.* Exchange Online (Microsoft 365, Outlook.com) closes the connection when
  Go's TLS 1.3 server sends a NewSessionTicket before reading the client's Finished
  ([golang/go#70232](https://github.com/golang/go/issues/70232), open since 2024; maddy and
  chasquid shipped the same fix), then retries in plaintext and gets `530`. STARTTLS sets
  `SessionTicketsDisabled`; SMTP gains nothing from resumption.
- *RSA first (`SMTP_PREFER_RSA=1`, dev only).* Exchange Online offers TLS 1.3 with ECDSA, takes
  mail-tls's certificate, and hangs up about 160 ms later with no alert (`tls_events`, 2026-12-10),
  then retries in plaintext and gets `530`. openssl and Windows Server 2025's Schannel complete the
  same handshake. The switch serves the RSA certificate to every sender that can use it, to learn
  whether Exchange Online refuses the ECDSA chain (YE2 → Root YE → X2 → X1). Unset, ECDSA comes first.
- *TLS 1.2 cap (`SMTP_MAX_TLS12=1`, dev only).* With the RSA certificate first, Exchange Online
  still hung up the same way (2026-12-11), so the key type isn't it. This caps STARTTLS at TLS 1.2,
  which Exchange Online also offers, to learn whether its TLS 1.3 handshake with Go is what fails.
- *Failed handshakes.* A STARTTLS handshake that fails closes the connection with no reply,
  and Tinfoil has no container logs, so mail-front keeps the latest 32 failures and plaintext
  `530` refusals in memory (`internal/smtp/tlsevents.go`) and `GET /operator/status` publishes
  them as `tls_events`, newest first (`edgectl status` prints them). In a split edge, front
  pushes them to core over the link (`POST /link/tls-events`) after each new one and every 5
  minutes; a restart of either side empties them. A `handshake_failed` event has the time (UTC,
  seconds), Go's error, the HELO name, how long the handshake ran, the ClientHello as Go parsed
  it (versions, suites, signature schemes, groups, point formats, SNI, ALPN, extension IDs, and
  whether it offered extended_master_secret and renegotiation_info), which certificates were
  loaded and which was picked (`cert_fallback`: none suited the client). With no ClientHello it
  has `no_client_hello` and the first bytes in hex: 16 of a TLS record, 8 of anything else, so
  plaintext shows its verb but not the address after it. A `plaintext_refused` event is the
  first `MAIL`/`RCPT`/`DATA` a connection sent before TLS: the HELO name, `EHLO` or `HELO`,
  and whether STARTTLS was advertised and attempted. *Privacy limits:* no IP address (the
  PROXY source is never read into an event; socket addresses are cut from errors; an address
  literal or bare IP as the HELO name or SNI is replaced), no envelope address, no message
  content. The HELO name is kept: it's the sending server's hostname, and it's what tells
  Microsoft's attempts apart. Each list holds at most 64 entries and each string 255 bytes
  (the error 512). The route is unauthenticated, like the rest of the status answer.

**What an approved release can do.** Anything holding the keyset can rewrite routing data,
including the public key mail is sealed to, and test guessed addresses. It can't open mail
already stored. Detecting a swapped key on the device is planned (§9), and not built.

## §6 The edge

- STARTTLS is mandatory. The key is the attested TLS key, or, for a sender that can't take
  ECDSA (Microsoft 365), mail-front's RSA key, which the attested TLS key endorses (§5). Go
  picks per ClientHello and prefers ECDSA; the Device API and the gateway tunnels stay on the
  attested key alone.
- Unknown recipients are rejected during SMTP, with no catch-all.
- `<address>+<tag>@` is accepted and stored as mail for `<address>@`, with the tagged recipient
  kept in the sealed envelope. The tag is a thread's reply token, which the broker checks; the
  edge doesn't read it. An empty tag is unknown. Reply tokens also ride in the Message-IDs a
  worker sends (`fm.<26>.<token>@<domain>`), and the edge doesn't read those either: it holds no
  token key. A Cloud worker's tokens are a MAC under a key only the Cloud coordinator holds,
  apart from the address keys (decision 25), so rotating the address signing key never touches
  them and a removed admin's copy of an old signing seed can't forge one. `fount@` is reserved and
  isn't a mailbox, so `fount+<anything>@` is unknown. It once took replies to an owner-proof
  mail, which proved only that the mail reached someone, under a token key Fount holds; v0.16.0
  removed it (security review 2026-12-14, M7).
- Each message is stored whole, sealed with HPKE to the address's key, with the envelope inside
  the encryption: the sender, the recipient, the sending server's IP, and its HELO name, so the
  broker can check SPF. `250` comes only after S3 confirms the write.
- Before sealing, the edge checks the sender (`internal/sendercheck`): the From mailbox, each
  DKIM signature and whether it's aligned, whether the address is in a signed To or Cc, and the
  signed Date's skew. It doesn't check SPF or DMARC. The check is sealed with the message (§9),
  so the broker and the Cloud coordinator read it instead of parsing the mail. Fount decides
  what a message may do from it (fount `m4-cloud-runners.md` §3.2).
- The check runs in a child process with no keys, as `nobody` and with no network where the
  container allows it. Every DNS answer comes from the parent. DKIM keys are fetched over
  mail-send's DoH (the send link), which answers only DKIM key names. Until sending is on there
  is no DNS, so each signature is a `temperror`. A check that can't run is stored as one that
  says so.
- **An email agent takes mail only from its owners** (fount `email-only-agents.md` E1). A
  worker address (a record with a handle above it) admits a message only when its From is one
  of that worker's owners and the check carries the owner proof below (`signers.go`), so the
  agent's address is in the message's To or Cc (fount `sender-rules.md`). Anything else gets
  `550 5.7.1 This address only takes mail from people its owner added, sent from their own
  address and signed by their email provider.`, the same for strangers and failed signatures. It
  names no address. Nothing
  is stored or sequenced (`internal/routing/admit.go`, run by the store before it spends a
  sequence). An owner whose work mail is signed by another domain (`*.onmicrosoft.com`,
  `*.gappssmtp.com`) fails the proof and uses a personal address instead (fount
  `owner-signer-confirmation.md`). A check that couldn't run, or a DNS failure on one of the owner's
  signatures, gets `451` so the sender retries. Exempt: the handle's own address (the base,
  not an agent, unless it's under the coordinator, which runs jobs from it). A reply to a connect mail gets no
  exemption: its In-Reply-To proves nothing about who sent it.
- **A paused agent refuses its owners' mail** with `550 5.7.1 This agent is paused.`, after
  the owner check, so a stranger still gets the owners 550 and can't tell it's paused. Paused
  is the record's flag that `POST /pause` and `POST /coordinator/pause` set. A lapsed agent
  isn't paused here: its mail is still held until the lapse hold ends.
- Unfetched mail expires after 30 days, with a signed expiry record. A message the sweep can't
  verify stays until a 45-day bucket rule deletes it with no record.
- S3 traffic goes through a forwarder container with open egress, because Tinfoil's allowlist
  doesn't work for S3. The forwarder holds no keys and sees only TLS, but this limit comes from
  measured code rather than Tinfoil's firewall.

## §7 Gateway

Tinfoil has no public port 25, so a VM in `gateway/` accepts it and pipes it through an attested
tunnel. The edge requires mutual TLS from a pinned gateway key on every tunnelled port. Nothing
proves what a gateway runs, so no claim rests on it.

The sending server's IP comes from the PROXY header the gateway writes inside that mutual TLS,
and a connection without one is dropped. So the IP sealed with each message, and the SPF result
the broker computes from it, are only as honest as the gateway.

## §8 Device API

Every request is signed by the key its route requires, over method, path, body hash, timestamp,
and nonce. From outside, the API is reached through the Tinfoil shim, which forwards only the
paths `shim.paths` in `tinfoil-config.yml` lists. Timestamps must be within 5 minutes. The nonce cache lives in memory, so a request
captured in the 5 minutes before a restart can be replayed once after it. The route table, with
each route's signer, is `routes` in `internal/deviceapi/deviceapi.go`.

`POST /connect` and `PUT /routing`'s `proofs` are gone (owners-only mail). A reply to a connect
mail could only prove a would-be owner, and the gate now refuses mail from anyone who isn't
one; `PUT /routing` ignores a `proofs` field an old app still sends.

**Owner proof.** `/send` mails only owners the edge has proved read their address. The proof is
the owner's own mail: when the edge stores a message for a worker whose sender check has a
signature that passes, is strong (no `l=`, not `t=y`, ed25519 or RSA of 1024 bits or more) and
signs every copy of From, Date and Subject (`identity`), from the From owner's signer, with the
worker's address in the message's To or Cc, the owner is proved (`internal/routing/signers.go`,
`sendercheck.SignedBy`; fount `sender-rules.md`). When the signature signs the To or Cc that
names the worker, the signed Date must be from 2 days before arrival to 1 hour after. When it
doesn't (Microsoft 365 never signs To), it must sign the message's single Message-ID, and the
Date must be from 6 hours before arrival to 1 hour after; the coordinator refuses a signature
hash it has seen on any agent of the license. Each check signature's `covers` keeps its old,
strict meaning for older coordinators; `unsigned` lists every field among From, To, Date,
Subject, Message-ID, Cc, Reply-To, In-Reply-To, References, Content-Type and MIME-Version that
is present, or required, and not fully signed. The same rule admits mail to an agent. The owner's signer is their address's domain, or the one
recorded on `PUT /routing` as `"signers": {"<owner address>": "<domain>"}`, for mail signed by
another domain, such as Google Workspace's `<domain>.<n>.gappssmtp.com`. Their own domain always
counts as well. A recorded signer is kept as a keyed hash beside the owner. An entry equal to the owner's own
domain clears it, any other domain sets it, and an owner listed with no entry keeps what's
recorded, so a Desktop push that can't see a signer the coordinator recorded doesn't wipe it.
Taking an owner off the list drops their signer with the rest of their state. A signer for an address not in `owners`, or one
that isn't a lowercase domain, is 400 and nothing changes. New owners are mailed nothing. A
"Reply to turn on email updates" mail an earlier release queued is dropped unsent, and a reply to
one proves nothing. `/send` to an address that isn't an owner is 403 `not_owner`, and to an owner not yet
proved 403 `not_proven`, each `{"error": "...", "code": "..."}`.

### Cloud coordinator

These routes serve Fount's Cloud coordinator, which runs a worker's mail in an enclave. Errors
are `{"error": "...", "code": "..."}`, and callers branch on `code`.

**Generations** (fount launch-plan decision 18). One coordinator runs at a time. The Cloud vault
signs a certificate binding a generation number to that coordinator's own Ed25519 key, and
moves the number on with every restore and upgrade. The certificate is
`b64url(json) "." b64url(sig)`, where the JSON is
`{"generation": N, "coordinator_key": "<base64 32 bytes>", "issued_at": unix}` and the
signature is Ed25519 over `"fount-coordinator-generation/v1\n" || json`, by the key in
`COORDINATOR_AUTHORITY_KEY`. Without that key the coordinator routes answer 501. The edge keeps
the highest generation it has seen in the routing object, with its whole certificate, so a
reboot doesn't forget it.

Every load of the routing object verifies that certificate again against
`COORDINATOR_AUTHORITY_KEY` (security review 2026-12-14, C1). A recorded generation with no
certificate (written before v0.16.0), one that doesn't verify, or one that doesn't match its
record is dropped: mail keeps arriving, enrolled mailboxes stay enrolled and their device keys
stay refused, and every coordinator call answers 409 `unknown_generation` until the coordinator
presents its certificate again, which is what it does on that answer. The next verified
certificate is then taken at any generation. Once one is recorded, one certificate moves it at
most 1024 (`routing.MaxGenerationStep`): the vault moves it one per coordinator boot and allows a
boot every 10 minutes, so that is a week of boots that never reached the edge, while a single
certificate for 2^64-1, which would leave no successor, is refused with 409 `generation_jump`.

- `POST /coordinator/generation`, body `{"certificate": "..."}`, signed by the key the
  certificate names, with `Fount-Key-Id` set to that key's hex. It moves the edge to the
  certificate's generation. A new coordinator calls it once at start. Answers
  `{"generation": N}`. An older generation is 409 `stale_generation`, the current one with
  another key is 409 `generation_conflict`, and one more than 1024 past the current one is 409
  `generation_jump`.
- `PUT /coordinator`, the same body, signed by the mailbox's address key (`Fount-Key-Id` is the
  mailbox id). It enrolls the mailbox under the certificate's generation, moving the edge on if
  it's newer. Repeating it is a no-op. Answers `{"mailbox_id": "<hex>", "generation": N}`.

Once a mailbox is enrolled, every call signed by its address or owner-change key must
carry `Fount-Generation: <N>`, and the signed string gains `"\n<N>"`. A missing header is 409
`generation_required`, an older generation 409 `stale_generation`, a newer one than the edge has
seen 409 `unknown_generation`. The passkey routes aren't fenced. The header stops a stale
coordinator, not a key holder: anyone with the address key can name the generation. The
coordinator routes below are signed by the current generation's key, `Fount-Key-Id` set to its
hex, and any other key that signs one gets 409 `stale_generation`, or `unknown_generation` when
the edge has no verified generation.

**Sent records** (decision 14). Every `POST /send` is recorded per worker and Message-ID in S3,
under `edge/sent/`, sealed with a key derived from the routing data key, so S3 sees neither
the Message-ID nor the recipients. Before delivery starts the record marks the recipients being
tried `unknown`; afterwards it holds their outcomes. A record is kept `SENT_RETENTION_DAYS`
(default 90) after its last write, which must be longer than a coordinator restore can reach
back, so its backup bucket must expire old versions sooner. Retries are answered from the
record across reboots, as within one boot. If the edge stopped mid-send, the recipients stay
`unknown` and a retry is 409 `send_in_doubt`: the edge won't send it again, and a new
Message-ID is a new message. If the record can't be written, nothing is sent (503).

- `POST /sent/query`, signed by the address key, body `{"message_ids": ["<id@host>", ...]}`
  (1 to 100; brackets optional). Answers `{"records": [...]}` in the order asked, each
  `{"message_id", "state", "sha256", "first_at", "updated_at", "results": [{"recipient",
  "status", "detail"}]}`. `state` is `none` (no record), `in_progress`, `in_doubt`, `retryable`
  (some recipient `temporary`; posting the same bytes again re-attempts only those) or `done`
  (each `sent` or `permanent`). `sha256` is of the message bytes as posted.

**Lapse hold** (decision 11). When an account's past_due grace ends, the coordinator pauses
each enrolled worker for lapse. A worker paused for lapse can't send (`/send` 403, as for an
expired entitlement), but SMTP keeps accepting its mail (held, in its store as usual) until the
entitlement's expiry plus 30 days, and only then answers 550. Without the pause, an expired
entitlement bounces at once. The hold counts from the expiry, so setting the pause again can't
stretch it. Reads still work, so the account can export. `GET /mail` adds `"lapsed": true` and
`"hold_until"` (unix; 0 if the entitlement has no expiry) for a worker paused for lapse.

- `POST /coordinator/lapse`, signed by the current coordinator key with `Fount-Generation`,
  body `{"mailbox_id": "<hex>", "lapsed": true|false}`. The worker must be enrolled (else 409
  `not_coordinated`). Answers `{"mailbox_id", "lapsed", "hold_until"}`.

**Address signing key rotation** (decision 25). Removing a team admin who held a worker's
address key rotates it. It's the coordinator's call, since the old key is the one revoked; the
new key proves it's held. Only the address signing key changes (not the mailbox, owner-change
or passkey keys). From the next request on, the old key gets 401 on every address-key route,
`/send` among them.

- `POST /coordinator/signing-key`, signed by the current coordinator key with
  `Fount-Generation`, body `{"mailbox_id": "<hex>", "signing_key": "<base64 Ed25519 public
  key>", "proof": "<base64 signature>"}`, where `proof` is the new key's signature over
  `"fount-mail-edge/v1/signing-key\x00" || mailbox id (32 bytes) || new key (32 bytes)`. The
  worker must be enrolled (409 `not_coordinated`); a bad proof is 403; the current key again
  is 409. Answers `{"mailbox_id", "signing_key_sha256"}` (hex).

**Key custody on an enrolled mailbox** (security review 2026-11-19, H1 and M1). Once a
mailbox is enrolled, the coordinator is its only authority. Enrolling drops the mailbox's
owner-change key and passkey, and on an enrolled mailbox `POST /recover`, `POST /pause` (after
the passkey verifies), `PUT /routing` answers 409 `coordinator_only`,
whatever key signs them. `POST /address` named under an enrolled mailbox still takes the
mailbox key, with no `Fount-Generation`: the mailbox key stays with the device that made the
handle so it can add more workers under it, and a new address is its own record with its own
keys, so it gives that device nothing over the enrolled one (an address already taken is 409).
The coordinator acts through its own routes, each
signed by the current coordinator key with `Fount-Generation` and refusing a worker that isn't
enrolled (409 `not_coordinated`):

- `POST /coordinator/decryption-key`, body `{"mailbox_id": "<hex>", "decryption_key": "<base64
  X25519 public key>"}`. Mail stored from then on seals to the new key; mail already stored stays
  sealed to the old one, which the coordinator keeps. The current key again is 409. Answers
  `{"mailbox_id", "decryption_key_sha256"}`.
- `POST /coordinator/routing`, body `{"mailbox_id": "<hex>", "version", "owners", "signers", "proofs",
  "senders"}`, checked and answered as `PUT /routing`. `senders` (optional) lists the owners that
  are added senders: owners for mail in every respect, but never sent owner notices, so a firm's
  clients don't learn each other's addresses. Each must be in `owners` (400 otherwise); missing
  or empty makes every owner a full owner. Each write sets every listed owner's flag.
- `POST /coordinator/pause`, body `{"mailbox_id": "<hex>", "paused": true|false}`: the same
  pause as `POST /pause`. Answers `{"mailbox_id", "paused"}`.

**Removing a worker address** (fount launch-plan X4). A deleted worker's address leaves the live
records: it stops resolving (RCPT 550), its keys sign nothing, and it stops counting toward the
500 workers a handle may have. A tombstone stays, holding the handle it was under, its last mail
sequence and when it went. Only the same handle can name the address again (`POST /address`
checks the handle), and only 30 days later, the mail retention, so mail held for the old worker
has expired by then; before that it's 409. The new worker's sequence carries on from the old
one, so their message, expiry and gap records never collide. A handle's own address is never
removed (409 `handle`): it holds the license's mailbox key and owners, and a released handle
isn't reissued. A handle keeps at most 5,000 tombstones; naming a removed address again reuses
its own. Removing an address already removed is 200, so a lost answer is safe to retry.

- `POST /address/remove`, signed by the mailbox key, body `{"mailbox_id": "<hex>"}`.
  `Fount-Key-Id` may be any address under the handle, or the removed address itself (a
  tombstone resolves to the handle's current mailbox key, for this route only). An enrolled
  worker is 409 `coordinator_only`; an address under another handle is 404, as one that doesn't
  exist. Answers `{"mailbox_id", "removed": true}`.
- `POST /coordinator/remove`, signed by the current coordinator key with `Fount-Generation`,
  same body and answer. The worker must be enrolled (409 `not_coordinated`).

**Team invites** (decision 26). `/send` goes only to a worker's proven owners, and someone being
invited isn't one yet. So the coordinator mails an invite from a worker's address on its own
route, where its generation key stands in for the owner proof. The edge keeps it narrow: the
worker is enrolled, neither paused nor lapsed, the From is the worker's own address, exactly one
recipient (To and Cc together) outside the mail domain, one `text/plain` part (or no
Content-Type), at most 64 KiB, and at most 20 invites per worker per day, apart from its sending
limits (per enclave, like every limit, so a reboot refills it). An invite goes through the same
sent records as `/send`, marked `"kind": "invite"`, so the worker's `POST /sent/query` finds it
(its records carry `kind`) and a retry is answered from the record. The worker's own keys can't
call it, so `/send` to a non-owner is refused as before.

- `POST /coordinator/invite`, signed by the current coordinator key with `Fount-Generation`,
  body `{"mailbox_id": "<hex>", "message": "<base64 RFC 5322 message>"}`. Answers `/send`'s
  `{"results": [...]}` and its refusals, and also 400 `invite_refused` (not an invite's shape),
  429 `invite_limit` with `Retry-After` (the day's invites are spent), 409 `not_coordinated`. A
  refused invite leaves no record. These codes are stable: Desktop offers "Copy the link" on any
  refusal.

**Changes feed.** One coordinator watches all its workers in one request instead of polling
each. Every write of the routing object bumps its version, and each mailbox record keeps the
version of the last write that changed it: new mail (its sequence), pause, lapse, keys, owners,
entitlement, enrollment. Both live in the routing object, so the feed survives reboots and is
the same from any edge instance. A cursor is `<epoch hex>.<version>`; a restore from backup
picks a new epoch, so a cursor from before it (or from ahead of the object) answers
`reset: true` and lists from the start. Message deletions (void, expiry) aren't changes.

- `POST /coordinator/changes`, signed by the current coordinator key with `Fount-Generation`,
  body `{"cursor": "<from the last page, or empty>", "limit": n}` (default 500, max 1000).
  Answers `{"changes": [{"mailbox_id", "changed", "sequence", "paused", "lapsed"}],
  "cursor", "more", "reset"}`, enrolled workers only, oldest change first. One write that
  changed several workers isn't split across pages, so a page can run past `limit`. Pass
  `cursor` back; `more` says another page is waiting now.

## §9 Stored messages

The object is `FME1` version 3 (`internal/store/message.go`). Inside the encryption are the
envelope, the sender check's JSON, and the raw message. The check needs no signature of its own:
the object's signature covers the ciphertext, and the version is in the HPKE AAD. Readers still
read versions 1 and 2, which have no check.

Each message is signed by that boot's attested signing key, and the boot's key is published
under `GET /boots/{id}`, so the broker can check a message after that enclave is gone. Each
mailbox has a sequence counter, so a missing number shows withheld or lost mail. The edge writes
a signed record for a number it spent without storing a message.

**Planned, not built:** the edge storing each mailbox's signed key chain and refusing any key
not on it, read paths for the key and boot logs, and the broker checking them. Until then, a key
swap isn't detectable, and nothing here claims it is.

## §17 Release approval

The vaults hand the keyset to any release of this repo at or above their `EDGE_MIN_TAG`, as soon
as it's published. So **the tag push is the approval**:

- Only org admins can push a `v*` tag, under a GitHub ruleset.
- *Tinfoil Release* checks the tag is on `main` and the config is filled in, then measures and
  publishes it.
- Releases are public. Fount's watcher will email on every release of either repo, once it's
  deployed, which it isn't yet. That's detection, not prevention.
- To retire a release, raise `EDGE_MIN_TAG` in a vault release.

Anyone can check a release with `scripts/verify-release.sh vX.Y.Z`. It rebuilds the image at the
tag, compares it with every digest pinned in the config, and checks the live enclave's
attestation against that tag, and it fails if any check can't run. No scheduled job runs it yet.
