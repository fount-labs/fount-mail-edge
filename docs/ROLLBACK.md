# Routing rollback and the vault counter

**Status: design, not built.** This note is the plan for the counter that would close the
rest of security review 2026-12-14, H1. It mirrors the Cloud vault's coordinator counter
(fount-mail-vault `docs/COORDINATOR-COUNTER.md`, "the counter doc" below), which is built.

## The gap

`edge/routing/current` holds every mailbox's keys, owners, sequence counter and the
coordinator's generation. It's sealed with `ROUTING_DATA_KEY`, so no one outside the edge can
write a new one. Anyone who can write to the mail bucket can still put back an *old* one. S3
doesn't stop it, and the edge can't tell. The running edge refuses a lower `version` than it
holds (`ErrRolledBack`), but the next boot loads whatever is there. That undoes key rotations,
owner removals and decryption-key changes, and reuses sequence numbers.

v0.16.0 narrows it:

- a restore is verified against the boot's record in the Object Lock boot log, never one the
  operator sends or one under `edge/boots` (`internal/operator/routing.go`, `bootRecord`);
- a restore never replaces an object a serving edge can read;
- a restore keeps the later of the replaced object's and the backup's coordinator
  (`routing.Restore.Apply`);
- the coordinator's certificate is verified again on every load, so a rolled-back object
  can name only a coordinator the vault once certified (`docs/DESIGN.md`, "Generations").

A rolled-back object can still name an *older* certified coordinator, and older keys and
owners. Only state held outside the bucket can show that the object went back. That's the
counter.

## What the vault counts

There's one register per deployment, held by the mail vault pair:
`(generation, count, state_digest, writer)`. This is the counter doc's register at version 2.

- **generation**: moved on by every edge boot (below). It fences the edge before it.
- **count**: the routing object's *security sequence*, a new `Data` field. The edge moves it
  on with every change to what the gap above lets an attacker undo:
  - mailbox create or delete;
  - a key or decryption-key change;
  - an owner, signer or allowed-sender change;
  - entitlement or pause changes;
  - a coordinator advance or enrollment;
  - a restore.
- **state_digest**: SHA-256 over a fixed encoding of the security fields of every mailbox and
  the coordinator, at that count. It leaves out sequence counters, notices, cursors and
  `Epoch`.

Sequence counters are deliberately not counted. Counting them would put a vault round trip
on every inbound message, with both vaults needed, so mail would stop whenever a vault
restarted. Instead, a boot whose object is at the vault's count but behind on `version` skips
every counter by a fixed margin, as a restore does with `-skip-sequences`. The broker already
reads a gap as "mail may be missing", and never sees a number twice.

## The wire calls

These are the counter doc's calls, under an edge path, on the mail pair:

| Call | Where | Notes |
|---|---|---|
| boot | `wire.PullBoot` on the keyset pull | The edge sends its per-boot signing key as `coordinator_key` and the boot proof. The vault answers a generation certificate for it, signed by the mail pair's own authority (an `EDGE_GENERATION_AUTHORITY_KEY`, not the coordinator's). |
| `load` | `POST /edge/counter` `{op, nonce, v: 2}` | Unauthenticated, answered with the authority's signature bound to the nonce. |
| `cas` | `POST /edge/counter` `{op, nonce, v: 2, generation, prev, next, state_digest, signature}` | Signed by the boot's key, over the counter doc's v2 cas message with an `edge` label in place of `coordinator`. |

The results and HTTP codes are the counter doc's (`stale_generation`, `bad_signature`,
`no_generation`, `count_mismatch`, unsigned 503 for "retry"). Replication, the
both-vaults-up rule, the rate limit and the "both vaults lost" floors are the same code, with
the mail pair in a new `EDGE_COUNTER_MODE`. The edge pins the authority key in its measured
config, as it pins `COORDINATOR_AUTHORITY_KEY` today.

## Boot

1. The edge pulls the keyset with a boot, and gets its generation certificate.
2. It loads the routing object, then `load`s the register:
   - the object's security sequence and digest equal the register's: it serves.
   - the object is exactly one ahead, and the register's writer is an earlier generation:
     the last boot wrote and died before its cas. The new edge does the cas itself, then
     serves.
   - anything else: the object is behind, ahead by more, or a different state at the same
     count. The state is `routing-rolled-back`, and it doesn't serve. This is like
     `routing-unreadable`, and only an operator restore leaves it.
   - vaults unreachable: it waits, retrying, and doesn't serve, as the coordinator does.
     Mail queues at senders.
3. While serving, every security change is a write, then a cas from `count` to `count+1`
   with the new digest. The change is answered (to the broker, the Device API, the operator)
   only after the cas. A `stale_generation` means a newer edge has booted: this one stops
   mail and exits, as a retired coordinator does.

A held upgrade candidate must not boot a generation, or it would fence production before
promote. It pulls without `coordinator_key`, as the broker's restore dry run does, loads the
register read-only, and boots its generation on its first `/ready` after promote. Whether
Tinfoil lets the edge tell held from promoted is the open question. Without that, the
candidate boots on the first gateway connection, which only reaches a promoted instance.

## Restore

A restore installs an old object on purpose. With the counter, `Restore.Apply` sets the
installed object's security sequence to the register's `count + 1`, computes its digest, and
does the cas as part of the restore. So a restore is visible: the count jumped and the
digest is the backup's. It can never move the count back. The operator key alone still
can't restore over a serving edge. With the counter, deleting the object in S3 no longer
helps either: the edge boots to `routing-rolled-back`, not `no-routing-object`, whenever the
register's count is above zero. Leaving that state needs the operator's signed restore,
which the vault then counts.

## Rollout

1. fount-mail-vault: `EDGE_COUNTER_MODE`, the `/edge/counter` paths, edge boots in
   `PullBoot`, a generating release for the mail pair's authority.
2. The mail pair, held then promoted one vault at a time (the counter doc's rule), with
   `EDGE_MIN_TAG` unchanged, so older edges still pull without booting.
3. An edge release that boots, counts and checks, with `GENERATION_FLOOR` and `COUNT_FLOOR`
   at 0 and the first boot's cas from 0 to the live object's sequence.
4. Raise the mail pair's `EDGE_MIN_TAG` to that release, so no edge that skips the check
   can pull the keyset.
