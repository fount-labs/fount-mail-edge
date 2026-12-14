# Restoring routing data

`edge/routing/current` is the only copy of every mailbox's keys and sequence counter that
the edge reads. Each change is also written, signed, to the routing backup bucket, where S3
keeps every version for 90 days.

Restore only when the live object is lost or corrupt. A restore that uses anything but the
newest backup undoes every mailbox, key rotation, and owner change made since.

## Before you start

You need the operator key, and read access to the backup bucket, which the edge doesn't
have. Only the edge holds `ROUTING_DATA_KEY`, so it does the restore itself, on a request
`edgectl` signs. The backup is already encrypted, so sending it to the edge reveals
nothing.

## Steps

1. **Pick a backup and download it.**

   ```sh
   aws s3api list-object-versions --bucket fount-mail-routing-backup-<account> --prefix routing/current
   aws s3api get-object --bucket fount-mail-routing-backup-<account> --key routing/current \
     --version-id <version> /tmp/routing-backup
   ```

2. **Verify it.** This writes nothing.

   ```sh
   go run ./cmd/edgectl restore -edge <edge host> -operator-key operator.key -backup /tmp/routing-backup
   ```

   Check that the mailbox count, sequence total and `coordinator_generation` look right.
   The edge checks the backup's signature against the first version of `boots/<boot id>`
   in the Object Lock boot log, which no one can change or delete within its retention.
   It never takes a boot record from the mail bucket or from `edgectl`, so someone with
   the operator key and the mail bucket can't sign a backup of their own. A backup older
   than the boot log's retention can't be verified, and isn't restorable.

3. **Work out the skip.** If this isn't the newest backup, its counters may be below numbers
   already issued. Reusing a number is worse than a gap, so skip past them with
   `-skip-sequences`, using more than the number of messages that could have arrived since
   the backup. Every mailbox then shows a gap the edge can't explain, so tell the broker's
   owner to expect it.

4. **Install it.** What the edge accepts depends on its state, which `edgectl status` shows
   as `routing`:

   - `no-routing-object`: it writes the backup and finishes booting.
   - `routing-unreadable`: the object won't decrypt. Add `-replace`; it overwrites the
     object, then finishes booting.
   - `serving`: it refuses (409). An edge serving a readable object is never restored
     under: that let the operator key alone roll back live state. If the live object is
     readable but wrong, delete `edge/routing/current` in the mail bucket with your AWS
     credentials, and restart the edge's container. It boots to `no-routing-object`.

   ```sh
   go run ./cmd/edgectl restore -edge <edge host> -operator-key operator.key \
     -backup /tmp/routing-backup -write [-replace] -skip-sequences <n>
   ```

   The write is conditional, so it stops if anything changed the object in the meantime.
   When it replaces an unreadable object nothing can be kept from it. When it replaces a
   readable one (only possible from outside the edge), it keeps that object's coordinator
   if its generation is later than the backup's. A restore into an empty bucket takes the
   backup's coordinator, which may be one the vault has since retired. The edge verifies
   its certificate again on load, but can't tell it's old (see docs/ROLLBACK.md). If the
   broker's coordinator has moved on, it presents its newer certificate, and the edge
   takes it.

5. **Check it.** Wait for `edgectl status` to show `serving`. Check that `RCPT` works for a
   known address, and that the next message gets the expected sequence.

## Drill

Rehearse this before real mail, and after any change to the routing format. Use a scratch
deployment with its own bucket, so the live object is never at risk.
