# Operations

## Before recording anyone

The software enforces some of this and cannot know the rest. Settle these with
counsel and, where they exist, employee representatives:

- **Legal basis and notice.** Employees must be told what is recorded, why, for
  how long and who sees it. The *My data* page states what the software does;
  your notice must agree with it.
- **Impact assessment.** The policy page asks for its reference.
- **Scope.** Company-managed devices only. Do not enroll personal ones.
- **Cross-border storage.** Decide where the database and text store live.
- **Who holds which role.** Administrator, security and auditor should be three
  different people. The console flags unusual access but cannot prevent collusion.

## Backend

1. Create the `saiph-server` user, a database it owns, and
   `/etc/saiph/server.toml` from `packaging/server.toml`.
2. As that user, `saiph-server init`. It creates the keys, once.
3. Back up the key directory now, offline (see [Keys](#keys)).
4. `saiph-server create-user you@example.com --role admin` prints a password.
   Create the security and auditor accounts from the console.
5. Start `packaging/linux/saiph-server.service`.
6. Put a TLS-terminating proxy in front of the console port and keep the `Host`
   header. Sign-in needs HTTPS (or `localhost`). Expose the console only on the
   internal network. The gateway port, 8443, does its own mutual TLS: pass it
   through as plain TCP.

For S3 or MinIO, set `content_store = "s3://bucket/prefix"` and the usual
`AWS_*` variables, with `AWS_ENDPOINT` for MinIO. Text is encrypted before it is
stored there. Turn bucket versioning off, or deletion will not delete.

## Devices

Create an enrollment token under *Devices*. It is limited by count and time.

**Linux.** Install `saiph-agent`, `gateway-ca.pem` from the backend's key
directory, and the files in `packaging/linux`:

| File | To |
|---|---|
| `saiph-agent.service` | `/usr/lib/systemd/system/` |
| `redirect.nft` | `/usr/share/saiph/` |
| `sysusers.conf`, `tmpfiles.conf` | `/usr/lib/sysusers.d/saiph.conf`, `/usr/lib/tmpfiles.d/saiph.conf` |
| `agent.toml` | `/etc/saiph/` |
| `ca-environment.sh` | `/etc/profile.d/saiph-ca.sh` |

Run `SAIPH_ENROLL_TOKEN=… saiph-agent enroll` as the `saiph` user, add
`/var/lib/saiph/interception-root.pem` to the system trust store
(`update-ca-certificates` or `update-ca-trust`), then enable the service.

**Windows.** Sign `saiph-agent.exe`, put `gateway-ca.pem` and
`packaging/windows/install.ps1` beside it and run the script elevated, with
`-Gateway` and `-Token`. Neither has been run on a real Windows machine yet:
start with one test device. Build on Windows with `cargo build --release -p
saiph-agent`.

**Browsers.** Set these by group policy, or capture will have gaps:

- Disable Encrypted Client Hello. With it, transparent mode sees no host name
  and passes the connection through.
- Disable QUIC where the firewall rule is not used, as on Windows.
- Firefox: `security.enterprise_roots.enabled`, so that it uses the system's
  trust store.

## Going live

1. *Collection policy*: enter the notice, its date and the assessment. Leave
   recording off.
2. *AI services*: approve the services the company allows. All start as not
   approved. Stop the ones you do not want to record.
3. *People*: import the directory as CSV. OS accounts are matched to people by
   the part of the email before `@`; match the rest by hand.
4. Turn recording on for a pilot group: enroll only their devices.
5. **Check each parser against real use** (*AI services*, "Read correctly")
   before relying on any number. The bundled mappings were written from known
   formats, not recorded traffic.

## Keys

The key directory holds everything that cannot be recreated.

| File | If lost | If leaked |
|---|---|---|
| `interception-root.key` | Devices cannot renew; reissue and redistribute the root | Attackers can impersonate any site to every device. Remove the root from all trust stores at once |
| `gateway-ca.key` | No new devices or renewals | Attackers can pose as the gateway and receive redacted events |
| `policy.key` | Policy can never change; re-enroll every device | Attackers can change what is recorded |
| `content.key`, `queue.key` | Stored text is unreadable | Stored text is readable |
| `pseudonym.key` | People already known keep theirs; a new key serves new people | Pseudonyms can be computed from person ids |
| `audit.key` | The log can no longer be verified | The log can be forged |

They are plain files readable by the service user. Keep the disk encrypted. A
hardware module or key service is not supported yet; `keys.rs` is the one place
that reads them.

Device certificates renew by themselves. The gateway's own lasts 825 days.
Renew it in the key directory, then restart the server:

```sh
openssl req -new -key gateway.key -subj "/O=Saiph/CN=Saiph gateway" -out gateway.csr
printf 'subjectAltName=DNS:saiph-gateway.example.com\nextendedKeyUsage=serverAuth\n' > gateway.ext
openssl x509 -req -in gateway.csr -CA gateway-ca.pem -CAkey gateway-ca.key \
  -days 825 -extfile gateway.ext -out gateway.pem
```

## Watching it

| Sign | Meaning |
|---|---|
| A device is *Silent* | Off, or its agent was stopped or removed. Capture has a gap |
| *Lost* is not zero | Its offline buffer filled up |
| *Passed through* lists a host | An app there pins certificates and is not recorded |
| "Read correctly" falls | The service changed its format. Update its mapping |
| "The log was tampered with" on the audit page | Preserve the database and compare it with the service logs |

`saiph-server verify-audit` checks the log from a shell and is worth a daily
timer. Send the service logs to a system that database administrators cannot
edit; they hold the number and hash of every audit entry, which is also how to
notice that the newest entries were removed.

Back up PostgreSQL and the text store, and expire the backups within the
retention period. Otherwise deleted data lives on in them.

## If something breaks

- **An app fails behind the agent.** `saiph-agent status` shows whether its host
  is intercepted. Command-line tools often need the variables from
  `ca-environment.sh`. Pinned apps recover after two failed attempts.
- **Stop recording everywhere.** Turn it off in the policy. Devices follow at
  their next contact, within the heartbeat interval.
- **Stop one device.** *Revoke* it. It stops recording at its next contact and
  keeps relaying. To remove it at once, stop the service: the redirect goes with
  it.
