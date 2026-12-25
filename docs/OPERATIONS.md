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
  different people. The console flags unusual access but cannot prevent
  collusion. Where an administrator must not see usage at all, give them the
  role *Operator* and keep *Administrator* for emergencies.

## Backend

### With Docker

```sh
scripts/up.sh saiph.example.com
```

This needs Docker with Compose, 4 GB of memory and about 6 GB of disk while
building, and a name that people and devices reach the server by. It builds the
server and the agents, starts them with PostgreSQL and an HTTPS proxy, and
prints a link for creating the administrator. The link works once. Without a name it runs on this computer
only, at `http://localhost:8080`.

| Port | For | Open it to |
|---|---|---|
| 443, 80 | The console | The internal network |
| 8443 | Devices, over mutual TLS | Wherever the devices are. Do not put a proxy in front that ends TLS |

If the name is public, the console gets a trusted certificate by itself.
Otherwise browsers warn about it; `packaging/docker/Caddyfile` says how to use a
certificate of your own.

Settings are in `packaging/docker/server.toml`, passwords in `.env`. After a
change: `docker compose up -d --force-recreate server`.

To update: `git pull && scripts/up.sh`. Then let the new agent through under
*Devices* (see [Updating](#updating)), and last accept the new list if *AI
services* offers one: older agents only guess at formats they do not know.

Back up the keys now, offline (see [Keys](#keys)):

```sh
docker compose cp server:/var/lib/saiph-server/keys ./saiph-keys
```

### Without Docker

1. Create the `saiph-server` user, a PostgreSQL database it owns, and
   `/etc/saiph/server.toml` from `packaging/server.toml`.
2. As that user, `saiph-server init`. It creates the keys, once. Back them up.
3. Put the agent programs into `/usr/share/saiph/agents/linux-x86_64/saiph-agent`
   and `/usr/share/saiph/agents/windows-x86_64/saiph-agent.exe`. The `Dockerfile`
   shows how to build and extract them.
4. Start `packaging/linux/saiph-server.service`. Its log has the link for
   creating the administrator.
5. Put an HTTPS proxy in front of the console port and keep the `Host` header.
   Sign-in needs HTTPS (or `localhost`).

### Text in S3

Set `content_store = "s3://bucket/prefix"` and the usual `AWS_*` variables, with
`AWS_ENDPOINT` for other stores that speak S3. Text is encrypted before it is
stored there. Turn bucket versioning off, or deletion will not delete.

### Company sign-in

Register an application at the identity provider (Microsoft Entra, Google,
Okta, Keycloak or any other with OpenID Connect), allow the address
`https://saiph.example.com/sso/callback`, and fill in `[sso]`. Console accounts
are matched by email. Anyone else who is in the directory gets an employee
account, which shows only their own data.

### Alerts and summaries

Under *Reports*, set a webhook (Slack, Mattermost, Google Chat), email
addresses, or both. Email needs `[smtp]`. Messages name pseudonyms and kinds of
data, never people or text.

### Topics by a language model

Topics come from word lists unless `[classifier]` names a model with an
OpenAI-compatible address. It receives redacted prompts. Prefer one that runs
inside the company, such as vLLM or Ollama. If it fails, the word lists take
over. `share = 20` sends it only a fifth of the texts.

## Devices

*Devices → Add devices* gives one command for Linux and one for Windows. Each
works for as many devices and days as you choose. For Intune, SCCM, Ansible or
an image, download the same package as a file and run its installer as root or
Administrator. Running it again updates the agent and keeps its identity.

### Groups

Every device is in the group *Pilot*, *Early* or *Everyone else*. You choose it
when you create the command, and move devices later on the same page. The groups
decide who gets a change first:

| Change | Where |
|---|---|
| Recording | *Collection policy*, "Which devices record" |
| Blocking | *Collection policy*, "Which devices block" |
| A new agent | *Devices*, "Update the pilot group" |

### Updating

After the server is updated, *Devices* shows the new agent and three steps: the
pilot group, the early group, everyone. Devices of a group that you let through
fetch the update at their next contact, install it and report back. One that does
not reach the server within 90 seconds of updating installs the old version again,
and the page says why. *Hold the update back* stops devices that have not started.
Devices that have the update keep it.

This means that **the server can install programs on every device**. Whoever
controls it, or `policy.key`, controls the devices. If you would rather use Intune,
Ansible or your own packages, delete `release-key` from `/usr/share/saiph` or
`C:\Program Files\Saiph` after each run of the installer. The device then takes no
updates from the server, and the page counts it among those that cannot update
themselves.

Agents from before version 1.0 cannot update themselves. Run the installer once
more on those devices.

**Browsers.** Some sites, claude.ai among them, turn away anything between them
and the browser. The agent then lets the connection through unread, and a small
extension records the conversation from inside the page. The installers add it
to Chrome, Chromium, Edge and Brave through the policy
`ExtensionInstallForcelist`. Four things to know:

- On Windows, Chrome and Edge accept it only on managed computers: joined to a
  domain, or enrolled in Entra or in the browser's own cloud management.
- If you set that policy yourself, the browser may use only your list. Add the
  entry that `saiph-agent extension` prints, run as root or Administrator. It
  differs on every device.
- Firefox takes only extensions signed by Mozilla, so there these sites work but
  are not recorded. The same goes for private windows in every browser.
- An open page keeps the version it was loaded with until it is reloaded.

**Linux.** x86_64 with systemd and glibc 2.28 or newer: Debian 10, Ubuntu
20.04, RHEL 8, Fedora, Arch, openSUSE. `install.sh` adds the service, the
firewall redirect, the inspection certificate, and policies for Chrome,
Chromium, Edge, Brave and Firefox. Browsers from Flatpak do not read these.

**Windows.** Windows 10 or Server 2019 and newer. `install.ps1` adds the service
`SaiphAgent`, which has no rights beyond its own folder, and `SaiphOwner`, which
only tells it whose program made a request. It also adds the inspection
certificate and a proxy script that sends only the catalogued AI services
through the agent. Command-line tools are left out unless you add
`-CommandLineTools`. Sign `saiph-agent.exe` before a wide rollout, or security
software may stop it.

**Removing it.** `/usr/share/saiph/uninstall.sh`, or `uninstall.ps1` in
`C:\Program Files\Saiph`. Then *Revoke* the device in the console.

## Going live

1. *Collection policy*: enter the notice, its date and the assessment. Leave
   recording off.
2. *AI services*: approve the services the company allows. All start as not
   approved. Stop the ones you do not want to record.
3. *People*: import the directory as CSV. OS accounts are matched to people by
   the part of the email before `@`; match the rest by hand.
4. *Detection rules*: add names of projects, customers and products that should
   raise an alert.
5. Enroll all devices, a few of them in the group *Pilot*. Turn recording on
   for the pilot group.
6. Try each service once in a browser on a pilot device, signed in as an
   employee would be.
7. **Check each service against real use** (*AI services*, "Read correctly")
   before relying on any number. Most mappings were written from known formats,
   not recorded traffic, and services change without notice. Those marked
   *Provisional* are a best guess.
8. *Redaction check*: read a hundred texts and mark what was left in. This tells
   you what your notice may promise. Repeat it every few months.
9. Extend recording to the early group, then to all devices.
10. Turn on blocking the same way, if you want it. Tell employees first.

## Blocking

*AI services → Block* keeps people from a service. They see a page that says so,
refers to your notice and names the services you approved. *Collection policy →
Stop messages and files that contain a password or key* stops the message, and
the person can remove the password and send it again.

- Both work only while recording is on, and only where the agent or the extension
  sees the traffic. For a service that must be unreachable, use your firewall as
  well.
- Blocking a service does not undo what was recorded.
- *Data exposure* counts what was stopped. It raises no alert, because nothing
  left the company.
- A message is let through if it cannot be read, for example because it takes
  longer than ten seconds to arrive. AI use never waits for a broken agent.

## When a service is no longer read

*AI services* shows "Read correctly" for each one. If it falls:

1. Update Saiph if there is a new version, and accept the new list.
2. Otherwise open the service. *Mapping* says which addresses are conversations
   and where the text is in them.
3. In a browser, open the developer tools, send a message, and copy the request
   and the answer from the network tab into *Try it on a sample first*.
4. Correct the mapping until the right question and answer appear, say what you
   changed, and publish. Devices follow within the heartbeat interval.

A corrected mapping is yours: updates of the list leave it alone. *Go back to the
built-in mapping* undoes that.

## Keys

The key directory holds everything that cannot be recreated.

| File | If lost | If leaked |
|---|---|---|
| `interception-root.key` | Devices cannot renew; reissue and redistribute the root | Attackers can impersonate any site to every device. Remove the root from all trust stores at once |
| `gateway-ca.key` | No new devices or renewals | Attackers can pose as the gateway and receive redacted events |
| `policy.key` | Policy can never change and agents can no longer be updated from the console; re-enroll every device | Attackers who also stand in for the gateway can change what is recorded and install programs on devices |
| `content.key`, `queue.key` | Stored text is unreadable | Stored text is readable |
| `pseudonym.key` | People already known keep theirs; a new key serves new people | Pseudonyms can be computed from person ids |
| `audit.key` | The log can no longer be verified | The log can be forged |

They are plain files readable by the service user. Keep the disk encrypted. A
hardware module or key service is not supported yet; `keys.rs` is the one place
that reads them.

Device certificates renew by themselves, and the gateway's own is made anew at
each start.

## Watching it

| Sign | Meaning |
|---|---|
| A device is *Silent* | Off, or its agent was stopped or removed. Capture has a gap |
| *Was stopped* | The computer ran without its agent for a while and nothing was recorded. An administrator of that computer can do this |
| *Update failed* | The device went back to the version before. The line below says why |
| *Lost* is not zero | Its offline buffer filled up |
| *Passed through* lists a host | An app there pins certificates, or the site refuses the agent. Only the browser extension records it |
| "Read correctly" falls | The service changed its format. See [When a service is no longer read](#when-a-service-is-no-longer-read) |
| *AI services* offers an update | A new version of Saiph knows more services or formats. Nothing changes until you accept |
| "The log was tampered with" on the audit page | Preserve the database and compare it with the service logs |

`saiph-server verify-audit` checks the log from a shell and is worth a daily
timer. Send the service logs to a system that database administrators cannot
edit; they hold the number and hash of every audit entry, which is also how to
notice that the newest entries were removed.

Back up PostgreSQL and the text store, and expire the backups within the
retention period. Otherwise deleted data lives on in them.

With Docker: `docker compose exec db pg_dump -U saiph saiph` and the volume
`saiph_data`, which holds both the keys and the text.

## If something breaks

- **Nobody can sign in.** `saiph-server reset-password you@example.com` prints a
  new password. With Docker, put `docker compose exec server` in front.
- **An app fails behind the agent.** `saiph-agent status` shows whether its host
  is intercepted. Command-line tools often need the variables from
  `ca-environment.sh`. Pinned apps recover after two failed attempts.
- **A site asks whether you are a robot, again and again.** The agent steps
  aside when Cloudflare asks. If another kind of check appears only with the
  agent, stop recording that service and report it.
- **A message is stopped that should not be.** Something in it looks like a
  password. *Detection rules* lists what counts. Turning the check off in the
  policy reaches devices at their next contact.
- **Stop recording everywhere.** Turn it off in the policy. Devices follow at
  their next contact, within the heartbeat interval.
- **Stop one device.** *Revoke* it. It stops recording at its next contact and
  keeps relaying. To remove it at once, stop the service: the redirect goes with
  it.
