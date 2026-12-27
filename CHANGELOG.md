# Changelog

Notable changes to drydock. Versions follow [semantic versioning](https://semver.org/); release images are tagged `X.Y.Z` and `X.Y` (see [docs/development.md](docs/development.md#releases)).

## Unreleased

### Security
- A restore refuses an archive whose container settings spell a checked field in another case (`privileged`). Docker applies such a field, but the plan showed no flag for it, so an admin with a crafted archive could get past the superadmin check and the host-path denylist.
- Viewers and operators no longer see the address in an SSH host's connection error: not on the host's containers page, the Images page, or a run's page, nor after an action on containers. Runs from before the upgrade keep the text they have.

### Fixes
- A backup no longer fails when Docker takes over a minute to start sending an image: drydock waits up to 10 minutes for the next part of an answer during a run.
- A backup fails when Docker sends only part of a volume, bind mount, or image, instead of ending as done with an archive a restore refuses. Sockets, FIFOs, and device files are left out with a line in the run log; one of them made the whole archive impossible to restore.
- An image whose tag has moved to a newer one is saved itself, not the newer image under its name. An image scope backup fails when the image is gone. Backups of images made while the tag pointed elsewhere hold the wrong image: back those containers up again.
- An update keeps the command of a container that has its own entrypoint.
- A policy for every stack goes on past a stack it cannot plan, and lists it.
- Updates fail less often when a registry limits requests (HTTP 429, `toomanyrequests`): a run keeps the answers it got instead of asking again right before it updates, a limited pull is tried again, and a policy for every stack tries limited lookups again too.
- A policy's backup first counts as failed when its job no longer backs up what the policy updates.
- An overwrite restore checks that the containers it refers to exist before it replaces any data, and warns when it would cut another container off from its network. A skipped directory that other containers use no longer blocks a restore.
- A container's recovery during an update, and a crash soon after a restart, are alerted.
- A host cannot be deleted while an update or restore runs on it, and saving a host without a connection change no longer cuts off its runs.
- Restores in the bell and the activity feed link to their run instead of a missing page.
- Forms that need a recent password ask for it before you fill them in, and changing only the security setting of an email target is no longer ignored.
- Lists that refresh by themselves wait while you use the keyboard in them or an action runs. Going back keeps favourites and folded menus, and the "Settings saved" note goes away.
- An IPv6 address works in `DRYDOCK_BASE_URL`.
- The dashboard's failure count and "Needs attention" include failed updates and restores, not only backups, and the count links to exactly the runs it counts.

### New features
- The Users page shows when each user was last active, to the hour. A page that only refreshes by itself does not count.
- Prune images on a schedule: every day, on chosen days, weekly, or monthly, on every enabled host, untagged images or every unused one. Off by default (**Admin > Settings**).

### Improvements
- Opening the notification bell marks its notifications as read. What came after the page was loaded stays unread.
- "Needs attention" on the dashboard has **Dismiss all** when it lists several runs you can dismiss.
- The page of an update policy's run links to the policy and to the stack or container it updates.
- Everything drydock does on an SSH host behind a slow link takes fewer round trips, and the live status reads several containers at once, so the page answers sooner after a start, stop, or restart.
- Images due for a security scan are scanned together again, instead of in more and more separate passes a day, each with its own database update.

## 0.5.0 (2026-12-21)

**Upgrading:** this version adds a table of image scans, a scan interval, and a notification target for alerts to the installation table, so copy the `drydock-data` volume first ([Upgrading](docs/operations.md#upgrading)). Drydock now scans the images your containers use once a day: it downloads about 7 GB of vulnerability databases into the data volume and needs internet access for them. With less than 9 GiB free there, it skips the download. To scan only when asked, change **Admin > Settings > Scan images for vulnerabilities** ([Security scans](docs/security-scans.md)).

**Highlights:** a redesigned interface, vulnerability scans of your images, image versions everywhere, and schedules without cron.

### New features
- Security page under Docker: the known vulnerabilities in each image your containers use, found by Trivy and Grype, with fixed versions and a link to each advisory. Scans run daily by default, or on request for one host or one image. Admins are told, in the bell and through a notification target they choose, when a scan finds new critical or high ones.
- Schedules without cron: pick days and a time, every few hours, or a day of the month, with cron still there. Jobs and update policies take up to 10 schedules each.
- The Containers and Stacks pages show the version each image contains, and update runs show each container's version before and after. Notifications of an every-stack update list what each stack moved from and to.
- The Containers page shows each container's last backup, and marks the ones with no backup schedule or a failed newest backup.
- Admins download archives from the Backups page, which also filters by job, storage, or name.
- The Stacks page has a search and a state filter.
- Superadmins can reveal the secret key in Settings, so that another drydock can restore this one's archives.

### Interface
- A new design: navigation in a sidebar (a drawer on small screens), Ctrl+K to jump to any page, larger text in Atkinson Hyperlegible, and colour only where it shows a state. Pages use the screen's width up to 1920 pixels.
- Settings, Users, Notification targets, and Audit log share an Admin menu.
- Saving the settings says so, and an action refused for an old password says it was not completed once you have signed in again.

### Improvements
- Update runs that find nothing newer show as up to date, and no longer ring the bell or send a notification.
- Update checks are spread over time and retry when a registry limits them. A run that could not ask a registry says so instead of ending as done, and the pages count the containers whose check failed.
- A host is checked again after each update policy run.
- Archives are written faster (about 500 instead of 310 MiB/s in our measurements), and busy pages do less work.

### Fixes
- A schedule in the hour the clocks skip runs once, and never hides another schedule's run.
- Containers whose Compose labels come only from their image no longer appear as a stack.
- Stack actions keep the page's filters.

### Security
- Only a superadmin changes the connection, or trusts a new host key, of a host that has hooks: an admin could have pointed a superadmin's hook at another machine.
- Compose directories are resolved on the host before they are read, so a symbolic link in a project cannot bring files such as those in `/etc` into a backup.
- A crafted archive can no longer unmask short secrets in a restore's run log.
- Refused role checks are written to the server log.
- rclone v1.76.1, for CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053, among others. Request addresses inside the container no longer hold storage settings.
- age v1.4.0. Archives from earlier versions restore as before, and older versions of age can read new ones.
- Debian updates of OpenSSL, zstd, glibc, and passwd, for CVE-2026-107494, CVE-2026-124709, CVE-2026-124851, CVE-2026-19499, CVE-2026-5435, and CVE-2026-150246.

## 0.4.1 (2026-11-16)

0.4.0 never published images: its release scan failed on vulnerabilities published that day. Upgrade straight to 0.4.1; everything in the 0.4.0 notes below applies, including copying the `drydock-data` volume first.

### Security
- rclone v1.76.0 (golang.org/x/net 0.62.0 and Go 1.27.3), for CVE-2026-78661 and CVE-2026-111943.
- zlib1g 1:1.3.dfsg+really1.3.1-1+deb13u1 from Debian security, for CVE-2026-85091 and CVE-2026-76844.
- opentelemetry-api 1.45.2, for CVE-2026-126360.
- Release images are scanned with both Trivy and Grype, on amd64 and arm64, before each release is tagged; the release workflow no longer scans.

### Interface
- The Containers and Stacks pages put each row's actions in an Actions menu instead of a row of buttons.

### Fixes
- Run now on an update policy no longer fails with HTTP 500 ("database is locked") after 5 seconds.

## 0.4.0 (2026-11-07)

**Upgrading:** this version adds a column to the users table, a table of health acknowledgements, a setting to the installation table and two columns to the update policies table, so copy the `drydock-data` volume first ([Upgrading](docs/operations.md#upgrading)).

**Highlights:** Stacks and Images pages, switching a container or a whole stack to another image tag, and every host on one page.

### New features
- Stacks page under Docker: each Compose stack on a host with its running containers, newer images and backup jobs. Operators update, start, stop and restart a whole stack; admins remove one (containers only, volumes and networks kept). It lists each stack's update policies, and admins schedule automatic updates of a stack from there.
- Images page under Docker: a host's images with the containers that use each one. Admins remove unused images.
- Switch tag: operators move a container, or a whole stack, to another tag of its image (say `1.28`, or `latest`), as an update that is put back if the new one fails. A stack switches its main service (the one no other service depends on, preferring one with ports) and the services from the same publisher on the same tag; databases and caches keep theirs. Update policies can name a tag to follow and a stack's main service.
- The Containers, Stacks and Images pages show every enabled host at once (All hosts, now the default in the host picker), with a Host column, and show 100 rows a page. Selected containers on several hosts are acted on together.
- Admins prune a host's images, or every host's, from the Images page: untagged ones only, or every image no container uses. Refused while a run is active.
- Admins can remove containers from the containers page (stopped first, volumes kept). Removing containers, stacks and images asks for the password again.
- Update policies can update every Compose stack on a host (target `*`), each stack in its own run, and the Stacks page lists and schedules them.
- A Settings page (admins, under your name) sets how often drydock checks for newer images, from every hour to never (only when asked); 6 hours by default.
- The activity page lists backup runs among the container events, with a Backup run filter.
- A container that exited while unhealthy stays unhealthy until an operator acknowledges it on the containers page; it counts again once it has started since. On daemons before API 1.52, an exited container's health now comes from its last inspect.

### Improvements
- The dashboard's Environments section is now Hosts, and it folds away; whether it starts folded is a preference on the Account page.
- The logs page's container list folds away, and stays as it was left in this browser.
- Adding a host asks for the password again before the form, not after it is filled in.
- Check for updates on the Stacks and Images pages too; the Images page marks images whose containers have a newer one.
- Containers, Stacks, Images and Update policies share a Docker menu in the navigation bar, and the Manage menu is now Backups.
- The containers and stacks pages show the tag each container follows (`latest`, `v1.0`), or that it is pinned by digest.
- While a container, stack or image action runs, its button spins and its dialog says Docker is working, instead of showing nothing until the page updates.
- Switching a tag asks to confirm, naming the tag.
- Short notes explain the Docker pages in place: each page says what it shows, and an "i" next to Tag, Tags and Stack explains tags and main services.
- The containers table gives every column a width and scrolls sideways when they do not fit, so headers no longer overlap and the actions column is never cut off.

### Fixes
- Starting an update of a container or a stack no longer fails with HTTP 500 ("database is locked") after 5 seconds.
- A restore from a server path is refused, not failed with HTTP 500, when the opened file cannot be checked.

### Security
- Run logs redact two secrets that overlap in one line completely; before, part of one could remain.
- A failed upload's error names only the operating system's reason, never other exception text.
- The certificate check for a WebDAV remote states TLS 1.2 as its minimum (Python already enforced it).

## 0.3.0 (2026-11-05)

**Upgrading:** this version changes the database (new tables and columns, a new run kind), so copy the `drydock-data` volume first ([Upgrading](docs/operations.md#upgrading)). Pull the new `compose.yaml` before `docker compose up -d`: its socket proxy allows container logs (`ALLOW_LOGS=1`) for the logs page and events (`EVENTS=1`) for the activity record.

### Dashboard
- Live container status: a card per host, for every role, with its containers by state, unhealthy containers by name, CPU and memory, images, volumes, networks and Compose stacks. Cards refresh every 10 seconds from what drydock last read, and drydock reads a host only while a page shows the cards, so pages never call Docker. It replaces the admins' list of hosts.
- Containers page: one host's containers with state, health, uptime, restarts, CPU, memory, network and disk I/O, addresses, published ports (linked), Compose stack and the backup jobs that cover each one. Search, filter by state or stack, and sort by any column; it refreshes every 10 seconds and the address keeps the view. The dashboard's counters and unhealthy list open it filtered. Every role sees it; label values are searched for admins only.
- The status cards show memory as used of total.
- Container actions on the containers page: operators start, stop, restart, pause and unpause one container or the selected ones (stop and restart ask first), each audited. Drydock refuses its own containers and helpers, and containers a backup or restore is using. Admins can inspect a container, with environment values and secret-looking labels hidden.
- Logs page (admins only): container logs, live, from their last 100 to 5,000 lines, with stderr marked, pause and clear. One container, or up to 10 merged by time or side by side, or a whole Compose stack. Hide timestamps, unwrap lines, change the text size, search, copy or download. Pick containers from a filterable list with favourites. Escape sequences are removed and reads are capped, so a chatty container cannot exhaust drydock's memory.
- Container events from every host are recorded (created, started, died with its exit code, health results and more), always on, with nothing lost across short drops. Only a few fields are kept, never labels or exec commands; 30 days and at most 200,000 events. Each host's card counts them, and the Activity page lists them for every role, filtered by container, action, host and time range, refreshing every 5 seconds. Admins can clear it (audited, password asked again).
- Newer images: drydock checks every 6 hours whether the registry has a newer image for each container's tag (without pulling) and marks those containers on the containers page and the dashboard. Operators can check a host at once. Pinned and locally built images are skipped.
- Update a container to the newest image of its tag from the containers page (operators): drydock pulls it, makes the container again with the same configuration, and puts the old one back if the new one does not stay up or become healthy. Its own containers and helpers are never updated. Or update a whole Compose stack in dependency order, all or nothing. See [docs/updates.md](docs/updates.md).
- Scheduled updates: update policies (Manage > Updates) update a container or a stack on a cron schedule, optionally after a backup by one of the jobs (stopping when it fails), and tell a notification target. Missed fires are audited like a job's. The containers page shows each container's policy and next run, and the dashboard's next runs include them.
- Sparklines of the latest CPU and memory readings on the dashboard cards and the containers page (in memory, about 10 minutes).
- Alerts per host (admins turn them on, with a notification target): a container that becomes unhealthy, exits with an error nobody asked for, or keeps restarting, and a host unreachable for 5 minutes, each told once and again when it recovers, in the bell and to the target. Containers a backup, restore or update is working on are left out.
- Pages that poll in the background (the status cards, a run's live log) no longer count as activity: a tab left open cannot keep a session past its 1 hour idle timeout, and polls skip their turn while the tab is hidden.
- Dismiss a failed or interrupted run from "Needs attention" (operators and up). The run, its log and the failure count stay.
- Filter the run list by status. The "Failed" and "Running or queued" tiles open the list filtered to their runs.
- A job's runs, one per target, are one entry in the notifications and in "Recent backups": how many targets ended how, total size, how long it took, who started it and the first error. "Recent backups" lists the targets, and a run's page lists the other targets of its job run.

### Interface
- A logo: in the header, on the login, setup and About pages, and as the favicon.
- The run list and the audit log fit the window: rows keep one line and long values are cut short, with the full text on hover. Clicking an audit event opens every field, details included.
- Custom schedules read like the presets in the job list ("Every Monday to Friday at 02:15").
- The job list shows "encrypted" beside the job's status and a stack target's badge on its own line.
- Adding a user explains what each role can do.
- The About page shows when the image was built and links the commit it was built from (`DRYDOCK_COMMIT`).

## 0.2.0 (2026-11-01)

### Backups
- Copy the data on the host first: in stop and pause mode the containers are down only while their data is copied on their own host, not while it travels to drydock, and a job's next target starts during the upload. The run fails before stopping anything when the copy would not fit.

## 0.1.0 (2026-11-01)

The first release.

### Backups
- Back up a single container or a whole Compose project on the local host (through a filtering socket proxy) or on remote hosts over SSH with pinned host keys. Drydock installs its own SSH key with the user's password, used once and never stored.
- Scopes: configuration (inspect output, compose files and `.env` files), data (volumes and bind mounts), images, or everything. Images still served by their registry can be stored by reference.
- A job can back up several containers and Compose projects one after another, each into its own archive; each target runs again before the next is touched.
- Skip chosen volumes and bind mounts, such as caches; the containers still mount them, and a restore creates a missing one empty, with its recorded owner and mode.
- Stop, pause or live consistency modes. Stacks stop and start in dependency order and wait for `service_healthy` dependencies.
- Pre- and post-hooks run with `docker exec`, from a library only a superadmin edits.
- Archives are tar in zstd, with per-member SHA-256 checksums and an HMAC signature, and are encrypted with age by default. The passphrase is derived from the secret key, so archives survive losing the database.
- Cron schedules per job, in the job's time zone, with missed-fire handling.
- Retention by count, by age, or daily, weekly, monthly and yearly.
- Notifications by webhook, email, ntfy, Gotify and a list of Apprise services.

### Storage
- Local directories, plus SFTP, SMB, WebDAV and Google Drive (with your own OAuth client) through an embedded rclone.

### Restore
- Restore from storage, a browser upload of up to 50 GB, a file on the server, or an archive from another drydock (superadmin only).
- New name, overwrite, data only or images only, onto any managed host. Every archive is fully verified before any host is contacted, the plan is shown and confirmed, and a failed restore rolls back what it created.
- Host-path denylist, flagged risky container settings that need a superadmin, and startup recovery for interrupted restores.

### Interface
- A dashboard with failed backups, recent runs, the next scheduled runs, hosts and storage.
- A notification bell with unread markers for finished runs and, for admins, missed schedules, host key mismatches and storage that needs reconnecting.
- An About page with the version and the stack's components, each linked to its release.
- Job pages show the summary and recent runs; editing has a page of its own.
- Times show in drydock's time zone (`TZ`), with UTC beside them.

### Fixed during release validation
- Backups over SSH no longer buffer without bound when the link is faster than drydock writes (asyncssh's channel window ignored buffered data); a 100 GB run now stays at about 155 MiB.
- A new-name restore onto another host than the original's keeps published ports and writes bind mount data.
- Run logs no longer mask values that are part of names drydock shows anyway, such as `POSTGRES_DB=<project>`.

### Security
- Roles (viewer, operator, admin, superadmin), Argon2id passwords, sessions with idle and absolute limits, re-authentication for sensitive actions, CSRF protection, a strict CSP and an audit log.
- Secrets in the database are encrypted with the secret key, which supports rotation.
- The container runs as uid 10001 with a read-only root filesystem, no capabilities and `no-new-privileges`.
- [Threat model](docs/threat-model.md) with each threat linked to the tests that cover it.
- Images for amd64 and arm64 with an SBOM and provenance, scanned in CI with dated exceptions in `.trivyignore.yaml`. Tested on Python 3.14 and 3.15.
