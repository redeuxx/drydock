# Security scans

**Docker > Security** lists the known vulnerabilities in the images your containers and stacks use, found by both [Trivy](https://trivy.dev) and [Grype](https://github.com/anchore/grype). The two use different databases and matchers, so each finds things the other misses. Every role sees the page; operators can ask for a scan; admins set how often drydock scans by itself.

## How a scan works

1. Drydock reads which images each enabled host's containers use (its own helpers left out). An image no container uses any more drops off the page.
2. It brings the vulnerability databases up to date (`trivy image --download-db-only` and `--download-java-db-only`, `grype db update`), so every image in the scan is checked against the same fresh copy. If an update fails (no internet access, say), the page says so and the scan uses the copy it has; Grype refuses a database more than a few days old. With no database at all yet, nothing is exported and each image says so.
3. For each image that is due, drydock exports it from its host's daemon (`docker save`, through the same socket proxy or SSH connection as everything else) into a directory of its own under the staging directory, runs both scanners on the file, and deletes the directory. Nothing is installed or run on the hosts. An image whose ID was already scanned on another host in the same scan is not exported again.
4. The findings are merged by vulnerability, package and version, with the worse of the two severities and the scanners that found each.

Images are scanned one at a time. A host with many large images takes a while, and each export needs room for twice the image (the file, and the layers the scanners unpack) plus 1 GiB in the staging directory (in the data volume unless `DRYDOCK_STAGING_DIR` puts it elsewhere); drydock refuses the export rather than fill the disk. Backups stage in the same directory, so a backup that runs while a large image is being scanned has that much less room. A host disabled during a scan is left alone from its next image on.

## How often

**Admin > Settings > Scan images for vulnerabilities**: every 6 or 12 hours, every day (the default), every 3 days, every week, or only when asked. An image is due when it was never scanned or its last scan is older than the interval. When an image's last scan has reached the interval, those older than half of it are scanned in the same pass, so that they share one database update. The first scan after drydock starts waits 10 minutes, and a change of interval applies within 5. **Scan now** on the Security page (operators) scans every image of the chosen host, or of every enabled host, whenever it was last scanned, and each image's **Scan** scans just that image. Either updates both databases first, like a scheduled scan. Each host and each image can be asked for at most every 15 minutes (a restart of drydock forgets the times); asking sooner says how long to wait. Every ask is in the audit log.

## Alerts

When a scan finds critical or high vulnerabilities that an image did not have at its last scan (every one of them, at its first), drydock tells admins in its notifications (the bell), once per host and scan, with how many of each and in how many images. **Admin > Settings > Tell about new vulnerabilities** picks a notification target that is told the same, with the images named (the first 10) and a link to the host's Security page; left at *Only in drydock's notifications*, only the bell is. Medium and lower findings, and findings an image already had at critical or high, are not told. An updated image (a new image ID under the same name) is compared with its predecessor's last scan, so an update tells only what it brought in. When one scanner fails, what the other finds is told as usual, and the findings only the failed one had found stay stored, so nothing is told twice once it works again. Deleting the target sets this back to the bell only.

## Reading the page

The list shows each image in use, worst first: the containers using it (with their stack), how many findings of each severity, how many have a fixed version, and when it was scanned. **scan problem** marks an image a scanner could not handle (when scans run on a schedule, a failed one is tried again after an hour, not a whole interval); hover it, or open the image, for the reason (the scanners' own output is in the server log). When a scanner fails, the image keeps the findings only that scanner had found beside what the other found now; when both fail, the last findings stay in view. Open an image for every finding: the vulnerability, package, installed and fixed versions, and which scanner found it. A vulnerability's ID opens its page in a new tab: NVD for a CVE, Debian's security tracker for a Debian TEMP- ID, OSV for the rest (GHSA, DSA, GO and the like). Opening one tells that site the ID.

A finding with a fixed version is usually fixed by updating the image ([Container updates](updates.md)): once the publisher ships the fix, an update brings it in, and the next scan drops the finding.

## Requirements

- Internet access from the drydock container for the databases: Trivy's from `mirror.gcr.io` and `ghcr.io`, Grype's from `grype.anchore.io`. `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` set on the container are passed to the scanners. The databases live in the data volume (`/data/scan-cache`): about 7 GB together (Grype's 3.5 GB, Trivy's 1.8 GB and its Java database 1.5 GB), and room for a fresh copy of each while it is updated: drydock skips the update, and says so on the page, while the data volume has less than 9 GiB free.
- The local socket proxy needs `IMAGES` (it has it in the shipped compose.yaml) for the export.
- Trivy and Grype ship inside the drydock image, pinned and checksummed; they are updated with drydock releases. **About** shows their versions.

## Trust

The scanners read untrusted image content inside the drydock container, as drydock's own user. They get none of drydock's environment, are killed after 30 minutes, and their reports are read as capped data; still, a code execution bug in either would be a bug in drydock. They share drydock's memory limit, if the container has one: Go's soft limit is set to 1.5 GiB each, but a very large image can still need more. See the [threat model](threat-model.md) (T47).
