# Deploying on Phala Cloud (managed dstack, Intel TDX)

> Status: **executed on 2026-11-26 and 2026-11-27** (releases
> `2026.11.0-phala-dev`, `2026.11.1-phala-dev`, `2026.11.2-phala-dev` and
> `2026.11.4-phala-dev`, see [DECISIONS.md](DECISIONS.md) D-043, D-046,
> D-048, D-052).
> Research prototype: do not store real passwords. Phala facts checked
> 2026-11-26 (Phala docs, CLI v1.2.9 source; v1.2.8 used, see below; dstack
> `next`); D-037–D-041. The deployed OS image is dstack 0.6.5.
> Steps marked **(you)** need your Phala account, money or DNS.

Cost: `tdx.small` (1 vCPU, 2 GB) ≈ $0.06/h, `tdx.medium` ≈ $0.12/h, billed
per running minute; disk ≈ $0.10/GB/month keeps being billed while stopped.
Delete the CVM when done.

## 0. Trust on Phala vs self-hosted

* Phala runs the host and the gateway. TDX isolates the CVM from both; with
  TLS passthrough the gateway only sees ciphertext (availability only).
* **Phala's KMS is trusted**: it releases the disk key. With the "Phala"
  KMS, Phala's operations decide which code may get keys; the on-chain KMS
  options (Ethereum/Base) move that decision to a contract you control.
  The RTMR3 `key-provider` event records which KMS (`{"name":"kms","id":"<KMS
  root public key>"}`), and the policy pins it.
* The data disk persists across restarts (LUKS, key from the KMS), but has
  no rollback protection (THREAT_MODEL R6).
* The disk key follows the **app id**, not the compose hash: any compose
  you deploy under the same app gets the same disk. A verifier cannot see
  what earlier composes left there, so create a fresh app for a release
  others should rely on and never deploy anything unpublished to it
  (THREAT_MODEL §1). This includes Docker's image store: an image already
  on the disk is not re-checked against its digest (open finding,
  [THREAT_MODEL §7](THREAT_MODEL.md#7-known-issues); the planned fix,
  removing local images in the pre-launch script, is not in any release).

## 1. Publish the sidecar image (you)

```bash
docker login ghcr.io        # token with write:packages
attest-sidecar/publish.sh ghcr.io/<github-user>/attest-sidecar
```

Prints `pin as: ghcr.io/<github-user>/attest-sidecar@sha256:…`. Then make the
package **public** (GitHub → Packages → attest-sidecar → Package settings →
Change visibility). Anyone can confirm the digest with
`attest-sidecar/reproducible-build.sh <commit>`; write that commit into the
release policy's header, because the release tag may contain later sidecar
changes.

## 1b. Private image variant (what this deployment uses)

The maintainer chose to keep the sidecar package private. The CVM then
needs its own read token (your Phala/GitHub login does not reach inside the
CVM):

1. **(you)** Create a GitHub **classic** token with only `read:packages`
   and a short expiry: <https://github.com/settings/tokens/new?scopes=read:packages&description=phala-attested-vaultwarden>
2. **(you)** Put it in `deploy/dstack/.generated/registry.env` (gitignored),
   one line: `GHCR_READ_TOKEN=<token>`. Nobody else needs to see it.
3. Render with `phala-private`: this also writes `pre-launch.sh`, a two-line
   measured script that runs `docker login ghcr.io --username <user>` with
   the token from encrypted env, and prints its SHA-256.
4. Deploy (from `deploy/dstack/.generated/`, as in step 3) with
   `--pre-launch-script pre-launch.sh -e registry.env --no-dev-os` instead of
   `--no-pre-launch-script`. **`--no-dev-os` is required**: with a
   pre-launch script, CLI 1.2.8 otherwise reads `~/.ssh/id_*.pub` and adds
   it as encrypted env `DSTACK_AUTHORIZED_KEYS` (and the verifier's
   `Config` check then rejects the extra env name).

What this costs in assurance, and why it is acceptable here:

* `allowed_envs = ["GHCR_READ_TOKEN"]`: the value is unmeasured, so the host
  could substitute it. Every image is pinned by digest, so a substituted
  token can only make the pull fail; it cannot change what runs.
* The pre-launch script runs as root before the containers. It is pinned in
  the policy (`pre_launch_script_sha256`) and reviewed.
* `$` interpolation in the compose stays forbidden, because the decrypted
  env is also in `docker compose`'s environment.
* Verifiers cannot pull the image to inspect it; they can still rebuild the
  commit named in the policy header with `attest-sidecar/reproducible-build.sh`
  and compare digests.
* A classic `read:packages` token can read *all* of the account's private
  packages, not just this one.

## 2. Render the compose

```bash
deploy/dstack/render.sh vault.<your-domain> \
  ghcr.io/<github-user>/attest-sidecar@sha256:<digest> phala
```

writes `deploy/dstack/.generated/docker-compose.yml`. Everything is literal;
no env vars are used.

## 3. Deploy the CVM (you)

```bash
npm install -g phala@1.2.8   # Phala Cloud CLI (1.2.9 is broken, see below)
phala login
cd deploy/dstack/.generated
phala deploy -n attested-vaultwarden -c docker-compose.yml \
  -t tdx.small --kms phala --disk-size 20G \
  --node prod5 --image dstack-0.6.5 \
  --pre-launch-script pre-launch.sh --no-dev-os \
  --public-logs --no-public-sysinfo --wait
```

This is the 2026.11.4 template's command. For the private-image variant of
step 1b, add `-e registry.env`. Releases before 2026.11.4 were deployed with
`--no-pre-launch-script` (first run) or with the GHCR-login script only.

* `--image`: pin the dstack OS release, so the OS measurements are the
  ones reproduced for the release (`policy/measure/`). `--node`: keeps the
  same gateway (and CNAME) across redeployments.

* `--pre-launch-script pre-launch.sh`: our measured script. With neither
  this nor `--no-pre-launch-script`, Phala injects its default script
  (registry login, image prune, env exports), which runs outside our image
  allowlist and which the verifier refuses by default (`Config` check).
  **From the 2026.11.4 template on, use `--pre-launch-script pre-launch.sh
  --no-dev-os` for both targets instead** (D-049): `render.sh` now writes
  `pre-launch.sh` for `phala` too. It removes every container and unused
  network left on the data disk before `docker compose up`, so that all
  containers are created from the measured compose (after an update that
  only changed the inline Caddyfile, compose kept the old proxy container
  and Caddy kept the old configuration under the new compose hash). For
  `phala-private` the GHCR login follows in the same file. Pin the printed
  `pre_launch_script_sha256` in the policy. `--no-dev-os` matters for the
  reason given in step 1b. Run on Phala for 2026.11.4 (2026-11-27): the
  Docker daemon is up when the script runs and the boot log shows the
  removals.
* `--public-logs` / `--no-public-logs`: measured into the app-compose, so
  it is part of the release. The CLI describes it as making CVM logs
  *publicly* accessible. Development releases keep logs **on** (with logs
  off even the owner cannot read container logs); a release meant for real
  users must turn them off (logs contain client IPs).
  `--no-public-sysinfo` always.
* Phala writes the app-compose itself (its canonical form, not ours), so the
  **compose hash to pin is the one Phala reports**: `phala cvms get <id>
  --include-compose --json`, or the verifier's observed values (step 6).

CLI notes from the live run: use **phala CLI 1.2.8**; the 1.2.9 npm package
crashes at startup (`ERR_PACKAGE_PATH_NOT_EXPORTED` for `@noble/curves/ed25519`).
`--prepare-only` exists only for *updates*.

## 4. Note the IDs

`phala deploy` prints the CVM ID and the **app ID**; `phala cvms get <id>
--json` shows the gateway base domain. Every new CVM gets a new app ID, so
the TXT record of step 5 changes on every redeployment (an *update* with
`--cvm-id` keeps it).

## 5. Bind the domain and publish DNS

```bash
phala domains add vault.<your-domain> --cvm-id <cvm-id>
```

prints the records. **(you)** at your DNS provider:

| Record | Name | Value |
|--------|------|-------|
| A | `vault.<your-domain>` | the address of `gateway.<gateway base domain>` (`dig +short gateway.dstack-pha1-prod5.phala.network`; 66.220.6.105 on 2026-11-27); Cloudflare: **DNS only** |
| TXT | `_dstack-app-address.vault.<your-domain>` | `<app-id>:443` |
| CAA | `vault.<your-domain>` | `0 issue "letsencrypt.org; accounturi=<the CVM's ACME account URL>; validationmethods=tls-alpn-01"` |
| CAA | `vault.<your-domain>` | `0 issuewild ";"` |

`phala domains add` suggests a CNAME to the gateway. A CNAME works, but a
name with a CNAME can hold no CAA record, so use the **A record** (and
re-check the gateway address from time to time: it is now copied into your
zone). The account URL is in Caddy's log (`"using ACME account"`,
`account_id`) after the first certificate; add the CAA records then, and
check with `demo/live/caa-check.sh vault.<your-domain> <account URL>`. The
script also reports whether a wildcard of the parent domain can still be
issued: that is decided by the parent's CAA set, not by these records.

then `phala domains verify vault.<your-domain> --cvm-id <cvm-id>`.

Observed on the 2026-11-26 run (D-043):
* Without `phala domains add` the front proxy (`ssl_backend_*`) closes the
  connection right after the ClientHello: the TXT record alone is not enough.
* The TXT value is the **app ID**, not the instance ID.
* With the domain bound, the gateway passes raw TLS to Caddy in the CVM, and
  Caddy obtained its Let's Encrypt certificate via **TLS-ALPN-01** about a
  minute later. Phala never sees the private key.
* On the second run the TXT record still held the old app ID when the CVM
  booted, so Caddy's first TLS-ALPN-01 attempts failed (`Error getting
  validation data`); it retried by itself and got the certificate once the
  new TXT value had propagated. Update DNS right after `phala deploy`.
* `domains check` suggests a CAA `0 issue "letsencrypt.org"` record; the
  table above pins it further.

Observed on 2026-11-27 (D-052):
* With the A record and the CAA set in place, Caddy obtained its
  certificate through TLS-ALPN-01 at the first attempt after an in-place
  update, and again after a restart (2026.11.4 keeps certificates on a
  tmpfs, so **every boot spends one certificate** of Let's Encrypt's five
  identical certificates per week).
* **A name two labels below the zone (`vault.warden.<domain>`) was not
  routed.** The domain was bound and reported `DNS verified / ROUTING ok`
  by `phala domains ls`, with the same CNAME and TXT layout one level
  deeper, but connections did not reach the CVM. Cause unknown (not
  investigated further; not confirmed with Phala). Use a name directly
  under the zone.
* If the first production attempt fails, Caddy falls back to Let's
  Encrypt's staging CA, which is a different account and is refused by the
  CAA `accounturi`; it does not return to production by itself. Confirm
  routing (`openssl s_client -servername <name> -connect <name>:443 -alpn
  acme-tls/1` reaches Caddy), then restart the CVM once.
* The pre-launch cleanup ran: the serial log shows the three old container
  ids removed and `Deleted Networks:` before `docker compose up`, and the
  Docker daemon was up at that point.

## 6. Write the release policy

Collect:

* `compose_hash`: from step 3.
* `key_provider`: the exact RTMR3 payload; the verifier prints it in the
  event-log line when the pin is absent.
* MRTD, RTMR0-2: should be computed independently with `dstack-mr` from the
  OS image Phala runs and the CVM's `vm_config` (vCPU, memory, QEMU version,
  …). For a first prototype run they may be taken from the live quote, **but
  the policy must then say so** (`# observed from live quote, not
  independently reproduced`) and docs must not claim C2 for that release.
* TCB / PCK flags: the verifier names any it rejects; accept them only
  deliberately.

```bash
attested-vw-verify https://vault.<your-domain> --policy policy/<release>.toml
```

## 7. Pause or tear down (you)

* `phala cvms stop <id>`: stops compute billing; the disk (≈ $0.10/GB/month),
  the app ID and the domain binding stay, so `phala cvms start <id>` brings
  the same release back with no DNS change.
* `phala cvms delete <id>`: stops all billing, and also deletes the data
  disk, the app (its ID) and the domain binding.
