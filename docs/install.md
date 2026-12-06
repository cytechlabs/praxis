---
title: Install Praxis
description: Deploy the Praxis control plane with Docker Compose, either from the published images or from source.
---

This installs the control plane. It does not enroll any hosts; that is
[enroll hosts](enroll-hosts.md), after [first run](first-run.md).

Check [requirements](requirements.md) first. Most failed installs are a missing
prerequisite rather than a bad configuration.

## Two ways to install

| Path | Choose it when | What it runs |
|---|---|---|
| **Published images** (recommended) | You are deploying Praxis to use it. | The exact images the project built and signed for a release tag. |
| **From source** | You are developing Praxis or reviewing a change. | The same images, built from your working tree. |

Both paths use the same prerequisites, the same `.env`, the same Compose files,
the same startup checks, and the same health checks. They differ in one command,
under [start the stack](#start-the-stack). Only the published-image path can be
verified against the project's attestations, which is why it is the one to
deploy.

## Get the deployment files

The container images are published to a registry, but the Compose files and the
environment template live in the source repository, so both paths start with a
clone:

```sh
git clone https://github.com/cytechlabs/praxis.git
cd praxis
```

On the published-image path, check out the release you intend to run. The
Compose files change between releases, so a checkout that does not match the
images can start a stack the release was never tested as:

```sh
git checkout v1.1.0
```

On the source path, stay on the branch you are working on.

## Configure the environment

Copy the template and fill in the values that have no safe default:

```sh
cp .env.example .env
```

At minimum, set:

| Variable | Why |
|---|---|
| `SECRET_KEY` | Signs application tokens. Generate a long random value. Startup refuses a weak or empty key in production. |
| `POSTGRES_PASSWORD` | Bundled database password. The stack refuses to start on the retired default. |
| `ADMIN_PASSWORD` | Initial administrator password. Set a strong value before first boot; a fresh production deployment fails closed when it is empty. Praxis does not generate or print this credential. It is read only while the deployment is still being initialized, so clear it once the first administrator has signed in. |
| `PUBLIC_BASE_URL` | The external URL browsers use, for example `https://praxis.example.com`. Redirect flows and single sign-on depend on it. |
| `PRAXIS_DOMAIN` | The hostname Caddy answers on. |
| `PRAXIS_TLS_MODE` | `internal`, `acme`, or `byo`. See TLS below. |
| `PRAXIS_VERSION` | The release to run, for example `1.1.0`. Pin it; do not run `latest` in production. A source build overrides the image, so this only labels what you built. |

Keep `.env` out of version control and readable only by the account that runs
the stack. `ENVIRONMENT=production` enables the startup hardening checks; do not
promote a deployment that still says `development`.

## Choose a deployment shape

**Bundled** runs PostgreSQL and the OpenBao secrets service inside the stack.
This is the supported single-node shape and the right default.

**External services** points at a database and a Vault-compatible secrets
service you already run. Remove `bundled` from `COMPOSE_PROFILES` and set
`DATABASE_URL`, `VAULT_ADDR`, and `VAULT_TOKEN`.

Both shapes, and the constraints on each, are covered in
[production hardening](production-hardening.md).

## TLS

`PRAXIS_TLS_MODE` selects how Caddy obtains a certificate:

- `internal` self-signs. Browsers warn until you trust Caddy's local root.
  Fine for evaluation, not for anything real.
- `acme` uses Let's Encrypt. Requires `PRAXIS_DOMAIN` to resolve publicly and
  port 443 to be reachable. Set `PRAXIS_ACME_EMAIL` as well.
- `byo` uses a certificate and key you mount at `/certs/`.

## Start the stack

`--profile bundled` runs the database and the secrets service inside the stack.
`--profile proxy` starts Caddy, which is the only public ingress: without it the
backend and frontend publish no host ports and the stack is deliberately
unreachable from a browser. Omit `proxy` only when you are fronting the stack
with your own reverse proxy on the Docker network.

### Published images

Pull the pinned images, then bring the stack up:

```sh
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
    --profile bundled --profile proxy pull

docker compose -f docker-compose.yml -f docker-compose.prod.yml \
    --profile bundled --profile proxy up -d
```

### From source

`--build` replaces the pull. It rebuilds the production images from the working
tree using the same Dockerfiles, entrypoints, topology, volumes, health checks,
and environment validation the published images use, so what you get is the
release shape rather than a development mode:

```sh
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
    --profile bundled --profile proxy up -d --build
```

Every toolchain the build needs is inside the Dockerfiles, so the host needs
nothing beyond Docker. It does need build-time network access to fetch
dependencies, and it takes noticeably longer than a pull. Do not plan to build on
an isolated host.

## Disconnected hosts and staged images

From `1.1.0`, the bundled stack is built to run on a host with no internet access
once the complete set of release images is on that host, for `amd64` and `arm64`. The `vault` and `db_backup`
services no longer install packages when they start, so first start, restart
and recreation fetch nothing. Earlier versions are different: `1.0.2` and
before install operating system packages each time those two containers start,
so copying their images to a disconnected host is not enough, and they need a
reachable package repository.

The set is whatever your Compose files and profiles name. The stock production
overlay with the bundled and proxy profiles names six distinct images: the three
first-party images (backend, frontend and the OpenBao runtime,
`ghcr.io/cytechlabs/praxis-openbao`, all versioned by `PRAXIS_VERSION`), and the
pinned PostgreSQL, Caddy and Prometheus images. PostgreSQL also serves as the
helper for backup and restore, so there is no seventh image. List the set, do not
assume it.

**Stage on a connected host.** Each first-party image is published for `amd64`
and `arm64`, and a tag resolves to the platform of the engine that pulls it. Do
the whole staging on an engine whose architecture is the target's: either a
connected host of the same architecture, or a disposable engine of that
architecture with its own image store. Choose it before you pull, inspect or
save anything, and do not pull a different architecture into an image store that
already holds the same tags, because the second pull replaces what the tag meant.
Work in the release checkout with your `.env` in place and `PRAXIS_VERSION`
pinned:

```sh
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
    --profile bundled --profile proxy config --images | sort -u > praxis-images.txt

docker compose -f docker-compose.yml -f docker-compose.prod.yml \
    --profile bundled --profile proxy pull

# Each line must show the target's architecture, for example linux/arm64.
for image in $(cat praxis-images.txt); do
    docker image inspect --format '{{.RepoTags}} {{.Os}}/{{.Architecture}} {{.Id}}' "$image"
done

docker image save --output praxis-images.tar $(cat praxis-images.txt)
sha256sum praxis-images.tar > praxis-images.tar.sha256
```

Use the profiles you will run. Stop if any image shows another architecture, and
repeat on the correct engine. Record each image ID, and
[verify the release artifacts](verify-release-artifacts.md) for the platform
digests you pulled while you are still connected. Transfer the archive, its
checksum, and the same checkout and `.env`, protecting `.env` as the secret it
is. After loading on the disconnected host, compare each image ID with the
recorded one.

**Load and start on the disconnected host:**

```sh
sha256sum -c praxis-images.tar.sha256
docker image load --input praxis-images.tar

docker compose -f docker-compose.yml -f docker-compose.prod.yml \
    --profile bundled --profile proxy up -d --pull never --no-build
```

`--pull never` and `--no-build` make Compose fail rather than fetch or build.
Use them for every later start on that host, and do not run `compose pull` there:
it is the connected-host step. `up` after loading is where the flags go.

**Restart and recreation.** A restart keeps the containers. Recreating them
uses the images already on the host:

```sh
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
    --profile bundled --profile proxy restart
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
    --profile bundled --profile proxy up -d --force-recreate --pull never --no-build
```

Do not remove an image from the host while a container might need it again.

**Restore.** Restore replaces the volumes of the selected project, after it asks
you to confirm (`--yes` skips the prompt). Rehearse on a fresh project name
(`--project`) rather than on the live one. `scripts/restore-bundle.sh` neither pulls nor builds. Load every
image first, including the PostgreSQL image it uses as a helper. Before it
changes anything it resolves one set of services and profiles, prints them as
the effective profiles, and checks that every image of that set is present for
the platform it will run on; a missing or wrong-platform image stops it with
the target untouched. Select profiles explicitly when the target should include
more than the bundled services:

```sh
PRAXIS_BACKUP_PASSPHRASE='<passphrase>' scripts/restore-bundle.sh \
    --bundle /path/to/praxis-backup.bundle.enc --env-file /path/to/.env \
    --profile proxy
```

Without `--profile` it uses `COMPOSE_PROFILES` from the environment, the env
file or `.env`. If it cannot reproduce that selection, or an existing service
cannot be restored without starting one nobody selected, it stops and asks for
`--profile`. The check is by image reference on the local image store; it does
not verify content or signatures, so verify while connected.

**Validate** on the isolated host: `compose ps` shows the expected services
running, those with a health check healthy; `compose exec vault bao status`
shows an unsealed server; the health check below answers with the expected
version; you can sign in and reveal a credential secret; the logs of `vault` and
`db_backup` show no package download; and a backup dump completes.

**Upgrade.** Stage the new set on a connected host, load it, then follow the
[upgrade guide](upgrade.md) with `--pull never --no-build`. Keep the previous
images until the new version is confirmed, because a rollback needs them.

[Airgap export and import](airgap.md) is a separate workflow that moves mirrored
package content.

## Confirm it came up

```sh
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
    --profile bundled --profile proxy ps
```

The services you expect for your deployment should be running, and those with a
health check should report healthy. The proxy (`caddy`) and the `db_backup`
sidecar have none. Then check the application answers:

```sh
curl -fsS https://praxis.example.com/api/backend/health
```

If the secrets service reports sealed, unseal it before going further;
credentials cannot be read while it is sealed. See
[production hardening](production-hardening.md).

## Verify what you deployed

Before you put a deployment into service, confirm the images you are running are
the ones the project published, by digest and by attestation. See
[verify release artifacts](verify-release-artifacts.md).

There is nothing to verify against on the source path, because the images are
yours rather than the project's. That is the reason it is a development path
rather than a deployment one.

## Next

Continue to [first run](first-run.md) to secure the administrator account and
apply a licence if you have one.
