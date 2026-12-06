# Deploy and operate the backend

[Backend README](../README.md)

## Homelab deployment

The backend runs one API container and one MongoDB replica-set member. The
member supports transactions. Recovery from host or disk failure depends on
backups kept off the host.

Install [the homelab Compose override](../deploy/compose.homelab.yaml) as
`compose.override.yaml` alongside `compose.yaml`. Use
[the environment example](../deploy/homelab.env.example) when setting up the
private deployment environment. Generate host-specific MongoDB credentials with
`scripts/init_env.py` for a new database. Reuse the private environment and
keyfile for an existing database. Keep the environment file mode 0600 and the
MongoDB keyfile mode 0400 and owned by UID 999.

Publish the API on the LAN address used by the reverse proxy. Keep MongoDB on
the private Compose network. Terminate public HTTPS at Caddy and use
[the site block](../deploy/tracker.caddy) as a reference. Set
`TRUSTED_PROXY_IP` to the actual Caddy peer and configure Caddy to overwrite
`X-Tracker-Client-IP` on every request. Keep bearer tokens, raw telemetry,
settings and SMS contents out of logs.

Build and transfer the API image with `docker save` and `docker load` when the
deployment has no registry. Update the Compose and support files while
preserving the private `.env` symlink. From the deployment directory run
`docker compose up -d --no-build --no-deps api`. Verify HTTPS `/readyz` and
authenticated history access. Retain the previous image if an application
rollback is needed. Roll back the API image against the existing database.

## Persistent storage

The Proxmox host owns the ZFS dataset `FireCudaStorage/tracker`, mounted on the
host at `/FireCudaStorage/tracker` and attached to the guest with `mp0` at
`/srv/tracker`. The dataset is an unmanaged bind mount and survives guest
replacement. Back it up separately because Proxmox guest backups omit
bind-mounted data.

| Path under `/srv/tracker` | Purpose |
| --- | --- |
| `mongo/` | MongoDB data files mounted at `/data/db`. |
| `mongo-config/` | MongoDB service files mounted at `/data/configdb`. |
| `deployment/` | Compose files and support files. `/opt/tracker` points here and `.env` points to `../secrets/backend.env`. |
| `secrets/` | Private Compose environment and replica-set keyfile. |
| `firmware/` | OTA catalog and binaries, mounted read-only inside the API container. |
| `tracker-api-image.tar` | Saved API image for recovery. Refresh after deployment. |
| `lxc.conf` | Guest configuration reference. Preserve the network MAC for its DHCP reservation. |

The homelab override sets `create_host_path: false` so missing source
directories fail startup. Install [the Docker systemd drop-in](../deploy/docker-storage.conf)
as `/etc/systemd/system/docker.service.d/tracker-storage.conf` so Docker
requires the persistent mount.

## Recover after replacing the guest

1. Stop the old guest before mounting its MongoDB files read-write elsewhere.
   Only one MongoDB process can use those files.
2. Recreate an unprivileged Ubuntu guest with nesting, keyctl and the default
   UID/GID mapping starting at host ID 100000. Reuse the saved network MAC.
3. Attach the dataset on the Proxmox host with
   `pct set <CTID> -mp0 /FireCudaStorage/tracker,mp=/srv/tracker`.
4. Install Docker and Compose in the guest. Verify `mountpoint /srv/tracker`,
   `/srv/tracker/mongo/WiredTiger` and `/srv/tracker/secrets/backend.env`.
5. Restore the deployment symlinks and install the Docker systemd drop-in.
   Reload systemd with `systemctl daemon-reload`.
6. Run `docker load -i /srv/tracker/tracker-api-image.tar` and then
   `docker compose up -d --no-build --wait` from `/opt/tracker`.
7. Verify HTTPS `/readyz` and authenticated history access.

The pre-migration snapshot `FireCudaStorage/tracker@initial-migration-20261203`
and original Docker named volume predate writes on the mounted dataset.
Use the active dataset or a current off-host backup for recovery.

## Limits

Accounts have one owner per device. The API has no device sharing, owner
transfer, email verification, password reset or in-place device credential
rotation. Owners can remove a device and an administrator can provision it again
with a new key. Agree on registration and access policy before exposing a new
deployment.

The homelab deployment has no automated off-host backups or redundant MongoDB
members. The service uses a single database with indexes and transactions.
Production capacity has not been measured.
