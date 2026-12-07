# Run and test the backend

[Backend README](../README.md)

## Local startup

Install Docker with Compose and Python 3. Run these commands from the backend
repository root to initialize a new local database.

```sh
python3 scripts/init_env.py
sudo chown 999:999 "$HOME/.config/spurenleser/secrets/mongo-keyfile"
docker compose --env-file "$HOME/.config/spurenleser/secrets/backend.env" up -d --wait mongo
docker compose --env-file "$HOME/.config/spurenleser/secrets/backend.env" exec mongo mongosh --quiet --eval 'db.getSiblingDB("admin").auth(process.env.MONGO_INITDB_ROOT_USERNAME,process.env.MONGO_INITDB_ROOT_PASSWORD); rs.initiate({_id:"rs0",members:[{_id:0,host:"mongo:27017"}]})'
docker compose --env-file "$HOME/.config/spurenleser/secrets/backend.env" up --build -d api
curl --fail --retry 20 --retry-connrefused --retry-delay 1 http://127.0.0.1:18088/readyz
```

The API binds to localhost port 18088. MongoDB has no published host port and
uses a separate application user restricted to the `tracker` database. Local credentials
are created outside the checkout at `~/.config/spurenleser/secrets/backend.env` with
mode 0600. To store credentials elsewhere, set `SPURENLESER_BACKEND_ENV_FILE`
before generating them and pass that path with `docker compose --env-file` on
every local command. Keep the environment file with private backups. Editing
it leaves existing MongoDB credentials in place. The named MongoDB volume
persists across container restarts.

Existing installations should keep using their environment file and keyfile.
If the new default file is absent, the initializer detects the original
`~/.config/spurtrak/secrets/backend.env` and leaves its credentials in place.
It also accepts `SPURTRAK_BACKEND_ENV_FILE` for existing scripts. If you have
both files, pass the one for the database you are connecting to.

Run `docker compose --env-file "$HOME/.config/spurenleser/secrets/backend.env" logs api mongo` if readiness fails. Check the keyfile owner and wait for the replica set to elect a primary before starting the API.

## Configuration

| Variable | Used by | Default or purpose |
| --- | --- | --- |
| `HTTP_ADDR` | API | `127.0.0.1:18088` for direct Java execution. Compose listens on `0.0.0.0:18088` inside the container. |
| `API_BIND_IP` | Compose | Host interface for port 18088, default `127.0.0.1`. |
| `MONGO_URI` | API and provisioning CLI | Defaults to `mongodb://127.0.0.1:27128`. Compose sets a private connection URI for its replica set. |
| `MONGO_DATABASE` | API and provisioning CLI | Defaults to `tracker`. |
| `MONGO_ROOT_PASSWORD`, `MONGO_APP_PASSWORD`, `MONGO_KEYFILE` | Compose | Required. Generate them with `scripts/init_env.py`. |
| `GOOGLE_CLIENT_ID` | API | Optional Web OAuth client ID for [Google sign-in](accounts-and-devices.md#google-sign-in-and-password-changes). |
| `TRUSTED_PROXY_IP` | API | Optional proxy peer IP allowed to set `X-Tracker-Client-IP`. |
| `FIRMWARE_DIRECTORY` | API | Optional directory for [OTA releases](../firmware/README.md). Compose mounts a volume at `/firmware`. |

## Development and validation

Requires JDK 25 and system Maven 3.9+. Dependencies and checks are configured in `pom.xml`.

```sh
mvn test
mvn checkstyle:check
mvn pmd:check
mvn -DskipTests package
python3 -m unittest discover -s scripts -p 'test_publish_firmware.py'
```

Run integration tests against a disposable MongoDB replica set reachable by the test process.

```sh
docker run -d --name spurenleser-test-mongo --tmpfs /data/db --tmpfs /data/configdb -p 127.0.0.1:27129:27017 mongo:7 --replSet rs0 --bind_ip_all
# Wait until mongosh can connect before initializing rs0.
docker exec spurenleser-test-mongo mongosh --quiet --eval 'rs.initiate({_id:"rs0",members:[{_id:0,host:"localhost:27017"}]})'
# Wait until this exits 0 before running the suite.
docker exec spurenleser-test-mongo mongosh --quiet --eval 'quit(db.hello().isWritablePrimary ? 0 : 1)'
TRACKER_TEST_MONGO_URI='mongodb://127.0.0.1:27129/?replicaSet=rs0&directConnection=true' mvn test
docker rm -f spurenleser-test-mongo
```

The integration test creates a random `tracker_java_contract_...` database and drops only
that database on completion. Never point it at a shared production deployment.
Without the environment variable, MongoDB integration tests are explicitly
skipped. The tests cover separate users, ownership claims, credential separation,
duplicate/conflicting/concurrent uploads, offline backfill, history pagination,
session persistence, expiry and logout.

To run the application directly, start a reachable MongoDB replica set, set
`MONGO_URI` and run `java -jar target/spurenleser-backend-1.0.0-SNAPSHOT.jar`.

CI runs Checkstyle, PMD and the Java suite with a disposable MongoDB replica
set. It also packages the JAR and builds the container image. See
[the backend workflow](../.github/workflows/backend.yml).

## Synthetic uploader

After claiming the synthetic device, set its provisioned token without putting
it into shell history:

```sh
read -rs TRACKER_DEVICE_TOKEN
export TRACKER_DEVICE_TOKEN
python3 scripts/simulate.py --device 000000000001
unset TRACKER_DEVICE_TOKEN
```

The script sends six synthetic points, then repeats the same batch to exercise
idempotency. It does not configure or communicate with a physical tracker.
