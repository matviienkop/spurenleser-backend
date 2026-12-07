# Spurenleser backend

The Spurenleser backend is a Java 25 and Spring Boot HTTP API backed by MongoDB.
It receives location and device events from ESP32 trackers, exposes location
history and diagnostics to the Android app, queues tracker commands, and serves
compatible signed firmware releases. Each tracker has one owner. User sessions
and device credentials authorize separate operations.

For local development, install Docker with Compose and Python 3. The default
stack publishes the API on `127.0.0.1:18088` and keeps MongoDB on the private
Compose network. MongoDB must run as a replica set for transactions. Java
development uses JDK 25 and Maven 3.9 or later.

## Documentation

| Guide | Contents |
| --- | --- |
| [Run and test the backend](docs/development.md) | First startup, configuration, local builds, test replica set and synthetic uploads. |
| [API and telemetry](docs/api.md) | Endpoint reference, authentication, event format, pagination, battery status and diagnostics. |
| [Accounts and device lifecycle](docs/accounts-and-devices.md) | Google and password sign-in, device provisioning, Bluetooth claims, commands, settings, SMS and deletion. |
| [OTA release publication](firmware/README.md) | Board profiles, artifact signing and publishing, device API and release compatibility. |
| [Deploy and operate the backend](docs/deployment.md) | Compose deployment, TLS, persistent storage, backup boundaries and guest recovery. |

[Project overview and hardware](https://github.com/matviienkop/spurenleser) ·
[Android app](https://github.com/matviienkop/spurenleser-android-client) ·
[Tracker firmware](https://github.com/matviienkop/spurenleser-firmware) ·
[Project board](https://github.com/users/matviienkop/projects/2)
