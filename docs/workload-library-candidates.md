# Workload library: the candidates, ranked

118 workloads, ranked for people replacing Proxmox at home and for small companies. Licences and versions were read on 2026-12-25 at each project's own pages or its publisher's image registry. This is what was found that day, for choosing what to build next; an entry's own manifest is what counts once there is one. Where a page didn't show something, this list says "Not confirmed".

**Kind** says what the entry runs as. A **stream** is a Wasm program in felixd. A **system** is a whole virtual machine from a ready disk image. An **app** is a container image that runs inside a small virtual machine of its own.

The design is [workload-library](workload-library.md).

Nothing here can be started in one action today. "Runs on felixd today" means that felixd runs that kind of program now, and that the program and its settings still have to be written.

## First batch

Ranked by how much each one helps and how soon it can run.

| # | Workload | For | Kind | Licence | Version | What it waits for | Worth knowing |
|---|---|---|---|---|---|---|---|
| 1 | **Rolling summary** | Both | Stream | MIT, ours | new | Runs on felixd today; needs settings in the spec | Count, average, low and high per minute. felixd's `window` example is close to it. |
| 2 | **Threshold alert** | Both | Stream | MIT, ours | new | Runs on felixd today; needs settings in the spec | An alert record when a reading stays over its limit. |
| 3 | **Latest value** | Both | Stream | MIT, ours | new | Runs on felixd today; needs settings in the spec | Keeps the newest record per key, readable with one lookup (felixd views). |
| 4 | **Filter and route** | Both | Stream | MIT, ours | new | Runs on felixd today; needs settings in the spec | Sends records to named outputs by a field, drops the rest. |
| 5 | **Debian 13** | Both | System | Per package | 13.8 | Needs VMs running | CI already boots this image with our setup disk (`guest-boot`). |
| 6 | **Ubuntu Server 26.04 LTS** | Both | System | Per package | 26.04 LTS | Needs VMs running | Unmodified images may be passed on. A changed one can't be called Ubuntu. |
| 7 | **Home Assistant OS** | Home | System | Apache-2.0 | 18.4 | Needs VMs running | Its makers publish a ready disk image. 2 GB of memory, UEFI with Secure Boot off, which is what our VMs have. Sticks for Zigbee need USB, later. |
| 8 | **PostgreSQL** | Both | App | PostgreSQL | 18.7 | Needs VMs and the app runner | Ship 18.7. 19.0 is a month old. |
| 9 | **Forgejo** | Both | App | GPL-3.0-or-later | 15 LTS | Needs VMs and the app runner | Ship 15 LTS, supported to July 2027. 17 ends in January. |
| 10 | **Grafana** | Both | App | AGPL-3.0-only | 13.4.1 | Needs VMs and the app runner | Use `grafana/grafana`; the old `grafana-oss` image stopped in June. |
| 11 | **Prometheus** | Both | App | Apache-2.0 | 3.13.7 LTS | Needs VMs and the app runner | Ship 3.13 LTS. felixd already serves metrics it can read. |
| 12 | **Jellyfin** | Home | App | GPL | 12.4 | Needs VMs and the app runner | Its makers suggest 8 GB of memory. Converting video wants a graphics card, which comes later. |

## Next

Useful to many, and nothing about them blocks a listing.

| # | Workload | For | Kind | Licence | Version | What it waits for | Worth knowing |
|---|---|---|---|---|---|---|---|
| 13 | **Uptime checks** | Both | Stream | MIT, ours | new | Needs a timer or web calls in felixd | Asks a web address every minute, records up or down. |
| 14 | **Scheduled jobs** | Both | Stream | MIT, ours | new | Needs a timer or web calls in felixd | Writes a record, or starts something, at set times. |
| 15 | **Webhook relay** | Both | Stream | MIT, ours | new | Needs a timer or web calls in felixd | Calls a web address for each record and keeps the answer on the log. |
| 16 | **Heartbeat watch** | Both | Stream | MIT, ours | new | Needs a timer or web calls in felixd | Notices when something stops reporting. Silence gives a program no input, so it needs a timer. |
| 17 | **Remove duplicates** | Company | Stream | MIT, ours | new | Runs on felixd today; needs settings in the spec | Drops a record seen before, by key, within a window. |
| 18 | **Mask fields** | Company | Stream | MIT, ours | new | Runs on felixd today; needs settings in the spec | Removes or hashes personal fields before others read a stream. |
| 19 | **Check against a schema** | Company | Stream | MIT, ours | new | Runs on felixd today; needs settings in the spec | Rejects records that don't fit, with the reason on the log. |
| 20 | **Join with a reference** | Company | Stream | MIT, ours | new | Runs on felixd today; needs settings in the spec | Adds fields from a slower stream, such as a product list. |
| 21 | **Valkey** | Both | App | BSD-3-Clause | 9.2.2 | Needs VMs and the app runner | Plain BSD licence, unlike Redis. |
| 22 | **Garage** | Both | App | AGPL-3.0 | 2.6.0 | Needs VMs and the app runner | S3 store. Test it against our image and backup links, beside SeaweedFS. It can't hold the image it starts from itself. |
| 23 | **SeaweedFS** | Both | App | Apache-2.0 | 4.59 | Needs VMs and the app runner | S3 store. The other one to test. |
| 24 | **Caddy** | Both | App | Apache-2.0 | 2.11.9 | Needs VMs and the app runner | Web server that gets its own certificates. The way in for every other app. |
| 25 | **Vaultwarden** | Both | App | AGPL-3.0 | 1.38.0 | Needs VMs and the app runner | Needs HTTPS in front. |
| 26 | **Uptime Kuma** | Both | App | MIT | 2.5.13 | Needs VMs and the app runner | Use tag `2`; `latest` is stale. Our own uptime checks cover the simple case. |
| 27 | **Nextcloud Server** | Both | App | AGPL-3.0 | 35.0.4 | Needs the app runner and entries with several parts | Needs a database beside it. The Docker image is run by volunteers. |
| 28 | **Pi-hole** | Home | App | EUPL-1.2 | 2026.12.0 | Needs VMs and the app runner | Blocks ads for a whole network. |
| 29 | **AdGuard Home** | Home | App | GPL-3.0 | 1.0.3 | Needs VMs and the app runner | Same job as Pi-hole. Version 1.0 is five weeks old. |
| 30 | **Windows Server 2025** | Company | System | Microsoft, bring your own | 2025 | Needs VMs, a console screen and a driver disk | We ship the setup only. You bring the installer and the licence. The trial lasts 180 days. |
| 31 | **OPNsense** | Both | System | BSD-2-Clause | 26.7.11 | Needs VMs running | Firewall. Two network cards. No ready disk image, so its raw one is converted. |
| 32 | **Talos Linux** | Company | System | MPL-2.0 | 1.15.0 | Needs VMs and entries with several machines | Kubernetes in VMs, with no shell to look after. 1.15 is two days old. |
| 33 | **k3s** | Both | System | Apache-2.0 | 1.37.4 | Needs VMs and entries with several machines | Kubernetes on plain Linux VMs. Simpler start than Talos. |
| 34 | **Paperless-ngx** | Both | App | GPL-3.0 | 3.6.3 | Needs the app runner and entries with several parts | Scans and searches paper. Needs Redis or Valkey. |
| 35 | **Immich** | Home | App | AGPL-3.0 | 4.0.1 | Needs the app runner and entries with several parts | Photos. 4.0 is a week old, with its own PostgreSQL. 6 GB of memory. |
| 36 | **AlmaLinux 10** | Company | System | Per package | 10.3 | Needs VMs running | Red Hat compatible. Has a build for older processors. |
| 37 | **Eclipse Mosquitto** | Home | App | EPL-2.0 OR BSD-3-Clause | 2.1.4 | Needs VMs and the app runner | Messages for home devices. Nothing below 2.1.4. |
| 38 | **NATS Server** | Company | App | Apache-2.0 | 2.15.4 | Needs VMs and the app runner | Small message broker. |
| 39 | **Keycloak** | Company | App | Apache-2.0 | 26.8.4 | Needs the app runner and entries with several parts | Sign-in for a company. Needs a database. Fits our own OIDC sign-in work. |
| 40 | **authentik** | Both | App | MIT | 2026.11.1 | Needs the app runner and entries with several parts | Sign-in, friendlier for a home. Its helper wants the Docker socket, so leave that part out. |
| 41 | **OpenBao** | Company | App | MPL-2.0 | 2.7.4 | Needs VMs and the app runner | Secrets store. The open one, where Vault is not. |
| 42 | **Loki** | Company | App | AGPL-3.0 | 3.7.11 | Needs VMs and the app runner | Logs. 4.0 is close and breaks things. |
| 43 | **VictoriaMetrics** | Company | App | Apache-2.0 | 1.159.0 | Needs VMs and the app runner | Metrics for longer keeping. No free long-term version. |
| 44 | **MariaDB** | Both | App | GPL-2.0 | 12.3.4 | Needs VMs and the app runner | For apps that ask for MySQL. |
| 45 | **Node-RED** | Home | App | Apache-2.0 | 5.0.12 | Needs VMs and the app runner | Flows for home devices. |
| 46 | **Syncthing** | Home | App | MPL-2.0 | 2.2.0 | Needs VMs and the app runner | File sync with no server in the middle. |
| 47 | **Actual Budget** | Home | App | MIT | 26.12.0 | Needs VMs and the app runner | Home budget. |
| 48 | **Alpine Linux** | Both | System | Per package | 3.25.1 | Needs VMs running | The smallest one. Take the cloud-init build. |
| 49 | **Traefik Proxy** | Company | App | MIT | 3.8.3 | Needs VMs and the app runner | Way in for many apps. |
| 50 | **nginx** | Both | App | BSD-2-Clause | 1.30.9 | Needs VMs and the app runner | Plain web server. |
| 51 | **ntfy** | Both | App | Apache-2.0 OR GPL-2.0 | 2.39.0 | Needs VMs and the app runner | Push messages to a phone. Pairs with alerts. |
| 52 | **Gitea** | Both | App | MIT | 28.5.0 | Needs VMs and the app runner | Forgejo's relative. One of the two is enough. |
| 53 | **Woodpecker CI** | Company | App | Apache-2.0 | 3.21.0 | Needs the app runner and entries with several parts | Builds for Forgejo. Its agent wants the Docker socket, so it needs a design of its own. |
| 54 | **Mealie** | Home | App | AGPL-3.0 | 3.33.0 | Needs VMs and the app runner | Recipes. |
| 55 | **Minecraft Java server** | Home | App | Mojang, closed | 26.4 | Needs VMs and the app runner | We can't pass on the server file. It downloads itself, and the person accepts Mojang's terms. |
| 56 | **RabbitMQ** | Company | App | MPL-2.0 | 4.4.2 | Needs VMs and the app runner | Each version gets short free support. |
| 57 | **FreshRSS** | Home | App | AGPL-3.0 | 1.31.1 | Needs VMs and the app runner | News reader. |
| 58 | **Navidrome** | Home | App | GPL-3.0 | 0.66.0 | Needs VMs and the app runner | Music. |
| 59 | **Audiobookshelf** | Home | App | GPL-3.0 | 3.0.1 | Needs VMs and the app runner | Audiobooks. 3.0 is days old. |
| 60 | **Homepage** | Home | App | GPL-3.0 | 2.11.0 | Needs VMs and the app runner | Start page. |
| 61 | **Vikunja** | Both | App | AGPL-3.0 | 2.9.1 | Needs VMs and the app runner | Tasks. |
| 62 | **step-ca** | Company | App | Apache-2.0 | 0.31.0 | Needs VMs and the app runner | Certificates for a private network. |
| 63 | **zot registry** | Company | App | Apache-2.0 | 2.1.24 | Needs VMs and the app runner | Image registry, small and one part. |
| 64 | **Technitium DNS Server** | Company | App | GPL-3.0 | 15.6.2 | Needs VMs and the app runner | DNS with a console. |

## Later

Useful to fewer, or held back by hardware access, licence terms or age.

| # | Workload | For | Kind | Licence | Version | What it waits for | Worth knowing |
|---|---|---|---|---|---|---|---|
| 65 | **Zigbee2MQTT** | Home | App | GPL-3.0 | 2.14.4 | Needs the app runner and USB or camera access | Needs the USB stick passed in. |
| 66 | **Frigate** | Home | App | MIT | 0.18.3 | Needs the app runner and USB or camera access | Cameras. Nothing below 0.18.3, which fixed a serious hole. |
| 67 | **ESPHome** | Home | App | MIT AND GPL-3.0 | 2026.12.2 | Needs VMs and the app runner | Finds devices by local broadcast, which guest networks may block. |
| 68 | **Home Assistant Container** | Home | App | Apache-2.0 | 2026.12.3 | Needs VMs and the app runner | The full system image above is the better entry. |
| 69 | **Ollama** | Both | App | MIT | 0.40.26 | Needs the app runner and GPU access | Runs without a graphics card, slowly. Worth it once GPUs work. |
| 70 | **Open WebUI** | Both | App | Open WebUI (not open source) | 0.14.3 | Needs the app runner and GPU access | Its name and logo must stay above 50 users. |
| 71 | **vLLM** | Company | App | Apache-2.0 | 0.35.0 | Needs the app runner and GPU access | For larger GPU machines. |
| 72 | **Qdrant** | Company | App | Apache-2.0 | 1.21.0 | Needs VMs and the app runner | Vector search. Newest version is three days old. |
| 73 | **TimescaleDB** | Company | App | Apache-2.0 and Timescale | 2.32.3 | Needs VMs and the app runner | Default image can't be sold as a service. There is an Apache build. |
| 74 | **ClickHouse** | Company | App | Apache-2.0 | 26.12.6.9 | Needs VMs and the app runner | Needs a newer processor type shown to the VM. |
| 75 | **Apache Kafka** | Company | App | Apache-2.0 | 4.4.0 | Needs VMs and the app runner | Felix covers much of this. Useful for moving off it. |
| 76 | **OpenSearch** | Company | App | Apache-2.0 | 3.10.1 | Needs VMs and the app runner | Heavy. |
| 77 | **MySQL Community** | Company | App | GPL-2.0 | 9.7.4.1 LTS | Needs VMs and the app runner | Pin 9.7 LTS. |
| 78 | **InfluxDB 3 Core** | Home | App | MIT OR Apache-2.0 | 3.12.4 | Needs VMs and the app runner | Free version reads back at most 72 hours at default settings. |
| 79 | **Harbor** | Company | App | Apache-2.0 | 2.16.0 | Needs the app runner and entries with several parts | Many parts. zot does the small job. |
| 80 | **GitLab CE** | Company | App | MIT | 19.7.0 | Needs VMs and the app runner | 16 GB of memory as its baseline. |
| 81 | **Jenkins LTS** | Company | App | MIT | 2.580.3 | Needs VMs and the app runner | Use the `lts` tag. |
| 82 | **GitHub Actions self-hosted runner** | Company | App | MIT | 2.338.2 | Needs VMs and the app runner | Stops working if not updated within 30 days. |
| 83 | **Renovate** | Company | App | AGPL-3.0-only | 45.51.3 | Needs the app runner and a way to run on a schedule | Runs once and exits. |
| 84 | **Zabbix** | Company | App | AGPL-3.0 | 8.0.1 | Needs the app runner and entries with several parts | Three parts. |
| 85 | **Wazuh** | Company | App | GPL-2.0-only AND AGPL-3.0-or-later | 5.0.0 | Needs the app runner and entries with several parts | Three parts and 8 GB. 5.0 is ten days old. |
| 86 | **Netdata** | Both | App | GPL-3.0-or-later | 2.13.1 | Needs VMs and the app runner | Wants wide access to the host, which we don't give. Free plan shows 5 machines. |
| 87 | **Authelia** | Company | App | Apache-2.0 | 4.39.28 | Needs VMs and the app runner | Sign-in in front of apps. |
| 88 | **Kanidm** | Company | App | MPL-2.0 | 1.12.4 | Needs VMs and the app runner | Sign-in. Needs a newer processor type. |
| 89 | **Nginx Proxy Manager** | Home | App | MIT | 2.17.1 | Needs VMs and the app runner | Caddy covers it. |
| 90 | **HAProxy Community** | Company | App | GPL-2.0 | 3.4.11 | Needs VMs and the app runner | Load balancer. |
| 91 | **Unbound** | Company | App | BSD-3-Clause | 1.26.3 | Needs VMs and the app runner | No official image, so we would build one. |
| 92 | **PowerDNS Authoritative** | Company | App | GPL-2.0 | 5.1.8 | Needs VMs and the app runner | DNS server. |
| 93 | **Headscale** | Company | App | BSD-3-Clause | 0.29.9 | Needs VMs and the app runner | Its makers advise against containers. |
| 94 | **Tailscale client** | Both | App | BSD-3-Clause | 1.106.6 | Needs the app runner; more network rights than others | Way in from outside. Needs an account or Headscale. |
| 95 | **WireGuard Easy** | Home | App | AGPL-3.0-only | 15.5.0 | Needs the app runner; more network rights than others | Asks for kernel rights a VM can give it. |
| 96 | **OpenWrt x86** | Home | System | GPL-2.0 | 25.12.6 | Needs VMs running | Router. |
| 97 | **BookStack** | Both | App | MIT | 26.12.1 | Needs the app runner and entries with several parts | No official image. |
| 98 | **Outline** | Company | App | BUSL-1.1 (not open source) | 1.14.1 | Needs the app runner and entries with several parts | Can't be offered as a document service. |
| 99 | **n8n** | Both | App | n8n Sustainable Use (not open source) | 3.7.6 | Needs VMs and the app runner | Not open source. Fine in your own company, not as a service to customers. |
| 100 | **Stirling PDF** | Both | App | MIT, part closed | 3.6.3 | Needs VMs and the app runner | Free plan stops at 5 users. |
| 101 | **Fedora Cloud** | Both | System | Not confirmed | 45 | Needs VMs running | Short support. |
| 102 | **Rocky Linux 10** | Company | System | Per package | 10.3 | Needs VMs running | Version 10 needs a newer processor type. |
| 103 | **FreeBSD** | Both | System | BSD-2-Clause | 15.2 | Needs VMs running | Uses a lookalike of our setup format, so test it. |
| 104 | **Flatcar Container Linux** | Company | System | Not confirmed | 4757.2.6 | Needs VMs running | Set up another way (Ignition), which we don't have. |
| 105 | **Proxmox Backup Server** | Company | System | AGPL-3.0 | 4.2 | Needs VMs and a disk passed through whole | Its makers advise real hardware. |
| 106 | **TrueNAS Community Edition** | Home | System | Not confirmed | 25.10.10 | Needs VMs and a disk passed through whole | Wants whole disks. |
| 107 | **Plex Media Server** | Home | App | Proprietary | 1.43.6.11212 | Needs VMs and the app runner | Closed, needs an account. Its terms could not be read. |
| 108 | **RustFS** | Both | App | Apache-2.0 | 1.1.0 | Needs VMs and the app runner | S3 store. 1.0 came out in September; wait. |
| 109 | **MongoDB Community** | Company | App | SSPL-1.0 (not open source) | 9.0.9 | Needs VMs and the app runner | Licence is a problem if it is offered as a service. |
| 110 | **Elasticsearch** | Company | App | Elastic 2.0 (not open source) | 9.6.0 | Needs VMs and the app runner | Same. OpenSearch is the open one. |
| 111 | **Redis** | Both | App | RSALv2, SSPL or AGPL-3.0 | 8.12.2 | Needs VMs and the app runner | Valkey does the same under a plain licence. |

## Leave out

Not to be shipped, for the reason given.

| # | Workload | For | Kind | Licence | Version | What it waits for | Worth knowing |
|---|---|---|---|---|---|---|---|
| 112 | **MinIO** | Both | App | AGPL-3.0 | none | Not planned | No longer maintained. Its images are gone from Docker Hub. |
| 113 | **LiteLLM proxy** | Company | App | MIT, part closed | 1.115.1 | Not planned | Its releases were hijacked in October to steal keys. Look again next year. |
| 114 | **HashiCorp Vault** | Company | App | BUSL-1.1 (not open source) | 2.2.3 | Not planned | Not open source. OpenBao instead. |
| 115 | **Sonatype Nexus** | Company | App | Sonatype, closed | 3.99.2 | Not planned | Its terms bar putting it in a product. |
| 116 | **VyOS** | Company | System | VyOS terms for images | 2026.11 | Not planned | Its terms bar passing on the images or running them for others. |
| 117 | **pfSense CE** | Both | System | Apache-2.0 | 2.9.2 | Not planned | No image to fetch without a store account. OPNsense instead. |
| 118 | **UniFi Network Application** | Home | App | Ubiquiti, closed | 6.0.24 | Not planned | The old app is ending. The new one can't be passed on. |

## What could not be confirmed

- **Smallest memory:** most projects state none, so each entry's minimum has to be measured in CI.
- **Versions from image tags:** where a release page wouldn't load, the version is the newest tag on the publisher's registry, whose date can be later than the release.
- **Licence wording:** several GPL and AGPL pages don't say "only" or "or later". Each entry settles its own.
- **Plex and the Windows trial:** their terms could not be read, so check them before listing either.
