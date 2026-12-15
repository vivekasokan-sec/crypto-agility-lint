# Rebuild the lab

The naming scheme for this lab is DNS `viveka.lab`, NetBIOS `VIVEKA`, shell user `viveka`, prompt `viveka@viveka-lab:~$`, and cloud alias `viveka-lab`. Machine names:

| Name | Role in the scheme |
| --- | --- |
| VIVEKA-DC | Domain controller. Not built in this run. |
| VIVEKA-FTS | File transfer server. Not built in this run. |
| VIVEKA-CL1, VIVEKA-CL2 | Clients. Not built in this run. |
| VIVEKA-CA | Certificate material and the policy module. Built. |
| VIVEKA-WEB | Web and TLS. Built. |
| VIVEKA-SQL | Schema. Built. |

Vivek A built a 3-machine lab: VIVEKA-WEB, VIVEKA-CA, and VIVEKA-SQL. The steps below are the ones that were run on 2026-12-15. Do not add the other four names to a diagram of this run.

The image is `python:3.12-slim` pinned to the linux/amd64 digest `sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217`. Docker Engine was 29.1.3. Docker Compose was 2.40.3+ds1-0ubuntu1~24.04.1.

## 1. Start the three containers

From the repository root:

```bash
sudo docker compose -f lab/compose.yml up -d
```

Expected output ends with:

```text
Container viveka-web  Started
Container viveka-sql  Started
Container viveka-ca  Started
```

The compose file sets the hostname, the container name, and a read-only mount of `lab/fixtures/<name>` at `/opt/viveka.lab`. The containers run `sleep infinity`. They do not listen on a published port.

## 2. Check the hostname, Python, and OS

```bash
sudo docker exec viveka-web hostname
sudo docker exec viveka-web python3 --version
sudo docker exec viveka-web cat /etc/os-release
```

Expected:

```text
VIVEKA-WEB
Python 3.12.16
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
```

Repeat with `viveka-ca` (hostname `VIVEKA-CA`) and `viveka-sql` (hostname `VIVEKA-SQL`). The OS and Python lines match.

## 3. Confirm the planted lines are inside the containers

```bash
sudo docker exec viveka-web python3 -c 'print(open("/opt/viveka.lab/app.py").read().splitlines()[12])'
sudo docker exec viveka-ca python3 -c 'print(open("/opt/viveka.lab/issued.py").read().splitlines()[4])'
sudo docker exec viveka-sql python3 -c 'print(open("/opt/viveka.lab/schema.yaml").read().splitlines()[6])'
```

Expected:

```text
SUITE = "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
OID = "1.3.101.112"
  signature: binary(256)
```

## 4. Scan the same files

The tool runs on the host, on the directory that is mounted into the containers:

```bash
crypto-agility-lint scan lab/fixtures
```

Expected: exit code 1, score 0, 7 files, 11 findings. The full text is [docs/sample-output/lab.txt](sample-output/lab.txt). The row-by-row result is in [VALIDATION.md](../VALIDATION.md).

What each machine is for:

- **VIVEKA-WEB** (`web.viveka.lab`, `192.0.2.10`, account `svc-viveka-backup`) has the classical choices in `app.py`, a modern suite in `listeners.yaml`, and `dynamic.py`, which is the planted miss (`hashlib.new(name)`).
- **VIVEKA-CA** (`ca.viveka.lab`, `192.0.2.11`, account `viveka.admin`) has the policy module and an encoder that still hard-codes an OID and MD5.
- **VIVEKA-SQL** (`sql.viveka.lab`, `192.0.2.12`, account `svc-viveka-backup`) has one schema with no version and one schema with `format_version`.

## 5. Stop the containers when you are done

The scan does not need the containers to keep running. The files stay under `lab/fixtures/`. To remove the containers and the `lab_default` network:

```bash
sudo docker compose -f lab/compose.yml down
```
