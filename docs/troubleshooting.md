# Troubleshooting

Run the command from the repository root unless the step says otherwise. The prompt in the lab recording is `viveka@viveka-lab:~$`.

## `crypto-agility-lint: command not found`

The package is not on `PATH`.

```bash
python3 -m pip install -e .
python3 -m crypto_agility_lint --version
```

Expected:

```text
crypto-agility-lint 0.1.0
```

If `python3 -m pip` itself fails, the machine has no Python 3.11 or newer. This project does not support older Pythons.

## Exit code 2

The arguments or the config file are wrong. The message is on stderr and starts with `crypto-agility-lint:`.

```bash
crypto-agility-lint measure /tmp
```

Expected: exit 2, and `no manifest.json in /tmp` (or whatever directory you passed).

A bad `.crypto-agility.yml` also exits 2. Copy [crypto-agility.example.yml](../crypto-agility.example.yml) and change one key at a time.

## Exit code 1 on a scan you thought was clean

Exit 1 means a finding is at or above the threshold. The default threshold is medium. Read the finding lines. To see the report and still exit 0:

```bash
crypto-agility-lint scan lab/fixtures --fail-on none
```

Expected: the same 11 findings, exit code 0.

## `not scored`

No file was scanned. The path is empty, every file was skipped (size, NUL, symlink, or a suffix this tool does not read), or the directory is only dot-folders. A score is not printed. Exit code is 0. Point the command at a file you can open:

```bash
crypto-agility-lint scan lab/fixtures/viveka-web/app.py
```

Expected: exit 1, and findings in that file.

## `make verify` fails on the public corpus

The public step clones four GitHub repositories. It needs `git` and network. The offline part does not:

```bash
make verify-offline
```

Expected: ruff, mypy, pytest, the measure check, and the lab check all finish with no error.

A public failure that says a commit does not match means the tag moved. Do not edit `docs/expected/public.json` to the new commit until the trees have been read again. The hand-check lines would no longer be the lines that were reviewed.

A pip error about a hash means `requirements/dev.lock` and the index disagree. Recompile only after you meant to change a pin. See [CONTRIBUTING.md](../CONTRIBUTING.md).

## Docker Compose says `unknown command: docker compose`

The Compose plugin is not installed. On the machine used for this lab it was `docker-compose-v2` (Compose 2.40.3). The lab was started with `sudo docker compose -f lab/compose.yml up -d`, which is the command in [docs/lab-setup.md](lab-setup.md). `docker compose` without the plugin prints `unknown command` and does not accept `-f`.

## The report shows one long line or a strange path

That is the sanitizer doing what [SECURITY.md](../SECURITY.md) describes. Newlines in a snippet become spaces. `..` segments are dropped. If a real finding path lost a segment it should have kept, that is a bug: open a bug issue with the path you passed and the path that was printed.

## Pytest or a lock mentions PYSEC-2026-1845

The dev pin is pytest 9.2.0. The advisory PYSEC-2026-1845 / CVE-2025-71176 applies through pytest 9.0.2 and is fixed in 9.0.3. Do not downgrade the pin.
