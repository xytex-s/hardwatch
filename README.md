# hardwatch

[![CI](https://github.com/xytex-s/hardwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/xytex-s/hardwatch/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

**Is this server hardened, and would you notice if someone got in anyway?**

hardwatch is a read-only auditor for Debian and Ubuntu servers. It checks security
configuration (SSH, firewall, listening services, updates, accounts, file permissions,
kernel settings), checks whether the logging needed to investigate an attack is in place,
and runs tested detection rules over local logs.

> **Status: pre-alpha.** One check so far (`HW-SSH-001`, root login over SSH), working end to
> end. See the [roadmap](#roadmap) for what is coming and in what order.

## Design principles

- **Read-only.** hardwatch never changes the system it runs on. It reports problems and
  suggests fixes as text; you decide whether to apply them.
- **Least privilege.** It runs as a normal user. Checks that need root are reported as
  skipped, never silently passed. It never elevates itself or calls `sudo`.
- **Local only.** It audits the machine it runs on. It does not scan or probe other hosts.
- **No runtime dependencies.** Standard library only, so there is nothing extra to trust
  or patch.
- **Safe with hostile input.** Log lines and config files can contain attacker-controlled
  text. Output is sanitised before it reaches your terminal or a report.

## Usage

```console
$ hardwatch audit                          # audit this host as a normal user
$ sudo hardwatch audit --fail-on high      # include root-only checks; exit 1 on high or critical
$ hardwatch audit --only ssh               # run one category
$ hardwatch audit --root /mnt/vm-disk      # audit a mounted Linux filesystem (files only)
```

Example output:

```text
HIGH      FAIL   HW-SSH-001  Direct root login over SSH is disabled
                 Root can log in over SSH with a password or a key (PermitRootLogin yes)
                 Source: /etc/ssh/sshd_config.d/50-cloud-init.conf
                 Fix: Set 'PermitRootLogin no' in /etc/ssh/sshd_config.d/50-cloud-init.conf. First
                      make sure a non-root account with sudo can log in over SSH, or you will lock
                      yourself out. Then check the config with 'sudo sshd -t' and apply it with
                      'sudo systemctl reload ssh'.

1 check: 0 pass, 1 fail, 0 warn, 0 skip, 0 error
```

| Exit code | Meaning |
| --- | --- |
| 0 | Ran; nothing failed at or above `--fail-on` (without `--fail-on`, always 0 after a run) |
| 1 | Ran; at least one check failed at or above `--fail-on` |
| 2 | Usage error |
| 3 | Internal error |

### How SSH settings are read

As root, hardwatch asks sshd itself (`sshd -T`) for the effective configuration. As a normal
user it parses `/etc/ssh/sshd_config` and its `Include` files the way sshd does: the first
value for each setting wins, so a drop-in in `sshd_config.d/` overrides the main file. Settings
inside `Match` blocks are conditional and are reported as warnings, not applied globally.

### Policy decisions

- **HW-SSH-001** fails for any `PermitRootLogin` value other than `no`, including the OpenSSH
  default `prohibit-password`. This matches the CIS benchmark: admins should log in as
  themselves and use `sudo`, so privileged actions are traceable to a person.

## Scope and responsible use

hardwatch is intended for systems you own or administer. Running it on a machine you
are not authorised to inspect may break your organisation's policy or the law, even
though the tool is read-only. It is a point-in-time audit, not a monitoring system, and
a compromised host can hide things from any tool running on it.

## Roadmap

| Version | Adds |
| --- | --- |
| 0.1.0 | SSH and network checks, text and JSON output |
| 0.2.0 | Updates, accounts, file permission and kernel checks; Markdown reports |
| 0.3.0 | Detection-readiness checks (auditd, journald, log retention, time sync) |
| 0.4.0 | Log rule engine with ATT&CK-mapped, tested detection rules |

## Development

Requires Python 3.11 or newer. CI runs the tests on Linux and Windows: they use fixture
files, not the live system, so you can develop on either.

```bash
git clone https://github.com/xytex-s/hardwatch.git
cd hardwatch
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements-dev.txt -e .

pytest                             # tests
ruff check . && ruff format --check .   # lint and formatting
mypy                               # strict type checking
hardwatch --version
```

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
