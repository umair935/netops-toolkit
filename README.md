# netops-toolkit

Command-line tools for Cisco IOS switches and routers: audit configurations against a hardening baseline, find VLAN mistakes, list interfaces, and back up running configs over SSH with a diff of what changed.

[![CI](https://github.com/umair935/netops-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/umair935/netops-toolkit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat&logo=python&logoColor=white)
![Cisco IOS](https://img.shields.io/badge/Cisco-IOS-1BA0D7?style=flat&logo=cisco&logoColor=white)

The audit and VLAN commands work on saved config files, so they run anywhere, including in CI before a change is pushed to a device. The example configs come from the [TUF campus network design](https://github.com/umair935/TUF-Network-Design).

<p align="center"><img src="docs/images/poster.jpg" alt="netops-toolkit overview" width="460"></p>

## Screenshots

<p>
  <img src="docs/images/01-audit-cisco-configs-against-a-baseline.jpg" alt="Audit Cisco configs against a baseline" width="49%">
  <img src="docs/images/02-find-vlan-mistakes-before-they-bite.jpg" alt="Find VLAN mistakes before they bite" width="49%">
</p>

## Install

```bash
pip install git+https://github.com/umair935/netops-toolkit
# with SSH backups
pip install "netops-toolkit[ssh] @ git+https://github.com/umair935/netops-toolkit"
```

## Audit

```bash
netops audit configs/*.cfg
```

```
LABS-SW1: score 0%, 19 of 19 checks failed
Result  Severity  Rule     Check
------  --------  -------  ----------------------------------------------------------
FAIL    critical  AUTH-01  Enable password is stored as a secret, not in plain text
                             - line 6: 'enable password cisco123'
FAIL    critical  VTY-01   Remote login accepts SSH only
                             - line vty 0 4 (line 48) is missing 'transport input ssh'
FAIL    high      AUTH-02  Enable secret uses a strong hash (type 8 or 9)
                             - line 7 uses type 5
...
```

The built-in baseline (`netops/rules/baseline.yaml`) has 19 checks:

| Area | Checks |
|---|---|
| Authentication | no `enable password`, enable secret type 8/9, `service password-encryption` |
| Management | SSH version 2, HTTP server off |
| Remote and console access | VTY accepts SSH only, idle timeout, access-class, console login |
| Logging | syslog host, NTP, timestamps, login banner |
| Layer 2 | PortFast and BPDU Guard on access ports, unused ports shut down, no user ports in VLAN 1, trunks restricted to the VLANs they need, no DTP on trunks |

Options: `--format text|markdown|json`, `-o report.md`, `--show-passed`, and `--fail-on critical|high|medium|low|never` to choose which failures give exit code 1 (default `high`), which makes it usable as a CI gate.

### Writing your own rules

```yaml
rules:
  - id: ORG-01
    title: SNMP v1/v2c communities are not used
    severity: high
    forbid: '^snmp-server community '

  - id: ORG-02
    title: Every VTY block logs in against AAA
    severity: medium
    block: '^line vty'
    require_child: '^login authentication '

  - id: ORG-03
    title: Trunks set a native VLAN
    severity: low
    interfaces: trunk
    require_child: '^switchport trunk native vlan '
```

A rule uses one of `require` or `forbid` (top-level lines), `block` or `interfaces` with `require_child` / `forbid_child`, or a built-in `check`. Run it with `--rules my-rules.yaml`.

## VLAN audit

```bash
netops vlans configs/labs-access.cfg
```

```
LABS-SW1: 2 VLANs defined, 4 problem(s)

VLAN  Name           Access ports  Trunks  SVI
----  -------------  ------------  ------  ---
1     default        2             1
30    Labs           2             1
35    Old-Printers   0             1
70    (not defined)  1             1

Used on ports but not defined: 70
Defined but not assigned to any port or listed on a trunk: 35
Trunks allowing all VLANs: GigabitEthernet0/1
SVIs without a VLAN: 99
```

## Interfaces

```bash
netops interfaces configs/amin-core.cfg
```

Lists every interface with its status, mode (access, trunk or routed), VLAN or allowed list, IP address and description.

## Backups

```yaml
# inventory.yaml (credentials come from environment variables)
devices:
  - name: amin-core
    host: 10.10.99.2
    device_type: cisco_ios
  - name: labs-sw1
    host: 10.10.99.30
    secret_env: NETOPS_ENABLE_SECRET
```

```bash
export NETOPS_USERNAME=netadmin NETOPS_PASSWORD=...
netops backup --inventory inventory.yaml --out backups --diff
```

Each device gets `backups/<name>/latest.cfg` plus a dated copy whenever the config changes. Lines that differ on every pull (build banners, byte counts, last-change timestamps) are removed first, so an unchanged device does not create a new file.

## How it works

`netops/config.py` turns a config into a tree using indentation, the same way IOS nests interface and line settings. Rules are regular expressions against that tree, and a few checks that need context (unused ports, trunk VLAN lists, secret hash types) are small Python functions. There are no dependencies apart from PyYAML; Netmiko is only needed for backups.

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check .
```

CI runs the tests on Python 3.10 and 3.13, writes the audit report for the example configs to the job summary, and requires the hardened example to pass every check.

## License

MIT
