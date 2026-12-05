import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from netops.audit import Rule, audit, evaluate, load_rules, score
from netops.backup import Device, backup_device, clean
from netops.cli import DEFAULT_RULES, main
from netops.config import Config, expand_vlan_list
from netops.vlans import vlan_report

EXAMPLES = Path(__file__).resolve().parent.parent / "examples" / "configs"
CORE = Config.load(EXAMPLES / "amin-core.cfg")
LABS = Config.load(EXAMPLES / "labs-access.cfg")
RULES = load_rules(DEFAULT_RULES)


def failed_ids(cfg):
    return {f.rule_id for f in audit([cfg], RULES) if not f.passed}


class TestParser:
    def test_hostname_and_blocks(self):
        assert CORE.hostname == "AMIN-CORE"
        vty = CORE.find(r"^line vty 0 4")[0]
        assert vty.has_child(r"^transport input ssh$")

    def test_hostname_falls_back_to_file_name(self):
        assert Config.parse("interface Gi0/1\n", "edge-7.cfg").hostname == "edge-7"

    def test_interfaces(self):
        by_name = {i.name: i for i in LABS.interfaces()}
        assert by_name["FastEthernet0/1"].mode == "access" and by_name["FastEthernet0/1"].access_vlan == 30
        assert by_name["FastEthernet0/4"].access_vlan == 1  # no vlan line means VLAN 1
        assert by_name["GigabitEthernet0/1"].mode == "trunk" and by_name["GigabitEthernet0/1"].allowed_vlans is None
        assert by_name["Vlan99"].mode == "routed" and not by_name["Vlan99"].is_physical

    def test_vlan_lists(self):
        assert expand_vlan_list("10,20-22, 99") == {10, 20, 21, 22, 99}


class TestAudit:
    def test_hardened_switch_passes_everything(self):
        assert failed_ids(CORE) == set()
        assert score(audit([CORE], RULES)) == 100

    def test_unhardened_switch_fails_the_right_checks(self):
        failed = failed_ids(LABS)
        assert {"AUTH-01", "AUTH-02", "MGMT-01", "MGMT-02", "VTY-01", "L2-03", "L2-04", "L2-05"} <= failed
        assert score(audit([LABS], RULES)) < 20

    def test_details_point_to_lines(self):
        f = evaluate(next(r for r in RULES if r.id == "AUTH-01"), LABS)
        assert f.details == ["line 6: 'enable password cisco123'"]

    def test_shutdown_ports_are_ignored(self):
        cfg = Config.parse("interface Fa0/9\n switchport mode access\n shutdown\n")
        assert evaluate(next(r for r in RULES if r.id == "L2-03"), cfg).passed

    def test_rule_validation(self):
        with pytest.raises(ValueError, match="severity"):
            Rule(id="X", title="t", severity="urgent", require="x")
        with pytest.raises(ValueError, match="exactly one"):
            Rule(id="X", title="t", severity="low", require="a", forbid="b")
        with pytest.raises(ValueError, match="require_child"):
            Rule(id="X", title="t", severity="low", block="^line vty")
        with pytest.raises(ValueError, match="unknown check"):
            Rule(id="X", title="t", severity="low", check="nope")

    def test_duplicate_rule_ids(self, tmp_path):
        f = tmp_path / "r.yaml"
        f.write_text(
            "rules:\n"
            "- {id: A, title: t, severity: low, require: x}\n"
            "- {id: A, title: t, severity: low, require: y}\n"
        )
        with pytest.raises(ValueError, match="duplicate"):
            load_rules(f)


class TestVlans:
    def test_clean_core(self):
        r = vlan_report(CORE)
        assert r.problems == 0
        assert r.defined[60] == "Students"
        assert r.svis == {99}

    def test_problems_on_labs_switch(self):
        r = vlan_report(LABS)
        assert r.used_not_defined == [70]
        assert r.defined_not_used == [35]
        assert r.trunks_allowing_all == ["GigabitEthernet0/1"]
        assert r.svi_without_vlan == [99]


class TestBackup:
    def test_clean_strips_volatile_lines(self):
        raw = (
            "Building configuration...\n\nCurrent configuration : 1234 bytes\n"
            "! Last configuration change at 10:00\nhostname R1\n"
        )
        assert clean(raw) == "hostname R1\n"

    def test_saves_only_when_changed(self, tmp_path):
        device = Device(name="r1", host="10.0.0.1")
        configs = iter(["hostname R1\n", "Building configuration...\nhostname R1\n", "hostname R1-NEW\n"])

        def fetch(_):
            return next(configs)

        t = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
        first = backup_device(device, tmp_path, fetch, now=t)
        second = backup_device(device, tmp_path, fetch, now=t.replace(hour=11))
        third = backup_device(device, tmp_path, fetch, now=t.replace(hour=12))
        assert first.changed and not second.changed and third.changed
        assert "-hostname R1\n+hostname R1-NEW" in third.diff
        assert sorted(p.name for p in (tmp_path / "r1").iterdir()) == \
            ["20261205-100000.cfg", "20261205-120000.cfg", "latest.cfg"]


class TestCli:
    def test_audit_exit_codes(self, capsys):
        assert main(["audit", str(EXAMPLES / "amin-core.cfg")]) == 0
        assert main(["audit", str(EXAMPLES / "labs-access.cfg")]) == 1
        assert main(["audit", str(EXAMPLES / "labs-access.cfg"), "--fail-on", "never"]) == 0

    def test_json_and_markdown(self, capsys, tmp_path):
        main(["audit", str(EXAMPLES / "*.cfg"), "--format", "json", "--fail-on", "never"])
        data = json.loads(capsys.readouterr().out)
        assert {d["device"] for d in data} == {"AMIN-CORE", "LABS-SW1"}
        out = tmp_path / "report.md"
        main(["audit", str(EXAMPLES / "labs-access.cfg"), "--format", "markdown", "-o", str(out), "--fail-on", "never"])
        assert out.read_text().startswith("# Configuration audit")

    def test_vlans_and_interfaces(self, capsys):
        assert main(["vlans", str(EXAMPLES / "labs-access.cfg"), "--strict"]) == 1
        assert "Used on ports but not defined: 70" in capsys.readouterr().out
        assert main(["interfaces", str(EXAMPLES / "amin-core.cfg")]) == 0
        assert "Admin office PC" in capsys.readouterr().out

    def test_missing_file(self):
        with pytest.raises(SystemExit, match="Not found"):
            main(["audit", "does-not-exist.cfg"])
