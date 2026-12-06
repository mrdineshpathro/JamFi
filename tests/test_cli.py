import json
from pathlib import Path

from typer.testing import CliRunner

from jamfi.capture.mock import MockScanner
from jamfi.cli import app
from jamfi.ui.tui import run_tui

runner = CliRunner(env={"COLUMNS": "160"})


def test_version():
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0
    assert "2.0.0" in res.stdout


def test_mock_scan_json_and_filters(tmp_path: Path):
    cfg_file = tmp_path / "empty.toml"
    cfg_file.write_text("")
    res = runner.invoke(app, ["--config", str(cfg_file), "--mock", "--no-banner", "scan", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert data["ap_count"] == 9
    assert data["client_count"] == 5

    res6 = runner.invoke(app, ["--config", str(cfg_file), "--mock", "--no-banner", "scan", "--band", "6", "--json"])
    data6 = json.loads(res6.stdout)
    assert data6["ap_count"] == 1
    assert data6["aps"][0]["essid"] == "HomeLab-6E"

    res_pmf = runner.invoke(
        app,
        ["--config", str(cfg_file), "--mock", "--no-banner", "scan", "--security", "pmf-missing", "--json"],
    )
    data_pmf = json.loads(res_pmf.stdout)
    assert all(ap["security"]["pmf"] != "required" for ap in data_pmf["aps"])
    assert data_pmf["ap_count"] > 0


def test_scan_from_fixture_csv():
    fx = Path(__file__).parent / "fixtures" / "scan_mixed-01.csv"
    res = runner.invoke(app, ["--no-banner", "scan", "--from-file", str(fx), "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["ap_count"] == 9


def test_audit_refuses_without_allowlist(tmp_path: Path):
    cfg_file = tmp_path / "c.toml"
    cfg_file.write_text(f'session_dir = "{tmp_path / "s"}"\n')
    res = runner.invoke(app, ["--config", str(cfg_file), "--mock", "--no-banner", "audit", "-y"])
    assert res.exit_code == 2
    assert "Refusing to run" in res.output or "no allowlisted targets" in res.output


def test_audit_requires_confirmation_flag_when_non_tty(tmp_path: Path):
    cfg_file = tmp_path / "c.toml"
    cfg_file.write_text(f'session_dir = "{tmp_path / "s"}"\n')
    res = runner.invoke(
        app,
        ["--config", str(cfg_file), "--mock", "--no-banner", "audit", "--allow-bssid", "70:A7:41:12:34:56"],
    )
    assert res.exit_code == 1


def test_full_cli_mock_audit_writes_markdown_report(tmp_path: Path):
    cfg_file = tmp_path / "c.toml"
    cfg_file.write_text(f'session_dir = "{tmp_path / "s"}"\nreport_dir = "{tmp_path / "r"}"\n')
    out_md = tmp_path / "r" / "report.md"
    res = runner.invoke(
        app,
        [
            "--config",
            str(cfg_file),
            "--mock",
            "--no-banner",
            "audit",
            "--allow-bssid",
            "70:A7:41:12:34:56",
            "-y",
            "--report",
            "markdown",
            "--report-out",
            str(out_md),
        ],
    )
    assert res.exit_code == 0, res.output
    assert out_md.is_file()
    text = out_md.read_text()
    assert "Partially Protected" in text
    assert "HomeLab-2G" in text

    # sessions command lists the run
    sess_res = runner.invoke(app, ["sessions", "--dir", str(tmp_path / "s")])
    assert sess_res.exit_code == 0
    assert "audit-" in sess_res.stdout

    # report subcommand regenerates from JSONL
    jsonl = next((tmp_path / "s").glob("audit-*.jsonl"))
    rep = runner.invoke(app, ["report", str(jsonl), "--format", "json"])
    assert rep.exit_code == 0, rep.output
    assert "findings" in json.loads(rep.stdout)


def test_check_command_mock():
    res = runner.invoke(app, ["--mock", "--no-banner", "check", "--json"])
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert data["ok"] is True


def test_textual_tui_headless_pilot():
    import asyncio

    async def _run() -> None:
        snap = MockScanner().scan()
        selected: set[str] = set()

        def toggle(bssid: str) -> set[str]:
            selected.symmetric_difference_update({bssid})
            return set(selected)

        tui_app = run_tui(
            get_snapshot=lambda: snap,
            get_state=lambda: {"status": "idle", "results": [], "recent_events": []},
            on_toggle_target=toggle,
            on_start_stop=lambda: "noop",
            on_rescan=lambda: None,
            headless=True,
        )
        async with tui_app.run_test(size=(140, 40)) as pilot:
            await pilot.pause()
            assert len(tui_app.rows_bssid) == 9
            await pilot.press("space")
            await pilot.pause()
            assert len(selected) == 1
            await pilot.press("s")
            await pilot.press("/")
            await pilot.press(*list("homelab"))
            await pilot.pause()
            assert len(tui_app.rows_bssid) == 3

    asyncio.run(_run())
