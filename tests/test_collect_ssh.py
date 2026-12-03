from __future__ import annotations

from conftest import MakeRoot
from fakes import FakeRunner
from hardwatch.collectors.ssh import SOURCE_DEFAULT, SOURCE_EFFECTIVE, collect_sshd
from hardwatch.system import CommandTimeoutError, SystemView

# Modelled on the stock Debian 12 sshd_config: the Include comes first, so
# drop-ins in sshd_config.d win over anything later in this file.
DEBIAN_MAIN = """\
# This is the sshd server system-wide configuration file.
Include /etc/ssh/sshd_config.d/*.conf

#PermitRootLogin prohibit-password
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes
AcceptEnv LANG LC_*
Subsystem\tsftp\t/usr/lib/openssh/sftp-server
"""


def _view(
    make_root: MakeRoot, files: dict[str, str], runner: FakeRunner | None = None
) -> SystemView:
    return SystemView(make_root(files), runner or FakeRunner())


def test_not_installed_returns_none(make_root: MakeRoot) -> None:
    assert collect_sshd(_view(make_root, {"/etc/hostname": "lab\n"})) is None


def test_unset_keyword_falls_back_to_openssh_default(make_root: MakeRoot) -> None:
    sshd = collect_sshd(_view(make_root, {"/etc/ssh/sshd_config": DEBIAN_MAIN}))
    assert sshd is not None
    assert sshd.get("PermitRootLogin") == "prohibit-password"
    assert sshd.origin("PermitRootLogin") == SOURCE_DEFAULT
    assert sshd.file_for("PermitRootLogin") is None
    assert any("sshd -T was not available" in note for note in sshd.notes)


def test_keywords_are_case_insensitive_and_accept_equals(make_root: MakeRoot) -> None:
    config = 'permitROOTlogin = "no"\nPasswordAuthentication=no\n'
    sshd = collect_sshd(_view(make_root, {"/etc/ssh/sshd_config": config}))
    assert sshd is not None
    assert sshd.get("PermitRootLogin") == "no"
    assert sshd.get("passwordauthentication") == "no"


def test_first_value_wins_like_sshd(make_root: MakeRoot) -> None:
    config = "PermitRootLogin no\nPermitRootLogin yes\n"
    sshd = collect_sshd(_view(make_root, {"/etc/ssh/sshd_config": config}))
    assert sshd is not None
    assert sshd.get("PermitRootLogin") == "no"


def test_drop_in_overrides_main_file_on_debian(make_root: MakeRoot) -> None:
    main = DEBIAN_MAIN + "PermitRootLogin no\n"  # the admin "fixed" it in the main file...
    files = {
        "/etc/ssh/sshd_config": main,
        "/etc/ssh/sshd_config.d/50-cloud-init.conf": "PermitRootLogin yes\n",  # ...but this wins
    }
    sshd = collect_sshd(_view(make_root, files))
    assert sshd is not None
    assert sshd.get("PermitRootLogin") == "yes"
    assert sshd.file_for("PermitRootLogin") == "/etc/ssh/sshd_config.d/50-cloud-init.conf"


def test_include_glob_is_read_in_name_order(make_root: MakeRoot) -> None:
    files = {
        "/etc/ssh/sshd_config": DEBIAN_MAIN,
        "/etc/ssh/sshd_config.d/90-late.conf": "PermitRootLogin yes\n",
        "/etc/ssh/sshd_config.d/10-early.conf": "PermitRootLogin no\n",
        "/etc/ssh/sshd_config.d/README": "PermitRootLogin forced-commands-only\n",  # not *.conf
    }
    sshd = collect_sshd(_view(make_root, files))
    assert sshd is not None
    assert sshd.get("PermitRootLogin") == "no"
    assert sshd.files_read == (
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d/10-early.conf",
        "/etc/ssh/sshd_config.d/90-late.conf",
    )


def test_relative_include_is_relative_to_etc_ssh(make_root: MakeRoot) -> None:
    files = {
        "/etc/ssh/sshd_config": "Include extra.conf\n",
        "/etc/ssh/extra.conf": "PermitRootLogin no\n",
    }
    sshd = collect_sshd(_view(make_root, files))
    assert sshd is not None
    assert sshd.file_for("PermitRootLogin") == "/etc/ssh/extra.conf"


def test_include_loop_stops_instead_of_recursing_forever(make_root: MakeRoot) -> None:
    files = {"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config\nPermitRootLogin no\n"}
    sshd = collect_sshd(_view(make_root, files))
    assert sshd is not None
    assert sshd.get("PermitRootLogin") == "no"
    assert any("nested too deeply" in note for note in sshd.notes)


def test_missing_include_is_not_an_error(make_root: MakeRoot) -> None:
    files = {"/etc/ssh/sshd_config": "Include /etc/ssh/nothing.d/*.conf\nPermitRootLogin no\n"}
    sshd = collect_sshd(_view(make_root, files))
    assert sshd is not None
    assert sshd.get("PermitRootLogin") == "no"


def test_match_block_settings_are_not_global(make_root: MakeRoot) -> None:
    config = (
        "PasswordAuthentication no\n"
        "Match Address 10.0.0.0/8\n"
        "    PermitRootLogin yes\n"
        "Match all\n"
        "X11Forwarding no\n"
    )
    sshd = collect_sshd(_view(make_root, {"/etc/ssh/sshd_config": config}))
    assert sshd is not None
    assert sshd.get("PermitRootLogin") == "prohibit-password"  # default; Match is conditional
    assert sshd.get("X11Forwarding") == "no"  # "Match all" returns to global scope
    assert "permitrootlogin" in sshd.match_keywords


def test_effective_config_from_sshd_t_is_preferred(make_root: MakeRoot) -> None:
    runner = FakeRunner()
    runner.add("sshd-effective-config", stdout="port 22\npermitrootlogin no\n")
    files = {"/etc/ssh/sshd_config": "PermitRootLogin yes\n"}
    sshd = collect_sshd(_view(make_root, files, runner))
    assert sshd is not None
    assert sshd.get("PermitRootLogin") == "no"
    assert sshd.source == SOURCE_EFFECTIVE
    assert sshd.origin("PermitRootLogin").startswith(SOURCE_EFFECTIVE)
    assert sshd.file_for("PermitRootLogin") == "/etc/ssh/sshd_config"


def test_failed_sshd_t_falls_back_to_files(make_root: MakeRoot) -> None:
    runner = FakeRunner()
    runner.add("sshd-effective-config", returncode=1, stderr="sshd: no hostkeys available")
    sshd = collect_sshd(_view(make_root, {"/etc/ssh/sshd_config": "PermitRootLogin no\n"}, runner))
    assert sshd is not None
    assert sshd.source == "parsed config files"
    assert sshd.get("PermitRootLogin") == "no"


def test_sshd_t_timeout_falls_back_to_files(make_root: MakeRoot) -> None:
    runner = FakeRunner()
    runner.fail_with("sshd-effective-config", CommandTimeoutError("too slow"))
    sshd = collect_sshd(_view(make_root, {"/etc/ssh/sshd_config": "PermitRootLogin no\n"}, runner))
    assert sshd is not None
    assert sshd.get("PermitRootLogin") == "no"
