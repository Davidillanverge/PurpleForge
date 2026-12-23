"""Batching AD tasks must not drop the domain credentials a task runs with."""

from __future__ import annotations

from types import SimpleNamespace

from forge.ansible.phases import _coalesce_ad_win_shell, render_vulnerabilities

WIN_SHELL = "ansible.windows.win_shell"


def test_adcs_template_keeps_domain_become_in_rendered_play():
    step = SimpleNamespace(
        primitive="configure_adcs_template", target="ca",
        params={"template_name": "CorpAuthCert", "enroll_principals": ["Domain Users"]},
    )
    parsed = SimpleNamespace(
        spec=SimpleNamespace(
            vulnerabilities=[SimpleNamespace(id="esc1", steps=[step], targets=["ca"])],
            network=SimpleNamespace(supernet="10.0.0.0/8"),
            active_directory=None,
        )
    )
    machines = {"ca": SimpleNamespace(id="ca", os=SimpleNamespace(family="windows"))}

    [play] = render_vulnerabilities(parsed, machines, {}, {})
    [task] = play["tasks"][0]["block"]

    assert task["become"] is True
    assert task["vars"]["ansible_become_user"] == "{{ domain_username }}"
    assert "netcredentials_only" in task["vars"]["ansible_become_flags"]


def test_only_plain_ad_tasks_are_batched_and_order_is_kept():
    def ad(name, **extra):
        return {"name": name, WIN_SHELL: f"Import-Module ActiveDirectory\n{name}", **extra}

    privileged = ad("Step-C", become=True, vars={"ansible_become_method": "runas"})
    out = _coalesce_ad_win_shell([ad("Step-A"), ad("Step-B"), privileged, ad("Step-D")])

    assert len(out) == 3
    assert "Step-A" in out[0][WIN_SHELL] and "Step-B" in out[0][WIN_SHELL]
    assert out[1] == privileged
    assert "Step-D" in out[2][WIN_SHELL]
