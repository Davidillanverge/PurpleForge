"""ldap_query probe: LDAPS first, right DC/domain per target, Configuration NC fallback."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

ldap3 = pytest.importorskip("ldap3")
from forge.models import ValidationProbeSpec  # noqa: E402
from forge.validation import _ldap_endpoint, _ldap_search  # noqa: E402
from ldap3.core.exceptions import LDAPBindError, LDAPSocketOpenError  # noqa: E402

CONFIG_NC = "CN=Configuration,DC=arda,DC=local"


def _parsed():
    def machine(mid, role, domain):
        return SimpleNamespace(id=mid, role=role, domain=domain)

    return SimpleNamespace(
        spec=SimpleNamespace(
            machines=[
                machine("dc-root", "domain-controller", "arda.local"),
                machine("ca", "app-server", "arda.local"),
                machine("dc-child", "domain-controller", "rohan.arda.local"),
            ],
            active_directory=SimpleNamespace(domains=[SimpleNamespace(fqdn="arda.local")]),
        ),
        resolved_ips={"dc-root": "10.0.0.1", "ca": "10.0.0.2", "dc-child": "10.0.0.3"},
    )


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("dc-child", ("10.0.0.3", "rohan.arda.local")),
        ("ca", ("10.0.0.1", "arda.local")),
    ],
)
def test_endpoint_uses_target_domain_and_its_dc(target, expected):
    probe = ValidationProbeSpec(id="p", level="configuration", target=target, driver="ldap_query")
    assert _ldap_endpoint(probe, _parsed()) == expected


@pytest.fixture
def fake_ldap(monkeypatch):
    state = SimpleNamespace(errors={}, data={}, ports=[], bases=[])

    class Conn:
        def __init__(self, srv, **_):
            state.ports.append((srv.port, srv.use_ssl))
            if srv.port in state.errors:
                raise state.errors[srv.port]
            self.entries = []

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def search(self, base, _filter, attributes):
            state.bases.append(base)
            self.entries = [SimpleNamespace(entry_dn=dn) for dn in state.data.get(base, [])]

    def server(_host, *, port, use_ssl, **_):
        info = SimpleNamespace(other={"configurationNamingContext": [CONFIG_NC]})
        return SimpleNamespace(port=port, use_ssl=use_ssl, info=info)

    monkeypatch.setattr(ldap3, "Server", server)
    monkeypatch.setattr(ldap3, "Connection", Conn)
    return state


def _search(base_dn=None):
    return _ldap_search("10.0.0.1", None, "u", "p", base_dn, "DC=arda,DC=local", "(cn=x)", ["cn"])


def test_uses_ldaps_and_finds_templates_in_configuration_nc(fake_ldap):
    fake_ldap.data[CONFIG_NC] = ["CN=x," + CONFIG_NC]
    assert _search() == ["CN=x," + CONFIG_NC]
    assert fake_ldap.ports == [(636, True)]


def test_explicit_base_dn_is_not_widened(fake_ldap):
    fake_ldap.data[CONFIG_NC] = ["CN=x," + CONFIG_NC]
    assert _search("OU=a,DC=arda,DC=local") == []
    assert fake_ldap.bases == ["OU=a,DC=arda,DC=local"]


def test_falls_back_to_389_only_without_tls(fake_ldap):
    fake_ldap.errors[636] = LDAPSocketOpenError("no cert")
    fake_ldap.data["DC=arda,DC=local"] = ["CN=x"]
    assert _search() == ["CN=x"]
    assert fake_ldap.ports == [(636, True), (389, False)]


def test_bad_credentials_do_not_fall_back_to_cleartext(fake_ldap):
    fake_ldap.errors[636] = LDAPBindError("invalidCredentials")
    with pytest.raises(LDAPBindError):
        _search()
    assert fake_ldap.ports == [(636, True)]
