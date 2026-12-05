"""Generic Ansible task drivers for LabSpec v2 — zero hardcoded vulnerability IDs.

Every vulnerability or custom machine configuration in ``LabSpecV2`` compiles
through one of these open-world execution drivers:
- ``powershell``      -> ansible.windows.win_shell (Windows)
- ``bash``            -> ansible.builtin.shell (Linux)
- ``file_template``   -> ansible.windows.win_copy / ansible.builtin.copy
- ``registry``        -> ansible.windows.win_regedit
- ``ad_declarative``  -> reusable Windows AD PowerShell primitives (SPN, FGPP, ACE, GPO)
- ``ansible_tasks``   -> validated list of Ansible task dicts (allowlisted collections)
"""

from __future__ import annotations

from typing import Any

from forge.spec.models import ImplementationSpec

#: Safe Ansible module prefixes allowed in inline ``ansible_tasks`` driver.
ALLOWED_ANSIBLE_PREFIXES = (
    "ansible.builtin.",
    "ansible.windows.",
    "community.windows.",
    "microsoft.ad.",
    "ansible.posix.",
)

_NON_MODULE_KEYS = frozenset(
    {
        "name",
        "vars",
        "when",
        "register",
        "changed_when",
        "failed_when",
        "become",
        "become_user",
        "become_method",
        "loop",
        "tags",
        "environment",
        "notify",
        "ignore_errors",
    }
)


def _validate_ansible_task(task: dict[str, Any], label: str) -> dict[str, Any]:
    module_keys = [k for k in task if k not in _NON_MODULE_KEYS]
    if not module_keys:
        raise ValueError(f"{label}: ansible_tasks entry has no module key: {task}")
    for mod in module_keys:
        if not any(mod.startswith(p) for p in ALLOWED_ANSIBLE_PREFIXES):
            raise ValueError(
                f"{label}: module {mod!r} is not in allowed prefixes ({', '.join(ALLOWED_ANSIBLE_PREFIXES)})"
            )
    return dict(task)


def compile_implementation(
    impl: ImplementationSpec,
    *,
    label: str,
    os_family: str,
    env_vars: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Compile one ``ImplementationSpec`` into deterministic Ansible tasks."""
    drv = impl.driver
    if drv == "powershell":
        assert impl.script is not None
        task: dict[str, Any] = {
            "name": f"{label} | powershell",
            "ansible.windows.win_shell": impl.script,
        }
        if env_vars:
            task["environment"] = dict(env_vars)
        return [task]

    if drv == "bash":
        assert impl.script is not None
        task = {
            "name": f"{label} | bash",
            "ansible.builtin.shell": impl.script,
            "args": {"executable": "/bin/bash"},
            "become": True,
        }
        if env_vars:
            task["environment"] = dict(env_vars)
        return [task]

    if drv == "file_template":
        tasks: list[dict[str, Any]] = []
        for idx, f in enumerate(impl.files):
            dest = f["dest"]
            content = f.get("content", "")
            if os_family == "windows":
                tasks.append(
                    {
                        "name": f"{label} | file[{idx}] -> {dest}",
                        "ansible.windows.win_copy": {"dest": dest, "content": content},
                    }
                )
            else:
                copy_args: dict[str, Any] = {"dest": dest, "content": content}
                if "mode" in f:
                    copy_args["mode"] = str(f["mode"])
                if "owner" in f:
                    copy_args["owner"] = str(f["owner"])
                if "group" in f:
                    copy_args["group"] = str(f["group"])
                tasks.append(
                    {
                        "name": f"{label} | file[{idx}] -> {dest}",
                        "ansible.builtin.copy": copy_args,
                        "become": True,
                    }
                )
        return tasks

    if drv == "registry":
        entries = impl.params.get("entries") or ([impl.params] if "path" in impl.params else [])
        tasks = []
        for idx, entry in enumerate(entries):
            tasks.append(
                {
                    "name": f"{label} | registry[{idx}]",
                    "ansible.windows.win_regedit": {
                        "path": entry["path"],
                        "name": entry["name"],
                        "data": entry["data"],
                        "type": entry.get("type", "dword"),
                        "state": entry.get("state", "present"),
                    },
                }
            )
        return tasks

    if drv == "ad_declarative":
        return _compile_ad_declarative(impl.params, label=label)

    if drv == "ansible_tasks":
        return [_validate_ansible_task(t, label) for t in impl.tasks]

    raise ValueError(f"{label}: unsupported implementation driver {drv!r}")


def compile_rollback(impl: ImplementationSpec, *, label: str, os_family: str) -> list[dict[str, Any]]:
    """Compile rollback tasks when declared on an ImplementationSpec."""
    if not impl.rollback_script:
        return []
    if os_family == "windows":
        return [{"name": f"{label} | rollback (powershell)", "ansible.windows.win_shell": impl.rollback_script}]
    return [
        {
            "name": f"{label} | rollback (bash)",
            "ansible.builtin.shell": impl.rollback_script,
            "args": {"executable": "/bin/bash"},
            "become": True,
        }
    ]


def _compile_ad_declarative(params: dict[str, Any], *, label: str) -> list[dict[str, Any]]:
    """Compile declarative AD misconfigurations (SPN, ASREP, delegation, ACLs) via PowerShell."""
    lines = ["Import-Module ActiveDirectory", "$ErrorActionPreference = 'Stop'"]
    user = params.get("user")
    if user:
        if params.get("spn"):
            lines.append(f"Set-ADUser -Identity '{user}' -ServicePrincipalNames @{{Add='{params['spn']}'}}")
        if params.get("dont_require_preauth"):
            lines.append(f"Set-ADAccountControl -Identity '{user}' -DoesNotRequirePreAuth $true")
        if params.get("description"):
            desc = str(params["description"]).replace("'", "''")
            lines.append(f"Set-ADUser -Identity '{user}' -Description '{desc}'")
        if params.get("replication_acl"):
            lines.append(
                "$dn = (Get-ADDomain).DistinguishedName; "
                f"$sid = (Get-ADUser -Identity '{user}').SID; "
                "$acl = Get-Acl ('AD:' + $dn); "
                "foreach ($guid in @('1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2')) { "
                "$ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule("
                "$sid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight, "
                "[System.Security.AccessControl.AccessControlType]::Allow, [guid]$guid); "
                "$acl.AddAccessRule($ace) }; "
                "Set-Acl -Path ('AD:' + $dn) -AclObject $acl"
            )
    if params.get("ace"):
        ace = params["ace"]
        principal = ace["principal"]
        target_dn = ace["target_dn"]
        right = ace.get("right", "GenericAll")
        lines.append(
            f"$sid = (Get-ADObject -Filter \"SamAccountName -eq '{principal}'\" -Properties objectSid).objectSid; "
            f"$acl = Get-Acl ('AD:{target_dn}'); "
            f"$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule("
            f"$sid, [System.DirectoryServices.ActiveDirectoryRights]::{right}, "
            "[System.Security.AccessControl.AccessControlType]::Allow); "
            "$acl.AddAccessRule($rule); "
            f"Set-Acl -Path ('AD:{target_dn}') -AclObject $acl"
        )
    return [{"name": f"{label} | ad_declarative", "ansible.windows.win_shell": "\n".join(lines)}]


def wrap_block_rescue(tasks: list[dict[str, Any]], *, label: str) -> list[dict[str, Any]]:
    """Wrap tasks in block/rescue so one failure surfaces cleanly without aborting unrelated plays."""
    return [
        {
            "name": label,
            "block": tasks,
            "rescue": [
                {
                    "ansible.builtin.debug": {
                        "msg": f"PF-CONFIG-FAILED {label} on {{{{ inventory_hostname }}}} — see task error above."
                    }
                }
            ],
        }
    ]
