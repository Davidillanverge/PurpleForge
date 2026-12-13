# Windows VMs on GCP — private-IP-only Compute Engine instances (no access_config /
# no external IP — invariant #1). WinRM HTTPS 5986 + RDP + hostname bootstrap runs
# offline during Windows Sysprep specialization via `sysprep-specialize-script-ps1`.

locals {
  os_image_map = merge({
    "windows-server-2016" = "windows-cloud/windows-2016"
    "windows-server-2019" = "windows-cloud/windows-2019"
    "windows-server-2022" = "windows-cloud/windows-2022"
    "windows-server-2025" = "windows-cloud/windows-2025"
    "windows-10-22h2"     = "" # client OS — supply a BYOL image_id
    "windows-11-23h2"     = "" # client OS — supply a BYOL image_id
  }, var.os_image_overrides)

  machine_type_map = merge({
    "domain-controller" = "e2-standard-2"
    "member-server"     = "e2-standard-2"
    "workstation"       = "e2-standard-2"
    "app-server"        = "e2-standard-2"
    "database-server"   = "e2-standard-2"
    "standalone"        = "e2-standard-2"
    "pivot"             = "e2-standard-2"
  }, var.machine_type_overrides)

  machines_by_name = { for m in var.machines : m.name => m }

  effective_image_id = {
    for k, m in local.machines_by_name :
    k => m.image_id != null ? m.image_id : lookup(var.image_id_overrides, m.role, null)
  }

  effective_os = {
    for k, m in local.machines_by_name :
    k => lookup(var.os_overrides, m.role, m.os)
  }
}

resource "google_compute_instance" "windows" {
  for_each = local.machines_by_name

  name                      = trim(substr(lower(replace("${local.lab_slug}-${each.value.name}", "/[^a-zA-Z0-9-]/", "-")), 0, 56), "-")
  machine_type              = coalesce(each.value.vm_size, lookup(local.machine_type_map, each.value.role, "e2-standard-2"))
  zone                      = local.zone
  allow_stopping_for_update = true

  tags = [
    "${local.lab_slug}-private",
    "${local.lab_slug}-seg-${local.segment_slug[each.value.domain]}",
  ]

  boot_disk {
    initialize_params {
      image = local.effective_image_id[each.key] != null ? local.effective_image_id[each.key] : (
        lookup(local.os_image_map, local.effective_os[each.key], "") != "" ? lookup(local.os_image_map, local.effective_os[each.key], "") : ""
      )
      size = 50
      type = "pd-balanced"
    }
  }

  # Private-IP-only: NO access_config block.
  network_interface {
    subnetwork = google_compute_subnetwork.domain[each.value.domain].id
    network_ip = each.value.ip
  }

  # Offline WinRM HTTPS (5986) + RDP + hostname bootstrap (runs once during Sysprep).
  metadata = {
    sysprep-specialize-script-ps1 = <<-POWERSHELL
      $ErrorActionPreference = "Stop"
      net user Administrator "${var.admin_password}"
      net user ansible "${var.ansible_password}" /add /expires:never /y
      net localgroup administrators ansible /add

      # Enable WinRM HTTPS (5986) locally with self-signed certificate
      Enable-PSRemoting -Force -SkipNetworkProfileCheck
      # Native WSMan provider: `winrm set ... '@{Basic="true"}'` loses its inner quotes here and Basic stayed off
      Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $false
      Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $true
      $cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME,"${each.value.name}" -CertStoreLocation Cert:\LocalMachine\My
      Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains "Transport=HTTPS" } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
      New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force | Out-Null
      Restart-Service WinRM
      New-NetFirewallRule -DisplayName "PurpleForge-WinRM-VPC" -Direction Inbound -Protocol TCP -LocalPort 5985,5986 -RemoteAddress ${var.supernet} -Action Allow -Profile Any

      # Enable RDP (NLA) + firewall rule from lab supernet
      Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0 -Type DWord
      Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -Value 1 -Type DWord
      New-NetFirewallRule -DisplayName "PurpleForge RDP from lab (TCP-In)" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress ${var.supernet} -Action Allow -Profile Any

      # Set hostname on first boot to match spec
      if ($env:COMPUTERNAME -ne "${each.value.name}") {
        Rename-Computer -NewName "${each.value.name}" -Force -Restart
      }
    POWERSHELL
  }

  resource_policies = [google_compute_resource_policy.auto_shutdown.id]

  lifecycle {
    precondition {
      condition     = local.effective_image_id[each.key] != null || lookup(local.os_image_map, local.effective_os[each.key], "") != ""
      error_message = "Machine '${each.key}' uses OS '${local.effective_os[each.key]}' which has no stock GCP image — supply machines[].image_id or PF_IMAGE_ID."
    }
  }

  labels = {
    lab       = local.lab_slug
    role      = lower(replace(each.value.role, "/[^a-zA-Z0-9_-]/", "-"))
    os_family = "windows"
  }
}
