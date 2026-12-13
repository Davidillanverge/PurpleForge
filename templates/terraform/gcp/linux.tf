# Linux VM support for LabSpec v2 on GCP (private-IP-only, no external IP — invariant #1).
# Defaults to empty list so Windows-only labs create zero Linux resources.

variable "linux_machines" {
  description = "Linux VM definitions from LabSpec v2 (private-IP-only, SSH over WireGuard bastion)."
  type = list(object({
    name       = string
    domain     = string
    segment    = optional(string)
    role       = string
    os         = string
    os_family  = optional(string)
    ip         = string
    image_id   = optional(string)
    vm_size    = optional(string)
    min_vcpu   = optional(number)
    min_ram_gb = optional(number)
    disk_gb    = optional(number)
  }))
  default = []
}

variable "linux_ssh_password" {
  description = "Deterministic seed-derived SSH password for Ansible bootstrap on Linux hosts."
  type        = string
  sensitive   = true
  default     = ""
}

variable "routing_rules" {
  description = "Optional inter-segment routing rules declared in LabSpec v2."
  type = list(object({
    from_segment  = string
    to_segment    = string
    allowed_ports = optional(list(number), [])
    denied_ports  = optional(list(number), [])
    protocol      = optional(string, "tcp")
    description   = optional(string, "")
  }))
  default = []
}

locals {
  linux_machines_by_name = { for m in var.linux_machines : m.name => m }

  linux_image_map = {
    "ubuntu-24.04" = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
    "ubuntu-22.04" = "ubuntu-os-cloud/ubuntu-2204-lts"
    "debian-12"    = "debian-cloud/debian-12"
  }
}

resource "google_compute_instance" "linux" {
  for_each = local.linux_machines_by_name

  name                      = trim(substr(lower(replace("${local.lab_slug}-${each.value.name}", "/[^a-zA-Z0-9-]/", "-")), 0, 56), "-")
  machine_type              = coalesce(each.value.vm_size, "e2-small")
  zone                      = local.zone
  allow_stopping_for_update = true

  tags = [
    "${local.lab_slug}-private",
    "${local.lab_slug}-seg-${local.segment_slug[each.value.domain]}",
  ]

  boot_disk {
    initialize_params {
      image = coalesce(
        each.value.image_id,
        lookup(local.linux_image_map, each.value.os, "ubuntu-os-cloud/ubuntu-2404-lts-amd64"),
      )
      size = coalesce(each.value.disk_gb, 30)
      type = "pd-balanced"
    }
  }

  # Private-IP-only: NO access_config block.
  network_interface {
    subnetwork = google_compute_subnetwork.domain[each.value.domain].id
    network_ip = each.value.ip
  }

  metadata = {
    user-data = <<-CLOUDINIT
      #cloud-config
      hostname: ${each.value.name}
      ssh_pwauth: true
      users:
        - name: ${var.admin_username}
          sudo: ALL=(ALL) NOPASSWD:ALL
          groups: sudo
          shell: /bin/bash
          lock_passwd: false
      chpasswd:
        expire: false
        list: |
          ${var.admin_username}:${var.linux_ssh_password}
      packages:
        - python3
    CLOUDINIT
  }

  resource_policies = [google_compute_resource_policy.auto_shutdown.id]

  labels = {
    lab       = local.lab_slug
    role      = lower(replace(each.value.role, "/[^a-zA-Z0-9_-]/", "-"))
    os_family = "linux"
  }
}
