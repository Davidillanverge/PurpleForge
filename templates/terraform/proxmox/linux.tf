# Linux VM support for LabSpec v2 on Proxmox (private-IP-only, isolated VLAN).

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
}

resource "proxmox_virtual_environment_vm" "linux" {
  for_each = local.linux_machines_by_name

  name      = each.value.name
  node_name = var.node_name
  pool_id   = proxmox_virtual_environment_pool.lab.id
  started   = true

  clone {
    vm_id = coalesce(
      each.value.image_id != null ? tonumber(each.value.image_id) : null,
      lookup(var.template_id_overrides, each.value.role, null),
      lookup(var.template_map, each.value.os, null),
      var.bastion_template_id,
    )
    full = var.full_clone
  }

  agent {
    enabled = true
  }

  cpu {
    cores = coalesce(each.value.min_vcpu, 2)
    type  = "x86-64-v2-AES"
  }

  memory {
    dedicated = coalesce(each.value.min_ram_gb, 2) * 1024
  }

  network_device {
    bridge  = var.lab_bridge
    vlan_id = var.domains[each.value.domain].vlan_id
  }

  initialization {
    datastore_id = var.datastore_id

    ip_config {
      ipv4 {
        address = "${each.value.ip}/${split("/", var.domains[each.value.domain].subnet_cidr)[1]}"
        gateway = var.domains[each.value.domain].gateway_ip
      }
    }

    dns {
      servers = var.lab_upstream_dns
    }

    user_account {
      username = var.admin_username
      password = var.linux_ssh_password
    }
  }

  lifecycle {
    ignore_changes = [disk, clone]
  }
}
