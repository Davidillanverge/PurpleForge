# Linux VM support for LabSpec v2 (private-IP-only, no public IP — invariant #1).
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

  linux_ssm_map = {
    "ubuntu-24.04" = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
    "ubuntu-22.04" = "/aws/service/canonical/ubuntu/server/22.04/stable/current/amd64/hvm/ebs-gp2/ami-id"
    "debian-12"    = "/aws/service/debian/release/12/latest/amd64"
  }

  linux_ssm_needed = toset([
    for k, m in local.linux_machines_by_name :
    contains(keys(local.linux_ssm_map), m.os) ? m.os : "ubuntu-24.04"
    if m.image_id == null
  ])
}

data "aws_ssm_parameter" "linux_ami" {
  for_each = local.linux_ssm_needed
  name     = local.linux_ssm_map[each.value]
}

resource "aws_network_interface" "linux" {
  for_each = local.linux_machines_by_name

  subnet_id       = aws_subnet.domain[each.value.domain].id
  private_ips     = [each.value.ip]
  security_groups = [aws_security_group.domain[each.value.domain].id]

  tags = { Name = "${var.lab_name}-${each.value.name}-eni" }
}

resource "aws_instance" "linux" {
  for_each = local.linux_machines_by_name

  ami = each.value.image_id != null ? each.value.image_id : data.aws_ssm_parameter.linux_ami[contains(keys(local.linux_ssm_map), each.value.os) ? each.value.os : "ubuntu-24.04"].value
  instance_type = coalesce(each.value.vm_size, "t3.small")

  network_interface {
    network_interface_id = aws_network_interface.linux[each.key].id
    device_index         = 0
  }

  root_block_device {
    volume_size = coalesce(each.value.disk_gb, 30)
    volume_type = "gp3"
  }

  user_data = <<-CLOUDINIT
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

  tags = { Name = each.value.name, Role = each.value.role, OSFamily = "linux" }
}
