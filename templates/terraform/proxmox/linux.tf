# Linux VM variable declarations for LabSpec v2 on Proxmox (private-IP-only, isolated VLAN).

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
