# Zeek NSM network telemetry flag on Proxmox.
# The WireGuard bastion already routes all inter-VLAN and VPN traffic on Proxmox;
# Ansible's pf_zeek role installs and configures Zeek on the bastion at zero extra cost.

variable "enable_zeek" {
  description = "When true, enable passive Zeek NSM telemetry on the WireGuard bastion."
  type        = bool
  default     = false
}
