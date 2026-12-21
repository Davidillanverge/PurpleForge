# Suricata IDS/NSM network telemetry flag on Proxmox.
# The WireGuard bastion already routes all inter-VLAN and VPN traffic on Proxmox;
# Ansible's pf_suricata role installs and configures Suricata on the bastion at zero extra cost.

variable "enable_suricata" {
  description = "When true, enable passive Suricata IDS/NSM telemetry on the WireGuard bastion."
  type        = bool
  default     = false
}
