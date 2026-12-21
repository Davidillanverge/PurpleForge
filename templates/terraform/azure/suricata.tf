# Suricata IDS/NSM network telemetry on Azure (shares inter-segment routing in zeek.tf).
# Azure vTAP is restricted across subscriptions/regions, so when var.enable_zeek = true or
# var.enable_suricata = true we route all inter-segment traffic through the bastion
# (ip_forwarding_enabled = true on its NIC) at zero extra cloud cost.

variable "enable_suricata" {
  description = "When true, route inter-segment traffic through the WireGuard bastion for passive Suricata IDS/NSM telemetry."
  type        = bool
  default     = false
}
