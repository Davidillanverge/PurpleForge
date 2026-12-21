# Suricata IDS/NSM network telemetry on AWS (shares VPC Traffic Mirroring in zeek.tf).
# Created ONLY when var.enable_zeek = true or var.enable_suricata = true (zero cost when disabled).
# Mirrors 100% of RX/TX traffic (including intra-segment east-west flows) from every lab VM ENI
# to the WireGuard bastion ENI over VXLAN (UDP 4789; Suricata decapsulates VXLAN natively).

variable "enable_suricata" {
  description = "When true, enable AWS VPC Traffic Mirroring to the WireGuard bastion for passive Suricata IDS/NSM telemetry."
  type        = bool
  default     = false
}
