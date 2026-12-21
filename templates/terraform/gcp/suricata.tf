# Suricata IDS/NSM network telemetry on GCP (shares Packet Mirroring in zeek.tf).
# Created ONLY when var.enable_zeek = true or var.enable_suricata = true (zero cost when disabled).
# Mirrors 100% of RX/TX traffic (including intra-segment east-west flows) from every instance
# carrying the "<lab>-private" tag to the WireGuard bastion via the Internal Passthrough NLB collector.

variable "enable_suricata" {
  description = "When true, enable GCP Packet Mirroring to the WireGuard bastion for passive Suricata IDS/NSM telemetry."
  type        = bool
  default     = false
}
