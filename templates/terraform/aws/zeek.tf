# Zeek NSM network telemetry on AWS (Option B — native VPC Traffic Mirroring).
# Created ONLY when var.enable_zeek = true (zero cost and zero resources when disabled).
# Mirrors 100% of RX/TX traffic (including intra-segment Windows east-west flows) from
# every lab VM ENI to the WireGuard bastion ENI over VXLAN (UDP 4789, already permitted
# by management SG's supernet ingress rule; Zeek decapsulates VXLAN natively).

variable "enable_zeek" {
  description = "When true, enable AWS VPC Traffic Mirroring to the WireGuard bastion for passive Zeek NSM telemetry."
  type        = bool
  default     = false
}

locals {
  enable_network_mirror = var.enable_zeek || var.enable_suricata
}

resource "aws_ec2_traffic_mirror_target" "zeek" {
  count = local.enable_network_mirror ? 1 : 0

  description          = "PurpleForge Zeek NSM collector (bastion ENI)"
  network_interface_id = aws_network_interface.bastion.id
  tags                 = { Name = "${var.lab_name}-zeek-target" }
}

resource "aws_ec2_traffic_mirror_filter" "zeek" {
  count = local.enable_network_mirror ? 1 : 0

  description = "PurpleForge Zeek NSM allow-all mirror filter"
  tags        = { Name = "${var.lab_name}-zeek-filter" }
}

resource "aws_ec2_traffic_mirror_filter_rule" "zeek_ingress" {
  count = local.enable_network_mirror ? 1 : 0

  description              = "Mirror all inbound traffic"
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.zeek[0].id
  destination_cidr_block   = "0.0.0.0/0"
  source_cidr_block        = "0.0.0.0/0"
  rule_number              = 100
  rule_action              = "accept"
  traffic_direction        = "ingress"
}

resource "aws_ec2_traffic_mirror_filter_rule" "zeek_egress" {
  count = local.enable_network_mirror ? 1 : 0

  description              = "Mirror all outbound traffic"
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.zeek[0].id
  destination_cidr_block   = "0.0.0.0/0"
  source_cidr_block        = "0.0.0.0/0"
  rule_number              = 100
  rule_action              = "accept"
  traffic_direction        = "egress"
}

resource "aws_ec2_traffic_mirror_session" "windows" {
  for_each = local.enable_network_mirror ? local.machines_by_name : {}

  description              = "PurpleForge Zeek mirror session for ${each.key}"
  network_interface_id     = aws_network_interface.windows[each.key].id
  session_number           = 1
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.zeek[0].id
  traffic_mirror_target_id = aws_ec2_traffic_mirror_target.zeek[0].id
  tags                     = { Name = "${var.lab_name}-zeek-${each.key}" }
}

resource "aws_ec2_traffic_mirror_session" "linux" {
  for_each = local.enable_network_mirror ? local.linux_machines_by_name : {}

  description              = "PurpleForge Zeek mirror session for ${each.key}"
  network_interface_id     = aws_network_interface.linux[each.key].id
  session_number           = 1
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.zeek[0].id
  traffic_mirror_target_id = aws_ec2_traffic_mirror_target.zeek[0].id
  tags                     = { Name = "${var.lab_name}-zeek-${each.key}" }
}
