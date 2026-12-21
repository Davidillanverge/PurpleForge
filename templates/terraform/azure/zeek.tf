# Zeek NSM network telemetry on Azure (inter-segment routing through the WireGuard bastion).
# Azure vTAP is restricted across subscriptions/regions, so when var.enable_zeek = true we
# route all inter-segment traffic through the bastion (enable_ip_forwarding = true on its NIC)
# at zero extra cloud cost so Zeek captures VPN + NAT + all inter-segment Windows/Linux flows.

variable "enable_zeek" {
  description = "When true, route inter-segment traffic through the WireGuard bastion for passive Zeek NSM telemetry."
  type        = bool
  default     = false
}

locals {
  enable_network_mirror = var.enable_zeek || var.enable_suricata
}

resource "azurerm_route_table" "zeek_inter_segment" {
  for_each = local.enable_network_mirror ? var.domains : {}

  name                = "${var.lab_name}-${replace(each.key, ".", "-")}-zeek-rt"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name

  dynamic "route" {
    for_each = { for k, v in var.domains : k => v if k != each.key }
    content {
      name                   = substr("to-${replace(route.key, ".", "-")}-via-zeek", 0, 80)
      address_prefix         = route.value.subnet_cidr
      next_hop_type          = "VirtualAppliance"
      next_hop_in_ip_address = var.jumpbox_private_ip
    }
  }
}

resource "azurerm_subnet_route_table_association" "zeek_inter_segment" {
  for_each = local.enable_network_mirror ? var.domains : {}

  subnet_id      = azurerm_subnet.domain[each.key].id
  route_table_id = azurerm_route_table.zeek_inter_segment[each.key].id
}
