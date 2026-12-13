# Linux VM support for LabSpec v2 on Azure (private-IP-only, no public IP — invariant #1).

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
  linux_image_map = {
    "ubuntu-24.04" = { publisher = "Canonical", offer = "ubuntu-24_04-lts", sku = "server", version = "latest" }
    "ubuntu-22.04" = { publisher = "Canonical", offer = "0001-com-ubuntu-server-jammy", sku = "22_04-lts-gen2", version = "latest" }
    "debian-12"    = { publisher = "Debian", offer = "debian-12", sku = "12-gen2", version = "latest" }
  }
}

resource "azurerm_network_interface" "linux" {
  for_each = local.linux_machines_by_name

  name                = "${var.lab_name}-${each.value.name}-nic"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.domain[each.value.domain].id
    private_ip_address_allocation = "Static"
    private_ip_address            = each.value.ip
  }
}

resource "azurerm_linux_virtual_machine" "linux" {
  for_each = local.linux_machines_by_name

  name                            = each.value.name
  computer_name                   = each.value.name
  resource_group_name             = azurerm_resource_group.rg.name
  location                        = azurerm_resource_group.rg.location
  size                            = coalesce(each.value.vm_size, "Standard_B2s")
  admin_username                  = var.admin_username
  admin_password                  = var.linux_ssh_password
  disable_password_authentication = false
  network_interface_ids           = [azurerm_network_interface.linux[each.key].id]
  source_image_id                 = each.value.image_id

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
    disk_size_gb         = coalesce(each.value.disk_gb, 30)
  }

  dynamic "source_image_reference" {
    for_each = each.value.image_id == null ? [lookup(local.linux_image_map, each.value.os, local.linux_image_map["ubuntu-24.04"])] : []
    content {
      publisher = source_image_reference.value.publisher
      offer     = source_image_reference.value.offer
      sku       = source_image_reference.value.sku
      version   = source_image_reference.value.version
    }
  }
}
