# Invariant #4: native Azure DevTest auto-shutdown schedule for every VM.
# Some newer Azure regions (e.g. spaincentral, polandcentral, italynorth) do not
# yet host Microsoft.DevTestLab/schedules; skip gracefully in those regions rather
# than blocking deployment (default profile uses swedencentral, which supports it).

locals {
  devtest_unsupported_locations = toset(["spaincentral", "polandcentral", "italynorth", "israelcentral", "mexicocentral"])
  devtest_supported             = !contains(local.devtest_unsupported_locations, lower(replace(azurerm_resource_group.rg.location, " ", "")))
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "bastion" {
  count                 = local.devtest_supported ? 1 : 0
  virtual_machine_id    = azurerm_linux_virtual_machine.bastion.id
  location              = azurerm_resource_group.rg.location
  enabled               = true
  daily_recurrence_time = var.auto_shutdown_time
  timezone              = var.auto_shutdown_timezone

  notification_settings {
    enabled = false
  }
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "windows" {
  for_each = local.devtest_supported ? local.machines_by_name : {}

  virtual_machine_id    = azurerm_windows_virtual_machine.windows[each.key].id
  location              = azurerm_resource_group.rg.location
  enabled               = true
  daily_recurrence_time = var.auto_shutdown_time
  timezone              = var.auto_shutdown_timezone

  notification_settings {
    enabled = false
  }
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "linux" {
  for_each = local.devtest_supported ? local.linux_machines_by_name : {}

  virtual_machine_id    = azurerm_linux_virtual_machine.linux[each.key].id
  location              = azurerm_resource_group.rg.location
  enabled               = true
  daily_recurrence_time = var.auto_shutdown_time
  timezone              = var.auto_shutdown_timezone

  notification_settings {
    enabled = false
  }
}
