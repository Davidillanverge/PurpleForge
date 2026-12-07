output "pool_id" {
  description = "Proxmox resource pool holding every VM in this lab (teardown/verify with `pvesh get /pools/<id>`)."
  value       = proxmox_virtual_environment_pool.lab.id
}

output "bastion_public_ip" {
  description = "Routable IP of the bastion on the mgmt bridge — connect WireGuard clients to this IP:port."
  value       = var.jumpbox_external_ip
}

output "bastion_ssh_private_key_path" {
  value = "${path.module}/ssh_keys/bastion.pem"
}

output "windows_hosts" {
  description = "name -> private IP for every Windows VM (all private-only on the isolated lab bridge, reachable only via the WireGuard tunnel)."
  value       = { for m in var.machines : m.name => m.ip }
}

output "linux_hosts" {
  description = "name -> private IP for every Linux VM (all private-only on the isolated lab bridge, reachable only via the WireGuard tunnel)."
  value       = { for m in var.linux_machines : m.name => m.ip }
}

output "hosts" {
  description = "name -> private IP for every generated VM (Windows + Linux)."
  value = merge(
    { for m in var.machines : m.name => m.ip },
    { for m in var.linux_machines : m.name => m.ip },
  )
}

output "lab_endpoints" {
  description = "node -> {role, ip, probes} for EVERY node (bastion + Windows + Linux hosts). The generated deploy/start/reset scripts read this (terraform output -json) and open all probes' TCP sockets in parallel."
  value = merge(
    { bastion = { role = "bastion", ip = var.jumpbox_external_ip, probes = lookup(var.endpoint_probes, "bastion", []) } },
    { for m in var.machines : m.name => { role = m.role, ip = m.ip, probes = lookup(var.endpoint_probes, m.role == "domain-controller" ? "domain-controller" : "member-server", []) } },
    { for m in var.linux_machines : m.name => { role = m.role, ip = m.ip, probes = lookup(var.endpoint_probes, "linux", []) } },
  )
}
