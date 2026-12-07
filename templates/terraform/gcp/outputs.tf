output "bastion_public_ip" {
  description = "Connect WireGuard clients to this IP:port. The server's own WireGuard public key is generated on first boot — retrieve it post-deploy over SSH."
  value       = google_compute_address.bastion.address
}

output "bastion_ssh_private_key_path" {
  value = "${path.module}/ssh_keys/bastion.pem"
}

output "windows_hosts" {
  description = "name -> private IP for every generated Windows VM (all private-IP-only, reachable only via the WireGuard tunnel)."
  value       = { for m in var.machines : m.name => google_compute_instance.windows[m.name].network_interface[0].network_ip }
}

output "linux_hosts" {
  description = "name -> private IP for every generated Linux VM (all private-IP-only, reachable only via the WireGuard tunnel)."
  value       = { for m in var.linux_machines : m.name => google_compute_instance.linux[m.name].network_interface[0].network_ip }
}

output "hosts" {
  description = "name -> private IP for every generated VM (Windows + Linux)."
  value = merge(
    { for m in var.machines : m.name => google_compute_instance.windows[m.name].network_interface[0].network_ip },
    { for m in var.linux_machines : m.name => google_compute_instance.linux[m.name].network_interface[0].network_ip },
  )
}

output "region" {
  value = var.region
}

output "zone" {
  value = local.zone
}

output "project_id" {
  value = var.project_id
}

output "lab_endpoints" {
  description = "node -> {role, ip, probes} for EVERY node (bastion + Windows + Linux hosts)."
  value = merge(
    { bastion = { role = "bastion", ip = google_compute_address.bastion.address, probes = lookup(var.endpoint_probes, "bastion", []) } },
    { for m in var.machines : m.name => { role = m.role, ip = google_compute_instance.windows[m.name].network_interface[0].network_ip, probes = lookup(var.endpoint_probes, m.role == "domain-controller" ? "domain-controller" : "member-server", []) } },
    { for m in var.linux_machines : m.name => { role = m.role, ip = google_compute_instance.linux[m.name].network_interface[0].network_ip, probes = lookup(var.endpoint_probes, "linux", []) } },
  )
}
