# WireGuard bastion — the ONLY host in the lab with a public IP (invariant #1).
# Exposes a single UDP port (WireGuard) and doubles as the NAT instance for the
# private subnets (can_ip_forward = true, cloud-init masquerades egress).

resource "tls_private_key" "bastion_ssh" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "google_compute_address" "bastion" {
  name         = "${local.lab_slug}-bastion-ip"
  region       = var.region
  address_type = "EXTERNAL"
}

resource "google_compute_instance" "bastion" {
  name                      = "${local.lab_slug}-bastion"
  machine_type              = var.bastion_machine_type != "" ? var.bastion_machine_type : (local.enable_network_mirror ? "e2-medium" : "e2-micro")
  zone                      = local.zone
  can_ip_forward            = true
  allow_stopping_for_update = true
  tags                      = ["${local.lab_slug}-bastion"]

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2204-lts"
      size  = 20
      type  = "pd-balanced"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.management.id
    network_ip = var.jumpbox_private_ip
    access_config {
      nat_ip = google_compute_address.bastion.address
    }
  }

  metadata = {
    ssh-keys = "${var.jumpbox_username}:${tls_private_key.bastion_ssh.public_key_openssh}"
    user-data = templatefile("${path.module}/cloudinit/wireguard-bastion.yaml.tpl", {
      wireguard_port = var.wireguard_port
      tunnel_cidr    = "10.250.250.1/24"
      vpc_cidr       = var.supernet
    })
  }

  resource_policies = [google_compute_resource_policy.auto_shutdown.id]

  provisioner "local-exec" {
    command = "mkdir -p ${path.module}/ssh_keys && echo '${tls_private_key.bastion_ssh.private_key_pem}' > ${path.module}/ssh_keys/bastion.pem && chmod 600 ${path.module}/ssh_keys/bastion.pem"
  }

  labels = {
    lab  = local.lab_slug
    role = "bastion"
  }
}
