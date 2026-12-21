# Zeek NSM network telemetry on GCP (Option B — native Packet Mirroring).
# Created ONLY when var.enable_zeek = true (zero cost and zero resources when disabled).
# Mirrors 100% of RX/TX traffic (including intra-segment Windows east-west flows) from
# every instance carrying the "<lab>-private" tag to the WireGuard bastion via an
# Internal Passthrough NLB collector.

variable "enable_zeek" {
  description = "When true, enable GCP Packet Mirroring to the WireGuard bastion for passive Zeek NSM telemetry."
  type        = bool
  default     = false
}

locals {
  enable_network_mirror = var.enable_zeek || var.enable_suricata
}

resource "google_compute_firewall" "zeek_hc" {
  count = local.enable_network_mirror ? 1 : 0

  name          = "${local.lab_slug}-zeek-hc"
  network       = google_compute_network.vpc.id
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = ["35.191.0.0/16", "130.211.0.0/22"]
  target_tags   = ["${local.lab_slug}-bastion"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_instance_group" "zeek_collector" {
  count = local.enable_network_mirror ? 1 : 0

  name      = "${local.lab_slug}-zeek-collector-ig"
  zone      = local.zone
  instances = [google_compute_instance.bastion.self_link]
}

resource "google_compute_region_health_check" "zeek_collector" {
  count = local.enable_network_mirror ? 1 : 0

  name   = "${local.lab_slug}-zeek-hc"
  region = var.region

  tcp_health_check {
    port = 22
  }
}

resource "google_compute_region_backend_service" "zeek_collector" {
  count = local.enable_network_mirror ? 1 : 0

  name                  = "${local.lab_slug}-zeek-collector-bs"
  region                = var.region
  protocol              = "TCP"
  load_balancing_scheme = "INTERNAL"
  health_checks         = [google_compute_region_health_check.zeek_collector[0].id]

  backend {
    group = google_compute_instance_group.zeek_collector[0].self_link
  }
}

resource "google_compute_forwarding_rule" "zeek_collector" {
  count = local.enable_network_mirror ? 1 : 0

  name                   = "${local.lab_slug}-zeek-collector-fr"
  region                 = var.region
  load_balancing_scheme  = "INTERNAL"
  backend_service        = google_compute_region_backend_service.zeek_collector[0].id
  all_ports              = true
  is_mirroring_collector = true
  network                = google_compute_network.vpc.id
  subnetwork             = google_compute_subnetwork.management.id
}

resource "google_compute_packet_mirroring" "zeek" {
  count = local.enable_network_mirror ? 1 : 0

  name        = "${local.lab_slug}-zeek-mirror"
  region      = var.region
  description = "PurpleForge Zeek NSM packet mirroring for lab ${var.lab_name}"

  network {
    url = google_compute_network.vpc.id
  }

  collector_ilb {
    url = google_compute_forwarding_rule.zeek_collector[0].id
  }

  mirrored_resources {
    tags = ["${local.lab_slug}-private"]
  }

  filter {
    direction = "BOTH"
  }
}
