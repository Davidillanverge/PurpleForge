# Network isolation (invariant #1): one custom VPC, a management subnet that
# only the WireGuard bastion lives in, and one private subnet per AD/network
# segment. No Windows or Linux lab host ever receives an external IP; private
# egress is NATed through the WireGuard bastion via a higher-priority custom
# VPC route (zero Cloud NAT hourly fees — cost-minimising invariant #4).

locals {
  segment_slug = {
    for k, _ in var.domains :
    k => lower(replace(k, "/[^a-zA-Z0-9-]/", "-"))
  }

  # Not expressible in routing_rules (UDP) but required for AD discovery/join
  # whenever LDAP (TCP/any 389) is allowed.
  ad_companion_udp_ports = [
    { protocol = "udp", port = "53" },
    { protocol = "udp", port = "88" },
    { protocol = "udp", port = "123" },
    { protocol = "udp", port = "389" },
    { protocol = "udp", port = "464" },
  ]

  # Flatten & deduplicate inter-segment routing rules (plus automatic AD companion UDP ports
  # whenever LDAP 389 is allowed and RPC dynamic ports whenever 135 is allowed), excluding same-segment rules.
  inter_segment_rules = {
    for item in concat(
      flatten([
        for r in var.routing_rules : [
          for p in distinct(r.allowed_ports) : {
            from_segment = r.from_segment
            to_segment   = r.to_segment
            port         = lower(r.protocol) == "any" ? "0" : tostring(p)
            protocol     = lower(r.protocol) == "any" ? "all" : lower(r.protocol)
            description  = r.description
          }
        ]
        if contains(keys(var.domains), r.from_segment)
        && contains(keys(var.domains), r.to_segment)
        && r.from_segment != r.to_segment
      ]),
      flatten([
        for r in var.routing_rules : [
          for a in local.ad_companion_udp_ports : {
            from_segment = r.from_segment
            to_segment   = r.to_segment
            port         = a.port
            protocol     = a.protocol
            description  = "Auto AD companion (${a.protocol}/${a.port}) for domain discovery and join"
          }
        ]
        if contains(keys(var.domains), r.from_segment)
        && contains(keys(var.domains), r.to_segment)
        && r.from_segment != r.to_segment
        && contains(r.allowed_ports, 389)
        && contains(["tcp", "any"], lower(r.protocol))
      ]),
      [
        for r in var.routing_rules : {
          from_segment = r.from_segment
          to_segment   = r.to_segment
          port         = "49152-65535"
          protocol     = "tcp"
          description  = "Windows RPC dynamic ports from ${r.from_segment} (AD/WMI)"
        }
        if contains(keys(var.domains), r.from_segment)
        && contains(keys(var.domains), r.to_segment)
        && r.from_segment != r.to_segment
        && contains(r.allowed_ports, 135)
        && contains(["tcp", "any"], lower(r.protocol))
      ]
    ) : "${item.from_segment}:${item.to_segment}:${item.protocol}:${item.port}" => item...
  }
}

resource "google_compute_network" "vpc" {
  name                    = "${local.lab_slug}-vpc"
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
}

resource "google_compute_subnetwork" "management" {
  name          = "${local.lab_slug}-bastion-subnet"
  ip_cidr_range = var.management_cidr
  region        = var.region
  network       = google_compute_network.vpc.id
}

resource "google_compute_subnetwork" "domain" {
  for_each = var.domains

  name                     = "${local.lab_slug}-${local.segment_slug[each.key]}-subnet"
  ip_cidr_range            = each.value.subnet_cidr
  region                   = var.region
  network                  = google_compute_network.vpc.id
  private_ip_google_access = true
}

# Route private lab VMs' internet egress through the WireGuard bastion (NAT).
# Priority 800 beats GCP's default internet gateway route (priority 1000) ONLY
# for instances carrying the "<lab>-private" network tag.
resource "google_compute_route" "private_nat_via_bastion" {
  name                   = "${local.lab_slug}-private-nat"
  network                = google_compute_network.vpc.id
  dest_range             = "0.0.0.0/0"
  next_hop_instance      = google_compute_instance.bastion.self_link
  next_hop_instance_zone = local.zone
  priority               = 800
  tags                   = ["${local.lab_slug}-private"]
}

# --- Deny-by-default baseline on the custom VPC ---
resource "google_compute_firewall" "deny_all_ingress" {
  name          = "${local.lab_slug}-deny-all-ingress"
  network       = google_compute_network.vpc.id
  direction     = "INGRESS"
  priority      = 65534
  source_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }
}

# --- Bastion firewall: WireGuard UDP in + optional SSH + NAT from lab supernet ---
resource "google_compute_firewall" "bastion_wireguard" {
  name          = "${local.lab_slug}-bastion-wg"
  network       = google_compute_network.vpc.id
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = var.wireguard_allowed_cidrs
  target_tags   = ["${local.lab_slug}-bastion"]

  allow {
    protocol = "udp"
    ports    = [tostring(var.wireguard_port)]
  }
}

resource "google_compute_firewall" "bastion_ssh" {
  count = length(var.bastion_ssh_allowed_cidrs) > 0 ? 1 : 0

  name          = "${local.lab_slug}-bastion-ssh"
  network       = google_compute_network.vpc.id
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = var.bastion_ssh_allowed_cidrs
  target_tags   = ["${local.lab_slug}-bastion"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_firewall" "bastion_nat_from_supernet" {
  name          = "${local.lab_slug}-bastion-nat"
  network       = google_compute_network.vpc.id
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = [var.supernet]
  target_tags   = ["${local.lab_slug}-bastion"]

  allow {
    protocol = "all"
  }
}

# --- Per-domain/segment firewall: allow from management subnet + intra-segment ---
resource "google_compute_firewall" "domain_from_mgmt" {
  for_each = var.domains

  name          = "${local.lab_slug}-${local.segment_slug[each.key]}-from-mgmt"
  network       = google_compute_network.vpc.id
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = [var.management_cidr]
  target_tags   = ["${local.lab_slug}-seg-${local.segment_slug[each.key]}"]

  allow {
    protocol = "all"
  }
}

resource "google_compute_firewall" "domain_intra" {
  for_each = var.domains

  name        = "${local.lab_slug}-${local.segment_slug[each.key]}-intra"
  network     = google_compute_network.vpc.id
  direction   = "INGRESS"
  priority    = 1000
  source_tags = ["${local.lab_slug}-seg-${local.segment_slug[each.key]}"]
  target_tags = ["${local.lab_slug}-seg-${local.segment_slug[each.key]}"]

  allow {
    protocol = "all"
  }
}

# --- Inter-segment routing rules from LabSpec v2 (private VPC CIDRs only) ---
resource "google_compute_firewall" "inter_segment" {
  for_each = local.inter_segment_rules

  name          = "${trim(substr("${local.lab_slug}-r-${local.segment_slug[each.value[0].from_segment]}-${local.segment_slug[each.value[0].to_segment]}", 0, 53), "-")}-${substr(md5(each.key), 0, 8)}"
  network       = google_compute_network.vpc.id
  direction     = "INGRESS"
  priority      = 1010
  source_ranges = [var.domains[each.value[0].from_segment].subnet_cidr]
  target_tags   = ["${local.lab_slug}-seg-${local.segment_slug[each.value[0].to_segment]}"]
  description   = each.value[0].description

  allow {
    protocol = each.value[0].protocol
    ports    = each.value[0].protocol == "all" ? null : [tostring(each.value[0].port)]
  }
}
