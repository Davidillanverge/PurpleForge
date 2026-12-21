variable "project_id" {
  description = "GCP project ID to deploy the lab into (supplied at deploy time via project.auto.tfvars.json or TF_VAR_project_id)."
  type        = string
}

variable "lab_name" {
  description = "lab.name from the spec; used as the resource-name prefix and the lab/project default label everything is scoped by."
  type        = string
}

variable "region" {
  description = "GCP region (e.g. europe-west1, us-central1)."
  type        = string
}

variable "zone" {
  description = "Optional GCP zone (e.g. europe-west1-b). Empty defaults to the first UP zone in var.region."
  type        = string
  default     = ""
}

variable "supernet" {
  description = "Lab-wide /16 CIDR (network_plan.supernet)."
  type        = string
}

variable "management_cidr" {
  description = "Management/bastion subnet CIDR (network_plan.management_subnet)."
  type        = string
}

variable "jumpbox_private_ip" {
  description = "Static internal IP for the WireGuard bastion (network_plan.jumpbox_ip)."
  type        = string
}

variable "domains" {
  description = "segment -> subnet CIDR, one /24 per network segment."
  type = map(object({
    subnet_cidr = string
  }))
}

variable "machines" {
  description = "Flattened Windows machine instances with assigned name/domain/role/os/ip."
  type = list(object({
    name     = string
    domain   = string
    role     = string
    os       = string
    ip       = string
    image_id = optional(string)
    vm_size  = optional(string)
  }))
}

variable "admin_username" {
  description = "Local administrator username configured on Linux VMs (Windows uses built-in Administrator + ansible)."
  type        = string
  default     = "purpleforge"
}

variable "admin_password" {
  description = "Local Administrator password for every Windows VM (seed-derived; never committed)."
  type        = string
  sensitive   = true
}

variable "ansible_password" {
  description = "Password for the dedicated local 'ansible' WinRM automation account on Windows VMs (seed-derived; never committed)."
  type        = string
  sensitive   = true
}

variable "jumpbox_username" {
  description = "SSH username for the WireGuard bastion (Ubuntu)."
  type        = string
  default     = "purpleforge"
}

variable "bastion_machine_type" {
  description = "GCP machine type for the WireGuard bastion. Leave empty to auto-select: e2-medium when Zeek NSM or Suricata IDS is enabled (avoids OOM under mirrored traffic + Elastic Agent), e2-micro otherwise."
  type        = string
  default     = ""
}

variable "machine_type_overrides" {
  description = "Optional per-role GCP machine type override (keys: domain-controller, member-server, workstation, standalone)."
  type        = map(string)
  default     = {}
}

variable "os_overrides" {
  description = "Deploy-time per-role Windows OS key override (e.g. windows-server-2022). Set by deploy.sh from PF_OS."
  type        = map(string)
  default     = {}
}

variable "image_id_overrides" {
  description = "Deploy-time per-role custom GCP image override (full image self-link or project/family). Set by deploy.sh from PF_IMAGE_ID."
  type        = map(string)
  default     = {}
}

variable "os_image_overrides" {
  description = "Extra os -> GCP image family/self-link entries merged over windows.tf's built-in os_image_map."
  type        = map(string)
  default     = {}
}

variable "wireguard_port" {
  description = "UDP port the bastion's WireGuard interface listens on. Only inbound port exposed to the internet."
  type        = number
  default     = 51820
}

variable "wireguard_allowed_cidrs" {
  description = "Source CIDRs allowed to reach the WireGuard UDP port."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "bastion_ssh_allowed_cidrs" {
  description = "Optional source CIDRs allowed to SSH into the bastion directly for troubleshooting. Empty by default."
  type        = list(string)
  default     = []
}

variable "auto_shutdown_cron" {
  description = "5-field UNIX cron expression for GCP Instance Schedule Policy vm_stop_schedule (e.g. '0 20 * * *' for 20:00 daily)."
  type        = string
  default     = "0 20 * * *"
}

variable "auto_shutdown_timezone" {
  description = "IANA timezone for the auto-shutdown Instance Schedule Policy (e.g. 'Europe/Madrid')."
  type        = string
  default     = "UTC"
}

variable "endpoint_probes" {
  description = "role -> list of TCP probes {port, proto, required} baked into lab_endpoints output."
  type = map(list(object({
    port     = number
    proto    = string
    required = bool
  })))
  default = {}
}
