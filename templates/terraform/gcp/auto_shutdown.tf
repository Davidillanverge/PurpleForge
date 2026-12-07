# Auto-shutdown policy (invariant #4): native GCP Instance Schedule Policy.
# Stops every attached lab VM daily at var.auto_shutdown_cron in
# var.auto_shutdown_timezone — zero extra compute, Lambda, or Cloud Functions.

resource "google_compute_resource_policy" "auto_shutdown" {
  name        = "${local.lab_slug}-auto-shutdown"
  region      = var.region
  description = "PurpleForge daily auto-shutdown for lab ${var.lab_name}"

  instance_schedule_policy {
    vm_stop_schedule {
      schedule = var.auto_shutdown_cron
    }
    time_zone = var.auto_shutdown_timezone
  }
}
