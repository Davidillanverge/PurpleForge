# GCP Deploy Runbook

End-to-end guide for deploying PurpleForge labs on **Google Cloud Platform (GCP)** using Terraform (`hashicorp/google`), GCS remote state, a WireGuard NAT bastion, private-IP-only Windows & Linux VMs, and native Instance Schedule Policies for daily auto-shutdown.

---

## 0. Prerequisites

Install on the deployer host (once):
- `terraform >= 1.5.0`
- `gcloud` (Google Cloud CLI)
- `docker` (for the `pf-ansible` control node)
- `wireguard-tools` (`wg`, `wg-quick`)
- `openssl`, `curl`, `python3`

Enable the required GCP APIs in your project (once):

```bash
gcloud services enable compute.googleapis.com storage.googleapis.com --project="<PROJECT_ID>"
```

### IAM Permissions

Create a dedicated Service Account (or use your operator account with ADC) with:
- `roles/compute.admin` (VPC, subnets, firewall rules, routes, Compute Engine instances, snapshots, resource policies)
- `roles/storage.admin` (GCS bucket for remote Terraform state)
- `roles/iam.serviceAccountUser` (if attaching service accounts)

Also ensure the **Compute Engine Service Agent** (`service-<PROJECT_NUMBER>@compute-system.iam.gserviceaccount.com`) has `compute.instances.start` and `compute.instances.stop` permissions so GCP's native **Instance Schedule Policy** (`auto_shutdown.tf`) can stop VMs daily.

---

## 1. Authentication

Configure in the PurpleForge UI (**Settings → Integrations → Google Cloud (GCP)**):
- **Project ID** (`GOOGLE_PROJECT`)
- **Region** (`GOOGLE_REGION`, default `europe-west1`)
- **Service Account JSON Key** (uploaded as file, materialized to `GOOGLE_APPLICATION_CREDENTIALS`) — optional if the host is already authenticated via `gcloud auth application-default login`.
- **GCS State Bucket** (`PF_STATE_BUCKET`, optional — defaults to `pf-tfstate-<project>-<region>`).

Click **Test** in the Integrations page to verify access (`gcloud projects describe`).

---

## 2. Architecture & Cost Minimisation

- **Network isolation (Invariant #1)**: Custom VPC with explicit deny-all ingress (`priority 65534`), a public management subnet hosting only the WireGuard bastion (`e2-micro`), and private subnets per AD/network segment. No Windows or Linux lab VM ever gets an external IP.
- **Bastion NAT (Zero Cloud NAT fees)**: Private VMs carry the `<lab>-private` tag and route `0.0.0.0/0` through the WireGuard bastion (`priority 800`, `can_ip_forward = true`), avoiding paid Cloud NAT hourly charges.
- **Remote State (Invariant #4)**: Stored in a versioned GCS bucket (`backend "gcs" {}`) with native object-generation locking.
- **Auto-Shutdown (Invariant #4)**: Native `google_compute_resource_policy` (`instance_schedule_policy.vm_stop_schedule`) stops all lab VMs daily at the configured `auto_shutdown` time and IANA timezone.

---

## 3. Deploy, Stop, Restart & Teardown

From `generated/<lab>/` (or via the PurpleForge UI):

```bash
./deploy.sh                  # Full deploy (Terraform -> WireGuard -> Ansible -> Clean snapshots)
./stop.sh                    # Graceful stop of all VMs (preserves disks & AD state)
./restart.sh                 # Power reset of running VMs
./teardown.sh                # Destroys all GCP resources + sweeps snapshots to cost-zero
./teardown.sh --force        # Non-interactive teardown
```

### Runtime Overrides

```bash
PF_REGION=us-central1 ./deploy.sh
PF_VM_SIZE=e2-standard-4 ./deploy.sh
PF_OS=windows-server-2019 ./deploy.sh
PF_IMAGE_ID=projects/my-proj/global/images/golden-win11 ./deploy.sh
PF_SNAPSHOT=0 ./deploy.sh
```
