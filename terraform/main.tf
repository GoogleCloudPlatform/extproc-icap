# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

module "project" {
  source = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/project?ref=v60.0.0"
  name   = var.project_id
  project_reuse = {
    use_data_source = true
  }
  services = [
    "run.googleapis.com",
    "compute.googleapis.com",
    "certificatemanager.googleapis.com",
    "networkservices.googleapis.com",
    "networksecurity.googleapis.com",
    "privateca.googleapis.com",
    "serviceextensions.googleapis.com"
  ]
}

resource "tls_private_key" "private_key" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "tls_self_signed_cert" "certificate" {
  private_key_pem = tls_private_key.private_key.private_key_pem
  subject {
    common_name  = "swptest.example.com"
    organization = "ACME Inc"
  }
  validity_period_hours = 365 * 24
  allowed_uses = [
    "key_encipherment",
    "digital_signature",
    "server_auth"
  ]
}

resource "google_certificate_manager_certificate" "certificate" {
  project  = module.project.project_id
  name     = "secure-web-proxy-cert"
  location = var.region
  self_managed {
    pem_private_key = tls_private_key.private_key.private_key_pem
    pem_certificate = tls_self_signed_cert.certificate.cert_pem
  }
}

module "vpc" {
  source     = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/net-vpc?ref=v60.0.0"
  project_id = module.project.project_id
  name       = var.vpc_config.name
  subnets = [
    {
      ip_cidr_range         = var.vpc_config.subnet_cidr
      name                  = var.vpc_config.subnet_name
      region                = var.region
      enable_private_access = true
    }
  ]
  subnets_proxy_only = [
    {
      ip_cidr_range = var.vpc_config.proxy_only_cidr
      name          = var.vpc_config.proxy_only_name
      region        = var.region
      active        = true
    }
  ]
}

module "firewall" {
  source     = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/net-vpc-firewall?ref=v60.0.0"
  project_id = module.project.project_id
  network    = module.vpc.name
  default_rules_config = {
    disabled = true
  }
  egress_rules = {
    # implicit deny action
    allow-egress-subnet = {
      deny        = false
      description = "Allow egress to normal subnet ranges."
      destination_ranges = [
        var.vpc_config.subnet_cidr
      ]
    }
    allow-googleapis = {
      deny        = false
      description = "Allow egress to normal subnet ranges."
      destination_ranges = [
        "199.36.153.4/30"
      ]
    }
    deny-egress-all = {
      priority    = 65535
      description = "Block egress."
      enable_logging = {
        include_metadata = true
      }
    }
  }
  ingress_rules = {
    # implicit allow action
    allow-icap-server = {
      description = "Allow ICAP service from subnet."
      targets     = []
      source_ranges = [
        var.vpc_config.subnet_cidr
      ]
      rules = [
        {
          protocol = "tcp"
          ports    = [var.icap_container_port]
        }
      ]
    }
    allow-iap-ssh = {
      description = "Allow IAP SSH to subnet."
      targets     = []
      source_ranges = [
        "35.235.240.0/20"
      ]
      rules = [
        {
          protocol = "tcp"
          ports    = [22]
        }
      ]
    }
    deny-ingress-all = {
      deny        = true
      priority    = 65535
      description = "Block egress."
      enable_logging = {
        include_metadata = true
      }
    }
  }
}

module "dns_policy" {
  source = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/dns-response-policy?ref=v60.0.0"

  project_id    = module.project.project_id
  name          = "swp-vpc-dns-response-policy"
  policy_create = true
  networks = {
    landing = module.vpc.self_link
  }
  rules = {
    artifact-registry = {
      dns_name = "*.pkg.dev."
      local_data = {
        CNAME = {
          rrdatas = ["restricted.googleapis.com."]
        }
      }
    }
    gcr = {
      dns_name = "*.gcr.io."
      local_data = {
        CNAME = {
          rrdatas = ["restricted.googleapis.com."]
        }
      }
    }
    googleapis-all = {
      dns_name = "*.googleapis.com."
      local_data = {
        CNAME = {
          rrdatas = ["restricted.googleapis.com."]
        }
      }
    }
    restricted = {
      dns_name = "restricted.googleapis.com."
      local_data = {
        A = {
          rrdatas = [
            "199.36.153.4",
            "199.36.153.5",
            "199.36.153.6",
            "199.36.153.7"
          ]
        }
      }
    }
  }
}

resource "google_privateca_ca_pool" "pool" {
  project  = module.project.project_id
  location = var.region
  name     = "secure-web-proxy-pool"
  tier     = "DEVOPS"
}

resource "google_privateca_certificate_authority" "ca" {
  project                  = module.project.project_id
  location                 = var.region
  pool                     = google_privateca_ca_pool.pool.name
  certificate_authority_id = "secure-web-proxy"
  deletion_protection      = "false"
  lifetime                 = "1209600s"
  config {
    subject_config {
      subject {
        organization = "ACME Inc"
        common_name  = "secure-web-proxy"
      }
    }
    x509_config {
      ca_options {
        is_ca = true
      }
      key_usage {
        base_key_usage {
          cert_sign = true
          crl_sign  = true
        }
        extended_key_usage {
          server_auth = true
        }
      }
    }
  }
  key_spec {
    algorithm = "EC_P256_SHA256"
  }
}

resource "google_privateca_ca_pool_iam_member" "member" {
  ca_pool = google_privateca_ca_pool.pool.id
  role    = "roles/privateca.certificateManager"
  member  = module.project.service_agents["networksecurity"].iam_email
}

module "secure_web_proxy" {
  source     = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/net-swp?ref=v60.0.0"
  project_id = module.project.project_id
  region     = var.region
  name       = "secure-web-proxy"
  network    = module.vpc.id
  subnetwork = module.vpc.subnet_ids[format("%s/%s", var.region, var.vpc_config.subnet_name)]
  certificates = [
    google_certificate_manager_certificate.certificate.id
  ]
  gateway_config = {
    addresses = ["192.168.10.10"]
    ports     = [80, 443]
    labels = {
    }
  }
  tls_inspection_config = {
    create_config = {
      ca_pool = google_privateca_ca_pool.pool.id
    }
  }
  depends_on = [
    google_privateca_certificate_authority.ca
  ]
}

module "server_service_account" {
  source     = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/iam-service-account?ref=v60.0.0"
  project_id = module.project.project_id
  name       = "icap-server-sa"
  iam = {
    "roles/iam.serviceAccountUser" = [module.project.service_agents["run"].iam_email]
  }
  iam_project_roles = {
    (module.project.project_id) = [
      "roles/logging.logWriter",
      "roles/monitoring.metricWriter",
    ]
  }
}

module "client_service_account" {
  source     = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/iam-service-account?ref=v60.0.0"
  project_id = module.project.project_id
  name       = "icap-client-sa"
  iam = {
    "roles/iam.serviceAccountUser" = [module.project.service_agents["run"].iam_email]
  }
  iam_project_roles = {
    (module.project.project_id) = [
      "roles/logging.logWriter",
      "roles/monitoring.metricWriter",
    ]
  }
}

module "icap_server_container" {
  source            = "./modules/cos-icap"
  container_image   = var.icap_container_image
  container_name    = "icap-server"
  container_args    = ""
  container_volumes = []
  docker_args       = "--network host"
  authenticate_gcr  = true
  files             = {}
  run_commands = [
    format("iptables -I INPUT 1 -p tcp -m tcp --dport %d -m state --state NEW,ESTABLISHED -j ACCEPT", var.icap_container_port),
    "systemctl daemon-reload",
    "systemctl start icap-server"
  ]
  users = [
    {
      username = "icap",
      uid      = 999
    }
  ]
}

module "icap_server" {
  for_each   = toset(var.tunneler_container_image == null ? [""] : [])
  source     = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/compute-vm?ref=v60.0.0"
  project_id = module.project.project_id
  zone       = format("%s-b", var.region)
  name       = "icap-server"

  machine_type = "e2-medium"

  network_interfaces = [{
    network    = module.vpc.self_link
    subnetwork = module.vpc.subnets[format("%s/%s", var.region, var.vpc_config.subnet_name)].self_link
  }]

  boot_disk = {
    source = {
      image = "projects/cos-cloud/global/images/family/cos-stable"
    }
    initialize_params = {
      type = "pd-ssd"
      size = 10
    }
  }
  shielded_config = {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  metadata = {
    user-data              = module.icap_server_container.cloud_config
    google-logging-enabled = true
  }

  service_account = {
    email  = module.server_service_account.email
    scopes = ["https://www.googleapis.com/auth/cloud-platform"]
  }

  tags = []
}

module "icap_server_run" {
  for_each = toset(var.tunneler_container_image != null ? [""] : [])

  source     = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/cloud-run-v2?ref=v60.0.0"
  project_id = var.project_id
  name       = "secure-web-proxy-clamav"
  region     = var.region
  containers = {
    # First container needs to be H2C and since Golang sorts map alphabetically...
    a-tunneler = {
      image = var.tunneler_container_image
      args  = []
      env   = {}
      ports = {
        default = {
          container_port = 8082
          name           = "h2c"
        }
      }
    }
    b-icap-server = {
      image = var.icap_container_image
      args  = []
      env   = {}
      resources = {
        limits = {
          cpu    = "1000m"
          memory = "2Gi"
        }
      }
    }
  }
  revision = {
    vpc_access = {
      egress = "PRIVATE_RANGES_ONLY"
      subnet = module.vpc.subnets[format("%s/%s", var.region, var.vpc_config.subnet_name)].name
      tags   = []
    }
  }
  service_config = {
    # ingress = "INGRESS_TRAFFIC_INTERNAL_ONLY"
    ingress = "INGRESS_TRAFFIC_ALL"
  }
  service_account_config = {
    create = false
    email  = module.server_service_account.email
  }
  iam = {
    "roles/run.invoker" = [module.client_service_account.iam_email]
  }
  deletion_protection = false
}

module "icap_processor" {
  source     = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/cloud-run-v2?ref=v60.0.0"
  project_id = var.project_id
  name       = "secure-web-proxy-icap"
  region     = var.region
  containers = {
    icap-processor = {
      image = var.icap_processor_image
      args = concat([
        "-log-level", "DEBUG",
        "-immediate-response",
        "-override-modified-status", "418"
        ], var.tunneler_container_image != null ? [
        "-icap-authentication",
        "-icap-tunneling"
      ] : [])
      env = {
        GOOGLE_PROJECT = module.project.project_id
        ICAP_URL       = var.tunneler_container_image == null ? format("icap://%s:%d/avscan", module.icap_server[""].internal_ip, var.icap_container_port) : format("icap://%s/avscan", replace(module.icap_server_run[""].service_uri, "https://", ""))
      }
      ports = {
        default = {
          container_port = 8080
          name           = "h2c"
        }
      }
    }
  }
  revision = {
    vpc_access = {
      egress = "PRIVATE_RANGES_ONLY"
      subnet = module.vpc.subnets[format("%s/%s", var.region, var.vpc_config.subnet_name)].name
      tags   = []
    }
  }
  service_config = {
    ingress              = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
    invoker_iam_disabled = true
  }
  service_account_config = {
    create = false
    email  = module.client_service_account.email
  }
  deletion_protection = false
}


resource "tls_private_key" "load_balancer_private_key" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "tls_self_signed_cert" "load_balancer_certificate" {
  private_key_pem = tls_private_key.load_balancer_private_key.private_key_pem
  subject {
    common_name  = format("icap.%s", trimsuffix(var.dns_config.dns_name, "."))
    organization = "ACME Inc"
  }
  validity_period_hours = 365 * 24
  allowed_uses = [
    "key_encipherment",
    "digital_signature",
    "server_auth"
  ]
}

module "load_balancer" {
  source     = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/net-lb-app-int?ref=v60.0.0"
  project_id = module.project.project_id
  name       = "secure-web-proxy-icap"
  vpc_config = {
    network    = module.vpc.self_link
    subnetwork = module.vpc.subnets[format("%s/%s", var.region, var.vpc_config.subnet_name)].self_link
  }
  region = var.region

  protocol = "HTTPS"
  ssl_certificates = {
    create_configs = {
      default = {
        private_key = tls_private_key.load_balancer_private_key.private_key_pem
        certificate = tls_self_signed_cert.load_balancer_certificate.cert_pem
      }
    }
  }

  backend_service_configs = {
    extproc = {
      backends = [
        { group = "extproc-neg" }
      ]
      health_checks   = []
      log_sample_rate = 1.0
    }
  }

  urlmap_config = {
    default_service = "extproc"
  }

  health_check_configs = {}
  neg_configs = {
    extproc-neg = {
      cloudrun = {
        region = var.region
        target_service = {
          name = module.icap_processor.service_name
        }
      }
    }
  }
}

module "dns" {
  source     = "github.com/GoogleCloudPlatform/cloud-foundation-fabric//modules/dns?ref=v60.0.0"
  project_id = module.project.project_id
  name       = var.dns_config.zone_name
  zone_config = {
    domain = var.dns_config.dns_name
    private = {
      client_networks = [module.vpc.self_link]
    }
  }
  recordsets = {
    "A icap" = { records = [module.load_balancer.address] }
  }
  iam = {}
}

resource "google_network_services_authz_extension" "icap" {
  name     = "secure-web-proxy-ext"
  project  = module.project.project_id
  location = var.region

  description           = "Secure Web Proxy ICAP"
  load_balancing_scheme = "INTERNAL_MANAGED"
  authority             = "ext11.com"
  service               = format("icap.%s", trimsuffix(module.dns.domain, "."))
  timeout               = "5s"
  fail_open             = false
  forward_headers       = ["Authorization"]
}

resource "google_network_security_authz_policy" "inspect" {
  name        = "secure-web-proxy-ap"
  project     = module.project.project_id
  location    = var.region
  description = "Secure Web Proxy authorization policy"

  policy_profile = "CONTENT_AUTHZ"

  target {
    load_balancing_scheme = "INTERNAL_MANAGED"
    resources             = [module.secure_web_proxy.id]
  }

  action = "CUSTOM"
  custom_provider {
    authz_extension {
      resources = [google_network_services_authz_extension.icap.id]
    }
  }

  http_rules {
    from {
      sources {
        ip_blocks {
          prefix = split("/", var.vpc_config.subnet_cidr)[0]
          length = split("/", var.vpc_config.subnet_cidr)[1]
        }
      }
    }
    to {
      operations {
        hosts {
          exact = "secure.eicar.org"
        }
        hosts {
          exact = "cloud.google.com"
        }
      }
    }
  }
}

resource "google_network_security_authz_policy" "no_inspect" {
  name        = "secure-web-proxy-ap-free"
  project     = module.project.project_id
  location    = var.region
  description = "Secure Web Proxy authorization policy"

  policy_profile = "REQUEST_AUTHZ"

  target {
    load_balancing_scheme = "INTERNAL_MANAGED"
    resources             = [module.secure_web_proxy.id]
  }

  action = "ALLOW"

  http_rules {
    from {
      sources {
        ip_blocks {
          prefix = split("/", var.vpc_config.subnet_cidr)[0]
          length = split("/", var.vpc_config.subnet_cidr)[1]
        }
      }
    }
    to {
      operations {
        hosts {
          exact = "cloud.google.com"
        }
        hosts {
          exact = "secure.eicar.org"
        }
      }
    }
  }
}