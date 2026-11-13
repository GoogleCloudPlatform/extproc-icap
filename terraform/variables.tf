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

variable "project_id" {
  description = "Google Cloud Project ID."
  type        = string
}

variable "region" {
  description = "Region to deploy the resources in."
  type        = string
  default     = "europe-west4"
}

variable "vpc_config" {
  description = "VPC configuration."
  type = object({
    name            = optional(string, "swp-vpc")
    subnet_name     = optional(string, "swp-subnet-1")
    subnet_cidr     = optional(string, "192.168.10.0/24")
    proxy_only_name = optional(string, "swp-subnet-proxy-only-1")
    proxy_only_cidr = optional(string, "192.168.11.0/24")
  })
  default = {}
}

variable "icap_processor_image" {
  description = "Container image for the ICAP processor (this project)"
  type        = string
}

variable "icap_container_image" {
  description = "Container image for the ICAP server"
  type        = string
}

variable "icap_container_port" {
  description = "ICAP container port"
  type        = number
  default     = 1344
}

variable "dns_config" {
  description = "Cloud DNS config"
  type = object({
    zone_name = optional(string, "swp-example-com")
    dns_name  = optional(string, "swp.example.com.")
  })
  default = {}
}

variable "tunneler_container_image" {
  description = "Run ICAP container in Cloud Run with H2C tunneler"
  type        = string
  default     = null
}