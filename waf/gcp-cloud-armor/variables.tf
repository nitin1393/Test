variable "project_id" {
  description = "GCP project ID that hosts the load balancer."
  type        = string
}

variable "policy_name" {
  description = "Name of the Cloud Armor security policy."
  type        = string
  default     = "app-waf"
}

variable "preview_mode" {
  description = "When true, WAF rules only log matches instead of blocking. Start with true, check the logs for false positives, then set to false."
  type        = bool
  default     = true
}

variable "waf_sensitivity" {
  description = "OWASP CRS paranoia level for the preconfigured rules (1 = fewest false positives, 4 = strictest)."
  type        = number
  default     = 1

  validation {
    condition     = var.waf_sensitivity >= 1 && var.waf_sensitivity <= 4
    error_message = "waf_sensitivity must be between 1 and 4."
  }
}

variable "extra_waf_rule_sets" {
  description = "Additional preconfigured rule sets to enable, for example [\"php-v33-stable\", \"java-v33-stable\", \"nodejs-v33-stable\"], depending on the backend stack."
  type        = list(string)
  default     = []
}

variable "allowlisted_ip_ranges" {
  description = "CIDR ranges that bypass the WAF entirely (office, VPN, health checkers). Keep this short. Max 10 ranges."
  type        = list(string)
  default     = []
}

variable "blocked_ip_ranges" {
  description = "CIDR ranges that are always denied. Max 10 ranges."
  type        = list(string)
  default     = []
}

variable "blocked_region_codes" {
  description = "ISO 3166-1 alpha-2 country codes to block, e.g. [\"KP\", \"IR\"]. Empty disables geo-blocking."
  type        = list(string)
  default     = []
}

variable "rate_limit_requests" {
  description = "Requests allowed per client IP within rate_limit_interval_sec before it is banned. Set to 0 to disable rate limiting."
  type        = number
  default     = 600
}

variable "rate_limit_interval_sec" {
  description = "Rate limit window in seconds. Allowed values: 10, 30, 60, 120, 180, 240, 300, 600, 900, 1200, 1800, 2700, 3600."
  type        = number
  default     = 60
}

variable "rate_limit_ban_sec" {
  description = "How long an IP stays banned after exceeding the rate limit."
  type        = number
  default     = 300
}

variable "enable_adaptive_protection" {
  description = "Enable Cloud Armor Adaptive Protection (ML-based layer 7 DDoS detection)."
  type        = bool
  default     = true
}

variable "log_level" {
  description = "NORMAL or VERBOSE. VERBOSE logs which part of the request matched, which helps when tuning false positives."
  type        = string
  default     = "VERBOSE"
}
