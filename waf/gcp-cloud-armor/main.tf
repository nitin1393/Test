locals {
  # OWASP ModSecurity Core Rule Set 3.3 signatures, managed by Google.
  core_waf_rule_sets = [
    "sqli-v33-stable",
    "xss-v33-stable",
    "lfi-v33-stable",
    "rfi-v33-stable",
    "rce-v33-stable",
    "methodenforcement-v33-stable",
    "scannerdetection-v33-stable",
    "protocolattack-v33-stable",
    "sessionfixation-v33-stable",
  ]

  waf_rule_sets = concat(local.core_waf_rule_sets, var.extra_waf_rule_sets)

  # Priorities: lower number is evaluated first.
  #   100        allowlist
  #   200        blocklist
  #   300        geo-block
  #   1000+      OWASP WAF rule sets
  #   2000       known-CVE protection (Log4Shell etc.)
  #   5000       rate limiting
  #   2147483647 default allow
  waf_rules = { for i, set in local.waf_rule_sets : set => 1000 + i * 10 }
}

resource "google_compute_security_policy" "waf" {
  name        = var.policy_name
  description = "WAF: OWASP CRS, CVE protection, rate limiting."
  type        = "CLOUD_ARMOR"

  advanced_options_config {
    log_level    = var.log_level
    json_parsing = "STANDARD"
  }

  dynamic "adaptive_protection_config" {
    for_each = var.enable_adaptive_protection ? [1] : []
    content {
      layer_7_ddos_defense_config {
        enable = true
      }
    }
  }

  # --- Allowlist -----------------------------------------------------------
  dynamic "rule" {
    for_each = length(var.allowlisted_ip_ranges) > 0 ? [1] : []
    content {
      action      = "allow"
      priority    = 100
      description = "Trusted IP ranges bypass the WAF"
      match {
        versioned_expr = "SRC_IPS_V1"
        config {
          src_ip_ranges = var.allowlisted_ip_ranges
        }
      }
    }
  }

  # --- Blocklist -----------------------------------------------------------
  dynamic "rule" {
    for_each = length(var.blocked_ip_ranges) > 0 ? [1] : []
    content {
      action      = "deny(403)"
      priority    = 200
      description = "Blocked IP ranges"
      match {
        versioned_expr = "SRC_IPS_V1"
        config {
          src_ip_ranges = var.blocked_ip_ranges
        }
      }
    }
  }

  # --- Geo-blocking --------------------------------------------------------
  dynamic "rule" {
    for_each = length(var.blocked_region_codes) > 0 ? [1] : []
    content {
      action      = "deny(403)"
      priority    = 300
      description = "Blocked countries"
      preview     = var.preview_mode
      match {
        expr {
          expression = "origin.region_code.matches('^(${join("|", var.blocked_region_codes)})$')"
        }
      }
    }
  }

  # --- OWASP Top 10 (preconfigured WAF rules) ------------------------------
  dynamic "rule" {
    for_each = local.waf_rules
    content {
      action      = "deny(403)"
      priority    = rule.value
      description = "OWASP CRS: ${rule.key}"
      preview     = var.preview_mode
      match {
        expr {
          expression = "evaluatePreconfiguredWaf('${rule.key}', {'sensitivity': ${var.waf_sensitivity}})"
        }
      }
    }
  }

  # --- Known CVEs (Log4Shell and similar) ----------------------------------
  rule {
    action      = "deny(403)"
    priority    = 2000
    description = "Known CVE exploits (Log4j and others)"
    preview     = var.preview_mode
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('cve-canary', {'sensitivity': ${min(var.waf_sensitivity, 3)}})"
      }
    }
  }

  # --- Per-IP rate limiting ------------------------------------------------
  dynamic "rule" {
    for_each = var.rate_limit_requests > 0 ? [1] : []
    content {
      action      = "rate_based_ban"
      priority    = 5000
      description = "Ban IPs sending more than ${var.rate_limit_requests} requests per ${var.rate_limit_interval_sec}s"
      preview     = var.preview_mode
      match {
        versioned_expr = "SRC_IPS_V1"
        config {
          src_ip_ranges = ["*"]
        }
      }
      rate_limit_options {
        conform_action   = "allow"
        exceed_action    = "deny(429)"
        enforce_on_key   = "IP"
        ban_duration_sec = var.rate_limit_ban_sec
        rate_limit_threshold {
          count        = var.rate_limit_requests
          interval_sec = var.rate_limit_interval_sec
        }
      }
    }
  }

  # --- Default -------------------------------------------------------------
  rule {
    action      = "allow"
    priority    = 2147483647
    description = "Default: allow everything not matched above"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
}
