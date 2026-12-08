# WAF (Google Cloud Armor)

Terraform for a Cloud Armor security policy that protects the app.

## What it does

| Priority | Rule | Action |
|---|---|---|
| 100 | Allowlisted IPs (`allowlisted_ip_ranges`) | allow, skip WAF |
| 200 | Blocked IPs (`blocked_ip_ranges`) | 403 |
| 300 | Blocked countries (`blocked_region_codes`) | 403 |
| 1000+ | OWASP CRS 3.3: SQLi, XSS, LFI, RFI, RCE, method enforcement, scanner detection, protocol attacks, session fixation (+ `extra_waf_rule_sets`) | 403 |
| 2000 | Known CVEs (Log4Shell etc.) | 403 |
| 5000 | Per-IP rate limit (600 req / 60 s by default) | 429, then 5 min ban |
| default | Everything else | allow |

Adaptive Protection (ML-based layer 7 DDoS detection) is on by default.

## Requirements

- Cloud Armor only works in front of a **Google Cloud load balancer** (global external Application Load Balancer, or classic). If the app runs on Cloud Run, App Engine or Cloud Functions, put it behind an external Application Load Balancer with a serverless NEG first. A plain VM with an external IP or a GKE `LoadBalancer` Service (network LB) can't use these WAF rules.
- Compute Engine API enabled, and `roles/compute.securityAdmin` for whoever applies this.
- Terraform >= 1.5.

## Deploy

1. Configure:

   ```bash
   cp terraform.tfvars.example terraform.tfvars
   ```

   Set `project_id`, and add the rule set for your backend language to `extra_waf_rule_sets` (`nodejs-v33-stable`, `java-v33-stable` or `php-v33-stable`).

2. Create the policy:

   ```bash
   terraform init
   ```

   ```bash
   terraform apply
   ```

3. Attach it to the load balancer's backend service (find the name with `gcloud compute backend-services list`):

   ```bash
   gcloud compute backend-services update BACKEND_SERVICE_NAME --security-policy=app-waf --global
   ```

   If the backend service is already managed in Terraform, set `security_policy = <this policy's self_link>` on it instead.

## Roll out safely

The policy starts with `preview_mode = true`: rules log what they *would* block but let traffic through.

1. Run in preview for a few days of normal traffic.
2. Look for false positives in Logs Explorer:

   ```
   resource.type="http_load_balancer"
   jsonPayload.previewSecurityPolicy.outcome="DENY"
   ```

   `jsonPayload.previewSecurityPolicy.preconfiguredExprIds` names the exact signature that fired.
3. For each false positive, either lower `waf_sensitivity`, or exclude that signature by adding it to the expression, e.g.
   `evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 1, 'opt_out_rule_ids': ['owasp-crs-v030301-id942432-sqli']})`.
4. Set `preview_mode = false` and `terraform apply` again to start blocking.

## Test

After blocking is on, this should return 403:

```bash
curl -i "https://YOUR_DOMAIN/?id=1'%20OR%20'1'='1"
```
