//! Checks a deployment (Bicep/ARM what-if result) against the standards.
//! What-if parsing comes from plansentry, so both tools read deployments the same way.

use crate::naming;
use crate::standards::Standards;
use plansentry::change::{at, Action, ResourceChange};
use plansentry::finding::{Finding, Severity};
use plansentry::input::ChangeSet;
use serde_json::Value;

pub const RULES: &[(&str, &str)] = &[
    ("naming", "Resource name does not follow the naming convention"),
    ("required-tags", "Required tags are missing"),
    ("tag-value", "Tag has a value that is not allowed"),
    ("location", "Location is not allowed for the environment"),
    ("sku", "SKU is not allowed"),
    ("private-endpoint-required", "Service must be reached through a private endpoint"),
    ("public-access", "Service must have public network access disabled"),
    ("reference-log-analytics", "Diagnostics go to a workspace other than the platform one"),
    ("reference-dns-zone", "Private DNS zone outside the shared platform zones"),
    ("reference-hub", "VNet peering to something other than the platform hub"),
];

fn finding(rule: &'static str, severity: Severity, rc: &ResourceChange, message: String) -> Finding {
    Finding {
        rule,
        severity,
        address: rc.address.clone(),
        resource_type: rc.resource_type.clone(),
        resource_id: rc.resource_id.clone(),
        message,
        evidence: None,
    }
}

fn eq(a: &str, b: &str) -> bool {
    a.trim_end_matches('/').eq_ignore_ascii_case(b.trim_end_matches('/'))
}

/// Locations compare without case or spaces: `West Europe` == `westeurope`.
fn same_location(a: &str, b: &str) -> bool {
    let n = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();
    n(a) == n(b)
}

/// `Namespace/type` resources carry names, tags and locations; children and
/// extension resources (role assignments, diagnostic settings) are skipped for those.
fn is_top_level(rc: &ResourceChange) -> bool {
    // Extension resources have a second `/providers/` in their id.
    let extension = rc.resource_id.as_deref().is_some_and(|id| id.to_ascii_lowercase().matches("/providers/").count() > 1);
    !extension
        && rc.resource_type.matches('/').count() == 1
        && !rc.resource_type.to_ascii_lowercase().starts_with("microsoft.authorization/")
        && !rc.resource_type.eq_ignore_ascii_case("Microsoft.Resources/deployments")
}

pub fn check(s: &Standards, set: &ChangeSet, env: &str) -> anyhow::Result<Vec<Finding>> {
    let environment = s.environment(env)?;
    let refs = &environment.references;
    let mut out = Vec::new();
    let writes: Vec<&ResourceChange> = set.changes.iter().filter(|c| c.writes()).collect();

    for rc in &writes {
        let after = &rc.after;
        if is_top_level(rc) {
            let name = after.get("name").and_then(Value::as_str).unwrap_or_else(|| rc.address.rsplit('/').next().unwrap_or_default());
            if let Some(problem) = naming::check(s, &rc.resource_type, name, env) {
                out.push(finding("naming", Severity::Medium, rc, problem));
            }

            let tags = after.get("tags").and_then(Value::as_object);
            let missing: Vec<&str> = s
                .tags
                .required
                .iter()
                .filter(|t| !tags.is_some_and(|m| m.keys().any(|k| k.eq_ignore_ascii_case(t))))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                out.push(finding("required-tags", Severity::Medium, rc, format!("missing required tags: {}", missing.join(", "))));
            }
            for (tag, allowed) in &s.tags.allowed_values {
                let value = tags.and_then(|m| m.iter().find(|(k, _)| k.eq_ignore_ascii_case(tag))).and_then(|(_, v)| v.as_str());
                if let Some(v) = value
                    && !allowed.iter().any(|a| a.eq_ignore_ascii_case(v))
                {
                    out.push(finding("tag-value", Severity::Medium, rc, format!("tag {tag}='{v}' is not one of: {}", allowed.join(", "))));
                }
            }

            if let Some(loc) = after.get("location").and_then(Value::as_str)
                && !loc.eq_ignore_ascii_case("global")
                && !environment.locations.iter().any(|l| same_location(l, loc))
            {
                out.push(finding(
                    "location",
                    Severity::High,
                    rc,
                    format!("location {loc} is not allowed in {env} (allowed: {})", environment.locations.join(", ")),
                ));
            }

            if let (Some(denied), Some(sku)) = (Standards::for_type(&s.skus.denied, &rc.resource_type), at(after, "sku.name").as_str())
                && denied.iter().any(|d| d.eq_ignore_ascii_case(sku))
            {
                out.push(finding("sku", Severity::High, rc, format!("SKU {sku} is not allowed for {}", rc.resource_type)));
            }

            if s.network.private_endpoint_required.iter().any(|t| rc.is_type(t)) {
                let id = rc.resource_id.as_deref().unwrap_or_default();
                let has_pe = writes.iter().any(|pe| {
                    pe.is_type("Microsoft.Network/privateEndpoints")
                        && ["privateLinkServiceConnections", "manualPrivateLinkServiceConnections"].iter().any(|k| {
                            at(&pe.after, &format!("properties.{k}"))
                                .as_array()
                                .is_some_and(|cs| cs.iter().any(|c| at(c, "properties.privateLinkServiceId").as_str().is_some_and(|t| eq(t, id))))
                        })
                });
                if rc.action == Action::Create && !has_pe {
                    out.push(finding(
                        "private-endpoint-required",
                        Severity::High,
                        rc,
                        format!("{} must be reached through a private endpoint; this deployment creates none for it", rc.resource_type),
                    ));
                }
                let public = at(after, "properties.publicNetworkAccess").as_str().unwrap_or("Enabled (default)");
                if !public.eq_ignore_ascii_case("Disabled") {
                    out.push(finding("public-access", Severity::High, rc, format!("publicNetworkAccess is {public}; it must be Disabled")));
                }
            }
        }

        // References to shared platform resources.
        if rc.is_type("Microsoft.Insights/diagnosticSettings")
            && let (Some(ws), Some(platform)) = (at(after, "properties.workspaceId").as_str(), refs.get("logAnalytics"))
            && !eq(ws, platform)
        {
            out.push(finding(
                "reference-log-analytics",
                Severity::Medium,
                rc,
                format!("diagnostics go to {}; use the platform workspace {}", last(ws), last(platform)),
            ));
        }
        if rc.is_type("Microsoft.OperationalInsights/workspaces")
            && rc.action == Action::Create
            && let Some(platform) = refs.get("logAnalytics")
            && !eq(rc.resource_id.as_deref().unwrap_or_default(), platform)
        {
            out.push(finding(
                "reference-log-analytics",
                Severity::Medium,
                rc,
                format!("creates its own Log Analytics workspace; send logs to the platform workspace {}", last(platform)),
            ));
        }
        if let Some(dns_rg) = refs.get("privateDnsZones") {
            let outside = |id: &str| !id.to_ascii_lowercase().starts_with(&format!("{}/", dns_rg.to_ascii_lowercase()));
            if rc.is_type("Microsoft.Network/privateEndpoints/privateDnsZoneGroups") {
                for cfg in at(after, "properties.privateDnsZoneConfigs").as_array().into_iter().flatten() {
                    if let Some(zone) = at(cfg, "properties.privateDnsZoneId").as_str()
                        && outside(zone)
                    {
                        out.push(finding(
                            "reference-dns-zone",
                            Severity::High,
                            rc,
                            format!("uses private DNS zone {} outside the shared zones in {}", last(zone), last(dns_rg)),
                        ));
                    }
                }
            }
            if rc.is_type("Microsoft.Network/privateDnsZones") && rc.action == Action::Create && outside(rc.resource_id.as_deref().unwrap_or_default()) {
                out.push(finding(
                    "reference-dns-zone",
                    Severity::High,
                    rc,
                    format!("creates its own private DNS zone; use the shared zones in {}", last(dns_rg)),
                ));
            }
        }
        if rc.is_type("Microsoft.Network/virtualNetworks/virtualNetworkPeerings")
            && let (Some(remote), Some(hub)) = (at(after, "properties.remoteVirtualNetwork.id").as_str(), refs.get("hubVnet"))
            && !eq(remote, hub)
        {
            out.push(finding("reference-hub", Severity::High, rc, format!("peers with {}; spokes peer only with the hub {}", last(remote), last(hub))));
        }
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.address.cmp(&b.address)));
    Ok(out)
}

fn last(id: &str) -> &str {
    id.trim_end_matches('/').rsplit('/').next().unwrap_or(id)
}
