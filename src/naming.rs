//! Naming conventions: patterns with {abbr} {app} {env} {region} tokens.

use crate::standards::Standards;
use anyhow::{bail, Context, Result};
use regex::Regex;

pub const TOKENS: &[&str] = &["abbr", "app", "env", "region"];

pub fn tokens(pattern: &str) -> Vec<String> {
    let re = Regex::new(r"\{([a-zA-Z]+)\}").expect("valid regex");
    re.captures_iter(pattern).map(|c| c[1].to_string()).collect()
}

/// The name a resource of this type should get.
pub fn suggest(s: &Standards, resource_type: &str, app: &str, env: &str, region: Option<&str>) -> Result<String> {
    let rule = Standards::for_type(&s.naming.types, resource_type)
        .with_context(|| format!("no naming rule for {resource_type}"))?;
    let environment = s.environment(env)?;
    let region = region.unwrap_or(&environment.locations[0]);
    let code = s.naming.region_codes.get(region).with_context(|| format!("no region code for {region}"))?;
    let pattern = rule.pattern.as_deref().unwrap_or(&s.naming.pattern);
    // Patterns without separators (storage accounts) only allow letters and digits.
    let app: String = if pattern.contains('-') {
        app.to_lowercase()
    } else {
        app.to_lowercase().chars().filter(char::is_ascii_alphanumeric).collect()
    };
    let name = pattern
        .replace("{abbr}", &rule.abbr)
        .replace("{app}", &app)
        .replace("{env}", s.env_code(env))
        .replace("{region}", code)
        .to_lowercase();
    if let Some(max) = rule.max_length
        && name.len() > max
    {
        bail!("{name} is {} characters; {resource_type} allows {max}: use a shorter app name", name.len());
    }
    Ok(name)
}

/// `None` if the name follows the convention (or there is no rule for the type),
/// otherwise what is wrong.
pub fn check(s: &Standards, resource_type: &str, name: &str, env: &str) -> Option<String> {
    let rule = Standards::for_type(&s.naming.types, resource_type)?;
    let pattern = rule.pattern.as_deref().unwrap_or(&s.naming.pattern);
    let regions: Vec<String> = s.naming.region_codes.values().map(|c| regex::escape(c)).collect();
    let mut re = String::from("(?i)^");
    let mut rest = pattern;
    while let Some(start) = rest.find('{') {
        re.push_str(&regex::escape(&rest[..start]));
        let end = start + rest[start..].find('}')?;
        re.push_str(&match &rest[start + 1..end] {
            "abbr" => regex::escape(&rule.abbr),
            "app" => "[a-z0-9]+".to_string(),
            "env" => regex::escape(s.env_code(env)),
            "region" => format!("(?:{})", regions.join("|")),
            other => regex::escape(other),
        });
        rest = &rest[end + 1..];
    }
    re.push_str(&regex::escape(rest));
    re.push('$');
    let ok = Regex::new(&re).map(|r| r.is_match(name)).unwrap_or(true);
    let example = suggest(s, resource_type, "myapp", env, None).unwrap_or_default();
    if !ok {
        return Some(format!("name '{name}' does not follow the naming convention {pattern} (e.g. {example})"));
    }
    match rule.max_length {
        Some(max) if name.len() > max => Some(format!("name '{name}' is longer than {max} characters")),
        _ => None,
    }
}
