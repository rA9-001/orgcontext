//! The standards file: one source of truth for naming, tags, locations, SKUs,
//! network rules, approved modules and shared platform resources per environment.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Standards {
    pub organization: String,
    pub version: u32,
    pub environments: BTreeMap<String, Environment>,
    pub naming: Naming,
    #[serde(default)]
    pub tags: Tags,
    #[serde(default)]
    pub skus: Skus,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub modules: Vec<Module>,
    #[serde(default)]
    pub baseline: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Environment {
    /// Short form used in names (e.g. `prd`); defaults to the environment key.
    pub code: Option<String>,
    pub subscription: Option<String>,
    pub locations: Vec<String>,
    /// Shared resources by kind: `hubVnet`, `logAnalytics`, `privateDnsZones`, ...
    #[serde(default)]
    pub references: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Naming {
    pub pattern: String,
    #[serde(default)]
    pub region_codes: BTreeMap<String, String>,
    #[serde(default)]
    pub types: BTreeMap<String, NamingType>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NamingType {
    pub abbr: String,
    pub pattern: Option<String>,
    pub max_length: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tags {
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub allowed_values: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Skus {
    #[serde(default)]
    pub denied: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Network {
    #[serde(default)]
    pub private_endpoint_required: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Module {
    pub resource_type: String,
    pub source: String,
    pub notes: Option<String>,
}

impl Standards {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let s: Standards = serde_norway::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        s.validate()?;
        Ok(s)
    }

    /// Checks that the file is internally consistent.
    pub fn validate(&self) -> Result<()> {
        if self.environments.is_empty() {
            bail!("no environments defined");
        }
        for (name, env) in &self.environments {
            if env.locations.is_empty() {
                bail!("environment {name}: no locations");
            }
            for loc in &env.locations {
                if !self.naming.region_codes.contains_key(loc) {
                    bail!("environment {name}: location {loc} has no entry in naming.regionCodes");
                }
            }
            for (kind, id) in &env.references {
                if !id.starts_with("/subscriptions/") {
                    bail!("environment {name}: reference {kind} is not an Azure resource id: {id}");
                }
            }
        }
        for token in crate::naming::tokens(&self.naming.pattern) {
            if !crate::naming::TOKENS.contains(&token.as_str()) {
                bail!("naming.pattern: unknown token {{{token}}}");
            }
        }
        Ok(())
    }

    pub fn environment(&self, name: &str) -> Result<&Environment> {
        self.environments.get(name).with_context(|| {
            format!("unknown environment {name}; known: {}", self.environments.keys().cloned().collect::<Vec<_>>().join(", "))
        })
    }

    pub fn env_code<'a>(&'a self, name: &'a str) -> &'a str {
        self.environments.get(name).and_then(|e| e.code.as_deref()).unwrap_or(name)
    }

    /// Case-insensitive lookup in a map keyed by ARM resource type.
    pub fn for_type<'a, T>(map: &'a BTreeMap<String, T>, resource_type: &str) -> Option<&'a T> {
        map.iter().find(|(k, _)| k.eq_ignore_ascii_case(resource_type)).map(|(_, v)| v)
    }
}
