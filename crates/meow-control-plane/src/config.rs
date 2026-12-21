//! CP-02: config center — templates, variable rendering, immutable
//! content-hash versions and diffs (spec §5).
//!
//! A template is a YAML document with `{{variable}}` placeholders. Variables
//! are resolved per instance from its registry attributes (id, name, tags,
//! versions) plus caller-supplied extras, so instances are not identical
//! copies. Every render is stored as an immutable [`ConfigVersion`] keyed by
//! the SHA-256 of the rendered bytes, making a rollout byte-reproducible.
//!
//! Rendering fails closed: an unresolved placeholder or a `secret:` field in
//! the rendered config is rejected. Secrets are per-instance bootstrap values
//! and are never distributed (spec §5.2) — `PUT /configs` refuses a changed
//! secret, so the control plane must not include one.
//!
//! All state is in-memory behind `DashMap`; the kernel is unchanged.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::registry::Instance;

/// A YAML config template with `{{variable}}` placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigTemplate {
    pub id: String,
    pub name: String,
    pub body: String,
    /// Declared variable names (informational; rendering validates actual
    /// placeholders found in `body`).
    #[serde(default)]
    pub variables: Vec<String>,
}

/// Payload accepted by `POST /api/v1/templates`. `id` defaults to `name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveTemplate {
    pub name: String,
    pub body: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub variables: Vec<String>,
}

impl SaveTemplate {
    fn into_template(self) -> ConfigTemplate {
        let id = self.id.unwrap_or_else(|| self.name.clone());
        ConfigTemplate {
            id,
            name: self.name,
            body: self.body,
            variables: self.variables,
        }
    }
}

/// Variables resolved for one instance. Built from the [`Instance`] record
/// and augmented with caller-supplied extras (e.g. `listen_port`).
#[derive(Debug, Default)]
pub struct RenderContext {
    vars: RwLock<HashMap<String, String>>,
}

impl RenderContext {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build the base context from an instance record: id, name, endpoint,
    /// versions, and its region/role tags.
    pub fn from_instance(instance: &Instance) -> Self {
        let ctx = Self::new();
        ctx.insert("id", &instance.id);
        ctx.insert("name", &instance.name);
        ctx.insert("endpoint", &instance.endpoint);
        ctx.insert("controller_version", &instance.controller_version);
        ctx.insert("config_version", &instance.config_version);
        if let Some(region) = &instance.tags.region {
            ctx.insert("region", region);
        }
        if let Some(role) = &instance.tags.role {
            ctx.insert("role", role);
        }
        ctx
    }

    /// Add or override one variable.
    pub fn insert(&self, key: impl Into<String>, value: impl Into<String>) {
        if let Ok(mut vars) = self.vars.write() {
            vars.insert(key.into(), value.into());
        }
    }

    /// Merge caller-supplied extras; these override instance-derived values.
    pub fn extend(&self, extras: impl IntoIterator<Item = (String, String)>) {
        for (k, v) in extras {
            self.insert(k, v);
        }
    }

    fn get(&self, key: &str) -> Option<String> {
        self.vars.read().ok()?.get(key).cloned()
    }
}

/// Why rendering a template failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderError {
    /// A `{{name}}` placeholder had no value in the context.
    UnresolvedVariables(Vec<String>),
    /// A placeholder was opened without a closing `}}`.
    MalformedPlaceholder,
    /// The rendered YAML contains a `secret:` field — secrets must stay at
    /// the edge and are never distributed (spec §5.2).
    SecretInConfig,
    /// The referenced template does not exist.
    TemplateNotFound(String),
}

impl fmt::Display for RenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnresolvedVariables(v) => {
                write!(f, "unresolved variables: {}", v.join(", "))
            }
            Self::MalformedPlaceholder => write!(f, "malformed placeholder"),
            Self::SecretInConfig => write!(f, "rendered config contains a secret field"),
            Self::TemplateNotFound(id) => write!(f, "template not found: {id}"),
        }
    }
}

impl std::error::Error for RenderError {}

/// Render a template body with a context. Unresolved placeholders fail the
/// whole render (fail-closed) rather than leaking empty values downstream.
pub fn render(body: &str, ctx: &RenderContext) -> Result<String, RenderError> {
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    let mut unresolved: Vec<String> = Vec::new();

    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err(RenderError::MalformedPlaceholder);
        };
        let key = after_open[..end].trim();
        if let Some(value) = ctx.get(key) {
            out.push_str(&value);
        } else if !unresolved.iter().any(|u| u == key) {
            unresolved.push(key.to_owned());
        }
        rest = &after_open[end + 2..];
    }
    out.push_str(rest);

    if !unresolved.is_empty() {
        return Err(RenderError::UnresolvedVariables(unresolved));
    }
    if contains_secret_field(&out) {
        return Err(RenderError::SecretInConfig);
    }
    Ok(out)
}

/// Detect a YAML `secret:` key at any indentation. Used to enforce that the
/// control plane never distributes a secret in a rendered config.
fn contains_secret_field(yaml: &str) -> bool {
    yaml.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed
            .strip_prefix("secret:")
            .is_some_and(|v| !v.trim().is_empty())
    })
}

/// SHA-256 content hash of a rendered config (hex encoded).
pub fn content_hash(rendered: &str) -> String {
    let digest = Sha256::digest(rendered.as_bytes());
    hex::encode(digest)
}

/// One line of a diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiffOp {
    /// Unchanged line.
    Context,
    /// Line present only in the new config.
    Added,
    /// Line present only in the old config.
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub op: DiffOp,
    pub text: String,
}

/// A line-level diff between two rendered configs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiff {
    pub lines: Vec<DiffLine>,
    pub added: usize,
    pub removed: usize,
}

/// Compute a shortest-edit-script diff via classic LCS. Ties prefer keeping
/// context (old line) so the diff is stable.
pub fn diff(old: &str, new: &str) -> ConfigDiff {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let (n, m) = (a.len(), b.len());
    // LCS length table: lcs[i][j] = LCS of a[i..] and b[j..].
    let mut lcs = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }

    let mut lines = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    let (mut added, mut removed) = (0usize, 0usize);
    while i < n && j < m {
        if a[i] == b[j] {
            lines.push(DiffLine {
                op: DiffOp::Context,
                text: a[i].to_owned(),
            });
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            lines.push(DiffLine {
                op: DiffOp::Removed,
                text: a[i].to_owned(),
            });
            removed += 1;
            i += 1;
        } else {
            lines.push(DiffLine {
                op: DiffOp::Added,
                text: b[j].to_owned(),
            });
            added += 1;
            j += 1;
        }
    }
    while i < n {
        lines.push(DiffLine {
            op: DiffOp::Removed,
            text: a[i].to_owned(),
        });
        removed += 1;
        i += 1;
    }
    while j < m {
        lines.push(DiffLine {
            op: DiffOp::Added,
            text: b[j].to_owned(),
        });
        added += 1;
        j += 1;
    }

    ConfigDiff {
        lines,
        added,
        removed,
    }
}

/// An immutable rendered config version. `id` is a short prefix of `hash`;
/// `hash` is the full SHA-256 of `rendered_yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigVersion {
    pub id: String,
    pub template_id: String,
    pub rendered_yaml: String,
    pub hash: String,
    pub created_by: String,
    pub created_at_ms: u64,
}

/// In-memory store for templates and immutable versions. Versions are keyed
/// by content hash, so re-rendering identical bytes is idempotent.
#[derive(Debug, Default)]
pub struct ConfigStore {
    templates: DashMap<String, ConfigTemplate>,
    versions: DashMap<String, ConfigVersion>,
    /// Hash list per template, in creation order.
    history: DashMap<String, Vec<String>>,
}

impl ConfigStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Save a template (upsert by id). Returns the stored template.
    pub fn save_template(&self, input: SaveTemplate) -> ConfigTemplate {
        let template = input.into_template();
        self.templates.insert(template.id.clone(), template.clone());
        template
    }

    pub fn get_template(&self, id: &str) -> Option<ConfigTemplate> {
        self.templates.get(id).map(|t| t.value().clone())
    }

    pub fn list_templates(&self) -> Vec<ConfigTemplate> {
        let mut out: Vec<_> = self.templates.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Store a rendered config as an immutable version. Identical content
    /// (same hash) returns the existing version instead of duplicating it.
    pub fn put_version(
        &self,
        template_id: impl Into<String>,
        rendered_yaml: impl Into<String>,
        created_by: impl Into<String>,
        created_at_ms: u64,
    ) -> ConfigVersion {
        let template_id = template_id.into();
        let rendered_yaml = rendered_yaml.into();
        let hash = content_hash(&rendered_yaml);
        if let Some(existing) = self.versions.get(&hash) {
            return existing.value().clone();
        }
        let version = ConfigVersion {
            id: hash.chars().take(16).collect(),
            template_id: template_id.clone(),
            rendered_yaml,
            hash: hash.clone(),
            created_by: created_by.into(),
            created_at_ms,
        };
        self.versions.insert(hash.clone(), version.clone());
        self.history.entry(template_id).or_default().push(hash);
        version
    }

    pub fn get_version(&self, hash_or_id: &str) -> Option<ConfigVersion> {
        if let Some(v) = self.versions.get(hash_or_id) {
            return Some(v.value().clone());
        }
        let prefix = hash_or_id;
        self.versions
            .iter()
            .find(|e| e.key().starts_with(prefix))
            .map(|e| e.value().clone())
    }

    /// Latest version for a template, by creation order.
    pub fn latest_version(&self, template_id: &str) -> Option<ConfigVersion> {
        let hash = self.history.get(template_id)?.last()?.clone();
        self.versions.get(&hash).map(|v| v.value().clone())
    }

    /// All versions for a template in creation order.
    pub fn versions_for(&self, template_id: &str) -> Vec<ConfigVersion> {
        let Some(hashes) = self.history.get(template_id) else {
            return Vec::new();
        };
        hashes
            .iter()
            .filter_map(|h| self.versions.get(h).map(|v| v.value().clone()))
            .collect()
    }
}

/// Shared config store handle.
pub type SharedConfigStore = Arc<ConfigStore>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{Instance, InstanceState, InstanceTags, RegisterInstance, Transport};

    fn instance(id: &str, region: &str) -> Instance {
        let input = RegisterInstance {
            id: id.into(),
            name: format!("{id}-name"),
            tags: InstanceTags {
                region: Some(region.into()),
                role: None,
            },
            transport: Transport::Direct,
            endpoint: "https://127.0.0.1:9090".into(),
            controller_version: "1.2.3".into(),
            config_version: String::new(),
        };
        Instance {
            id: input.id,
            name: input.name,
            tags: input.tags,
            transport: input.transport,
            endpoint: input.endpoint,
            controller_version: input.controller_version,
            config_version: input.config_version,
            state: InstanceState::Online,
            last_seen_ms: 1000,
            degraded_reason: None,
        }
    }

    #[test]
    fn render_resolves_instance_variables() {
        let ctx = RenderContext::from_instance(&instance("edge-1", "ap-east"));
        ctx.insert("listen_port", "7890");
        let body = "id: {{id}}\nregion: {{region}}\nport: {{listen_port}}";
        assert_eq!(
            render(body, &ctx).unwrap(),
            "id: edge-1\nregion: ap-east\nport: 7890"
        );
    }

    #[test]
    fn render_fails_closed_on_unresolved_variable() {
        let ctx = RenderContext::from_instance(&instance("edge-1", "ap-east"));
        let err = render("port: {{listen_port}}", &ctx).unwrap_err();
        assert_eq!(
            err,
            RenderError::UnresolvedVariables(vec!["listen_port".into()])
        );
    }

    #[test]
    fn render_rejects_secret_field() {
        let ctx = RenderContext::new();
        let err = render("secret: hunter2", &ctx).unwrap_err();
        assert_eq!(err, RenderError::SecretInConfig);
        // A commented-out or empty secret is tolerated.
        assert!(render("# secret: hunter2", &ctx).is_ok());
        assert!(render("secret:", &ctx).is_ok());
    }

    #[test]
    fn render_rejects_malformed_placeholder() {
        let err = render("id: {{id", &RenderContext::new()).unwrap_err();
        assert_eq!(err, RenderError::MalformedPlaceholder);
    }

    #[test]
    fn content_hash_is_stable_and_content_sensitive() {
        let h1 = content_hash("a: 1\nb: 2");
        assert_eq!(h1, content_hash("a: 1\nb: 2"));
        assert_ne!(h1, content_hash("a: 1\nb: 3"));
        assert_eq!(h1.len(), 64);
    }

    #[test]
    fn diff_reports_added_and_removed_lines() {
        let d = diff("a\nb\nc", "a\nx\nc\nd");
        assert_eq!(d.added, 2);
        assert_eq!(d.removed, 1);
        let kinds: Vec<_> = d.lines.iter().map(|l| &l.op).collect();
        assert_eq!(
            kinds,
            vec![
                &DiffOp::Context,
                &DiffOp::Removed,
                &DiffOp::Added,
                &DiffOp::Context,
                &DiffOp::Added,
            ]
        );
    }

    #[test]
    fn version_is_content_addressed_and_idempotent() {
        let store = ConfigStore::new();
        let v1 = store.put_version("tpl", "a: 1", "alice", 1000);
        let v2 = store.put_version("tpl", "a: 1", "bob", 2000);
        assert_eq!(v1.hash, v2.hash);
        assert_eq!(v1.created_by, "alice", "first write wins");
        assert_eq!(store.versions_for("tpl").len(), 1);

        let v3 = store.put_version("tpl", "a: 2", "alice", 3000);
        assert_ne!(v3.hash, v1.hash);
        assert_eq!(store.versions_for("tpl").len(), 2);
        assert_eq!(store.latest_version("tpl").unwrap().hash, v3.hash);
    }

    #[test]
    fn version_lookup_by_short_id() {
        let store = ConfigStore::new();
        let v = store.put_version("tpl", "payload", "alice", 1000);
        assert_eq!(store.get_version(&v.id).unwrap().hash, v.hash);
        assert_eq!(store.get_version(&v.hash).unwrap().id, v.id);
    }
}
