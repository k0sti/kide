//! Selective sync policy: Space/folder signed defaults narrowed locally per
//! device, compiled to Kide's `folder::rules::Rules`.
//!
//! Selective sync is a bandwidth and storage preference only, never an access
//! control boundary.

use crate::error::Result;
use crate::format::check_glob_pattern;
use crate::types::{
    Access, DeviceSyncNarrowing, EffectiveSync, SETTINGS_DIR, SyncMode, SyncPolicy, SyncRule,
};

pub(crate) fn narrower_sync_mode(a: SyncMode, b: SyncMode) -> SyncMode {
    match (a, b) {
        (SyncMode::Manual, _) | (_, SyncMode::Manual) => SyncMode::Manual,
        (SyncMode::Small { max_bytes: x }, SyncMode::Small { max_bytes: y }) => SyncMode::Small {
            max_bytes: x.min(y),
        },
        (SyncMode::Small { max_bytes }, SyncMode::All)
        | (SyncMode::All, SyncMode::Small { max_bytes }) => SyncMode::Small { max_bytes },
        (SyncMode::All, SyncMode::All) => SyncMode::All,
    }
}

/// Combines Space/folder defaults with per-device local narrowing.
/// A device can only narrow (or opt in/out of syncing a readable Space), never
/// widen read/write permissions.
pub fn evaluate_sync(
    access: &Access,
    policy: &SyncPolicy,
    device: &DeviceSyncNarrowing,
) -> Result<EffectiveSync> {
    if !access.can_read() {
        return Ok(EffectiveSync {
            enabled: false,
            read_only: true,
            max_bytes: Some(0),
            rules: Vec::new(),
        });
    }

    for pat in &device.extra_excludes {
        check_glob_pattern(pat)?;
    }

    let read_only = !access.can_write();
    let mode = narrower_sync_mode(policy.mode, device.default_new);

    let default_enabled = match mode {
        SyncMode::Manual => false,
        SyncMode::All | SyncMode::Small { .. } => !(policy.members_only && access.role.is_none()),
    };
    let enabled = device.space_override.unwrap_or(default_enabled);

    let space_max = match mode {
        SyncMode::Small { max_bytes } => Some(max_bytes),
        SyncMode::All | SyncMode::Manual => None,
    };
    let max_bytes = match (space_max, device.max_bytes) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };

    let mut rules = policy.rules.clone();
    for pat in &device.extra_excludes {
        rules.push(SyncRule {
            include: false,
            pattern: pat.clone(),
        });
    }
    // Always keep signed Spaces metadata synced so access updates & revocations propagate.
    rules.push(SyncRule {
        include: true,
        pattern: SETTINGS_DIR.to_string(),
    });

    Ok(EffectiveSync {
        enabled,
        read_only,
        max_bytes,
        rules,
    })
}

/// Compiles `EffectiveSync` into Kide's native `folder::rules::Rules`.
#[cfg(any(unix, windows))]
pub fn compile_kide_rules(eff: &EffectiveSync) -> Result<kide::folder::rules::Rules> {
    let mut rules = kide::folder::rules::Rules::default();
    for r in &eff.rules {
        rules
            .add(r.include, &r.pattern)
            .map_err(crate::error::Error::Invalid)?;
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Level, Role};

    #[test]
    fn device_narrowing_excludes_folders_and_preserves_metadata() {
        let access = Access {
            level: Level::Edit,
            role: Some(Role::Editor),
            ..Access::default()
        };
        let policy = SyncPolicy {
            mode: SyncMode::All,
            members_only: false,
            rules: vec![SyncRule {
                include: false,
                pattern: ".cache".into(),
            }],
        };
        let phone = DeviceSyncNarrowing {
            default_new: SyncMode::Small {
                max_bytes: 25 << 20,
            },
            space_override: None,
            max_bytes: Some(10 << 20),
            extra_excludes: vec!["videos".into()],
        };
        let eff = evaluate_sync(&access, &policy, &phone).unwrap();
        assert!(eff.enabled);
        assert!(!eff.read_only);
        assert_eq!(eff.max_bytes, Some(10 << 20));

        #[cfg(any(unix, windows))]
        {
            let kide_rules = compile_kide_rules(&eff).unwrap();
            assert!(kide_rules.ignores("videos/clip.mp4"));
            assert!(kide_rules.ignores(".cache/tmp"));
            assert!(!kide_rules.ignores("notes/todo.md"));
            assert!(!kide_rules.ignores(".kide-space/create.event"));
        }
    }

    #[test]
    fn members_only_and_viewer_readonly_and_unauthorized_disabled() {
        let policy = SyncPolicy {
            mode: SyncMode::All,
            members_only: true,
            rules: vec![],
        };
        let everyone_viewer = Access {
            level: Level::View,
            via_everyone: true,
            ..Access::default()
        };
        let eff =
            evaluate_sync(&everyone_viewer, &policy, &DeviceSyncNarrowing::default()).unwrap();
        assert!(!eff.enabled, "non-member skips members_only by default");
        assert!(eff.read_only);

        let opt_in = DeviceSyncNarrowing {
            space_override: Some(true),
            ..DeviceSyncNarrowing::default()
        };
        let eff = evaluate_sync(&everyone_viewer, &policy, &opt_in).unwrap();
        assert!(eff.enabled, "explicit device opt-in enables readable space");
        assert!(eff.read_only, "device opt-in never widens write access");

        let denied = Access::default();
        let eff = evaluate_sync(&denied, &policy, &opt_in).unwrap();
        assert!(!eff.enabled, "device opt-in never enables unreadable space");
    }
}
