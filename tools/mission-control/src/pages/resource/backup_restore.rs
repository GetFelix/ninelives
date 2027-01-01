//! Backup point inventory and restore-with-preview panel for a VM's
//! "Snapshots & Clones" tab (docs/components/vm-backup.md, #336).
//!
//! Lets an operator pick a recorded backup point, choose restoring in-place to
//! the same VM or creating a new VM, inspect the exact diff preview of what
//! changes (disks/volumes, power & lifecycle, IP handling, placement, and the
//! equivalent `fx backup restore` CLI command), and submit through `VmActor`.

use dioxus::prelude::*;

use crate::Route;
use crate::connect;
use crate::feed::Feed;
use crate::ui::{Panel, Scroll};
use crate::vm_ops::{self, BackupScheduleView, VmActor, VmAsk, VmBackupsState};
use crate::vms::Vm;

/// One attached persistent disk of the source VM used for the restore preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SourceDisk {
    pub(crate) disk_index: u8,
    pub(crate) volume_name: String,
    pub(crate) size_gib: u64,
    pub(crate) copies: u64,
    pub(crate) boot: bool,
}

/// One row of the restore "what changes" preview table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreviewDiff {
    pub(crate) field: String,
    pub(crate) before: String,
    pub(crate) after: String,
}

/// Complete platform-agnostic restore preview shown before submitting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RestorePreview {
    pub(crate) source_vm: String,
    pub(crate) target_vm: String,
    pub(crate) same_vm: bool,
    pub(crate) backup_id: String,
    pub(crate) changes: Vec<PreviewDiff>,
    pub(crate) steps: Vec<String>,
    pub(crate) cli_command: String,
}

fn valid_vm_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_backup_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && id != "."
        && id != ".."
}

/// Deterministic volume name matching `fx backup restore` (1..=64 `[a-z0-9-]`).
pub(crate) fn preview_volume_name(target_vm: &str, backup_id: &str, disk_index: u8) -> String {
    let mut short: String = backup_id
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .take(12)
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect();
    if short.is_empty() {
        short.push_str("bak");
    }
    let suffix = format!("-r-{short}-d{disk_index}");
    let max_prefix = 64usize.saturating_sub(suffix.len()).max(1);
    let prefix: String = target_vm
        .chars()
        .take(max_prefix)
        .collect::<String>()
        .trim_end_matches('-')
        .to_owned();
    let prefix = if prefix.is_empty() {
        "vm".to_owned()
    } else {
        prefix
    };
    format!("{prefix}{suffix}")
}

/// Builds the live "what changes" preview for restoring `backup_id` of
/// `source_vm` either in-place or as a new VM.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_preview(
    source_vm: &str,
    backup_id: &str,
    same_vm: bool,
    new_vm_name: &str,
    is_running: bool,
    current_host: Option<&str>,
    target_machine: Option<&str>,
    start_after: bool,
    disks: &[SourceDisk],
    nic_count: usize,
) -> Result<RestorePreview, String> {
    let backup_id = backup_id.trim();
    if !valid_backup_id(backup_id) {
        return Err("Select or enter a valid backup ID to preview restore changes.".to_string());
    }
    let target_vm = if same_vm {
        source_vm.to_string()
    } else {
        let name = new_vm_name.trim();
        if !valid_vm_name(name) {
            return Err(
                "New VM name must be 1–64 lowercase letters, digits, or hyphens.".to_string(),
            );
        }
        name.to_string()
    };
    let effective_same = same_vm || target_vm == source_vm;
    let machine = target_machine.map(str::trim).filter(|s| !s.is_empty());
    if let Some(m) = machine
        && !valid_vm_name(m)
    {
        return Err(format!("Target machine “{m}” is not a valid machine name."));
    }

    let mut changes = Vec::new();
    let mut steps = Vec::new();

    changes.push(PreviewDiff {
        field: "Target VM".to_string(),
        before: if effective_same {
            format!(
                "{source_vm} ({})",
                if is_running { "running" } else { "stopped" }
            )
        } else {
            format!("does not exist (source VM {source_vm} stays untouched)")
        },
        after: if effective_same {
            format!(
                "{target_vm} recreated in-place from {backup_id} ({})",
                if start_after {
                    "will start"
                } else {
                    "left stopped"
                }
            )
        } else {
            format!(
                "new VM {target_vm} from {backup_id} ({})",
                if start_after {
                    "will start"
                } else {
                    "left stopped"
                }
            )
        },
    });

    if effective_same {
        changes.push(PreviewDiff {
            field: "In-place safety".to_string(),
            before: if is_running {
                format!("{source_vm} running on current volumes")
            } else {
                format!("{source_vm} stopped on current volumes")
            },
            after: format!(
                "{}delete VM keeping old volumes intact, then attach new restored volumes",
                if is_running { "clean stop, " } else { "" }
            ),
        });
    }

    if disks.is_empty() {
        let vol = preview_volume_name(&target_vm, backup_id, 0);
        changes.push(PreviewDiff {
            field: "Disk 0 (boot)".to_string(),
            before: "read from VM description at submit".to_string(),
            after: format!("new volume {vol} from {source_vm}/{backup_id}/0"),
        });
        steps.push(format!(
            "ninelives:volume/create@1 {vol} (from backup {source_vm}/{backup_id} disk 0)"
        ));
    } else {
        for d in disks {
            let vol = preview_volume_name(&target_vm, backup_id, d.disk_index);
            let role = if d.boot { " (boot)" } else { "" };
            let copies_note = if d.copies == 2 { ", 2 copies" } else { "" };
            changes.push(PreviewDiff {
                field: format!("Disk {}{role}", d.disk_index),
                before: if effective_same {
                    format!("volume {} ({} GiB)", d.volume_name, d.size_gib)
                } else {
                    format!("source volume {} (untouched)", d.volume_name)
                },
                after: if effective_same {
                    format!(
                        "new volume {vol} ({} GiB{copies_note}) from {source_vm}/{backup_id}/{} (old volume kept)",
                        d.size_gib, d.disk_index
                    )
                } else {
                    format!(
                        "new volume {vol} ({} GiB{copies_note}) from {source_vm}/{backup_id}/{}",
                        d.size_gib, d.disk_index
                    )
                },
            });
            steps.push(format!(
                "ninelives:volume/create@1 {vol} ({} GiB, backup {source_vm}/{backup_id} disk {})",
                d.size_gib, d.disk_index
            ));
        }
    }

    if effective_same {
        if is_running {
            steps.push(format!("ninelives:vm/stop@1 {target_vm} (clean)"));
        }
        steps.push(format!("ninelives:vm/delete@1 {target_vm} (volumes: keep)"));
    }

    steps.push(format!(
        "ninelives:vm/create@1 {target_vm} (start: {start_after})"
    ));

    if nic_count > 0 && !effective_same {
        changes.push(PreviewDiff {
            field: format!("Network cards ({nic_count})"),
            before: format!("attached to {source_vm}"),
            after: "same networks, fresh IPv4 leases allocated by IPAM (no IP collision)"
                .to_string(),
        });
    }

    if machine.is_some() || current_host.is_some() {
        changes.push(PreviewDiff {
            field: "Placement".to_string(),
            before: current_host.unwrap_or("automatic").to_string(),
            after: machine.unwrap_or("automatic").to_string(),
        });
    }

    let mut cli_parts = vec![
        "fx".to_string(),
        "backup".to_string(),
        "restore".to_string(),
        source_vm.to_string(),
        backup_id.to_string(),
    ];
    if !effective_same {
        cli_parts.push("--as".to_string());
        cli_parts.push(target_vm.clone());
    }
    if let Some(m) = machine {
        cli_parts.push("--machine".to_string());
        cli_parts.push(m.to_string());
    }
    if !start_after {
        cli_parts.push("--no-start".to_string());
    }

    Ok(RestorePreview {
        source_vm: source_vm.to_string(),
        target_vm,
        same_vm: effective_same,
        backup_id: backup_id.to_string(),
        changes,
        steps,
        cli_command: cli_parts.join(" "),
    })
}

fn fmt_every(every_s: i64) -> String {
    for (unit, secs) in [("w", 7 * 86_400), ("d", 86_400), ("h", 3_600)] {
        if every_s.checked_rem(secs) == Some(0) {
            let n = every_s.checked_div(secs).unwrap_or_default();
            return format!("{n}{unit}");
        }
    }
    format!("{every_s}s")
}

fn fmt_schedule(s: &BackupScheduleView) -> String {
    let mut keeps = Vec::new();
    if s.last > 0 {
        keeps.push(format!("last {}", s.last));
    }
    if s.daily > 0 {
        keeps.push(format!("daily {}", s.daily));
    }
    if s.weekly > 0 {
        keeps.push(format!("weekly {}", s.weekly));
    }
    if s.monthly > 0 {
        keeps.push(format!("monthly {}", s.monthly));
    }
    format!("every {}, keeps {}", fmt_every(s.every_s), keeps.join(", "))
}

fn fmt_backup_time(time_s: i64) -> String {
    u64::try_from(time_s)
        .ok()
        .and_then(|s| s.checked_mul(1_000_000))
        .map_or_else(|| format!("{time_s}s"), vm_ops::fmt_time_utc)
}

/// Backup inventory + interactive restore-with-preview panel shown under a VM's
/// "Snapshots & Clones" tab.
#[component]
pub(super) fn BackupRestorePanel(vm: Vm) -> Element {
    let feed = use_context::<Feed>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_act = first.cluster.read().is_some();
    let asking = actor.asking();

    let mut tick = use_signal(|| 0u32);
    let mut state = use_signal(|| VmBackupsState::Loading);
    let mut selected_backup = use_signal(String::new);
    let mut same_vm = use_signal(|| false);
    let mut new_vm_name = use_signal(|| format!("{}-restored", vm.name));
    let mut target_machine = use_signal(String::new);
    let mut start_after = use_signal(|| true);

    let vm_name_for_effect = vm.name.clone();
    use_effect(move || {
        let on = first.cluster.read().clone();
        let _refresh = tick();
        let vm_name = vm_name_for_effect.clone();
        state.set(VmBackupsState::Loading);
        spawn(async move {
            let Some(on) = on else {
                state.set(VmBackupsState::Unavailable(
                    "Connect to a live cluster to read recorded backup points from wl.vm-backup.out."
                        .to_string(),
                ));
                return;
            };
            let loaded = vm_ops::vm_backups(on, vm_name).await;
            if let VmBackupsState::Ready(snap) = &loaded
                && selected_backup.read().is_empty()
                && let Some(first_bp) = snap.backups.first()
            {
                selected_backup.set(first_bp.id.clone());
            }
            state.set(loaded);
        });
    });

    let source_disks: Vec<SourceDisk> = {
        let vols = feed.volumes.read();
        let wanted_disks = vm
            .run
            .as_ref()
            .and_then(|r| r.wants.as_ref().ok())
            .map_or(&[][..], |w| w.disks.as_slice());
        let mut out = Vec::new();
        let mut idx: u8 = 0;
        for entry in vols.value().map_or(&[][..], |k| k.volumes.as_slice()) {
            let Ok(rec) = &entry.record else { continue };
            if rec.vm.as_deref() == Some(vm.name.as_str()) {
                let boot = wanted_disks
                    .iter()
                    .find(|d| d.id == rec.id)
                    .is_some_and(|d| d.boot);
                const GIB: u64 = 1024 * 1024 * 1024;
                let size_gib = rec.length.div_ceil(GIB).max(1);
                out.push(SourceDisk {
                    disk_index: idx,
                    volume_name: entry.name.clone(),
                    size_gib,
                    copies: if rec.twice { 2 } else { 1 },
                    boot,
                });
                idx = idx.saturating_add(1);
            }
        }
        out
    };
    let is_running = vm
        .run
        .as_ref()
        .and_then(|r| r.wants.as_ref().ok())
        .is_some_and(|w| w.on);
    let nic_count = vm
        .run
        .as_ref()
        .and_then(|r| r.wants.as_ref().ok())
        .map_or(0, |w| w.cards.len());
    let current_host = vm.host().map(str::to_string);
    let peer_hosts: Vec<String> = feed
        .machines
        .read()
        .value()
        .map(|h| h.iter().map(|m| m.id.clone()).collect())
        .unwrap_or_default();

    let cur_backup = selected_backup.read().clone();
    let cur_same = same_vm();
    let cur_new_name = new_vm_name.read().clone();
    let cur_machine = target_machine.read().clone();
    let cur_start = start_after();
    let preview = build_preview(
        &vm.name,
        &cur_backup,
        cur_same,
        &cur_new_name,
        is_running,
        current_host.as_deref(),
        (!cur_machine.is_empty()).then_some(cur_machine.as_str()),
        cur_start,
        &source_disks,
        nic_count,
    );

    let vm_for_submit = vm.name.clone();

    rsx! {
        Panel {
            title: "Restore from backup (with diff preview)".to_string(),
            meta: "wl.vm-backup.out · volume/create@1 + vm/create@1 (#336)".to_string(),
            div { class: "actions", style: "margin-bottom:var(--space-2);justify-content:space-between;align-items:center",
                span { class: "xs muted",
                    "Restores always create fresh volumes (never overwriting existing disks) and verify every chunk hash before boot."
                }
                button {
                    class: "btn",
                    onclick: move |_| tick.set(tick().wrapping_add(1)),
                    "Refresh backups"
                }
            }
            match state() {
                VmBackupsState::Loading => rsx! {
                    p { class: "muted", style: "margin:0 0 var(--space-2)", "Reading backup points from wl.vm-backup.out…" }
                },
                VmBackupsState::Unavailable(why) => rsx! {
                    p { class: "note", style: "margin:0 0 var(--space-2)", "{why}" }
                },
                VmBackupsState::Ready(snap) => rsx! {
                    div { class: "callout calm", style: "margin-bottom:var(--space-2)",
                        span { class: "strong", "Retention policy: " }
                        match &snap.schedule {
                            Some(s) => rsx! { span { class: "mono", "{fmt_schedule(s)}" } },
                            None => rsx! { span { class: "muted", "no schedule configured" } },
                        }
                        if let Some(m) = &snap.missed {
                            div { style: "margin-top:4px",
                                span { class: "chip danger", "missed" }
                                " Backup {m.backup} failed at {fmt_backup_time(m.at_s)}: {m.why}"
                            }
                        }
                    }
                    if snap.backups.is_empty() {
                        p { class: "note", style: "margin:0 0 var(--space-2)",
                            "No completed backup points recorded for {vm.name} yet. Click “Back up now” above or wait for the schedule."
                        }
                    } else {
                        Scroll { label: "Recorded backup points",
                            table { class: "table dense", style: "margin-bottom:var(--space-3)",
                                thead {
                                    tr {
                                        th { "Backup ID" }
                                        th { "Taken (UTC)" }
                                        th { "Record" }
                                        th { "Action" }
                                    }
                                }
                                tbody {
                                    for bp in snap.backups.iter() {
                                        {
                                            let bp_id = bp.id.clone();
                                            let is_sel = cur_backup == bp.id;
                                            let why_path = format!("/stream/wl.vm-backup.out@{}", bp.offset);
                                            rsx! {
                                                tr { key: "{bp.id}",
                                                    td { class: "mono strong", "{bp.id}" }
                                                    td { class: "mono xs muted", "{fmt_backup_time(bp.time_s)}" }
                                                    td {
                                                        Link { class: "mono xs", to: Route::Why { from: why_path }, "wl.vm-backup.out@{bp.offset}" }
                                                    }
                                                    td {
                                                        button {
                                                            class: if is_sel { "btn primary" } else { "btn" },
                                                            onclick: move |_| selected_backup.set(bp_id.clone()),
                                                            if is_sel { "Selected" } else { "Select" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
            }
            div { class: "actions", style: "align-items:center;flex-wrap:wrap;gap:var(--space-2);margin-bottom:var(--space-2)",
                span { class: "xs muted", "Backup ID:" }
                input {
                    class: "input mono",
                    style: "max-width:200px",
                    placeholder: "e.g. b-1d-0",
                    value: "{selected_backup}",
                    oninput: move |e| selected_backup.set(e.value()),
                }
                div { class: "seg", role: "group", "aria-label": "Restore target",
                    button {
                        class: if !cur_same { "on" } else { "" },
                        onclick: move |_| same_vm.set(false),
                        "Restore as new VM"
                    }
                    button {
                        class: if cur_same { "on" } else { "" },
                        onclick: move |_| same_vm.set(true),
                        "Restore to same VM ({vm.name})"
                    }
                }
                if !cur_same {
                    input {
                        class: "input mono",
                        style: "max-width:210px",
                        placeholder: "new VM name",
                        value: "{new_vm_name}",
                        oninput: move |e| new_vm_name.set(e.value()),
                    }
                }
                select {
                    class: "input mono",
                    style: "max-width:220px",
                    onchange: move |e| target_machine.set(e.value()),
                    option { value: "", selected: cur_machine.is_empty(), "Machine: automatic" }
                    for h in peer_hosts.iter() {
                        option { key: "{h}", value: "{h}", selected: cur_machine == *h, "Machine: {h}" }
                    }
                }
                label { style: "display:inline-flex;align-items:center;gap:6px",
                    input {
                        r#type: "checkbox",
                        checked: cur_start,
                        onchange: move |e| start_after.set(e.checked()),
                    }
                    span { class: "xs", "Start after restore" }
                }
            }
            match preview {
                Err(why) => rsx! {
                    p { class: "note", style: "margin:0", "{why}" }
                },
                Ok(plan) => rsx! {
                    div { class: if plan.same_vm { "callout" } else { "callout calm" }, style: "margin-bottom:var(--space-2)",
                        span { class: "strong",
                            if plan.same_vm {
                                "Preview — in-place restore to {plan.target_vm}: "
                            } else {
                                "Preview — restore as new VM {plan.target_vm}: "
                            }
                        }
                        if plan.same_vm {
                            "New restored volumes are created first; then {plan.target_vm} is stopped, recreated with the restored volumes, and its previous volumes are kept intact."
                        } else {
                            "Source VM {plan.source_vm} stays running and untouched. Fresh volumes and non-conflicting IPv4 leases are allocated for {plan.target_vm}."
                        }
                    }
                    Scroll { label: "Restore diff preview",
                        table { class: "table dense", style: "margin-bottom:var(--space-2)",
                            thead {
                                tr {
                                    th { "What changes" }
                                    th { "Before" }
                                    th { "After" }
                                }
                            }
                            tbody {
                                for diff in plan.changes.iter() {
                                    tr { key: "{diff.field}",
                                        td { class: "strong", "{diff.field}" }
                                        td { class: "mono xs muted", "{diff.before}" }
                                        td { class: "mono xs", "{diff.after}" }
                                    }
                                }
                            }
                        }
                    }
                    div { style: "margin-bottom:var(--space-2)",
                        span { class: "xs muted", "Equivalent CLI command (or add --dry-run):" }
                        pre { class: "code", style: "margin-top:4px", "{plan.cli_command}" }
                    }
                    div { class: "actions", style: "align-items:center",
                        button {
                            class: if can_act && !asking { "btn primary" } else { "btn off" },
                            disabled: !can_act || asking,
                            onclick: move |_| {
                                let target_vm = (!cur_same).then(|| new_vm_name.read().trim().to_string());
                                let m = target_machine.read().trim().to_string();
                                actor.send.call(VmAsk::BackupRestore {
                                    source_vm: vm_for_submit.clone(),
                                    backup_id: selected_backup.read().trim().to_string(),
                                    target_vm,
                                    machine: (!m.is_empty()).then_some(m),
                                    start: start_after(),
                                });
                            },
                            if plan.same_vm {
                                "Confirm in-place restore ({plan.steps.len()} steps)"
                            } else {
                                "Restore as {plan.target_vm} ({plan.steps.len()} steps)"
                            }
                        }
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn sample_disks() -> Vec<SourceDisk> {
        vec![SourceDisk {
            disk_index: 0,
            volume_name: "web-os".to_string(),
            size_gib: 20,
            copies: 1,
            boot: true,
        }]
    }

    #[test]
    fn preview_for_new_vm_preserves_source_and_clears_ip_collision() {
        let p = build_preview(
            "web",
            "b-1d-0",
            false,
            "web-restored",
            true,
            Some("worker-1"),
            Some("worker-2"),
            true,
            &sample_disks(),
            1,
        )
        .unwrap();
        assert!(!p.same_vm);
        assert_eq!(p.target_vm, "web-restored");
        assert_eq!(p.steps.len(), 2);
        assert!(p.steps[0].contains("web-restored-r-b1d0-d0"));
        assert!(
            p.changes
                .iter()
                .any(|c| c.field.starts_with("Network cards"))
        );
        assert_eq!(
            p.cli_command,
            "fx backup restore web b-1d-0 --as web-restored --machine worker-2"
        );
    }

    #[test]
    fn preview_for_same_vm_includes_stop_and_delete_keeping_volumes() {
        let p = build_preview(
            "web",
            "b-1d-0",
            true,
            "ignored",
            true,
            Some("worker-1"),
            None,
            false,
            &sample_disks(),
            1,
        )
        .unwrap();
        assert!(p.same_vm);
        assert_eq!(p.target_vm, "web");
        assert_eq!(p.steps.len(), 4);
        assert!(p.steps[1].contains("vm/stop@1"));
        assert!(p.steps[2].contains("volumes: keep"));
        assert!(p.changes.iter().any(|c| c.field == "In-place safety"));
        assert_eq!(p.cli_command, "fx backup restore web b-1d-0 --no-start");
    }

    #[test]
    fn preview_rejects_invalid_backup_or_vm_name() {
        assert!(
            build_preview(
                "web",
                "..",
                false,
                "web-new",
                false,
                None,
                None,
                true,
                &[],
                0
            )
            .is_err()
        );
        assert!(
            build_preview(
                "web",
                "b-1",
                false,
                "Bad_Name",
                false,
                None,
                None,
                true,
                &[],
                0
            )
            .is_err()
        );
    }
}
