//! Create a plugin's resource: a live Create VM form when connected to a real
//! cluster, and the schema wizard on the sample.

use std::net::Ipv4Addr;

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::access::Act;
use crate::audit::json_str;
use crate::connect;
use crate::data;
use crate::feed::{Feed, Host, Place, Report};
use crate::plugins;
use crate::teams::Session;
use crate::ui::{Panel, Scroll, capitalize};
use crate::vm_ops::{
    CreateDiskSpec, CreateNetworkForm, CreateVmForm, CreateVolumeForm, VmActor, VmAsk, VmOutcome,
};
use crate::wizard::{self, Input};

fn valid_id(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Raw inputs for [`vm_create_preview`].
struct VmCreateDraft<'a> {
    name: &'a str,
    vcpus: &'a str,
    memory_mib: &'a str,
    disk_mode: &'a str,
    size_gib: &'a str,
    image: &'a str,
    vol_name: &'a str,
    existing_vol: &'a str,
    network: &'a str,
    address: &'a str,
    user: &'a str,
    ssh_key: &'a str,
    machine: &'a str,
    priority: &'a str,
    grace_s: &'a str,
    start: bool,
}

/// Pre-submit review & admission pre-flight preview for `ninelives:vm/create@1`.
#[derive(Clone, PartialEq, Eq, Debug)]
struct VmCreatePreview {
    blockers: Vec<String>,
    warnings: Vec<String>,
    command: String,
    request_json: String,
    form: Option<CreateVmForm>,
}

fn vm_create_preview(
    d: &VmCreateDraft<'_>,
    hosts: &[Host],
    existing_vms: &[String],
    attached_volumes: &[(String, String)],
    uploaded_images: Option<&[String]>,
) -> VmCreatePreview {
    let mut blockers = Vec::new();
    let mut warnings = Vec::new();

    let name = d.name.trim();
    if !valid_id(name) {
        blockers.push(
            "VM name must be 1 to 64 lowercase letters, digits, or hyphens (no leading/trailing hyphen).".to_string(),
        );
    } else if existing_vms.iter().any(|vm| vm == name) {
        blockers.push(format!(
            "A virtual machine named “{name}” already exists on this cluster."
        ));
    }

    let parsed_vcpus = match d.vcpus.trim().parse::<u16>() {
        Ok(v) if (1..=64).contains(&v) => Some(v),
        _ => {
            blockers.push("vCPUs must be a whole number between 1 and 64.".to_string());
            None
        }
    };

    let parsed_mem = match d.memory_mib.trim().parse::<u32>() {
        Ok(m) if (128..=1_048_576).contains(&m) && m.is_multiple_of(2) => Some(m),
        _ => {
            blockers
                .push("Memory must be an even number of MiB between 128 and 1048576.".to_string());
            None
        }
    };

    let disk = if d.disk_mode == "existing" {
        let vol = d.existing_vol.trim();
        if !valid_id(vol) {
            blockers.push("Select a valid existing volume to boot from.".to_string());
            None
        } else {
            if let Some((_, owner_vm)) = attached_volumes.iter().find(|(v, _)| v == vol) {
                blockers.push(format!(
                    "Volume “{vol}” is currently attached to “{owner_vm}”."
                ));
            }
            Some(CreateDiskSpec::Existing {
                volume: vol.to_string(),
            })
        }
    } else {
        let gib = match d.size_gib.trim().parse::<u64>() {
            Ok(g) if (1..=16_384).contains(&g) => Some(g),
            _ => {
                blockers.push("Disk size must be between 1 and 16384 GiB.".to_string());
                None
            }
        };
        let vname = d.vol_name.trim();
        if !vname.is_empty() && !valid_id(vname) {
            blockers.push(
                "Volume name must be 1 to 64 lowercase letters, digits, or hyphens.".to_string(),
            );
        }
        let img = d.image.trim();
        if !img.is_empty()
            && let Some(known) = uploaded_images
            && !known.iter().any(|k| k == img)
        {
            if let Some(tpl) = OS_VM_TEMPLATES.iter().find(|t| t.image == img) {
                blockers.push(format!(
                    "Image “{img}” is not uploaded to this cluster yet. Run `tools/cluster.sh seed-os {}` or select an uploaded image.",
                    tpl.id
                ));
            } else {
                blockers.push(format!(
                    "Image “{img}” is not uploaded to this cluster yet. Upload it with `fx image upload <file.qcow2> --name {img} --kind disk` or clear the image for a blank disk."
                ));
            }
        }
        gib.map(|size_gib| CreateDiskSpec::New {
            size_gib,
            image: (!img.is_empty()).then(|| img.to_string()),
            name: (!vname.is_empty()).then(|| vname.to_string()),
        })
    };

    let net = d.network.trim();
    let addr = d.address.trim();
    if !addr.is_empty() {
        if net.is_empty() {
            blockers.push("Select a network before setting a static IPv4 address.".to_string());
        } else if addr.parse::<Ipv4Addr>().is_err() {
            blockers.push(format!("Static IP “{addr}” is not a valid IPv4 address."));
        }
    }

    let prio = d.priority.trim();
    if !prio.is_empty() && !matches!(prio, "critical" | "high" | "normal" | "low") {
        blockers.push("HA priority must be critical, high, normal, or low.".to_string());
    }

    let pinned = (!d.machine.trim().is_empty()).then(|| d.machine.trim().to_string());
    let parsed_grace = if pinned.is_some() || d.grace_s.trim().is_empty() {
        None
    } else {
        match d.grace_s.trim().parse::<u32>() {
            Ok(g) if g <= 86_400 => Some(g),
            _ => {
                blockers.push(
                    "Failover grace must be a whole number between 0 and 86400 seconds."
                        .to_string(),
                );
                None
            }
        }
    };

    // Cluster pre-flight checks against live hosts when known.
    if !hosts.is_empty() {
        if let Some(target) = &pinned {
            match hosts.iter().find(|h| h.id == *target) {
                None => warnings.push(format!(
                    "Placement host “{target}” is not in the current machine list."
                )),
                Some(h) if h.lost => blockers.push(format!(
                    "Placement host “{target}” stopped reporting and cannot start a VM."
                )),
                Some(h) => {
                    if h.draining {
                        warnings.push(format!(
                            "Placement host “{target}” is marked to drain; admission or placement may refuse it."
                        ));
                    }
                    if let Report::Read(says) = &h.report {
                        if let (Some(need), Some(have)) = (parsed_vcpus, says.cores)
                            && u32::from(need) > have
                        {
                            warnings.push(format!(
                                "Requested {need} vCPUs exceeds {target}'s {have} reported cores."
                            ));
                        }
                        if let (Some(need_mib), Some(have_bytes)) = (parsed_mem, says.memory_bytes)
                            && u64::from(need_mib).saturating_mul(1024 * 1024) > have_bytes
                        {
                            warnings.push(format!(
                                "Requested {need_mib} MiB exceeds {target}'s reported memory."
                            ));
                        }
                    }
                }
            }
        } else {
            let eligible = hosts.iter().filter(|h| !h.lost && !h.draining).count();
            if eligible == 0 {
                warnings.push(
                    "No active, non-draining machines are reporting; placement will wait or refuse until a host is available."
                        .to_string(),
                );
            }
        }
    }

    let user = (!d.user.trim().is_empty()).then(|| d.user.trim().to_string());
    let ssh_key = (!d.ssh_key.trim().is_empty()).then(|| d.ssh_key.trim().to_string());

    // Build equivalent `fx vm create` CLI command.
    let mut cmd = vec![
        "fx".to_string(),
        "vm".to_string(),
        "create".to_string(),
        if name.is_empty() {
            "<name>".to_string()
        } else {
            name.to_string()
        },
        format!("--vcpus {}", parsed_vcpus.unwrap_or(0)),
        format!("--memory {}", parsed_mem.unwrap_or(0)),
    ];
    match &disk {
        Some(CreateDiskSpec::New {
            size_gib,
            image,
            name: vname,
        }) => {
            cmd.push(format!("--disk-gib {size_gib}"));
            if let Some(img) = image {
                cmd.push(format!("--image {img}"));
            }
            if let Some(v) = vname {
                cmd.push(format!("--volume-name {v}"));
            }
        }
        Some(CreateDiskSpec::Existing { volume }) => {
            cmd.push(format!("--volume {volume}"));
        }
        None => {}
    }
    if !net.is_empty() {
        cmd.push(format!("--network {net}"));
        if !addr.is_empty() {
            cmd.push(format!("--address {addr}"));
        }
    }
    if let Some(u) = &user {
        cmd.push(format!("--user {u}"));
    }
    if ssh_key.is_some() {
        cmd.push("--ssh-key <key>".to_string());
    }
    if let Some(m) = &pinned {
        cmd.push(format!("--machine {m}"));
    }
    if !prio.is_empty() && prio != "normal" {
        cmd.push(format!("--priority {prio}"));
    }
    if let Some(g) = parsed_grace {
        cmd.push(format!("--grace-s {g}"));
    }
    if !d.start {
        cmd.push("--no-start".to_string());
    }

    // Build exact `ninelives:vm/create@1` JSON request preview.
    let mut disk_fields = Vec::new();
    match &disk {
        Some(CreateDiskSpec::New {
            size_gib,
            image,
            name: vname,
        }) => {
            disk_fields.push(format!("\"size_gib\": {size_gib}"));
            if let Some(img) = image {
                disk_fields.push(format!("\"image\": {}", json_str(img)));
            }
            if let Some(v) = vname {
                disk_fields.push(format!("\"name\": {}", json_str(v)));
            }
        }
        Some(CreateDiskSpec::Existing { volume }) => {
            disk_fields.push(format!("\"volume\": {}", json_str(volume)));
        }
        None => {
            disk_fields.push("\"invalid\": true".to_string());
        }
    }
    disk_fields.push("\"boot\": true".to_string());

    let mut body_fields = vec![
        format!("    \"vcpus\": {}", parsed_vcpus.unwrap_or(0)),
        format!("    \"memory_mib\": {}", parsed_mem.unwrap_or(0)),
        format!("    \"disks\": [{{ {} }}]", disk_fields.join(", ")),
    ];
    if !net.is_empty() {
        let mut nic_fields = vec![format!("\"network\": {}", json_str(net))];
        if !addr.is_empty() {
            nic_fields.push(format!("\"address\": {}", json_str(addr)));
        }
        body_fields.push(format!("    \"nics\": [{{ {} }}]", nic_fields.join(", ")));
    }
    if user.is_some() || ssh_key.is_some() {
        let mut ci = vec![format!("\"host_name\": {}", json_str(name))];
        if let Some(u) = &user {
            ci.push(format!("\"user\": {}", json_str(u)));
        }
        if let Some(k) = &ssh_key {
            ci.push(format!("\"ssh_keys\": [{}]", json_str(k)));
        }
        body_fields.push(format!("    \"cloud_init\": {{ {} }}", ci.join(", ")));
    }
    if let Some(m) = &pinned {
        body_fields.push(format!("    \"machine\": {}", json_str(m)));
    }
    if !prio.is_empty() {
        body_fields.push(format!("    \"priority\": {}", json_str(prio)));
    }
    if let Some(g) = parsed_grace {
        body_fields.push(format!("    \"grace_s\": {g}"));
    }
    body_fields.push(format!("    \"start\": {}", d.start));

    let request_json = format!(
        "{{\n  \"type\": \"ninelives:vm/create@1\",\n  \"key\": {},\n  \"body\": {{\n{}\n  }}\n}}",
        json_str(name),
        body_fields.join(",\n")
    );

    let form = if blockers.is_empty()
        && let (Some(vcpus), Some(memory_mib), Some(disk)) = (parsed_vcpus, parsed_mem, disk)
    {
        Some(CreateVmForm {
            name: name.to_string(),
            vcpus,
            memory_mib,
            disk,
            network: (!net.is_empty()).then(|| net.to_string()),
            address: (!addr.is_empty()).then(|| addr.to_string()),
            user,
            ssh_key,
            machine: pinned,
            priority: (!prio.is_empty()).then(|| prio.to_string()),
            grace_s: parsed_grace,
            start: d.start,
        })
    } else {
        None
    };

    VmCreatePreview {
        blockers,
        warnings,
        command: cmd.join(" "),
        request_json,
        form,
    }
}

/// Built-in operating system VM templates advertised in the Library.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct OsVmTemplate {
    pub(crate) id: &'static str,
    pub(crate) name: &'static str,
    pub(crate) badge: &'static str,
    pub(crate) image: &'static str,
    pub(crate) default_name: &'static str,
    pub(crate) user: &'static str,
    pub(crate) vcpus: &'static str,
    pub(crate) memory_mib: &'static str,
    pub(crate) size_gib: &'static str,
    pub(crate) summary: &'static str,
}

pub(crate) const OS_VM_TEMPLATES: [OsVmTemplate; 3] = [
    OsVmTemplate {
        id: "debian-13",
        name: "Debian 13 (Trixie)",
        badge: "DE",
        image: "default/debian-13",
        default_name: "debian-vm",
        user: "debian",
        vcpus: "2",
        memory_mib: "1024",
        size_gib: "10",
        summary: "Minimal Debian 13 cloud server VM with virtio-net, cloud-init SSH, and persistent XFS boot disk.",
    },
    OsVmTemplate {
        id: "ubuntu-24.04",
        name: "Ubuntu 24.04 LTS (Noble)",
        badge: "UB",
        image: "default/ubuntu-24.04",
        default_name: "ubuntu-vm",
        user: "ubuntu",
        vcpus: "2",
        memory_mib: "1024",
        size_gib: "10",
        summary: "Ubuntu 24.04 LTS Server cloud VM with cloud-init SSH, systemd, and persistent XFS boot disk.",
    },
    OsVmTemplate {
        id: "fedora-41",
        name: "Fedora 41 Cloud",
        badge: "FE",
        image: "default/fedora-41",
        default_name: "fedora-vm",
        user: "fedora",
        vcpus: "2",
        memory_mib: "1024",
        size_gib: "10",
        summary: "Fedora 41 Cloud Base VM with SELinux enforcing, cloud-init SSH, and persistent XFS boot disk.",
    },
];

pub(crate) fn os_vm_template(id: &str) -> Option<&'static OsVmTemplate> {
    OS_VM_TEMPLATES.iter().find(|t| t.id == id)
}

#[component]
pub(crate) fn Create(noun: String) -> Element {
    let feed = use_context::<Feed>();
    if !feed.whole {
        match noun.as_str() {
            "vm" => return rsx! { LiveCreateVm { template: None } },
            "volume" => return rsx! { LiveCreateVolume {} },
            "network" => return rsx! { LiveCreateNetwork {} },
            _ => {}
        }
    }
    rsx! { SampleCreate { noun } }
}

/// Pre-filled Create VM wizard launched from an OS VM entry in the Library.
#[component]
pub(crate) fn CreateVmTemplate(template: String) -> Element {
    let feed = use_context::<Feed>();
    if !feed.whole {
        return rsx! { LiveCreateVm { template: Some(template) } };
    }
    rsx! { SampleCreate { noun: "vm".to_string() } }
}

/// Live VM creation form submitting `ninelives:vm/create@1` through `VmActor`.
#[component]
fn LiveCreateVm(#[props(default)] template: Option<String>) -> Element {
    let feed = use_context::<Feed>();
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_send = first.cluster.read().is_some();

    let preset = template.as_deref().and_then(os_vm_template);
    let mut name = use_signal(|| {
        preset
            .map(|t| t.default_name.to_string())
            .unwrap_or_else(|| "app-vm".to_string())
    });
    let mut vcpus = use_signal(|| {
        preset
            .map(|t| t.vcpus.to_string())
            .unwrap_or_else(|| "2".to_string())
    });
    let mut memory_mib = use_signal(|| {
        preset
            .map(|t| t.memory_mib.to_string())
            .unwrap_or_else(|| "1024".to_string())
    });
    let mut disk_mode = use_signal(|| "new".to_string());
    let mut size_gib = use_signal(|| {
        preset
            .map(|t| t.size_gib.to_string())
            .unwrap_or_else(|| "10".to_string())
    });
    let mut image = use_signal(|| preset.map(|t| t.image.to_string()).unwrap_or_default());
    let mut vol_name = use_signal(String::new);
    let mut existing_vol = use_signal(String::new);
    let mut network = use_signal(String::new);
    let mut network_touched = use_signal(|| false);
    let mut address = use_signal(String::new);
    let mut user = use_signal(|| {
        preset
            .map(|t| t.user.to_string())
            .unwrap_or_else(|| "ops".to_string())
    });
    let mut ssh_key = use_signal(default_desktop_ssh_key);
    let mut machine = use_signal(String::new);
    let mut priority = use_signal(|| "normal".to_string());
    let mut grace_s = use_signal(|| "60".to_string());
    let mut start_now = use_signal(|| true);
    let mut show_fx = use_signal(|| false);
    let mut form_err = use_signal(|| None::<String>);

    let (volumes, attached_volumes): (Vec<String>, Vec<(String, String)>) = feed
        .volumes
        .read()
        .value()
        .map(|k| {
            let names = k.volumes.iter().map(|v| v.name.clone()).collect();
            let attached = k
                .volumes
                .iter()
                .filter_map(|v| {
                    let rec = v.record.as_ref().ok()?;
                    let vm = rec.vm.as_ref()?;
                    Some((v.name.clone(), vm.clone()))
                })
                .collect();
            (names, attached)
        })
        .unwrap_or_default();
    let networks: Vec<String> = feed
        .networks
        .read()
        .value()
        .map(|k| k.networks.iter().map(|n| n.name.clone()).collect())
        .unwrap_or_default();
    let uploaded_images: Option<Vec<String>> = feed.images.read().value().map(|imgs| {
        imgs.iter()
            .filter(|i| i.uploaded() && i.is_disk())
            .map(|i| i.name.clone())
            .collect()
    });
    let os_disk_images: Vec<String> = uploaded_images
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|name| !name.starts_with("system/app-") && name.as_str() != "system/nl-runner")
        .cloned()
        .collect();
    let effective_network = if *network_touched.read() {
        network.read().clone()
    } else if network.read().is_empty() {
        networks.first().cloned().unwrap_or_default()
    } else {
        network.read().clone()
    };
    let hosts: Vec<Host> = feed.machines.read().value().cloned().unwrap_or_default();
    let machines: Vec<String> = hosts.iter().map(|m| m.id.clone()).collect();
    let existing_vms: Vec<String> = {
        let p = feed.placed.read();
        let r = feed.runs.read();
        crate::vms::joined(p.value(), r.value())
            .into_iter()
            .map(|vm| vm.name)
            .collect()
    };

    let preview = vm_create_preview(
        &VmCreateDraft {
            name: &name.read(),
            vcpus: &vcpus.read(),
            memory_mib: &memory_mib.read(),
            disk_mode: &disk_mode.read(),
            size_gib: &size_gib.read(),
            image: &image.read(),
            vol_name: &vol_name.read(),
            existing_vol: &existing_vol.read(),
            network: &effective_network,
            address: &address.read(),
            user: &user.read(),
            ssh_key: &ssh_key.read(),
            machine: &machine.read(),
            priority: &priority.read(),
            grace_s: &grace_s.read(),
            start: *start_now.read(),
        },
        &hosts,
        &existing_vms,
        &attached_volumes,
        uploaded_images.as_deref(),
    );

    let img_trimmed = image.read().trim().to_string();
    let missing_image_cmd: Option<(String, String)> = if *disk_mode.read() == "new"
        && !img_trimmed.is_empty()
        && uploaded_images
            .as_deref()
            .is_some_and(|known| !known.iter().any(|k| k == &img_trimmed))
    {
        let cmd = match OS_VM_TEMPLATES.iter().find(|t| t.image == img_trimmed) {
            Some(tpl) => format!("tools/cluster.sh seed-os {}", tpl.id),
            None => format!("fx image upload <file.qcow2> --name {img_trimmed} --kind disk"),
        };
        Some((img_trimmed.clone(), cmd))
    } else {
        None
    };

    let last = actor.last.read().clone();
    let vm_name_trimmed = name.read().trim().to_string();
    let asking = actor.asking();
    let ready_form = preview.form.clone();
    let first_blocker = preview.blockers.first().cloned();
    let can_submit = can_send && !asking && ready_form.is_some();

    let submit = move |_| {
        let Some(form) = ready_form.clone() else {
            form_err.set(first_blocker.clone());
            return;
        };
        form_err.set(None);
        actor.send.call(VmAsk::Create(form));
    };

    rsx! {
        PageHead {
            title: "Create virtual machine".to_string(),
            lede: "Submits ninelives:vm/create@1 through admission and vm-placement.".to_string(),
            actions: rsx! {
                Link { class: "btn", to: Route::Resources { noun: "vm".to_string() }, "All virtual machines" }
            },
        }
        if let Some((missing_name, seed_cmd)) = missing_image_cmd {
            div { class: "callout", role: "status", style: "margin-bottom:var(--space-3)",
                div { style: "display:flex;flex-direction:column;gap:var(--space-2)",
                    div {
                        span { class: "strong", "Image {missing_name} is not uploaded to this cluster yet. " }
                        "Import it once in your terminal — this page updates automatically as soon as the upload finishes:"
                    }
                    div { class: "fx-inline",
                        code { class: "mono xs", "{seed_cmd}" }
                        crate::copy::CopyButton {
                            text: seed_cmd,
                            compact: true,
                            aria_label: Some("Copy image import command".to_string()),
                        }
                        button {
                            class: "btn",
                            onclick: move |_| image.set(String::new()),
                            "Use blank disk instead"
                        }
                    }
                }
            }
        }
        if let Some(err) = form_err() {
            div { class: "callout", role: "status", style: "margin-bottom:var(--space-3)",
                span { class: "strong", "Check the form. " }
                "{err}"
            }
        }
        if let Some(last) = &last {
            if last.is_of(&place, &vm_name_trimmed) {
                match &last.outcome {
                    VmOutcome::Asking => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "Submitting vm/create for {vm_name_trimmed}…" }
                            " Waiting for admission and vm-placement."
                        }
                    },
                    VmOutcome::Done { title, detail, decision } => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail} "
                            Link {
                                class: "mono",
                                to: Route::Resource { noun: "vm".to_string(), name: vm_name_trimmed.clone() },
                                "Open {vm_name_trimmed}"
                            }
                            if let Some(dec) = decision {
                                " · "
                                Link { class: "mono", to: Route::Why { from: dec.clone() }, "{dec}" }
                            }
                        }
                    },
                    VmOutcome::Refused { title, detail, decision } => rsx! {
                        div { class: "callout", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                            if let Some(dec) = decision {
                                " "
                                Link { class: "mono", to: Route::Why { from: dec.clone() }, "{dec}" }
                            }
                        }
                    },
                    VmOutcome::Error { title, detail } => rsx! {
                        div { class: "callout", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                        }
                    },
                }
            }
        }
        div { class: "cols cols-even",
            Panel { title: "Compute & Boot Disk".to_string(),
                div { class: "kv",
                    label { r#for: "vm-name", class: "muted", "VM name" }
                    input {
                        id: "vm-name",
                        class: "input mono",
                        value: "{name}",
                        placeholder: "web-1",
                        oninput: move |e| name.set(e.value()),
                    }
                    label { r#for: "vm-vcpus", class: "muted", "vCPUs" }
                    input {
                        id: "vm-vcpus",
                        class: "input mono",
                        r#type: "number",
                        min: "1",
                        max: "64",
                        value: "{vcpus}",
                        oninput: move |e| vcpus.set(e.value()),
                    }
                    label { r#for: "vm-mem", class: "muted", "Memory (MiB)" }
                    input {
                        id: "vm-mem",
                        class: "input mono",
                        r#type: "number",
                        min: "128",
                        step: "128",
                        value: "{memory_mib}",
                        oninput: move |e| memory_mib.set(e.value()),
                    }
                    label { r#for: "vm-disk-mode", class: "muted", "Boot disk" }
                    select {
                        id: "vm-disk-mode",
                        class: "input",
                        onchange: move |e| disk_mode.set(e.value()),
                        option { value: "new", selected: *disk_mode.read() == "new", "Allocate new volume" }
                        option { value: "existing", selected: *disk_mode.read() == "existing", "Use existing volume" }
                    }
                    if *disk_mode.read() == "new" {
                        label { r#for: "vm-gib", class: "muted", "Size (GiB)" }
                        input {
                            id: "vm-gib",
                            class: "input mono",
                            r#type: "number",
                            min: "1",
                            value: "{size_gib}",
                            oninput: move |e| size_gib.set(e.value()),
                        }
                        if !os_disk_images.is_empty() {
                            label { r#for: "vm-image-pick", class: "muted", "Uploaded images" }
                            select {
                                id: "vm-image-pick",
                                class: "input mono",
                                onchange: move |e| image.set(e.value()),
                                option { value: "", selected: image.read().trim().is_empty(), "Blank boot disk (no image)" }
                                for img_name in os_disk_images.iter() {
                                    option { key: "{img_name}", value: "{img_name}", selected: image.read().trim() == img_name.as_str(), "{img_name}" }
                                }
                            }
                        }
                        label { r#for: "vm-image", class: "muted", "Image (optional)" }
                        input {
                            id: "vm-image",
                            class: "input mono",
                            value: "{image}",
                            placeholder: "default/debian-13 (or blank for empty disk)",
                            oninput: move |e| image.set(e.value()),
                        }
                        label { r#for: "vm-volname", class: "muted", "Volume name (optional)" }
                        input {
                            id: "vm-volname",
                            class: "input mono",
                            value: "{vol_name}",
                            placeholder: "auto-named if blank",
                            oninput: move |e| vol_name.set(e.value()),
                        }
                    } else {
                        label { r#for: "vm-exvol", class: "muted", "Existing volume" }
                        if volumes.is_empty() {
                            input {
                                id: "vm-exvol",
                                class: "input mono",
                                value: "{existing_vol}",
                                placeholder: "demo-os",
                                oninput: move |e| existing_vol.set(e.value()),
                            }
                        } else {
                            select {
                                id: "vm-exvol",
                                class: "input mono",
                                onchange: move |e| existing_vol.set(e.value()),
                                option { value: "", "Select a volume…" }
                                for v in volumes.iter() {
                                    option { key: "{v}", value: "{v}", selected: *existing_vol.read() == *v, "{v}" }
                                }
                            }
                        }
                    }
                }
            }
            Panel { title: "Network, Access & High Availability".to_string(),
                div { class: "kv",
                    label { r#for: "vm-net", class: "muted", "Network" }
                    if networks.is_empty() {
                        input {
                            id: "vm-net",
                            class: "input mono",
                            value: "{effective_network}",
                            placeholder: "optional (e.g. app-net)",
                            oninput: move |e| {
                                network_touched.set(true);
                                network.set(e.value());
                            },
                        }
                    } else {
                        select {
                            id: "vm-net",
                            class: "input mono",
                            onchange: move |e| {
                                network_touched.set(true);
                                network.set(e.value());
                            },
                            option { value: "", selected: effective_network.is_empty(), "No network card" }
                            for n in networks.iter() {
                                option { key: "{n}", value: "{n}", selected: effective_network == *n, "{n}" }
                            }
                        }
                    }
                    label { r#for: "vm-ip", class: "muted", "Static IPv4 (optional)" }
                    input {
                        id: "vm-ip",
                        class: "input mono",
                        value: "{address}",
                        placeholder: "auto from pool",
                        oninput: move |e| address.set(e.value()),
                    }
                    label { r#for: "vm-user", class: "muted", "Cloud-init user" }
                    input {
                        id: "vm-user",
                        class: "input mono",
                        value: "{user}",
                        placeholder: "ops",
                        oninput: move |e| user.set(e.value()),
                    }
                    label { r#for: "vm-ssh", class: "muted", "SSH public key" }
                    textarea {
                        id: "vm-ssh",
                        class: "input mono",
                        rows: 2,
                        value: "{ssh_key}",
                        placeholder: "ssh-ed25519 AAAA…",
                        oninput: move |e| ssh_key.set(e.value()),
                    }
                    label { r#for: "vm-machine", class: "muted", "Placement host" }
                    select {
                        id: "vm-machine",
                        class: "input mono",
                        onchange: move |e| machine.set(e.value()),
                        option { value: "", selected: machine.read().is_empty(), "Automatic (HA eligible)" }
                        for m in machines.iter() {
                            option { key: "{m}", value: "{m}", selected: *machine.read() == *m, "{m}" }
                        }
                    }
                    label { r#for: "vm-prio", class: "muted", "HA priority" }
                    select {
                        id: "vm-prio",
                        class: "input",
                        onchange: move |e| priority.set(e.value()),
                        for p in ["critical", "high", "normal", "low"] {
                            option { key: "{p}", value: "{p}", selected: *priority.read() == p, "{p}" }
                        }
                    }
                    if machine.read().is_empty() {
                        label { r#for: "vm-grace", class: "muted", "Failover grace (s)" }
                        input {
                            id: "vm-grace",
                            class: "input mono",
                            r#type: "number",
                            min: "0",
                            max: "86400",
                            value: "{grace_s}",
                            oninput: move |e| grace_s.set(e.value()),
                        }
                    }
                    label { r#for: "vm-start", class: "muted", "Start after creation" }
                    input {
                        id: "vm-start",
                        r#type: "checkbox",
                        checked: *start_now.read(),
                        onchange: move |e| start_now.set(e.checked()),
                    }
                }
            }
        }
        Panel {
            title: "Review & admission preview".to_string(),
            meta: "ninelives:vm/create@1".to_string(),
            dl { class: "kv",
                dt { "Pre-flight verdict" }
                dd {
                    if !preview.blockers.is_empty() {
                        span { class: "chip danger", "would be refused" }
                        span { class: "xs muted", " Fix the issues below before submitting." }
                    } else if !preview.warnings.is_empty() {
                        span { class: "chip warn", "review warnings" }
                        span { class: "xs muted", " Valid request; check placement warnings below. Admission decides on the cluster." }
                    } else {
                        span { class: "chip ok", "ready to submit" }
                        span { class: "xs muted", " Passes client-side and cluster pre-flight checks. Admission and vm-placement decide on the cluster." }
                    }
                }
                dt { "Same as" }
                dd {
                    div { class: "fx-inline",
                        code { class: "mono xs", style: "overflow-wrap:anywhere", "{preview.command}" }
                        crate::copy::CopyButton {
                            text: preview.command.clone(),
                            compact: true,
                            aria_label: Some("Copy fx vm create command".to_string()),
                        }
                    }
                }
                dt { "Request" }
                dd {
                    crate::copy::CodeBlock {
                        code: preview.request_json.clone(),
                        aria_label: Some("Copy admission request JSON".to_string()),
                    }
                }
            }
            if !preview.blockers.is_empty() {
                ul { class: "plain", style: "margin-top:var(--space-3)",
                    for issue in preview.blockers.iter() {
                        li { key: "b-{issue}", class: "xs bad", "• {issue}" }
                    }
                }
            }
            if !preview.warnings.is_empty() {
                ul { class: "plain", style: "margin-top:var(--space-2)",
                    for note in preview.warnings.iter() {
                        li { key: "w-{note}", class: "xs warn", "• {note}" }
                    }
                }
            }
            div { class: "actions", style: "margin-top:var(--space-3)",
                button {
                    class: if can_submit { "btn primary" } else { "btn off" },
                    disabled: !can_submit,
                    onclick: submit,
                    if asking { "Submitting…" } else { "Create virtual machine" }
                }
                button {
                    r#type: "button",
                    class: if show_fx() { "btn on" } else { "btn" },
                    onclick: move |_| show_fx.toggle(),
                    if show_fx() { "Hide fx command" } else { ">_ Equivalent fx command" }
                }
                if !can_send {
                    span { class: "xs muted", "Connect to a cluster in the desktop app to submit." }
                }
            }
            if show_fx() {
                {
                    let vm_n = if vm_name_trimmed.is_empty() {
                        "my-vm".to_string()
                    } else {
                        vm_name_trimmed.clone()
                    };
                    let mut fx_cmd = format!(
                        "fx vm create {vm_n} --vcpus {} --memory {}",
                        vcpus.read().trim(),
                        memory_mib.read().trim(),
                    );
                    let net_s = network.read().trim().to_string();
                    if !net_s.is_empty() {
                        fx_cmd.push_str(&format!(" --network {net_s}"));
                    }
                    let img_s = image.read().trim().to_string();
                    if !img_s.is_empty() && *disk_mode.read() == "new" {
                        fx_cmd.push_str(&format!(" --image {img_s} --disk-size {}G", size_gib.read().trim()));
                    } else if *disk_mode.read() == "existing" {
                        let ev = existing_vol.read().trim().to_string();
                        if !ev.is_empty() {
                            fx_cmd.push_str(&format!(" --volume {ev}"));
                        }
                    }
                    let host_s = machine.read().trim().to_string();
                    if !host_s.is_empty() {
                        fx_cmd.push_str(&format!(" --machine {host_s}"));
                    }
                    if *start_now.read() {
                        fx_cmd.push_str(&format!(" && fx vm start {vm_n}"));
                    }
                    rsx! {
                        div { class: "gcp-fx-panel",
                            div { class: "xs strong", "Equivalent fx CLI command" }
                            crate::copy::CodeBlock {
                                code: fx_cmd,
                                aria_label: Some("Copy equivalent fx vm create command".to_string()),
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Pre-fills the Create VM SSH public key field from the user's `~/.ssh/*.pub`
/// on desktop (when present and valid), so newly created OS VMs accept SSH out
/// of the box without manual copy-paste.
fn default_desktop_ssh_key() -> String {
    #[cfg(all(feature = "desktop", not(test)))]
    {
        if let Some(home) = std::env::var_os("HOME") {
            let ssh_dir = std::path::PathBuf::from(home).join(".ssh");
            for file in ["id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub"] {
                if let Ok(raw) = std::fs::read_to_string(ssh_dir.join(file)) {
                    let line = raw.lines().next().unwrap_or("").trim();
                    if (line.starts_with("ssh-") || line.starts_with("ecdsa-"))
                        && line.len() <= 2048
                    {
                        return line.to_string();
                    }
                }
            }
        }
    }
    String::new()
}

/// Live volume creation form submitting `ninelives:volume/create@1` through `VmActor`.
#[component]
fn LiveCreateVolume() -> Element {
    let feed = use_context::<Feed>();
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_send = first.cluster.read().is_some();

    let mut name = use_signal(|| "data-vol".to_string());
    let mut size_gib = use_signal(|| "20".to_string());
    let mut copies = use_signal(|| "1".to_string());
    let mut source_mode = use_signal(|| "blank".to_string());
    let mut image = use_signal(String::new);
    let mut from_snap = use_signal(String::new);
    let mut machine = use_signal(String::new);
    let mut storage = use_signal(String::new);
    let mut lun = use_signal(String::new);
    let mut form_err = use_signal(|| None::<String>);

    let machines: Vec<String> = feed
        .machines
        .read()
        .value()
        .map(|h| h.iter().map(|m| m.id.clone()).collect())
        .unwrap_or_default();
    let storage_boxes: Vec<crate::volumes::kept::StorageBox> = feed
        .volumes
        .read()
        .value()
        .map(|k| k.boxes.clone())
        .unwrap_or_default();
    let selected_box = {
        let sel = storage.read().trim().to_string();
        storage_boxes.iter().find(|b| b.name == sel).cloned()
    };
    let on_storage = selected_box.is_some() || !storage.read().trim().is_empty();
    let needs_lun = selected_box.as_ref().is_some_and(|b| b.needs_lun);

    let last = actor.last.read().clone();
    let vol_name_trimmed = name.read().trim().to_string();
    let asking = actor.asking();

    let cli_preview = {
        let mut cmd = format!(
            "fx volume create {} --size {}GiB",
            if vol_name_trimmed.is_empty() {
                "<name>"
            } else {
                &vol_name_trimmed
            },
            size_gib.read().trim()
        );
        if on_storage {
            cmd.push_str(&format!(" --storage {}", storage.read().trim()));
            if needs_lun && !lun.read().trim().is_empty() {
                cmd.push_str(&format!(" --lun {}", lun.read().trim()));
            }
        } else {
            if copies.read().trim() == "2" {
                cmd.push_str(" --copies 2");
            }
            if *source_mode.read() == "image" && !image.read().trim().is_empty() {
                cmd.push_str(&format!(" --image {}", image.read().trim()));
            } else if *source_mode.read() == "snapshot" && !from_snap.read().trim().is_empty() {
                cmd.push_str(&format!(" --from {}", from_snap.read().trim()));
            }
            if !machine.read().trim().is_empty() {
                cmd.push_str(&format!(" --machine {}", machine.read().trim()));
            }
        }
        cmd
    };

    let submit = move |_| {
        let Ok(gib) = size_gib.read().trim().parse::<u32>() else {
            form_err.set(Some(
                "Size must be a whole number of GiB (1–65536).".to_string(),
            ));
            return;
        };
        let storage_val = storage.read().trim().to_string();
        let storage_opt = (!storage_val.is_empty()).then_some(storage_val);
        let parsed_lun = if storage_opt.is_some() && needs_lun {
            match lun.read().trim().parse::<u16>() {
                Ok(n) if n < (1 << 14) => Some(n),
                _ => {
                    form_err.set(Some(
                        "iSCSI volumes require a LUN number between 0 and 16383.".to_string(),
                    ));
                    return;
                }
            }
        } else {
            None
        };
        let parsed_copies = if storage_opt.is_some() {
            1
        } else {
            match copies.read().trim().parse::<u8>() {
                Ok(c) => c,
                Err(_) => {
                    form_err.set(Some("Copies must be 1 or 2.".to_string()));
                    return;
                }
            }
        };
        let img = if storage_opt.is_none() && *source_mode.read() == "image" {
            let v = image.read().trim().to_string();
            if v.is_empty() {
                form_err.set(Some(
                    "Enter an image name (for example system/ubuntu).".to_string(),
                ));
                return;
            }
            Some(v)
        } else {
            None
        };
        let snap = if storage_opt.is_none() && *source_mode.read() == "snapshot" {
            let v = from_snap.read().trim().to_string();
            if v.is_empty() {
                form_err.set(Some(
                    "Enter a source snapshot (volume/snapshot).".to_string(),
                ));
                return;
            }
            Some(v)
        } else {
            None
        };
        let machine_opt = if storage_opt.is_none() && !machine.read().trim().is_empty() {
            Some(machine.read().trim().to_string())
        } else {
            None
        };
        form_err.set(None);
        actor.send.call(VmAsk::VolumeCreate(CreateVolumeForm {
            name: name.read().trim().to_string(),
            size_gib: gib,
            copies: parsed_copies,
            image: img,
            from: snap,
            machine: machine_opt,
            storage: storage_opt,
            lun: parsed_lun,
        }));
    };

    rsx! {
        PageHead {
            title: "Create volume".to_string(),
            lede: "Submits ninelives:volume/create@1 through admission and vm-placement.".to_string(),
            actions: rsx! {
                Link { class: "btn", to: Route::Resources { noun: "volume".to_string() }, "All volumes" }
            },
        }
        if let Some(err) = form_err() {
            div { class: "callout", role: "status", style: "margin-bottom:var(--space-3)",
                span { class: "strong", "Check the form. " }
                "{err}"
            }
        }
        if let Some(last) = &last {
            if last.is_of(&place, &vol_name_trimmed) {
                match &last.outcome {
                    VmOutcome::Asking => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "Submitting volume/create for {vol_name_trimmed}…" }
                            " Waiting for admission and vm-placement."
                        }
                    },
                    VmOutcome::Done { title, detail, decision } => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail} "
                            Link {
                                class: "mono",
                                to: Route::Resource { noun: "volume".to_string(), name: vol_name_trimmed.clone() },
                                "Open /r/volume/{vol_name_trimmed}"
                            }
                            if let Some(from) = decision {
                                " · "
                                Link { class: "mono", to: Route::Why { from: from.clone() }, "{from}" }
                            }
                        }
                    },
                    VmOutcome::Refused { title, detail, decision } => rsx! {
                        div { class: "callout", role: "alert", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                            if let Some(from) = decision {
                                " "
                                Link { class: "mono", to: Route::Why { from: from.clone() }, "{from}" }
                            }
                        }
                    },
                    VmOutcome::Error { title, detail } => rsx! {
                        div { class: "callout", role: "alert", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                        }
                    },
                }
            }
        }
        div { class: "cols-even",
            Panel { title: "Volume settings".to_string(),
                div { class: "kv",
                    label { r#for: "vol-name", class: "muted", "Name" }
                    input {
                        id: "vol-name",
                        class: "input mono",
                        value: "{name}",
                        placeholder: "data-vol",
                        oninput: move |e| name.set(e.value()),
                    }
                    label { r#for: "vol-size", class: "muted", "Size (GiB)" }
                    input {
                        id: "vol-size",
                        class: "input mono",
                        r#type: "number",
                        min: "1",
                        max: "65536",
                        value: "{size_gib}",
                        oninput: move |e| size_gib.set(e.value()),
                    }
                    if !storage_boxes.is_empty() {
                        label { r#for: "vol-storage", class: "muted", "Storage backend" }
                        select {
                            id: "vol-storage",
                            class: "input mono",
                            onchange: move |e| storage.set(e.value()),
                            option { value: "", selected: storage.read().is_empty(), "Cluster machine (local or replicated)" }
                            for b in storage_boxes.iter() {
                                option {
                                    key: "{b.name}",
                                    value: "{b.name}",
                                    selected: *storage.read() == b.name,
                                    "{b.name} ({b.kind})"
                                }
                            }
                        }
                    }
                    if needs_lun {
                        label { r#for: "vol-lun", class: "muted", "iSCSI LUN" }
                        input {
                            id: "vol-lun",
                            class: "input mono",
                            r#type: "number",
                            min: "0",
                            max: "16383",
                            placeholder: "0",
                            value: "{lun}",
                            oninput: move |e| lun.set(e.value()),
                        }
                    }
                    if !on_storage {
                        label { r#for: "vol-copies", class: "muted", "Durability" }
                        select {
                            id: "vol-copies",
                            class: "input",
                            onchange: move |e| copies.set(e.value()),
                            option { value: "1", selected: *copies.read() == "1", "1 copy (local NVMe/disk)" }
                            option { value: "2", selected: *copies.read() == "2", "2 copies (replicated across two hosts)" }
                        }
                        label { r#for: "vol-source", class: "muted", "Initial contents" }
                        select {
                            id: "vol-source",
                            class: "input",
                            onchange: move |e| source_mode.set(e.value()),
                            option { value: "blank", selected: *source_mode.read() == "blank", "Blank volume" }
                            option { value: "image", selected: *source_mode.read() == "image", "Copy from cluster image" }
                            option { value: "snapshot", selected: *source_mode.read() == "snapshot", "Clone from volume snapshot" }
                        }
                        if *source_mode.read() == "image" {
                            label { r#for: "vol-image", class: "muted", "Image" }
                            input {
                                id: "vol-image",
                                class: "input mono",
                                value: "{image}",
                                placeholder: "system/ubuntu-24.04",
                                oninput: move |e| image.set(e.value()),
                            }
                        }
                        if *source_mode.read() == "snapshot" {
                            label { r#for: "vol-snap", class: "muted", "Source snapshot" }
                            input {
                                id: "vol-snap",
                                class: "input mono",
                                value: "{from_snap}",
                                placeholder: "pgdata/before-upgrade",
                                oninput: move |e| from_snap.set(e.value()),
                            }
                        }
                        label { r#for: "vol-machine", class: "muted", "Placement host" }
                        select {
                            id: "vol-machine",
                            class: "input mono",
                            onchange: move |e| machine.set(e.value()),
                            option { value: "", selected: machine.read().is_empty(), "Automatic (scheduler picks host)" }
                            for m in machines.iter() {
                                option { key: "{m}", value: "{m}", selected: *machine.read() == *m, "{m}" }
                            }
                        }
                    }
                }
            }
            Panel { title: "What will be asked for".to_string(),
                p { class: "muted", style: "margin-top:0",
                    "One typed request to admission, settled by vm-placement. Equivalent CLI command:"
                }
                pre { class: "code", "{cli_preview}" }
                div { class: "actions", style: "margin-top:var(--space-3)",
                    button {
                        class: if can_send && !asking { "btn primary" } else { "btn off" },
                        disabled: !can_send || asking,
                        onclick: submit,
                        if asking { "Submitting…" } else { "Create volume" }
                    }
                }
            }
        }
    }
}

/// Live network creation form submitting `ninelives:network/create@1` through `VmActor`.
#[component]
fn LiveCreateNetwork() -> Element {
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let feed = use_context::<Feed>();
    let first = use_context::<connect::First>();
    let can_send = first.cluster.read().is_some();

    let (default_name, default_vlan, default_octet) = {
        let nets = feed.networks.read();
        let used_names: std::collections::BTreeSet<String> = nets
            .value()
            .map(|n| n.networks.iter().map(|e| e.name.clone()).collect())
            .unwrap_or_default();
        let used_vlans: std::collections::BTreeSet<u64> = nets
            .value()
            .map(|n| {
                n.networks
                    .iter()
                    .filter_map(|e| e.record.as_ref().ok().map(|r| r.vlan))
                    .collect()
            })
            .unwrap_or_default();
        let used_subnets: std::collections::BTreeSet<String> = nets
            .value()
            .map(|n| {
                n.networks
                    .iter()
                    .filter_map(|e| e.record.as_ref().ok().map(|r| r.subnet.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let pick_name = if !used_names.contains("app-net") {
            "app-net".to_string()
        } else {
            (1u16..100)
                .map(|i| format!("lab-{i}"))
                .find(|candidate| !used_names.contains(candidate))
                .unwrap_or_else(|| "lab".to_string())
        };
        let pick_vlan = (120u64..=4094)
            .find(|v| !used_vlans.contains(v))
            .unwrap_or(120) as u16;
        let pick_octet = (20u8..=250)
            .find(|o| !used_subnets.contains(&format!("10.{o}.0.0/24")))
            .unwrap_or(20);
        (pick_name, pick_vlan, pick_octet)
    };

    let mut name = use_signal(move || default_name);
    // Plain-English mode: "vlan" (default, host-reachable), "tunnel" (cluster-internal only), or "lan".
    let mut mode = use_signal(|| "vlan".to_string());
    let mut subnet = use_signal(move || format!("10.{default_octet}.0.0/24"));
    let mut pool_first = use_signal(move || format!("10.{default_octet}.0.10"));
    let mut pool_last = use_signal(move || format!("10.{default_octet}.0.250"));
    let mut gateway = use_signal(move || format!("10.{default_octet}.0.1"));
    let mut dns = use_signal(String::new);
    let mut vlan = use_signal(move || default_vlan.to_string());
    let mut form_err = use_signal(|| None::<String>);

    let last = actor.last.read().clone();
    let net_name_trimmed = name.read().trim().to_string();
    let asking = actor.asking();
    let cur_mode = mode.read().clone();
    let api_kind = if cur_mode == "lan" { "lan" } else { "private" };

    let cli_preview = {
        let mut cmd = format!(
            "fx network create {} {} --subnet {} --pool {}-{}",
            if net_name_trimmed.is_empty() {
                "<name>"
            } else {
                &net_name_trimmed
            },
            if cur_mode == "lan" {
                "--lan"
            } else {
                "--private"
            },
            subnet.read().trim(),
            pool_first.read().trim(),
            pool_last.read().trim(),
        );
        if !gateway.read().trim().is_empty() {
            cmd.push_str(&format!(" --gateway {}", gateway.read().trim()));
        }
        for d in dns
            .read()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cmd.push_str(&format!(" --dns {d}"));
        }
        if cur_mode == "vlan" && !vlan.read().trim().is_empty() {
            cmd.push_str(&format!(" --vlan {}", vlan.read().trim()));
        }
        cmd
    };

    let submit = move |_| {
        let m = mode.read().clone();
        let parsed_vlan = if m == "vlan" {
            match vlan.read().trim().parse::<u16>() {
                Ok(v) if (1..=4094).contains(&v) => Some(v),
                _ => {
                    form_err.set(Some(
                        "VLAN ID must be a whole number from 1 to 4094 (for example 120)."
                            .to_string(),
                    ));
                    return;
                }
            }
        } else {
            None
        };
        let dns_list: Vec<String> = dns
            .read()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        form_err.set(None);
        actor.send.call(VmAsk::NetworkCreate(CreateNetworkForm {
            name: name.read().trim().to_string(),
            kind: if m == "lan" {
                "lan".to_string()
            } else {
                "private".to_string()
            },
            subnet: subnet.read().trim().to_string(),
            pool_first: pool_first.read().trim().to_string(),
            pool_last: pool_last.read().trim().to_string(),
            gateway: (!gateway.read().trim().is_empty()).then(|| gateway.read().trim().to_string()),
            dns: dns_list,
            vlan: parsed_vlan,
        }));
    };

    rsx! {
        PageHead {
            title: "Create network".to_string(),
            lede: "Submits ninelives:network/create@1 through admission and ipam.".to_string(),
            actions: rsx! {
                Link { class: "btn", to: Route::Resources { noun: "network".to_string() }, "All networks" }
            },
        }
        if let Some(err) = form_err() {
            div { class: "callout", role: "status", style: "margin-bottom:var(--space-3)",
                span { class: "strong", "Check the form. " }
                "{err}"
            }
        }
        if let Some(last) = &last {
            if last.is_of(&place, &net_name_trimmed) {
                match &last.outcome {
                    VmOutcome::Asking => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "Submitting network/create for {net_name_trimmed}…" }
                            " Waiting for admission and ipam."
                        }
                    },
                    VmOutcome::Done { title, detail, decision } => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail} "
                            Link {
                                class: "mono",
                                to: Route::Resource { noun: "network".to_string(), name: net_name_trimmed.clone() },
                                "Open /r/network/{net_name_trimmed}"
                            }
                            if let Some(from) = decision {
                                " · "
                                Link { class: "mono", to: Route::Why { from: from.clone() }, "{from}" }
                            }
                        }
                    },
                    VmOutcome::Refused { title, detail, decision } => rsx! {
                        div { class: "callout", role: "alert", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                            if let Some(from) = decision {
                                " "
                                Link { class: "mono", to: Route::Why { from: from.clone() }, "{from}" }
                            }
                        }
                    },
                    VmOutcome::Error { title, detail } => rsx! {
                        div { class: "callout", role: "alert", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                        }
                    },
                }
            }
        }
        div { class: "cols-even",
            Panel { title: "Network settings".to_string(),
                div { class: "kv",
                    label { r#for: "net-name", class: "muted", "Name" }
                    input {
                        id: "net-name",
                        class: "input mono",
                        value: "{name}",
                        placeholder: "app-net",
                        oninput: move |e| name.set(e.value()),
                    }
                    label { r#for: "net-mode", class: "muted", "Reachability" }
                    select {
                        id: "net-mode",
                        class: "input",
                        onchange: move |e| mode.set(e.value()),
                        option {
                            value: "vlan",
                            selected: cur_mode == "vlan",
                            "VLAN — reachable from host / switch (recommended)"
                        }
                        option {
                            value: "tunnel",
                            selected: cur_mode == "tunnel",
                            "Private tunnel — cluster-internal only"
                        }
                        option {
                            value: "lan",
                            selected: cur_mode == "lan",
                            "LAN — shared host wire"
                        }
                    }
                    if cur_mode == "vlan" {
                        label { r#for: "net-vlan", class: "muted", "VLAN ID (1–4094)" }
                        input {
                            id: "net-vlan",
                            class: "input mono",
                            r#type: "number",
                            min: "1",
                            max: "4094",
                            value: "{vlan}",
                            placeholder: "120",
                            oninput: move |e| vlan.set(e.value()),
                        }
                    }
                    label { r#for: "net-subnet", class: "muted", "Subnet (CIDR)" }
                    input {
                        id: "net-subnet",
                        class: "input mono",
                        value: "{subnet}",
                        placeholder: "10.20.0.0/24",
                        oninput: move |e| subnet.set(e.value()),
                    }
                    label { r#for: "net-pool-first", class: "muted", "DHCP pool start" }
                    input {
                        id: "net-pool-first",
                        class: "input mono",
                        value: "{pool_first}",
                        placeholder: "10.20.0.10",
                        oninput: move |e| pool_first.set(e.value()),
                    }
                    label { r#for: "net-pool-last", class: "muted", "DHCP pool end" }
                    input {
                        id: "net-pool-last",
                        class: "input mono",
                        value: "{pool_last}",
                        placeholder: "10.20.0.250",
                        oninput: move |e| pool_last.set(e.value()),
                    }
                    label { r#for: "net-gw", class: "muted", "Gateway (optional)" }
                    input {
                        id: "net-gw",
                        class: "input mono",
                        value: "{gateway}",
                        placeholder: "10.20.0.1",
                        oninput: move |e| gateway.set(e.value()),
                    }
                    label { r#for: "net-dns", class: "muted", "DNS servers (optional)" }
                    input {
                        id: "net-dns",
                        class: "input mono",
                        value: "{dns}",
                        placeholder: "1.1.1.1, 8.8.8.8",
                        oninput: move |e| dns.set(e.value()),
                    }
                }
                div {
                    class: if cur_mode == "tunnel" { "callout warn" } else { "callout calm" },
                    style: "margin-top:var(--space-3)",
                    match cur_mode.as_str() {
                        "vlan" => rsx! {
                            span { class: "strong", "Host-reachable 802.1Q VLAN: " }
                            "Tags guest traffic on the cluster switch so apps like OpenBao, Forgejo, and Caddy can be opened directly in your browser via Mission Control or "
                            span { class: "mono", "tools/cluster.sh forward" }
                            "."
                        },
                        "tunnel" => rsx! {
                            span { class: "strong", "Cluster-internal encrypted tunnel (VLAN ≥ 4096): " }
                            "Great for private backend traffic between VMs (such as a database), but isolated from your computer — pick "
                            span { class: "strong", "VLAN" }
                            " instead if you want browser or localhost access."
                        },
                        _ => rsx! {
                            span { class: "strong", "Shared host LAN (untagged): " }
                            "Bridges guests directly onto the physical host LAN. Requires an operator-configured LAN range."
                        },
                    }
                }
            }
            Panel { title: "What will be asked for".to_string(),
                p { class: "muted", style: "margin-top:0",
                    "One typed request to admission (kind: {api_kind}), settled by ipam. Equivalent CLI command:"
                }
                crate::copy::CodeBlock {
                    code: cli_preview,
                    aria_label: Some("Copy fx network create command".to_string()),
                }
                div { class: "actions", style: "margin-top:var(--space-3)",
                    button {
                        class: if can_send && !asking { "btn primary" } else { "btn off" },
                        disabled: !can_send || asking,
                        onclick: submit,
                        if asking { "Submitting…" } else { "Create network" }
                    }
                }
            }
        }
    }
}

#[component]
fn SampleCreate(noun: String) -> Element {
    let session = use_context::<Signal<Session>>();
    let all = plugins::sample();
    let found = plugins::by_noun(&all, &noun)
        .and_then(|(p, k)| Some((p.clone(), k.clone(), k.action("create")?.clone())));
    let fields = found
        .as_ref()
        .and_then(|(_, _, a)| wizard::schema(a.request))
        .unwrap_or_default();
    let mut values = use_signal({
        let fields = fields.clone();
        move || wizard::defaults(&fields)
    });
    let mut step = use_signal(|| 0usize);

    let Some((plugin, kind, create)) = found else {
        return rsx! {
            PageHead { title: "Create".to_string(), lede: "No enabled plugin can create this.".to_string() }
            Panel { title: "Not here".to_string(), p { "No enabled plugin declares a create action for “{noun}”." } }
        };
    };
    let steps: Vec<&'static str> = create.steps.to_vec();
    let last = steps.len().saturating_sub(1);
    let at = step().min(last);
    let current = steps.get(at).copied().unwrap_or("");
    let planning = step() > last;
    let s = session.read().clone();
    let may = s.may(&Act::Plugin {
        grant: create.grant.to_string(),
        object: wizard::object(kind.noun, &values.read()),
    });
    let checks = wizard::plan(
        &plugin,
        &fields,
        &values.read(),
        &data::machines(),
        &plugins::objects(),
        may,
    );
    let request = wizard::request(create.request, &fields, &values.read());

    rsx! {
        PageHead {
            title: format!("Create: {}", kind.plural),
            lede: format!("Each step is part of the {} request; Plan shows it and admission's answer before anything is sent.", create.request),
            actions: rsx! {
                Link { class: "btn", to: Route::Run {}, "Back to Run" }
            },
        }
        nav { class: "tabbar", "aria-label": "Steps",
            for (i , name) in steps.iter().copied().enumerate() {
                a {
                    key: "{name}",
                    href: "#",
                    class: if !planning && i == at { "on" } else { "" },
                    onclick: move |e| {
                        e.prevent_default();
                        step.set(i);
                    },
                    "{i.saturating_add(1)}. {capitalize(name)}"
                }
            }
            a {
                href: "#",
                class: if planning { "on" } else { "" },
                onclick: move |e| {
                    e.prevent_default();
                    step.set(steps.len());
                },
                "Plan"
            }
        }
        if planning {
            Panel { title: "Plan".to_string(), meta: format!("fx {} create", kind.noun),
                pre { class: "code", {request} }
                Scroll { label: "Admission checks",
                    table { class: "table dense",
                        tbody {
                            for c in checks.iter().cloned() {
                                tr { key: "{c.what}",
                                    td { "{c.what}" }
                                    td {
                                        match c.result {
                                            Ok(why) => rsx! {
                                                span { class: "chip ok", "ok" }
                                                span { class: "xs muted", " {why}" }
                                            },
                                            Err(why) => rsx! {
                                                span { class: "chip danger", "refused" }
                                                span { class: "xs muted", " {why}" }
                                            },
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "actions", style: "margin-top:var(--space-3)",
                    button {
                        class: "btn off",
                        disabled: true,
                        title: if wizard::admitted(&checks) { "Sending is off in this build: it reads no cluster yet" } else { "Admission would refuse it" },
                        "Submit"
                    }
                }
            }
        } else {
            Panel { title: capitalize(current),
                div { class: "kv",
                    for f in fields.iter().filter(|f| f.step == current).cloned() {
                        label { key: "{f.name}", r#for: "f-{f.name}", class: "muted", "{f.label}" }
                        match f.input.clone() {
                            Input::Choice(options) => rsx! {
                                select {
                                    id: "f-{f.name}",
                                    class: "input",
                                    onchange: move |e| set(&mut values, f.name, e.value()),
                                    for o in options.iter().copied() {
                                        option { key: "{o}", value: "{o}", selected: value_of(&values.read(), f.name) == o, "{o}" }
                                    }
                                }
                            },
                            Input::Lines => rsx! {
                                textarea {
                                    id: "f-{f.name}",
                                    class: "input mono",
                                    rows: 6,
                                    initial_value: value_of(&values.read(), f.name),
                                    oninput: move |e| set(&mut values, f.name, e.value()),
                                }
                            },
                            Input::Number { min, max } => rsx! {
                                input {
                                    id: "f-{f.name}",
                                    class: "input",
                                    r#type: "number",
                                    min: "{min}",
                                    max: "{max}",
                                    initial_value: value_of(&values.read(), f.name),
                                    oninput: move |e| set(&mut values, f.name, e.value()),
                                }
                            },
                            Input::Text => rsx! {
                                input {
                                    id: "f-{f.name}",
                                    class: "input",
                                    initial_value: value_of(&values.read(), f.name),
                                    oninput: move |e| set(&mut values, f.name, e.value()),
                                }
                            },
                        }
                    }
                }
                div { class: "actions", style: "margin-top:var(--space-3)",
                    button { class: "btn", onclick: move |_| step.set(at.saturating_add(1)), if at == last { "Plan" } else { "Next" } }
                }
            }
        }
    }
}

fn value_of(values: &wizard::Values, name: &str) -> String {
    values
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

fn set(values: &mut Signal<wizard::Values>, name: &'static str, v: String) {
    let mut w = values.write();
    if let Some(slot) = w.iter_mut().find(|(k, _)| *k == name) {
        slot.1 = v;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> VmCreateDraft<'static> {
        VmCreateDraft {
            name: "web-1",
            vcpus: "2",
            memory_mib: "2048",
            disk_mode: "new",
            size_gib: "20",
            image: "default/debian-13",
            vol_name: "",
            existing_vol: "",
            network: "lab",
            address: "10.20.0.10",
            user: "ops",
            ssh_key: "",
            machine: "",
            priority: "high",
            grace_s: "60",
            start: true,
        }
    }

    #[test]
    fn valid_vm_create_preview_renders_json_and_cli() {
        let p = vm_create_preview(
            &draft(),
            &data::hosts(),
            &[],
            &[],
            Some(&["default/debian-13".to_string()]),
        );
        assert!(p.blockers.is_empty(), "{:?}", p.blockers);
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        assert!(p.form.is_some());
        assert!(
            p.request_json
                .contains("\"type\": \"ninelives:vm/create@1\"")
        );
        assert!(p.request_json.contains("\"key\": \"web-1\""));
        assert!(p.request_json.contains("\"size_gib\": 20"));
        assert!(p.request_json.contains("\"image\": \"default/debian-13\""));
        assert!(p.request_json.contains("\"address\": \"10.20.0.10\""));
        assert!(
            p.command
                .starts_with("fx vm create web-1 --vcpus 2 --memory 2048")
        );
        assert!(p.command.contains("--network lab --address 10.20.0.10"));
    }

    #[test]
    fn missing_os_image_blocks_with_seed_os_hint() {
        let p = vm_create_preview(&draft(), &data::hosts(), &[], &[], Some(&[]));
        assert!(p.form.is_none());
        assert!(
            p.blockers
                .iter()
                .any(|b| b.contains("default/debian-13") && b.contains("seed-os debian-13")),
            "{:?}",
            p.blockers
        );
    }

    #[test]
    fn duplicate_name_and_attached_volume_are_blockers() {
        let mut d = draft();
        d.disk_mode = "existing";
        d.existing_vol = "pgdata";
        let p = vm_create_preview(
            &d,
            &data::hosts(),
            &["web-1".to_string()],
            &[("pgdata".to_string(), "pg-replica".to_string())],
            None,
        );
        assert!(p.form.is_none());
        assert!(p.blockers.iter().any(|b| b.contains("already exists")));
        assert!(p.blockers.iter().any(|b| b.contains("attached to")));
    }

    #[test]
    fn pinned_lost_host_blocks_and_invalid_fields_report_reasons() {
        let mut d = draft();
        d.machine = "worker-2"; // lost in sample hosts
        d.memory_mib = "1025"; // odd MiB
        d.network = "";
        d.address = "10.20.0.10";
        let p = vm_create_preview(&d, &data::hosts(), &[], &[], None);
        assert!(p.form.is_none());
        assert!(p.blockers.iter().any(|b| b.contains("stopped reporting")));
        assert!(p.blockers.iter().any(|b| b.contains("even number")));
        assert!(p.blockers.iter().any(|b| b.contains("Select a network")));
    }
}
