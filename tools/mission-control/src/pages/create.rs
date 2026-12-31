//! Create a plugin's resource: a live Create VM form when connected to a real
//! cluster, and the schema wizard on the sample.

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::access::Act;
use crate::connect;
use crate::data;
use crate::feed::{Feed, Place};
use crate::plugins;
use crate::teams::Session;
use crate::ui::{Panel, Scroll, capitalize};
use crate::vm_ops::{
    CreateDiskSpec, CreateNetworkForm, CreateVmForm, CreateVolumeForm, VmActor, VmAsk, VmOutcome,
};
use crate::wizard::{self, Input};

#[component]
pub(crate) fn Create(noun: String) -> Element {
    let feed = use_context::<Feed>();
    if !feed.whole {
        match noun.as_str() {
            "vm" => return rsx! { LiveCreateVm {} },
            "volume" => return rsx! { LiveCreateVolume {} },
            "network" => return rsx! { LiveCreateNetwork {} },
            _ => {}
        }
    }
    rsx! { SampleCreate { noun } }
}

/// Live VM creation form submitting `ninelives:vm/create@1` through `VmActor`.
#[component]
fn LiveCreateVm() -> Element {
    let feed = use_context::<Feed>();
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_send = first.cluster.read().is_some();

    let mut name = use_signal(|| "app-vm".to_string());
    let mut vcpus = use_signal(|| "2".to_string());
    let mut memory_mib = use_signal(|| "1024".to_string());
    let mut disk_mode = use_signal(|| "new".to_string());
    let mut size_gib = use_signal(|| "10".to_string());
    let mut image = use_signal(String::new);
    let mut vol_name = use_signal(String::new);
    let mut existing_vol = use_signal(String::new);
    let mut network = use_signal(String::new);
    let mut address = use_signal(String::new);
    let mut user = use_signal(|| "ops".to_string());
    let mut ssh_key = use_signal(String::new);
    let mut machine = use_signal(String::new);
    let mut priority = use_signal(|| "normal".to_string());
    let mut grace_s = use_signal(|| "60".to_string());
    let mut start_now = use_signal(|| true);
    let mut form_err = use_signal(|| None::<String>);

    let volumes: Vec<String> = feed
        .volumes
        .read()
        .value()
        .map(|k| k.volumes.iter().map(|v| v.name.clone()).collect())
        .unwrap_or_default();
    let networks: Vec<String> = feed
        .networks
        .read()
        .value()
        .map(|k| k.networks.iter().map(|n| n.name.clone()).collect())
        .unwrap_or_default();
    let machines: Vec<String> = feed
        .machines
        .read()
        .value()
        .map(|h| h.iter().map(|m| m.id.clone()).collect())
        .unwrap_or_default();

    let last = actor.last.read().clone();
    let vm_name_trimmed = name.read().trim().to_string();
    let asking = actor.asking();

    let submit = move |_| {
        let Ok(parsed_vcpus) = vcpus.read().trim().parse::<u16>() else {
            form_err.set(Some("vCPUs must be a whole number (1–64).".to_string()));
            return;
        };
        let Ok(parsed_mem) = memory_mib.read().trim().parse::<u32>() else {
            form_err.set(Some(
                "Memory must be an even number of MiB (128–1048576).".to_string(),
            ));
            return;
        };
        let disk = if *disk_mode.read() == "existing" {
            let chosen = existing_vol.read().trim().to_string();
            if chosen.is_empty() {
                form_err.set(Some("Pick an existing volume to boot from.".to_string()));
                return;
            }
            CreateDiskSpec::Existing { volume: chosen }
        } else {
            let Ok(gib) = size_gib.read().trim().parse::<u64>() else {
                form_err.set(Some("Disk size must be a whole number of GiB.".to_string()));
                return;
            };
            CreateDiskSpec::New {
                size_gib: gib,
                image: (!image.read().trim().is_empty()).then(|| image.read().trim().to_string()),
                name: (!vol_name.read().trim().is_empty())
                    .then(|| vol_name.read().trim().to_string()),
            }
        };
        let parsed_grace = if grace_s.read().trim().is_empty() {
            None
        } else {
            match grace_s.read().trim().parse::<u32>() {
                Ok(g) => Some(g),
                Err(_) => {
                    form_err.set(Some(
                        "Failover grace must be a whole number of seconds.".to_string(),
                    ));
                    return;
                }
            }
        };
        let pinned = (!machine.read().trim().is_empty()).then(|| machine.read().trim().to_string());
        form_err.set(None);
        actor.send.call(VmAsk::Create(CreateVmForm {
            name: name.read().trim().to_string(),
            vcpus: parsed_vcpus,
            memory_mib: parsed_mem,
            disk,
            network: (!network.read().trim().is_empty()).then(|| network.read().trim().to_string()),
            address: (!address.read().trim().is_empty()).then(|| address.read().trim().to_string()),
            user: (!user.read().trim().is_empty()).then(|| user.read().trim().to_string()),
            ssh_key: (!ssh_key.read().trim().is_empty()).then(|| ssh_key.read().trim().to_string()),
            machine: pinned.clone(),
            priority: Some(priority.read().clone()),
            grace_s: if pinned.is_some() { None } else { parsed_grace },
            start: *start_now.read(),
        }));
    };

    rsx! {
        PageHead {
            title: "Create virtual machine".to_string(),
            lede: "Submits ninelives:vm/create@1 through admission and vm-placement.".to_string(),
            actions: rsx! {
                Link { class: "btn", to: Route::Resources { noun: "vm".to_string() }, "All virtual machines" }
            },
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
                        label { r#for: "vm-image", class: "muted", "Image (optional)" }
                        input {
                            id: "vm-image",
                            class: "input mono",
                            value: "{image}",
                            placeholder: "default/debian-13",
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
                            value: "{network}",
                            placeholder: "optional (e.g. demo-net)",
                            oninput: move |e| network.set(e.value()),
                        }
                    } else {
                        select {
                            id: "vm-net",
                            class: "input mono",
                            onchange: move |e| network.set(e.value()),
                            option { value: "", "No network card" }
                            for n in networks.iter() {
                                option { key: "{n}", value: "{n}", selected: *network.read() == *n, "{n}" }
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
                div { class: "actions", style: "margin-top:var(--space-3)",
                    button {
                        class: if can_send && !asking { "btn primary" } else { "btn off" },
                        disabled: !can_send || asking,
                        onclick: submit,
                        if asking { "Submitting…" } else { "Create virtual machine" }
                    }
                }
            }
        }
    }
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
    let mut form_err = use_signal(|| None::<String>);

    let machines: Vec<String> = feed
        .machines
        .read()
        .value()
        .map(|h| h.iter().map(|m| m.id.clone()).collect())
        .unwrap_or_default();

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
        cmd
    };

    let submit = move |_| {
        let Ok(gib) = size_gib.read().trim().parse::<u32>() else {
            form_err.set(Some(
                "Size must be a whole number of GiB (1–65536).".to_string(),
            ));
            return;
        };
        let Ok(parsed_copies) = copies.read().trim().parse::<u8>() else {
            form_err.set(Some("Copies must be 1 or 2.".to_string()));
            return;
        };
        let img = if *source_mode.read() == "image" {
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
        let snap = if *source_mode.read() == "snapshot" {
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
        form_err.set(None);
        actor.send.call(VmAsk::VolumeCreate(CreateVolumeForm {
            name: name.read().trim().to_string(),
            size_gib: gib,
            copies: parsed_copies,
            image: img,
            from: snap,
            machine: (!machine.read().trim().is_empty()).then(|| machine.read().trim().to_string()),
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
    let first = use_context::<connect::First>();
    let can_send = first.cluster.read().is_some();

    let mut name = use_signal(|| "app-net".to_string());
    let mut kind = use_signal(|| "private".to_string());
    let mut subnet = use_signal(|| "10.20.0.0/24".to_string());
    let mut pool_first = use_signal(|| "10.20.0.10".to_string());
    let mut pool_last = use_signal(|| "10.20.0.250".to_string());
    let mut gateway = use_signal(|| "10.20.0.1".to_string());
    let mut dns = use_signal(String::new);
    let mut vlan = use_signal(String::new);
    let mut form_err = use_signal(|| None::<String>);

    let last = actor.last.read().clone();
    let net_name_trimmed = name.read().trim().to_string();
    let asking = actor.asking();

    let cli_preview = {
        let mut cmd = format!(
            "fx network create {} --kind {} --subnet {} --pool {}-{}",
            if net_name_trimmed.is_empty() {
                "<name>"
            } else {
                &net_name_trimmed
            },
            kind.read().trim(),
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
        if *kind.read() == "private" && !vlan.read().trim().is_empty() {
            cmd.push_str(&format!(" --vlan {}", vlan.read().trim()));
        }
        cmd
    };

    let submit = move |_| {
        let parsed_vlan = if *kind.read() == "private" && !vlan.read().trim().is_empty() {
            match vlan.read().trim().parse::<u16>() {
                Ok(v) if (1..=4094).contains(&v) => Some(v),
                _ => {
                    form_err.set(Some(
                        "VLAN ID must be a whole number from 1 to 4094.".to_string(),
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
            kind: kind.read().trim().to_string(),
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
                    label { r#for: "net-kind", class: "muted", "Kind" }
                    select {
                        id: "net-kind",
                        class: "input",
                        onchange: move |e| kind.set(e.value()),
                        option { value: "private", selected: *kind.read() == "private", "Private (isolated overlay / VLAN)" }
                        option { value: "lan", selected: *kind.read() == "lan", "LAN (shared host wire)" }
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
                    if *kind.read() == "private" {
                        label { r#for: "net-vlan", class: "muted", "VLAN ID (optional)" }
                        input {
                            id: "net-vlan",
                            class: "input mono",
                            r#type: "number",
                            min: "1",
                            max: "4094",
                            value: "{vlan}",
                            placeholder: "Auto-assigned tunnel",
                            oninput: move |e| vlan.set(e.value()),
                        }
                    }
                }
            }
            Panel { title: "What will be asked for".to_string(),
                p { class: "muted", style: "margin-top:0",
                    "One typed request to admission, settled by ipam. Equivalent CLI command:"
                }
                pre { class: "code", "{cli_preview}" }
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
