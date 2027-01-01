use super::*;

fn rule(subject: &str, object: &str) -> Grant {
    Grant {
        subject: subject.to_owned(),
        object: object.to_owned(),
        action: "stream.publish".to_owned(),
    }
}

fn read(grants: &[Grant]) -> Rules {
    Rules::new("home", "system", grants, &[])
}

#[test]
fn which_machines_are_core() {
    let on = |text: &str| format!("stream:home/system.sys/ask.{text}");
    let rules = read(&[
        rule(MACHINES, &on("machine.core=core-1")),
        rule(MACHINES, &on("machine.core=core-2")),
        rule(MACHINES, &on("machine.left=core-2")),
        rule(MACHINES, &on("machine.left=store-1")),
        // Somebody else's, a pattern, and another tenant's.
        rule("role:people", &on("machine.core=mine")),
        rule(MACHINES, &on("machine.core=.*")),
        rule(MACHINES, &on("machine.core=")),
        rule(MACHINES, "stream:home/system/ask.machine.core=x"),
        rule(MACHINES, "stream:other/system.sys/ask.machine.core=x"),
    ]);
    assert_eq!(rules.cores(), BTreeSet::from(["core-1".to_owned()]));
    assert!(rules.has_left("store-1") && rules.has_left("core-2"));
    assert!(!rules.has_left("core-1"));
}

#[test]
fn the_recovery_key() {
    let key = nl_credentials::sealed::SealingKey::generate().unwrap();
    let hex = |b: &u8| format!("{b:02x}");
    let text: String = key.public().as_bytes().iter().map(hex).collect();
    let on = |key: &str| format!("stream:home/system.sys/ask.credential.recovery={key}");
    let rules = read(&[rule(MACHINES, &on(&text)), rule(MACHINES, &on("04ab"))]);
    assert_eq!(rules.recovery(), [key.public()]);
}

#[test]
fn a_grant_is_for_its_name_alone() {
    let on = |text: &str| format!("stream:home/system.sys/ask.{text}");
    let rules = read(&[
        rule("a11ce", &on("credential.set=web-.*")),
        rule("a11ce", &on("credential.cluster=x")),
        rule("b0b", "stream:home/system.sys/.*"),
        // Whoever is in a group can't be told from here.
        rule("group:issuer#people", &on("credential.delete=.*")),
    ]);
    let of = |principal: &str, name: &str| {
        let name = Name::new("home", "system", name).unwrap();
        let rights = rules.rights(principal, &name);
        (rights.set, rights.delete, rights.operator)
    };
    assert_eq!(of("a11ce", "web-shop"), (true, false, false));
    assert_eq!(of("a11ce", "nas"), (false, false, false));
    assert_eq!(of("a11ce", "x"), (false, false, true));
    assert_eq!(of("b0b", "nas"), (true, true, true));
    assert_eq!(of("c4rol", "nas"), (false, false, false));
    // Cluster-wide operator grant required for signing an initial book;
    // single-credential `credential.cluster=x` does not suffice.
    assert!(!rules.is_operator("a11ce"));
    assert!(rules.is_operator("b0b"));
    assert!(!rules.is_operator("c4rol"));
}
