use super::previous_shutdown;

const A: &str = "0f6e5a7c-1d2b-4c3a-9e8f-7a6b5c4d3e2f";
const B: &str = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";

fn line(boot: &str, rest: &str) -> String {
    format!(
        "{{\"v\":1,\"boot\":\"{boot}\",\"mono_ms\":1,\"wall_ms\":null,\"machine\":\"stopping\"{rest}}}\n"
    )
}

fn shutdown(boot: &str, result: &str) -> String {
    line(
        boot,
        &format!(",\"step\":\"shutdown\",\"result\":\"{result}\",\"elapsed_ms\":40"),
    )
}

fn synced(boot: &str) -> String {
    line(boot, ",\"step\":\"sync\",\"result\":\"done\"")
}

fn up(boot: &str) -> String {
    format!("{{\"v\":1,\"boot\":\"{boot}\",\"mono_ms\":1,\"wall_ms\":null,\"machine\":\"up\"}}\n")
}

fn read(lines: &[String]) -> &'static str {
    previous_shutdown(lines.concat().as_bytes(), true)
}

#[test]
fn a_shutdown_where_every_service_exited_then_a_sync_is_clean() {
    assert_eq!(read(&[up(A), shutdown(A, "clean"), synced(A)]), "clean");
}

#[test]
fn a_killed_service_or_a_missing_sync_is_forced() {
    assert_eq!(read(&[up(A), shutdown(A, "forced"), synced(A)]), "forced");
    assert_eq!(read(&[up(A), shutdown(A, "clean")]), "forced");
    // A sync before the shutdown record does not count.
    assert_eq!(read(&[up(A), synced(A), shutdown(A, "clean")]), "forced");
}

#[test]
fn no_shutdown_record_is_unknown() {
    assert_eq!(read(&[up(A)]), "unknown");
}

#[test]
fn only_the_last_boot_counts() {
    // A clean shutdown, then a boot that lost power.
    assert_eq!(read(&[shutdown(A, "clean"), synced(A), up(B)]), "unknown");
    // A boot that lost power, then a clean one.
    assert_eq!(
        read(&[up(A), up(B), shutdown(B, "clean"), synced(B)]),
        "clean"
    );
}

#[test]
fn a_torn_last_line_counts_as_missing() {
    let mut bytes = [up(A), shutdown(A, "clean"), synced(A)].concat();
    bytes.pop();
    assert_eq!(previous_shutdown(bytes.as_bytes(), true), "forced");
}

#[test]
fn a_cut_first_line_is_left_out() {
    let all = [shutdown(A, "clean"), synced(A)].concat();
    // From the middle of the shutdown record, which looks whole from there.
    let cut = &all.as_bytes()[1..];
    assert_eq!(previous_shutdown(cut, false), "unknown");
    assert_eq!(previous_shutdown(all.as_bytes(), false), "unknown");
}

#[test]
fn a_line_not_in_the_encoders_form_counts_as_missing() {
    let fake =
        format!("{{\"v\":1,\"boot\":\"{A}\",\"step\":\"shutdown\",\"result\":\"clean\"}} \n");
    assert_eq!(read(&[up(A), fake, synced(A)]), "unknown");
    let escaped = line(A, ",\"service\":\"x\\\",\\\"step\\\":\\\"shutdown\\\"\"");
    assert_eq!(read(&[up(A), escaped, synced(A)]), "unknown");
    let control = format!("{}\u{1b}\n", up(A).trim_end_matches('\n'));
    assert_eq!(read(&[control]), "unknown");
}

#[test]
fn no_records_at_all_is_none() {
    assert_eq!(previous_shutdown(b"", true), "none");
    assert_eq!(previous_shutdown(b"garbage", true), "unknown");
}

#[test]
fn a_boot_with_no_id_still_groups_its_lines() {
    let null = |rest: &str| {
        format!(
            "{{\"v\":1,\"boot\":null,\"mono_ms\":1,\"wall_ms\":null,\"machine\":\"stopping\"{rest}}}\n"
        )
    };
    let lines = [
        null(",\"step\":\"shutdown\",\"result\":\"clean\""),
        null(",\"step\":\"sync\",\"result\":\"done\""),
    ];
    assert_eq!(read(&lines), "clean");
}
