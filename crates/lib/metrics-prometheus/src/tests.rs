//! Tests of what the recorder renders.

use gr_config_reload::Metrics as _;
use gr_ssh_server::Metrics as _;

/// A recorder that has seen one of every event.
fn recorder() -> super::Recorder {
    let started_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000);
    let recorder = super::Recorder::new("1.2.3", started_at);
    recorder.connection_opened();
    recorder.connection_opened();
    recorder.connection_closed();
    recorder.connection_refused();
    recorder.login_finished(gr_ssh_server::metrics::LoginResult::Accepted);
    recorder.login_finished(gr_ssh_server::metrics::LoginResult::UnknownKey);
    recorder.request_finished(&gr_ssh_server::metrics::Request {
        service: Some(gr_ssh_server::command::GitService::UploadPack),
        decision: gr_ssh_server::metrics::Decision::Allow,
        identity: "alice",
        took: std::time::Duration::from_millis(20),
    });
    recorder.request_finished(&gr_ssh_server::metrics::Request {
        service: None,
        decision: gr_ssh_server::metrics::Decision::Deny,
        identity: "we\"ird\\name",
        took: std::time::Duration::from_millis(1),
    });
    recorder.upstream_connected(std::time::Duration::from_millis(300));
    recorder.upstream_failed(gr_ssh_server::metrics::UpstreamFailure::HostKey);
    recorder.bytes_relayed(gr_ssh_server::metrics::Direction::ToUpstream, 30);
    recorder.bytes_relayed(gr_ssh_server::metrics::Direction::ToClient, 300);
    recorder.bytes_relayed(gr_ssh_server::metrics::Direction::ToClient, 1);
    recorder
}

/// Whether `text` has exactly the line `line`.
fn has_line(text: &str, line: &str) -> bool {
    text.lines().any(|have| have == line)
}

#[test]
fn renders_what_was_counted() {
    let text = recorder().render();
    for line in [
        "git_reflector_connections_open 1",
        "git_reflector_connections_total{result=\"accepted\"} 2",
        "git_reflector_connections_total{result=\"refused\"} 1",
        "git_reflector_logins_total{result=\"accepted\"} 1",
        "git_reflector_logins_total{result=\"unknown_key\"} 1",
        "git_reflector_requests_total{service=\"git-upload-pack\",decision=\"allow\",identity=\"alice\"} 1",
        // A label value is escaped, whatever an identity is called.
        "git_reflector_requests_total{service=\"none\",decision=\"deny\",identity=\"we\\\"ird\\\\name\"} 1",
        "git_reflector_request_duration_seconds_bucket{service=\"git-upload-pack\",le=\"0.01\"} 0",
        "git_reflector_request_duration_seconds_bucket{service=\"git-upload-pack\",le=\"0.025\"} 1",
        "git_reflector_request_duration_seconds_count{service=\"git-upload-pack\"} 1",
        "git_reflector_upstream_connect_duration_seconds_bucket{le=\"0.25\"} 0",
        "git_reflector_upstream_connect_duration_seconds_bucket{le=\"0.5\"} 1",
        "git_reflector_upstream_failures_total{reason=\"host_key\"} 1",
        "git_reflector_relayed_bytes_total{direction=\"to_upstream\"} 30",
        "git_reflector_relayed_bytes_total{direction=\"to_client\"} 301",
        "git_reflector_build_info{version=\"1.2.3\"} 1",
        "git_reflector_config_last_reload_timestamp_seconds 1800000000.0",
    ] {
        assert!(has_line(&text, line), "no line {line:?} in\n{text}");
    }
}

#[test]
fn a_reload_moves_the_timestamp_only_when_applied() {
    let recorder = recorder();
    let later = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_100);
    recorder.reloaded(gr_config_reload::Outcome::Failed, later);
    let text = recorder.render();
    assert!(has_line(
        &text,
        "git_reflector_config_reloads_total{result=\"failed\"} 1"
    ));
    assert!(has_line(
        &text,
        "git_reflector_config_last_reload_timestamp_seconds 1800000000.0"
    ));

    recorder.reloaded(gr_config_reload::Outcome::Applied, later);
    let text = recorder.render();
    assert!(has_line(
        &text,
        "git_reflector_config_reloads_total{result=\"applied\"} 1"
    ));
    assert!(has_line(
        &text,
        "git_reflector_config_last_reload_timestamp_seconds 1800000100.0"
    ));
}

/// What Prometheus refuses a scrape for, and what the library doesn't check when a metric is
/// registered: a name declared twice, and a suffix the library added to a name that had it.
#[test]
fn every_metric_is_declared_once_under_a_well_formed_name() {
    let text = recorder().render();
    let mut declared = std::collections::HashSet::new();
    for line in text.lines() {
        let Some(declaration) = line.strip_prefix("# TYPE ") else {
            continue;
        };
        let name = declaration.split(' ').next().unwrap();
        assert!(declared.insert(name), "{name} is declared twice in\n{text}");
        assert!(name.starts_with("git_reflector_"), "{name}");
        for doubled in ["_total_total", "_info_info", "_seconds_seconds"] {
            assert!(!name.contains(doubled), "{name}");
        }
    }
    assert_eq!(declared.len(), 11, "{declared:?}");
    // Every sample belongs to a declared metric, and every metric has its help text.
    assert_eq!(text.matches("# HELP ").count(), 11);
}

#[test]
fn series_with_labels_known_ahead_start_at_zero() {
    let text = super::Recorder::new("1.2.3", std::time::UNIX_EPOCH).render();
    for line in [
        "git_reflector_connections_open 0",
        "git_reflector_connections_total{result=\"accepted\"} 0",
        "git_reflector_connections_total{result=\"refused\"} 0",
        "git_reflector_logins_total{result=\"timed_out\"} 0",
        "git_reflector_logins_total{result=\"identity_over_limit\"} 0",
        "git_reflector_upstream_failures_total{reason=\"vanished\"} 0",
        "git_reflector_upstream_failures_total{reason=\"not_started\"} 0",
        "git_reflector_relayed_bytes_total{direction=\"to_client\"} 0",
        "git_reflector_config_reloads_total{result=\"applied\"} 0",
        "git_reflector_config_reloads_total{result=\"failed\"} 0",
    ] {
        assert!(has_line(&text, line), "no line {line:?} in\n{text}");
    }
}

#[test]
fn two_recorders_share_nothing() {
    let one = recorder();
    let other = super::Recorder::new("1.2.3", std::time::UNIX_EPOCH);
    other.connection_refused();
    assert!(has_line(
        &one.render(),
        "git_reflector_connections_total{result=\"refused\"} 1"
    ));
    let text = other.render();
    assert!(has_line(
        &text,
        "git_reflector_connections_total{result=\"refused\"} 1"
    ));
    assert!(!text.contains("git_reflector_requests_total{"), "{text}");
}
