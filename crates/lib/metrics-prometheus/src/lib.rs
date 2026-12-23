//! The reflector's metrics for Prometheus: a recorder that counts the events the server and the
//! configuration's reloader report, and renders the counts in the Prometheus text format.

#[cfg(test)]
mod tests;

/// The `Content-Type` of what [`Recorder::render`] returns.
pub const CONTENT_TYPE: &str = prometheus_client::encoding::prometheus_text::CONTENT_TYPE;

/// The prefix of every metric's name.
const PREFIX: &str = "git_reflector";

/// The upper bounds of the duration histograms' buckets, in seconds.
const DURATION_BUCKETS: [f64; 13] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 120.0,
];

/// The labels of the requests counter.
#[derive(Debug, Clone, PartialEq, Eq, Hash, prometheus_client::encoding::EncodeLabelSet)]
struct RequestLabels {
    /// The git service, or `none` for a command that named none.
    service: &'static str,

    /// How the request was decided.
    decision: &'static str,

    /// The identity that made it.
    identity: String,
}

/// The label of the request duration histogram.
#[derive(Debug, Clone, PartialEq, Eq, Hash, prometheus_client::encoding::EncodeLabelSet)]
struct ServiceLabels {
    /// The git service, or `none` for a command that named none.
    service: &'static str,
}

/// What became of a connection that came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, strum::IntoStaticStr, strum::VariantArray)]
#[strum(serialize_all = "snake_case")]
enum ConnectionResult {
    /// It was taken.
    Accepted,

    /// It was turned away.
    Refused,
}

/// The label of the counters that count by how something ended.
#[derive(Debug, Clone, PartialEq, Eq, Hash, prometheus_client::encoding::EncodeLabelSet)]
struct ResultLabels {
    /// How it ended.
    result: &'static str,
}

/// The label of the upstream failures counter.
#[derive(Debug, Clone, PartialEq, Eq, Hash, prometheus_client::encoding::EncodeLabelSet)]
struct ReasonLabels {
    /// How the upstream failed.
    reason: &'static str,
}

/// The label of the relayed bytes counter.
#[derive(Debug, Clone, PartialEq, Eq, Hash, prometheus_client::encoding::EncodeLabelSet)]
struct DirectionLabels {
    /// Which way the bytes went.
    direction: &'static str,
}

/// The label of the build's metric.
#[derive(Debug, Clone, PartialEq, Eq, Hash, prometheus_client::encoding::EncodeLabelSet)]
struct BuildLabels {
    /// The reflector's version.
    version: String,
}

/// The counters of one metric, one for each set of `Labels` the metric was counted with.
type Counters<Labels> = prometheus_client::metrics::family::Family<
    Labels,
    prometheus_client::metrics::counter::Counter,
>;

/// A histogram family, whose histograms have [`DURATION_BUCKETS`].
type Durations<Labels> = prometheus_client::metrics::family::Family<
    Labels,
    prometheus_client::metrics::histogram::Histogram,
    fn() -> prometheus_client::metrics::histogram::Histogram,
>;

/// A gauge of a fractional number.
type FloatGauge = prometheus_client::metrics::gauge::Gauge<f64, std::sync::atomic::AtomicU64>;

/// A histogram of durations.
fn duration_histogram() -> prometheus_client::metrics::histogram::Histogram {
    prometheus_client::metrics::histogram::Histogram::new(DURATION_BUCKETS)
}

/// Counts the reflector's events, for Prometheus to read. Each recorder stands alone: two of
/// them in one process share nothing.
#[derive(Debug)]
pub struct Recorder {
    /// Renders the metrics below.
    registry: prometheus_client::registry::Registry,

    /// The connections open now.
    connections_open: prometheus_client::metrics::gauge::Gauge,

    /// The connections taken and turned away.
    connections: Counters<ResultLabels>,

    /// The logins, by how they ended.
    logins: Counters<ResultLabels>,

    /// The requests that ended.
    requests: Counters<RequestLabels>,

    /// How long requests took.
    request_duration: Durations<ServiceLabels>,

    /// How long connecting and logging in to an upstream took.
    upstream_connect_duration: prometheus_client::metrics::histogram::Histogram,

    /// The requests an upstream failed.
    upstream_failures: Counters<ReasonLabels>,

    /// The bytes relayed.
    relayed_bytes: Counters<DirectionLabels>,

    /// The reloads of the configuration.
    config_reloads: Counters<ResultLabels>,

    /// When the configuration in use was loaded, in Unix time.
    config_last_reload: FloatGauge,
}

impl Recorder {
    /// A recorder with nothing counted, for a reflector of `version` whose configuration was
    /// loaded at `started_at`.
    pub fn new(version: &str, started_at: std::time::SystemTime) -> Self {
        let mut registry = prometheus_client::registry::Registry::with_prefix(PREFIX);
        let connections_open = prometheus_client::metrics::gauge::Gauge::default();
        let connections = Counters::<ResultLabels>::default();
        let logins = Counters::<ResultLabels>::default();
        let requests = Counters::<RequestLabels>::default();
        let request_duration = Durations::<ServiceLabels>::new_with_constructor(duration_histogram);
        let upstream_connect_duration = duration_histogram();
        let upstream_failures = Counters::<ReasonLabels>::default();
        let relayed_bytes = Counters::<DirectionLabels>::default();
        let config_reloads = Counters::<ResultLabels>::default();
        let config_last_reload = FloatGauge::default();
        config_last_reload.set(unix_seconds(started_at));
        let build = prometheus_client::metrics::info::Info::new(BuildLabels {
            version: version.to_owned(),
        });

        // A series whose labels are known ahead is there from the start, at zero: a counter
        // that appears with its first event has no increase for a query to see.
        for result in <ConnectionResult as strum::VariantArray>::VARIANTS {
            let _ = connections.get_or_create(&ResultLabels {
                result: result.into(),
            });
        }
        for result in <gr_ssh_server::metrics::LoginResult as strum::VariantArray>::VARIANTS {
            let _ = logins.get_or_create(&ResultLabels {
                result: result.into(),
            });
        }
        for failure in <gr_ssh_server::metrics::UpstreamFailure as strum::VariantArray>::VARIANTS {
            let _ = upstream_failures.get_or_create(&ReasonLabels {
                reason: failure.into(),
            });
        }
        for direction in <gr_ssh_server::metrics::Direction as strum::VariantArray>::VARIANTS {
            let _ = relayed_bytes.get_or_create(&DirectionLabels {
                direction: direction.into(),
            });
        }
        for result in <gr_config_reload::Outcome as strum::VariantArray>::VARIANTS {
            let _ = config_reloads.get_or_create(&ResultLabels {
                result: result.into(),
            });
        }

        // The library adds `_total` to a counter's name, `_info` to an info's, and a full stop
        // to every help text.
        registry.register(
            "connections_open",
            "Client connections open now",
            connections_open.clone(),
        );
        registry.register(
            "connections",
            "Client connections, by whether the reflector took them",
            connections.clone(),
        );
        registry.register("logins", "Client logins, by how they ended", logins.clone());
        registry.register(
            "requests",
            "Requests that ended, by service, decision and identity",
            requests.clone(),
        );
        registry.register(
            "request_duration_seconds",
            "How long requests took, from their command to their end",
            request_duration.clone(),
        );
        registry.register(
            "upstream_connect_duration_seconds",
            "How long connecting and logging in to an upstream took",
            upstream_connect_duration.clone(),
        );
        registry.register(
            "upstream_failures",
            "Requests an upstream failed, by how",
            upstream_failures.clone(),
        );
        registry.register(
            "relayed_bytes",
            "Bytes of requests' data relayed, by direction",
            relayed_bytes.clone(),
        );
        registry.register(
            "config_reloads",
            "Reloads of the configuration, by how they ended",
            config_reloads.clone(),
        );
        registry.register(
            "config_last_reload_timestamp_seconds",
            "When the configuration in use was loaded, in Unix time",
            config_last_reload.clone(),
        );
        registry.register("build", "The reflector that runs", build);

        Self {
            registry,
            connections_open,
            connections,
            logins,
            requests,
            request_duration,
            upstream_connect_duration,
            upstream_failures,
            relayed_bytes,
            config_reloads,
            config_last_reload,
        }
    }

    /// What is counted so far, in the Prometheus text format, to serve as [`CONTENT_TYPE`].
    pub fn render(&self) -> String {
        let mut text = String::new();
        // Writing to a `String` doesn't fail, and the metrics encode themselves without errors.
        let _ = prometheus_client::encoding::prometheus_text::encode(&mut text, &self.registry);
        text
    }
}

/// `at` as seconds of Unix time; a time before 1970 counts as its start.
fn unix_seconds(at: std::time::SystemTime) -> f64 {
    at.duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// The label value for `service`.
fn service_label(service: Option<gr_ssh_server::command::GitService>) -> &'static str {
    service.map_or("none", Into::into)
}

impl gr_ssh_server::Metrics for Recorder {
    fn connection_opened(&self) {
        self.connections_open.inc();
        self.connections
            .get_or_create(&ResultLabels {
                result: ConnectionResult::Accepted.into(),
            })
            .inc();
    }

    fn connection_closed(&self) {
        self.connections_open.dec();
    }

    fn connection_refused(&self) {
        self.connections
            .get_or_create(&ResultLabels {
                result: ConnectionResult::Refused.into(),
            })
            .inc();
    }

    fn login_finished(&self, result: gr_ssh_server::metrics::LoginResult) {
        self.logins
            .get_or_create(&ResultLabels {
                result: result.into(),
            })
            .inc();
    }

    fn request_finished(&self, request: &gr_ssh_server::metrics::Request<'_>) {
        let service = service_label(request.service);
        self.requests
            .get_or_create(&RequestLabels {
                service,
                decision: request.decision.into(),
                identity: request.identity.to_owned(),
            })
            .inc();
        self.request_duration
            .get_or_create(&ServiceLabels { service })
            .observe(request.took.as_secs_f64());
    }

    fn upstream_connected(&self, took: std::time::Duration) {
        self.upstream_connect_duration.observe(took.as_secs_f64());
    }

    fn upstream_failed(&self, failure: gr_ssh_server::metrics::UpstreamFailure) {
        self.upstream_failures
            .get_or_create(&ReasonLabels {
                reason: failure.into(),
            })
            .inc();
    }

    fn bytes_relayed(&self, direction: gr_ssh_server::metrics::Direction, bytes: u64) {
        self.relayed_bytes
            .get_or_create(&DirectionLabels {
                direction: direction.into(),
            })
            .inc_by(bytes);
    }
}

impl gr_config_reload::Metrics for Recorder {
    fn reloaded(&self, outcome: gr_config_reload::Outcome, at: std::time::SystemTime) {
        self.config_reloads
            .get_or_create(&ResultLabels {
                result: outcome.into(),
            })
            .inc();
        if outcome == gr_config_reload::Outcome::Applied {
            self.config_last_reload.set(unix_seconds(at));
        }
    }
}
