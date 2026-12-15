//! The counter: one point per run, labelled by flow and outcome, through the global meter.
//! Its own test binary, because it installs the process-wide meter provider.

use opentelemetry::KeyValue;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, SdkMeterProvider};

use ls_flows::catalog::{GATEWAY_RELAY, SECRET_READ};

fn value(exporter: &InMemoryMetricExporter, flow: &str, outcome: &str) -> u64 {
    let mut total = 0;
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics().filter(|m| m.name() == ls_flows::COUNTER) {
                let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() else {
                    panic!("{} is not a u64 sum", m.name());
                };
                assert!(sum.is_monotonic());
                for dp in sum.data_points() {
                    let attrs: Vec<&KeyValue> = dp.attributes().collect();
                    let has = |k: &str, v: &str| {
                        attrs
                            .iter()
                            .any(|kv| kv.key.as_str() == k && kv.value.as_str() == v)
                    };
                    if has("flow", flow) && has("outcome", outcome) {
                        total = dp.value();
                    }
                }
            }
        }
    }
    total
}

#[test]
fn every_end_is_counted_once_with_its_outcome() {
    // Before a provider is installed the counter is a no-op: nothing panics.
    SECRET_READ.start().ok();

    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_periodic_exporter(exporter.clone())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    SECRET_READ.start().ok();
    SECRET_READ.start().ok();
    GATEWAY_RELAY.start().refused("no_grant");
    let flow = GATEWAY_RELAY.start();
    flow.fail_with("upstream_timeout", &"upstream timed out");
    flow.ok();
    drop(SECRET_READ.start());
    let _ = std::panic::catch_unwind(|| {
        let _flow = SECRET_READ.start();
        panic!("boom");
    });
    GATEWAY_RELAY.start().skip();

    provider.force_flush().unwrap();
    assert_eq!(value(&exporter, "secret.read", "ok"), 2);
    assert_eq!(value(&exporter, "secret.read", "cancelled"), 1);
    assert_eq!(value(&exporter, "secret.read", "abandoned"), 1);
    assert_eq!(value(&exporter, "gateway.relay", "refused"), 1);
    assert_eq!(value(&exporter, "gateway.relay", "failure"), 1);
    assert_eq!(
        value(&exporter, "gateway.relay", "ok"),
        0,
        "a skipped run is not counted"
    );
}
