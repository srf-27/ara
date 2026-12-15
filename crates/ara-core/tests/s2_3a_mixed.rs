#[path = "../../../bench/relay/mixed.rs"]
mod mixed;
use mixed::{Config, Layout, Loss, run};

#[tokio::test]
#[ignore = "local mixed load, not a physical link"]
async fn compare_layouts() {
    let dual = Config {
        layout: Layout::Dual,
        ..Config::default()
    };
    let paired = Config {
        duplicate: true,
        ..dual
    };
    for (name, cfg) in [
        ("single", Config::default()),
        ("dual", dual),
        (
            "independent",
            Config {
                loss: Loss::Independent {
                    primary_bp: 2000,
                    standby_bp: 2000,
                },
                ..paired
            },
        ),
        (
            "coincident",
            Config {
                loss: Loss::Coincident { both_bp: 2000 },
                ..paired
            },
        ),
    ] {
        let r = run(cfg).await;
        println!(
            "MIX layout={name} seed={} games={} sent={} delivered={} missed={} late={} redundant_B={} suppressed={} duplicate_arrivals={} p50_us={} p95_us={} p99_us={} bulk_goodput_bps={:.0} admitted_B={} budget_bound_B={} in_bulk={}",
            cfg.seed,
            cfg.games,
            r.sent,
            r.delivered,
            r.missed,
            r.late,
            r.redundant_bytes,
            r.suppressed,
            r.duplicate_arrivals,
            r.p50.unwrap().as_micros(),
            r.p95.unwrap().as_micros(),
            r.p99.unwrap().as_micros(),
            r.bulk_goodput_bps,
            r.admitted_bytes,
            r.budget_bound,
            r.in_bulk
        );
        assert_eq!(r.delivered + r.missed, cfg.games);
        assert!(r.delivered + r.late <= r.sent && r.sent <= cfg.games);
        assert!(r.in_bulk > 0 && r.bulk_goodput_bps > 0.);
        assert_eq!(r.redundant_bytes > 0, cfg.duplicate);
        assert!(r.admitted_bytes <= r.budget_bound);
        let frame = u64::from(cfg.body_bytes) + ara_proto::OverlayHeader::LEN as u64;
        assert!(r.redundant_bytes + u64::from(r.suppressed) * frame <= u64::from(r.sent) * frame);
        if let Loss::Coincident { .. } = cfg.loss {
            assert!(r.suppressed > 0 && r.missed > 0);
        }
    }
}
