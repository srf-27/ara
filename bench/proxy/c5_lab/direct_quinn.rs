//! Private control: same UDP endpoints and CUBIC, but applications use the Quinn stream directly.
use super::{COLD, PacingTrace, STEP_MS, WARM, Work, apply_screen_send_window, udp::NativeWire};
use crate::c5_lab::{CHUNK, REPLY, gone};
use quinn::{Connection, RecvStream, SendStream};
use std::{
    cell::Cell,
    io,
    time::{Duration, Instant},
};

fn check(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}

fn payload(buf: &mut [u8], offset: u64, tag: u64) {
    for (i, word) in buf.chunks_mut(8).enumerate() {
        let value = (tag + offset / 8 + i as u64).to_be_bytes();
        word.copy_from_slice(&value[..word.len()]);
    }
}

async fn verify(rx: &mut RecvStream, verified: &Cell<u64>, tag: u64) -> io::Result<()> {
    let mut buf = [0; CHUNK];
    while let Some(len) = rx.read(&mut buf).await.map_err(gone)? {
        let mut offset = verified.get();
        for &byte in &buf[..len] {
            let expected = (tag + offset / 8).to_be_bytes()[offset as usize % 8];
            check(byte == expected, "direct stream data mismatch")?;
            offset += 1;
        }
        verified.set(offset);
    }
    Ok(())
}

async fn finish(mut tx: SendStream) -> io::Result<()> {
    tx.finish().map_err(gone)?;
    check(
        tx.stopped().await.map_err(gone)?.is_none(),
        "peer stopped stream instead of acknowledging FIN",
    )
}

async fn transfer([left, right]: [&Connection; 2], work: &Work) -> io::Result<()> {
    let client = async {
        let (mut send, mut recv) = left.open_bi().await.map_err(gone)?;
        let request = async {
            let mut block = [0; CHUNK];
            while !work.stop.get() {
                let offset = work.submitted.get();
                payload(&mut block, offset, 0);
                send.write_all(&block).await?;
                work.submitted.set(offset + CHUNK as u64);
            }
            finish(send).await
        };
        let reply = async {
            let len = Cell::new(0);
            verify(&mut recv, &len, 1 << 63).await?;
            check(len.get() == REPLY as u64, "direct reply length mismatch")?;
            Ok::<_, io::Error>(len.get())
        };
        let (_, n) = tokio::try_join!(request, reply)?;
        println!(
            "C5_DIRECT_CLIENT forward_sent={} reply_verified={n} both_fin=true",
            work.submitted.get()
        );
        Ok::<_, io::Error>(())
    };
    let server = async {
        let (mut send, mut recv) = right.accept_bi().await.map_err(gone)?;
        verify(&mut recv, &work.verified, 0).await?;
        let verified = work.verified.get();
        check(
            work.stop.get() && verified > 0 && verified == work.submitted.get(),
            "direct forward length or FIN mismatch",
        )?;
        let mut block = [0; CHUNK];
        for offset in (0..REPLY).step_by(CHUNK) {
            let chunk = &mut block[..CHUNK.min(REPLY - offset)];
            payload(chunk, offset as u64, 1 << 63);
            send.write_all(chunk).await?;
        }
        finish(send).await?;
        println!("C5_DIRECT_SERVER forward_verified={verified} reply_sent={REPLY} both_fin=true");
        Ok::<_, io::Error>(())
    };
    tokio::try_join!(client, server)?;
    Ok(())
}

#[derive(Clone, Copy)]
struct Sample {
    at: Instant,
    submitted: u64,
    verified: u64,
    cwnd: u64,
    srtt_us: u128,
    lost: u64,
}

#[derive(Default)]
struct Trace(Vec<Sample>);
impl Drop for Trace {
    fn drop(&mut self) {
        let Some(start) = self.0.first() else { return };
        for (tick, row) in self.0.iter().enumerate() {
            println!(
                "C5_DIRECT_WINDOW tick={tick} t_ns={} submitted={} verified={} cwnd={} srtt_us={} lost={}",
                row.at.duration_since(start.at).as_nanos(),
                row.submitted,
                row.verified,
                row.cwnd,
                row.srtt_us,
                row.lost,
            );
        }
    }
}

pub(in super::super) async fn measure(
    c: [&Connection; 2],
    rtt: Duration,
    pacing: Option<&NativeWire>,
) -> io::Result<()> {
    let pre = c.map(|conn| conn.stats().frame_tx);
    let work = Work::default();
    let run = transfer(c, &work);
    tokio::pin!(run);
    let snapshot = || {
        let [p, q] = c.map(|conn| conn.stats().path);
        apply_screen_send_window(c[0], p.cwnd);
        apply_screen_send_window(c[1], q.cwnd);
        Sample {
            at: Instant::now(),
            submitted: work.submitted.get(),
            verified: work.verified.get(),
            cwnd: p.cwnd,
            srtt_us: p.rtt.as_micros(),
            lost: p.lost_packets,
        }
    };
    let mut trace = Trace(Vec::with_capacity(1 + COLD + WARM));
    let mut pacing = pacing.map(PacingTrace::new);
    trace.0.push(snapshot());
    if let Some(t) = &mut pacing {
        t.sample(c[0], 0);
    }
    let step = Duration::from_millis(STEP_MS);
    let mut on_time = true;
    for ticks in [COLD, WARM] {
        let start = trace.0.last().unwrap().at;
        for i in 1..=ticks {
            let due = start + step * i as u32;
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(due.into()) => {}
                res = &mut run => { res?; return Err(gone("direct stream ended before warm window")); }
            }
            let row = snapshot();
            on_time &= row.at >= due && row.at < due + step;
            trace.0.push(row);
            if let Some(t) = &mut pacing {
                t.sample(c[0], trace.0.len() - 1);
            }
        }
    }
    work.stop.set(true);
    run.await?;
    for (i, conn) in c.into_iter().enumerate() {
        let stats = conn.stats();
        check(
            stats.frame_tx.datagram == pre[i].datagram && stats.frame_tx.stream > pre[i].stream,
            "direct workload was not a reliable bidirectional QUIC stream",
        )?;
        println!(
            "C5_DIRECT_QUINN side={i} stream_frames={} datagram_frames={} lost_packets={} lost_bytes={} cwnd={} srtt_us={} mtu={} black_holes={}",
            stats.frame_tx.stream - pre[i].stream,
            stats.frame_tx.datagram - pre[i].datagram,
            stats.path.lost_packets,
            stats.path.lost_bytes,
            stats.path.cwnd,
            stats.path.rtt.as_micros(),
            stats.path.current_mtu,
            stats.path.black_holes_detected,
        );
    }
    let warm = trace.0[COLD];
    let last = trace.0[COLD + WARM];
    let ns = last.at.duration_since(warm.at).as_nanos();
    let bytes = last.verified - warm.verified;
    check(
        on_time && ns >= 15_000_000_000 && bytes > 0,
        "direct QUIC warm window invalid",
    )?;
    println!(
        "C5_DIRECT_BODY samples={} echo_ns={} windows=true warm_ns={ns} warm_bytes={bytes} warm_mbps={:.9} bare_data_path=true",
        trace.0.len(),
        rtt.as_nanos(),
        bytes as f64 * 8e3 / ns as f64,
    );
    Ok(())
}
