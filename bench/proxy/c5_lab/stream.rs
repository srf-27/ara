//! Pinned Quinn callsites only. Observe frame metadata, never packet or stream contents.
use super::{COLD, Sample, WARM, offset};
use quinn::{Dir, Side, StreamId};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    fs::File,
    io::{BufWriter, Write},
    sync::{Arc, Mutex},
    time::Instant,
};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
    subscriber::Interest,
};

const CUTS: usize = COLD + WARM + 2;
const MAX: usize = 524_288;
const CONNECTION: &str = "quinn_proto::connection";
const STREAMS: &str = "quinn_proto::connection::streams::state";

pub(super) fn business() -> StreamId {
    StreamId::new(Side::Client, Dir::Bi, 1)
}

#[derive(Default)]
struct Fields {
    pn: Option<u64>,
    data: bool,
    rx: Option<bool>,
    business: Option<bool>,
    offset: Option<u64>,
    len: Option<u16>,
    fin: Option<bool>,
}

impl Visit for Fields {
    fn record_u64(&mut self, f: &Field, n: u64) {
        match f.name() {
            "pn" => self.pn = Some(n),
            "off" | "offset" => self.offset = Some(n),
            "len" => self.len = n.try_into().ok(),
            _ => {}
        }
    }

    fn record_bool(&mut self, f: &Field, b: bool) {
        if f.name() == "fin" {
            self.fin = Some(b);
        }
    }

    fn record_debug(&mut self, f: &Field, value: &dyn fmt::Debug) {
        match f.name() {
            "space" => self.data = format!("{value:?}") == "Data",
            "message" => {
                self.rx = match format!("{value:?}").as_str() {
                    "STREAM" => Some(false),
                    "got stream frame" => Some(true),
                    _ => None,
                }
            }
            "id" => {
                self.business = match format!("{value:?}").as_str() {
                    "client bidirectional stream 0" => Some(false),
                    "client bidirectional stream 1" => Some(true),
                    _ => None,
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Piece {
    off: u64,
    len: u16,
    business: bool,
    fin: bool,
}

struct Frame {
    piece: Piece,
    pn: u64,
    span: u32,
    driver: u8,
    rx: bool,
}

const _: () = assert!(std::mem::size_of::<Frame>() <= 32);

type Counts = [[u64; 2]; 2]; // side -> tx / rx

struct Mark {
    ns: u64,
    cost: u64,
    end: usize,
    counts: Counts,
    offsets: [offset::Stats; 2],
    offered: u64,
    verified: u64,
}

#[derive(Default)]
struct Archive {
    drivers: u8,
    next: u32,
    driver: Option<u8>,
    packet: Option<(u32, bool, Option<u64>)>,
    entered: bool,
    invalid: bool,
    cost: u64,
    frames: Vec<Frame>,
    cuts: Vec<Mark>,
}

#[derive(Clone)]
pub(super) struct Tape(Arc<Mutex<Archive>>);

impl Tape {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(Archive {
            next: 2,
            frames: Vec::with_capacity(MAX),
            cuts: Vec::with_capacity(CUTS),
            ..Archive::default()
        })))
    }

    fn observe(&self, f: impl FnOnce(&mut Archive) -> Option<()>) {
        let start = Instant::now();
        let mut a = self.0.try_lock().unwrap();
        if !a.invalid && a.cuts.len() < CUTS {
            a.invalid = f(&mut a).is_none();
            a.cost += start.elapsed().as_nanos() as u64;
        }
    }

    pub(super) fn cut(&self, sample: &Sample, counts: Counts) {
        let mut a = self.0.try_lock().unwrap();
        if a.drivers != 2 || a.driver.is_some() || a.packet.is_some() || a.cuts.len() >= CUTS {
            a.invalid = true;
            return;
        }
        let [left, right] = sample.offsets.map(Option::unwrap);
        let mark = Mark {
            ns: left.ns,
            cost: a.cost,
            end: a.frames.len(),
            counts,
            offsets: [left.stats, right.stats],
            offered: sample.offered,
            verified: sample.delivered,
        };
        a.invalid |= left.ns != right.ns;
        a.cuts.push(mark);
    }
}

impl Subscriber for Tape {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        if m.is_span() {
            matches!(
                (m.target(), m.name()),
                ("quinn::connection", "drive")
                    | ("quinn_proto::connection::packet_builder", "send")
                    | (CONNECTION, "recv")
            )
        } else {
            matches!(m.target(), STREAMS | CONNECTION)
                && m.fields().field("fin").is_some()
                && m.fields().field("id").is_some()
        }
    }

    fn register_callsite(&self, m: &'static Metadata<'static>) -> Interest {
        if self.enabled(m) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn new_span(&self, attr: &Attributes<'_>) -> Id {
        let mut id = u32::MAX;
        self.observe(|a| {
            if attr.metadata().name() == "drive" {
                if a.drivers >= 2 || !a.cuts.is_empty() {
                    return None;
                }
                a.drivers += 1;
                id = a.drivers.into();
            } else {
                a.next = a.next.checked_add(1)?;
                id = a.next;
                if !a.cuts.is_empty() {
                    if a.driver.is_none() || a.packet.is_some() {
                        return None;
                    }
                    let mut fields = Fields::default();
                    attr.record(&mut fields);
                    a.packet = Some((
                        id,
                        attr.metadata().name() == "recv",
                        fields.pn.filter(|_| fields.data),
                    ));
                }
            }
            Some(())
        });
        Id::from_u64(id.into())
    }

    fn enter(&self, id: &Id) {
        self.observe(|a| {
            if a.cuts.is_empty() {
                return Some(());
            }
            let n = id.into_u64();
            if n <= 2 {
                if a.driver.replace(n as u8 - 1).is_some() {
                    return None;
                }
            } else if u64::from(a.packet?.0) != n || std::mem::replace(&mut a.entered, true) {
                return None;
            }
            Some(())
        });
    }

    fn exit(&self, id: &Id) {
        self.observe(|a| {
            if a.cuts.is_empty() {
                return Some(());
            }
            let n = id.into_u64();
            if n <= 2 {
                (a.driver.take()? + 1 == n as u8 && a.packet.is_none()).then_some(())
            } else {
                (u64::from(a.packet.take()?.0) == n && std::mem::take(&mut a.entered)).then_some(())
            }
        });
    }

    fn event(&self, event: &Event<'_>) {
        self.observe(|a| {
            if a.cuts.is_empty() {
                return Some(());
            }
            let (span, rx, pn) = a.packet?;
            let mut f = Fields::default();
            event.record(&mut f);
            if !a.entered
                || f.rx? != rx
                || (event.metadata().target() == CONNECTION) != rx
                || a.frames.len() >= MAX
                || f.len? > crate::link::MTU
            {
                return None;
            }
            a.frames.push(Frame {
                driver: a.driver?,
                span,
                rx,
                pn: pn?,
                piece: Piece {
                    off: f.offset?,
                    len: f.len?,
                    business: f.business?,
                    fin: f.fin?,
                },
            });
            Some(())
        });
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
}

#[derive(Default)]
struct Ranges {
    spans: BTreeMap<u64, u64>,
    total: u64,
    unique: u64,
    high: u64,
    fin: Option<u64>,
    advance_pn: Option<u64>,
}

impl Ranges {
    fn prefix(&self) -> u64 {
        self.spans.get(&0).copied().unwrap_or(0)
    }

    fn add(&mut self, p: Piece, pn: u64) -> Result<(), &'static str> {
        let before = self.prefix();
        let len = u64::from(p.len);
        let mut lo = p.off;
        let mut hi = lo.checked_add(len).ok_or("TRACE_OFFSET")?;
        if hi >= 1 << 62
            || self.fin.is_some_and(|end| hi > end || (p.fin && hi != end))
            || (p.fin && hi < self.high)
        {
            return Err("TRACE_FINAL_SIZE");
        }
        if p.fin {
            self.fin = Some(hi);
        }
        self.high = self.high.max(hi);
        if len != 0 {
            self.total += len;
            while let Some((&l, &h)) = self.spans.range(..=hi).next_back() {
                if h < lo {
                    break;
                }
                lo = lo.min(l);
                hi = hi.max(h);
                self.spans.remove(&l);
                self.unique -= h - l;
            }
            self.unique += hi - lo;
            self.spans.insert(lo, hi);
        }
        if self.prefix() > before {
            self.advance_pn = Some(pn);
        }
        Ok(())
    }
}

type Check<T> = Result<T, &'static str>;

impl Archive {
    // Both endpoint-local handle numbers can be zero. Do not infer side from creation order.
    fn orientation(&self) -> Check<usize> {
        if self.invalid || self.frames.is_empty() || self.cuts.len() != CUTS {
            return Err("TRACE_INCOMPLETE");
        }
        let start = &self.cuts[0];
        if start.end != 0 || start.counts.iter().flatten().any(|&n| n == 0) {
            return Err("TRACE_BASELINE");
        }
        let mut possible = [true; 2];
        let mut counts = [[0u64; 2]; 2];
        for pair in self.cuts.windows(2) {
            let [a, b] = pair else { unreachable!() };
            if b.ns <= a.ns
                || (b.cost - a.cost) * 20 > b.ns - a.ns
                || (b.cost - start.cost) * 50 > b.ns - start.ns
            {
                return Err("TRACE_OVERHEAD");
            }
            for f in &self.frames[a.end..b.end] {
                counts[f.driver as usize][f.rx as usize] += 1;
            }
            for (flip, ok) in possible.iter_mut().enumerate() {
                *ok &= (0..2).all(|i| {
                    (0..2).all(|j| {
                        b.counts[i][j].checked_sub(start.counts[i][j]) == Some(counts[i ^ flip][j])
                    })
                });
            }
        }
        match possible {
            [true, false] => Ok(0),
            [false, true] => Ok(1),
            [false, false] => Err("TRACE_COUNTERS"),
            _ => Err("TRACE_AMBIGUOUS"),
        }
    }

    fn audit(&self, flip: usize) -> Check<Vec<String>> {
        let mut sent = HashMap::new();
        let mut directions: [[Ranges; 2]; 2] = Default::default();
        let mut lines = Vec::with_capacity(CUTS * 2);
        let mut start = 0;
        for (tick, m) in self.cuts.iter().enumerate() {
            for group in self.frames[start..m.end].chunk_by(|a, b| a.span == b.span) {
                let f = &group[0];
                let from = f.driver as usize ^ flip ^ f.rx as usize;
                let key = (from, f.pn);
                if f.rx {
                    let tx: &[Frame] = sent
                        .get_mut(&key)
                        .and_then(Option::take)
                        .ok_or("TRACE_UNMATCHED_RX")?;
                    if tx.iter().map(|x| x.piece).ne(group.iter().map(|x| x.piece)) {
                        return Err("TRACE_PACKET");
                    }
                } else if sent.insert(key, Some(group)).is_some() {
                    return Err("TRACE_REUSED_PN");
                }
                for frame in group.iter().filter(|x| x.piece.business) {
                    directions[from][f.rx as usize].add(frame.piece, f.pn)?;
                }
            }
            start = m.end;
            for (from, [tx, rx]) in directions.iter().enumerate() {
                let admitted = m.offsets[from].admitted;
                let dst = m.offsets[1 - from];
                let expected = if from == 0 {
                    m.offered
                } else {
                    super::REPLY as u64
                };
                let prefix = rx.prefix();
                if admitted > expected
                    || tx.high > admitted
                    || rx.unique > tx.unique
                    || prefix < dst.consumed
                    || dst.dispatched > dst.consumed
                    || dst.read_errors != 0
                    || (from == 0 && m.verified > dst.dispatched)
                {
                    return Err("TRACE_BOUNDARY");
                }
                if tick == CUTS - 1
                    && (expected == 0
                        || admitted != expected
                        || dst.dispatched != expected
                        || prefix != expected
                        || tx.prefix() != expected
                        || tx.fin != Some(expected)
                        || rx.fin != Some(expected)
                        || m.verified != m.offered)
                {
                    return Err("TRACE_DRAIN");
                }
                let next = rx.spans.range(prefix..).next().map(|(&l, _)| l);
                lines.push(format!(
                    "stream_cut tick={tick} from={from} at_ns={} callback_ns={} events={} counters={:?} tx_high={} tx_unique={} tx_overlap={} rx_high={} rx_unique={} rx_overlap={} prefix={prefix} next={next:?} last_advance_pn={:?} rx_fin={:?}",
                    m.ns,m.cost,m.end,m.counts,tx.high,tx.unique,tx.total-tx.unique,
                    rx.high,rx.unique,rx.total-rx.unique,rx.advance_pn,rx.fin
                ));
            }
        }
        Ok(lines)
    }

    fn export(&self, flip: usize, tag: &str) -> std::io::Result<()> {
        let dir = std::env::temp_dir().join("ara-c5-traces");
        std::fs::create_dir_all(&dir)?;
        let id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(std::io::Error::other)?
            .as_nanos();
        let path = dir.join(format!("{tag}-{id}.frames"));
        println!("trace_file={}", path.display());
        let mut out = BufWriter::new(File::create_new(path)?);
        writeln!(out, "tick,from,rx,stream_index,data_pn,off,len,fin")?;
        let mut start = 0;
        for (tick, m) in self.cuts.iter().enumerate() {
            for f in &self.frames[start..m.end] {
                let from = f.driver as usize ^ flip ^ f.rx as usize;
                let p = f.piece;
                writeln!(
                    out,
                    "{tick},{from},{},{},{},{},{},{}",
                    f.rx as u8, p.business as u8, f.pn, p.off, p.len, p.fin as u8
                )?;
            }
            start = m.end;
        }
        out.flush()?;
        out.get_ref().sync_data()
    }
}

impl Tape {
    pub(super) fn report(&self, tag: &str) -> Check<()> {
        let a = self.0.try_lock().unwrap();
        let flip = a.orientation()?;
        let lines = a.audit(flip)?;
        a.export(flip, tag).map_err(|err| {
            eprintln!("trace export: {err}");
            "TRACE_EXPORT"
        })?;
        println!("trace_driver0_side={flip} trace_events={}", a.frames.len());
        for line in lines {
            println!("{line}");
        }
        Ok(())
    }
}

#[test]
fn touching_partial_duplicate_and_out_of_order_fin_count_only_unique_bytes() {
    let mut r = Ranges::default();
    let piece = |off, len, fin| Piece {
        off,
        len,
        fin,
        business: true,
    };
    r.add(piece(8, 0, true), 1).unwrap();
    r.add(piece(5, 3, true), 2).unwrap();
    r.add(piece(2, 4, false), 3).unwrap();
    assert_eq!((r.prefix(), r.unique, r.total, r.high), (0, 6, 7, 8));
    r.add(piece(0, 2, false), 4).unwrap();
    r.add(piece(0, 8, true), 5).unwrap();
    assert_eq!(
        (r.prefix(), r.unique, r.total, r.high, r.advance_pn),
        (8, 8, 17, 8, Some(4))
    );
    assert!(r.add(piece(0, 7, true), 6).is_err());
    assert!(r.add(piece(8, 1, false), 7).is_err());
    assert!(r.add(piece(u64::MAX, 1, false), 8).is_err());
}

#[test]
fn pinned_callsites_reconcile_two_drivers_same_handle_and_same_pn() {
    #[derive(Debug)]
    struct Data;
    let tape = Tape::new();
    let _scope = tracing::subscriber::set_default(tape.clone());
    let b = tracing::debug_span!(target:"quinn::connection","drive",id=0usize);
    let a = tracing::debug_span!(target:"quinn::connection","drive",id=0usize);
    let mut counts = [[1, 1]; 2];
    let mut sample = Sample {
        at: Instant::now(),
        offered: 0,
        delivered: 0,
        legs: Default::default(),
        raw: Default::default(),
        paths: Default::default(),
        offsets: [Some(offset::Cut {
            ns: 0,
            stats: Default::default(),
        }); 2],
    };
    tape.cut(&sample, counts);
    let mut seen = counts;
    let mut packet = |from: usize, id: StreamId, pn: u64, off: u64, len: u64, fin: bool| {
        let drivers = [&a, &b];
        {
            let _d = drivers[from].enter();
            let _s=tracing::trace_span!(target:"quinn_proto::connection::packet_builder","send",space=?Data,pn).entered();
            tracing::trace!(target:STREAMS, id=%id,off,len,fin,"STREAM");
        }
        {
            let _d = drivers[1 - from].enter();
            let _r = tracing::trace_span!(target:CONNECTION,"recv",space=?Data,pn).entered();
            tracing::trace!(target:CONNECTION, id=%id,offset=off,len=len as usize,fin,"got stream frame");
        }
        seen[from][0] += 1;
        seen[1 - from][1] += 1;
        seen
    };
    let control = StreamId::new(Side::Client, Dir::Bi, 0);
    packet(0, control, 8, 0, 1, true);
    let c = packet(0, business(), 9, 2, 2, true);
    sample.offered = 4;
    let mut x = offset::Stats::default();
    x.admitted = 4;
    let mut y = offset::Stats::default();
    sample.offsets = [x, y].map(|stats| {
        Some(offset::Cut {
            ns: 100_000_000,
            stats,
        })
    });
    tape.cut(&sample, c);
    packet(0, business(), 10, 0, 2, false);
    y.admitted = super::REPLY as u64;
    y.consumed = 4;
    y.dispatched = 4;
    x.consumed = y.admitted;
    x.dispatched = x.consumed;
    for i in (0..y.admitted).step_by(1024) {
        let len = 1024.min(y.admitted - i);
        counts = packet(1, business(), 9 + i, i, len, i + len == y.admitted);
    }
    sample.delivered = 4;
    for i in 2..CUTS {
        sample.offsets = [x, y].map(|stats| {
            Some(offset::Cut {
                ns: i as u64 * 100_000_000,
                stats,
            })
        });
        tape.cut(&sample, counts);
    }
    let mut archive = tape.0.lock().unwrap();
    for m in &mut archive.cuts {
        m.cost = 0;
    }
    assert_eq!(archive.orientation(), Ok(1));
    let lines = archive.audit(1).unwrap();
    assert!(lines[2].contains("rx_unique=2 rx_overlap=0 prefix=0 next=Some(2)"));
    assert!(lines[4].contains("prefix=4 next=None last_advance_pn=Some(10)"));
    archive.cuts[CUTS - 1].cost = 5_000_001;
    assert_eq!(archive.orientation(), Err("TRACE_OVERHEAD"));
    archive.cuts[CUTS - 1].cost = 0;
    archive.cuts[1].counts[0][0] += 1;
    assert_eq!(archive.orientation(), Err("TRACE_COUNTERS"));
    archive.frames[3].pn = 777;
    assert_eq!(archive.audit(1).unwrap_err(), "TRACE_UNMATCHED_RX");
    archive.frames[3].pn = 9;
    archive.frames[3].piece.off = 1;
    assert_eq!(archive.audit(1).unwrap_err(), "TRACE_PACKET");
    archive.frames[3].piece.off = 2;
    archive.cuts[CUTS - 1].offsets[0].dispatched -= 1;
    assert_eq!(archive.audit(1).unwrap_err(), "TRACE_DRAIN");
    archive.frames.truncate(4);
    archive.frames[2].driver = 0;
    archive.frames[3].driver = 1;
    for m in &mut archive.cuts[1..] {
        m.end = 4;
        m.counts = [[2; 2]; 2];
    }
    assert_eq!(archive.orientation(), Err("TRACE_AMBIGUOUS"));
    archive.frames.clear();
    assert_eq!(archive.orientation(), Err("TRACE_INCOMPLETE"));
}
