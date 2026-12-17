//! Bounded counters on the public Tokio I/O boundary, only copied at existing sample cuts.
use std::{
    cell::Cell,
    io, mem,
    pin::Pin,
    task::{Context, Poll},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Stats {
    pub(super) admitted: u64,
    pub(super) consumed: u64,
    pub(super) dispatched: u64,
    pending_writes: u64,
    pending_reads: u64,
    ready_reads: u64,
    pub(super) read_errors: u64,
    last_write_poll_ns: Option<u64>,
    last_read_poll_ns: Option<u64>,
    last_pending_poll_ns: Option<u64>,
    last_ready_read_ns: Option<u64>,
    last_dispatch_ns: Option<u64>,
    read_pending: bool,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Cut {
    pub ns: u64,
    pub stats: Stats,
}

pub(super) struct Probe {
    zero: Instant,
    stats: Cell<Stats>,
}

impl Probe {
    pub(super) fn new(zero: Instant) -> Self {
        Self {
            zero,
            stats: Cell::default(),
        }
    }

    fn ns(&self, at: Instant) -> u64 {
        at.duration_since(self.zero).as_nanos() as u64
    }

    pub(super) fn cut(&self, at: Instant) -> Cut {
        Cut {
            ns: self.ns(at),
            stats: self.stats.get(),
        }
    }

    pub(super) fn dispatched(&self, bytes: usize) {
        self.stats.update(|mut s| {
            s.dispatched += bytes as u64;
            s.last_dispatch_ns = Some(self.ns(Instant::now()));
            s
        });
    }
}

pub(super) struct Io<'a, T> {
    pub inner: T,
    pub trace: Option<&'a Probe>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Io<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(probe) = self.trace else {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        };
        let at = probe.ns(Instant::now());
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        probe.stats.update(|mut s| {
            s.last_read_poll_ns = Some(at);
            s.read_pending = result.is_pending();
            match &result {
                Poll::Pending => {
                    s.pending_reads += 1;
                    s.last_pending_poll_ns = Some(at);
                }
                Poll::Ready(Ok(())) => {
                    s.ready_reads += 1;
                    s.last_ready_read_ns = Some(probe.ns(Instant::now()));
                    s.consumed += (buf.filled().len() - before) as u64;
                }
                Poll::Ready(Err(_)) => s.read_errors += 1,
            }
            s
        });
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Io<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(probe) = self.trace else {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        };
        let at = probe.ns(Instant::now());
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        probe.stats.update(|mut s| {
            s.last_write_poll_ns = Some(at);
            match &result {
                Poll::Ready(Ok(n)) => s.admitted += *n as u64,
                Poll::Pending => s.pending_writes += 1,
                Poll::Ready(Err(_)) => {}
            }
            s
        });
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const _: () = assert!(mem::size_of::<Cut>() <= 192);

#[test]
fn partial_io_and_pending_poll_do_not_advance_the_wrong_offset() {
    use std::task::Waker;
    let probe = Probe::new(Instant::now());
    let (inner, mut peer) = tokio::io::duplex(2);
    let mut io = Io {
        inner,
        trace: Some(&probe),
    };
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut io).poll_write(&mut cx, b"xyz"),
        Poll::Ready(Ok(2))
    ));
    assert!(Pin::new(&mut io).poll_write(&mut cx, b"z").is_pending());

    let mut bytes = [0; 4];
    let mut output = ReadBuf::new(&mut bytes);
    assert!(
        Pin::new(&mut io)
            .poll_read(&mut cx, &mut output)
            .is_pending()
    );
    let empty = probe.cut(Instant::now());
    assert_eq!(
        (
            empty.stats.admitted,
            empty.stats.consumed,
            empty.stats.dispatched
        ),
        (2, 0, 0)
    );
    assert_eq!(
        (
            empty.stats.pending_writes,
            empty.stats.pending_reads,
            empty.stats.ready_reads
        ),
        (1, 1, 0)
    );
    assert!(empty.stats.read_pending);
    assert_eq!(
        empty.stats.last_read_poll_ns,
        empty.stats.last_pending_poll_ns
    );

    assert!(matches!(
        Pin::new(&mut peer).poll_write(&mut cx, b"ab"),
        Poll::Ready(Ok(2))
    ));
    assert!(matches!(
        Pin::new(&mut io).poll_read(&mut cx, &mut output),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(output.filled(), b"ab");
    let read = probe.cut(Instant::now()).stats;
    assert!(!read.read_pending);
    assert_eq!(
        (read.ready_reads, read.consumed, read.dispatched),
        (1, 2, 0)
    );
    assert!(read.last_dispatch_ns.is_none());

    probe.dispatched(2);
    let dispatched = probe.cut(Instant::now()).stats;
    assert_eq!(
        (
            dispatched.admitted,
            dispatched.consumed,
            dispatched.dispatched
        ),
        (2, 2, 2)
    );
    assert!(dispatched.last_read_poll_ns <= dispatched.last_ready_read_ns);
    assert!(dispatched.last_ready_read_ns <= dispatched.last_dispatch_ns);
}
