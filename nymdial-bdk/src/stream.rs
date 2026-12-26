//! Blocking `Read + Write` over nymdial's async stream, which is what electrum-client's `RawClient` wants.

use std::future::Future;
use std::io::{self, Read, Write};
use std::pin::{pin, Pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::Thread;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;

use crate::Error;

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Run `fut` on this thread until it is ready or `deadline` passes. The work behind it runs on `rt`'s own threads.
///
/// Not `Handle::block_on`, because that panics when the caller is itself inside async code, and a wallet library
/// shouldn't bring its host down for that.
pub(crate) fn wait<F: Future>(rt: &Handle, deadline: Instant, fut: F) -> Option<F::Output> {
    let _in_runtime = rt.enter();
    // Outside tokio's cooperative budget: on a runtime thread, a spent budget would keep the future pending for good.
    let mut fut = pin!(tokio::task::unconstrained(fut));
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return Some(v);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        std::thread::park_timeout(left);
    }
}

/// The time limit of the call in progress. The client sets it before each call; the stream obeys it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CallClock {
    pub(crate) until: Instant,
    pub(crate) budget: Duration,
    /// `until` comes from the budget for the whole sync, not from the call.
    pub(crate) last: bool,
}

impl CallClock {
    pub(crate) fn expired(&self) -> Error {
        if self.last {
            Error::OutOfTime
        } else {
            Error::Timeout { what: "the server's answer", after: self.budget }
        }
    }
}

pub(crate) struct BlockingStream<S> {
    inner: S,
    rt: Handle,
    clock: Arc<Mutex<CallClock>>,
    /// Longest line (one JSON-RPC message) accepted, and the length of the current one so far.
    max_line: usize,
    line: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> BlockingStream<S> {
    pub(crate) fn new(inner: S, rt: Handle, clock: Arc<Mutex<CallClock>>, max_line: usize) -> Self {
        Self { inner, rt, clock, max_line, line: 0 }
    }

    fn poll<T>(&mut self, mut f: impl FnMut(Pin<&mut S>, &mut Context<'_>) -> Poll<io::Result<T>>) -> io::Result<T> {
        let clock = *self.clock.lock().unwrap_or_else(|p| p.into_inner());
        // `wait` only looks at the clock when it has to wait, which it never does while data keeps coming.
        if clock.until <= Instant::now() {
            return Err(clock.expired().io());
        }
        let inner = &mut self.inner;
        wait(&self.rt, clock.until, std::future::poll_fn(|cx| f(Pin::new(&mut *inner), cx)))
            .unwrap_or_else(|| Err(clock.expired().io()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Read for BlockingStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.poll(|s, cx| {
            let mut b = ReadBuf::new(buf);
            s.poll_read(cx, &mut b).map_ok(|()| b.filled().len())
        })?;
        if n == 0 {
            // electrum-client would read this as an empty JSON document; say what it is.
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the connection was closed"));
        }
        for part in buf[..n].split_inclusive(|b| *b == b'\n') {
            self.line += part.len();
            if self.line > self.max_line {
                return Err(Error::BadAnswer(format!("one message is longer than {} bytes", self.max_line)).io());
            }
            if part.ends_with(b"\n") {
                self.line = 0;
            }
        }
        Ok(n)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Write for BlockingStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.poll(|s, cx| s.poll_write(cx, buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.poll(|s, cx| s.poll_flush(cx))
    }
}
