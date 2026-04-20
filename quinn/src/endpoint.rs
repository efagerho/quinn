use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    io::{self, IoSliceMut},
    mem,
    net::{SocketAddr, SocketAddrV6},
    pin::Pin,
    str,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

#[cfg(all(
    not(wasm_browser),
    any(feature = "runtime-tokio", feature = "runtime-smol"),
    any(feature = "aws-lc-rs", feature = "ring"),
))]
use crate::runtime::default_runtime;
use crate::{
    Instant,
    runtime::{AsyncUdpSocket, Runtime, UdpSender},
    udp_transmit,
};
use bytes::{Bytes, BytesMut};
use pin_project_lite::pin_project;
use proto::{
    self as proto, ClientConfig, ConnectError, ConnectionError, ConnectionHandle, EndpointEvent,
    ServerConfig,
};
use rustc_hash::FxHashMap;
#[cfg(all(
    not(wasm_browser),
    any(feature = "runtime-tokio", feature = "runtime-smol"),
    any(feature = "aws-lc-rs", feature = "ring"),
))]
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{Notify, futures::Notified, mpsc};
use tracing::{Instrument, Span};
use udp::{BATCH_SIZE, RecvMeta};

use crate::{
    ConnectionEvent, EndpointConfig, IO_LOOP_BOUND, RECV_TIME_BOUND, VarInt,
    connection::Connecting, incoming::Incoming, work_limiter::WorkLimiter,
};
use proto::{HandleOutcome, NeedsCommit};

/// A QUIC endpoint.
///
/// An endpoint corresponds to a single UDP socket, may host many connections, and may act as both
/// client and server for different connections.
///
/// May be cloned to obtain another handle to the same endpoint.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub(crate) inner: EndpointRef,
    runtime: Arc<dyn Runtime>,
}

impl Endpoint {
    /// Helper to construct an endpoint for use with outgoing connections only
    ///
    /// Note that `addr` is the *local* address to bind to, which should usually be a wildcard
    /// address like `0.0.0.0:0` or `[::]:0`, which allow communication with any reachable IPv4 or
    /// IPv6 address respectively from an OS-assigned port.
    ///
    /// If an IPv6 address is provided, attempts to make the socket dual-stack so as to allow
    /// communication with both IPv4 and IPv6 addresses. As such, calling `Endpoint::client` with
    /// the address `[::]:0` is a reasonable default to maximize the ability to connect to other
    /// address. For example:
    ///
    /// ```
    /// quinn::Endpoint::client((std::net::Ipv6Addr::UNSPECIFIED, 0).into());
    /// ```
    ///
    /// Some environments may not allow creation of dual-stack sockets, in which case an IPv6
    /// client will only be able to connect to IPv6 servers. An IPv4 client is never dual-stack.
    #[cfg(all(
        not(wasm_browser),
        any(feature = "runtime-tokio", feature = "runtime-smol"),
        any(feature = "aws-lc-rs", feature = "ring"), // `EndpointConfig::default()` is only available with these
    ))]
    pub fn client(addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            if let Err(e) = socket.set_only_v6(false) {
                tracing::debug!(%e, "unable to make socket dual-stack");
            }
        }
        socket.bind(&addr.into())?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            runtime.wrap_udp_socket(socket.into())?,
            runtime,
        )
    }

    /// Returns relevant stats from this Endpoint
    pub fn stats(&self) -> EndpointStats {
        self.inner.state.lock().unwrap().stats
    }

    /// Helper to construct an endpoint for use with both incoming and outgoing connections
    ///
    /// Note that `addr` is the *local* address to bind to, which should usually be a wildcard
    /// address like `0.0.0.0:0` or `[::]:0`, which allow communication with any reachable IPv4 or
    /// IPv6 address respectively from an OS-assigned port.
    ///
    /// If an IPv6 address is provided, attempts to make the socket dual-stack so as to allow
    /// communication with both IPv4 and IPv6 clients. As such, calling `Endpoint::server` with
    /// the address `[::]:0` is a reasonable default to maximize the ability to accept connections
    /// from any address.
    ///
    /// Some environments may not allow creation of dual-stack sockets, in which case an IPv6
    /// server will only be able to accept connections from IPv6 clients. An IPv4 server is never
    /// dual-stack.
    #[cfg(all(
        not(wasm_browser),
        any(feature = "runtime-tokio", feature = "runtime-smol"),
        any(feature = "aws-lc-rs", feature = "ring"), // `EndpointConfig::default()` is only available with these
    ))]
    pub fn server(config: ServerConfig, addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            if let Err(e) = socket.set_only_v6(false) {
                tracing::debug!(%e, "unable to make socket dual-stack");
            }
        }
        socket.bind(&addr.into())?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(config),
            runtime.wrap_udp_socket(socket.into())?,
            runtime,
        )
    }

    /// Construct an endpoint with arbitrary configuration and socket
    #[cfg(not(wasm_browser))]
    pub fn new(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: std::net::UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let socket = runtime.wrap_udp_socket(socket)?;
        Self::new_with_abstract_socket(config, server_config, socket, runtime)
    }

    /// Construct an endpoint with arbitrary configuration and pre-constructed abstract socket
    ///
    /// Useful when `socket` has additional state (e.g. sidechannels) attached for which shared
    /// ownership is needed.
    pub fn new_with_abstract_socket(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: Box<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let addr = socket.local_addr()?;
        let allow_mtud = !socket.may_fragment();
        let max_recv_segments = socket.max_receive_segments();
        let rc = EndpointRef::new(
            socket,
            proto::Endpoint::new(Arc::new(config), server_config.map(Arc::new), allow_mtud),
            addr.is_ipv6(),
            runtime.clone(),
        );
        let driver = EndpointDriver::new(rc.clone(), max_recv_segments);
        runtime.spawn(Box::pin(
            async {
                if let Err(e) = driver.await {
                    tracing::error!("I/O error: {}", e);
                }
            }
            .instrument(Span::current()),
        ));
        Ok(Self { inner: rc, runtime })
    }

    /// Get the next incoming connection attempt from a client
    ///
    /// Yields [`Incoming`]s, or `None` if the endpoint is [`close`](Self::close)d. [`Incoming`]
    /// can be `await`ed to obtain the final [`Connection`](crate::Connection), or used to e.g.
    /// filter connection attempts or force address validation, or converted into an intermediate
    /// `Connecting` future which can be used to e.g. send 0.5-RTT data.
    pub fn accept(&self) -> Accept<'_> {
        Accept {
            endpoint: self,
            notify: self.inner.shared.incoming.notified(),
        }
    }

    /// Set the client configuration used by `connect`
    pub fn set_default_client_config(&self, config: ClientConfig) {
        self.inner.0.state.lock().unwrap().default_client_config = Some(config);
    }

    /// Connect to a remote endpoint
    ///
    /// `server_name` must be covered by the certificate presented by the server. This prevents a
    /// connection from being intercepted by an attacker with a valid certificate for some other
    /// server.
    ///
    /// May fail immediately due to configuration errors, or in the future if the connection could
    /// not be established.
    pub fn connect(&self, addr: SocketAddr, server_name: &str) -> Result<Connecting, ConnectError> {
        let Some(config) = self
            .inner
            .0
            .state
            .lock()
            .unwrap()
            .default_client_config
            .clone()
        else {
            return Err(ConnectError::NoDefaultClientConfig);
        };

        self.connect_with(config, addr, server_name)
    }

    /// Connect to a remote endpoint using a custom configuration.
    ///
    /// See [`connect()`] for details.
    ///
    /// [`connect()`]: Endpoint::connect
    pub fn connect_with(
        &self,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        let ipv6 = self.inner.socket.lock().unwrap().ipv6;
        let mut endpoint = self.inner.state.lock().unwrap();
        if endpoint.driver_lost || endpoint.recv_state.connections.close.is_some() {
            return Err(ConnectError::EndpointStopping);
        }
        if addr.is_ipv6() && !ipv6 {
            return Err(ConnectError::InvalidRemoteAddress(addr));
        }
        let addr = if ipv6 {
            SocketAddr::V6(ensure_ipv6(addr))
        } else {
            addr
        };

        let (ch, conn) = endpoint
            .inner
            .connect(self.runtime.now(), config, addr, server_name)?;

        let sender = self.inner.socket.lock().unwrap().inner.create_sender();
        endpoint.stats.outgoing_handshakes += 1;
        Ok(endpoint
            .recv_state
            .connections
            .insert(ch, conn, sender, self.runtime.clone()))
    }

    /// Switch to a new UDP socket
    ///
    /// See [`Endpoint::rebind_abstract()`] for details.
    #[cfg(not(wasm_browser))]
    pub fn rebind(&self, socket: std::net::UdpSocket) -> io::Result<()> {
        self.rebind_abstract(self.runtime.wrap_udp_socket(socket)?)
    }

    /// Switch to a new UDP socket
    ///
    /// Allows the endpoint's address to be updated live, affecting all active connections. Incoming
    /// connections and connections to servers unreachable from the new address will be lost.
    ///
    /// On error, the old UDP socket is retained.
    pub fn rebind_abstract(&self, socket: Box<dyn AsyncUdpSocket>) -> io::Result<()> {
        let addr = socket.local_addr()?;
        // Hold the socket mutex only long enough to swap sockets and mint the fresh
        // senders we'll need. The state mutex is acquired separately below.
        let mut socket_handle = self.inner.socket.lock().unwrap();
        socket_handle.prev = Some(mem::replace(&mut socket_handle.inner, socket));
        socket_handle.ipv6 = addr.is_ipv6();
        let response_sender = socket_handle.inner.create_sender();
        let n_connections = self
            .inner
            .state
            .lock()
            .unwrap()
            .recv_state
            .connections
            .senders
            .len();
        let mut rebind_senders: VecDeque<Pin<Box<dyn UdpSender>>> =
            VecDeque::with_capacity(n_connections);
        for _ in 0..n_connections {
            rebind_senders.push_back(socket_handle.inner.create_sender());
        }
        drop(socket_handle);

        let mut inner = self.inner.state.lock().unwrap();
        inner.response_sender = response_sender;
        for sender in inner.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let new_sender = match rebind_senders.pop_front() {
                Some(s) => s,
                // Connection count grew between the two locks (unlikely); mint on the fly.
                None => self.inner.socket.lock().unwrap().inner.create_sender(),
            };
            let _ = sender.send(ConnectionEvent::Rebind(new_sender));
        }
        if let Some(driver) = inner.driver.take() {
            // Ensure the driver can register for wake-ups from the new socket
            driver.wake();
        }

        Ok(())
    }

    /// Replace the server configuration, affecting new incoming connections only
    ///
    /// Useful for e.g. refreshing TLS certificates without disrupting existing connections.
    pub fn set_server_config(&self, server_config: Option<ServerConfig>) {
        self.inner
            .state
            .lock()
            .unwrap()
            .inner
            .set_server_config(server_config.map(Arc::new))
    }

    /// Get the local `SocketAddr` the underlying socket is bound to
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.socket.lock().unwrap().inner.local_addr()
    }

    /// Get the number of connections that are currently open
    pub fn open_connections(&self) -> usize {
        self.inner.state.lock().unwrap().inner.open_connections()
    }

    /// Close all of this endpoint's connections immediately and cease accepting new connections.
    ///
    /// See [`Connection::close()`] for details.
    ///
    /// [`Connection::close()`]: crate::Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let mut endpoint = self.inner.state.lock().unwrap();
        endpoint.recv_state.connections.close = Some((error_code, reason.clone()));
        for sender in endpoint.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let _ = sender.send(ConnectionEvent::Close {
                error_code,
                reason: reason.clone(),
            });
        }
        self.inner.shared.incoming.notify_waiters();
    }

    /// Wait for all connections on the endpoint to be cleanly shut down
    ///
    /// Waiting for this condition before exiting ensures that a good-faith effort is made to notify
    /// peers of recent connection closes, whereas exiting immediately could force them to wait out
    /// the idle timeout period.
    ///
    /// Does not proactively close existing connections or cause incoming connections to be
    /// rejected. Consider calling [`close()`] if that is desired.
    ///
    /// [`close()`]: Endpoint::close
    pub async fn wait_idle(&self) {
        loop {
            {
                let endpoint = &mut *self.inner.state.lock().unwrap();
                if endpoint.recv_state.connections.is_empty() {
                    break;
                }
                // Construct future while lock is held to avoid race
                self.inner.shared.idle.notified()
            }
            .await;
        }
    }
}

/// Statistics on [Endpoint] activity
#[non_exhaustive]
#[derive(Debug, Default, Copy, Clone)]
pub struct EndpointStats {
    /// Cumulative number of Quic handshakes accepted by this [Endpoint]
    pub accepted_handshakes: u64,
    /// Cumulative number of Quic handshakes sent from this [Endpoint]
    pub outgoing_handshakes: u64,
    /// Cumulative number of Quic handshakes refused on this [Endpoint]
    pub refused_handshakes: u64,
    /// Cumulative number of Quic handshakes ignored on this [Endpoint]
    pub ignored_handshakes: u64,
}

/// A future that drives IO on an endpoint
///
/// This task functions as the switch point between the UDP socket object and the
/// `Endpoint` responsible for routing datagrams to their owning `Connection`.
/// In order to do so, it also facilitates the exchange of different types of events
/// flowing between the `Endpoint` and the tasks managing `Connection`s. As such,
/// running this task is necessary to keep the endpoint's connections running.
///
/// `EndpointDriver` futures terminate when all clones of the `Endpoint` have been dropped, or when
/// an I/O error occurs.
#[must_use = "endpoint drivers must be spawned for I/O to occur"]
pub(crate) struct EndpointDriver {
    endpoint: EndpointRef,
    /// UDP recv scratch. Owned solely by the driver so neither the state nor socket mutex
    /// needs to hold it.
    recv_buf: Box<[u8]>,
    /// Bounds wall-clock spent in `poll_recv`/`partial_handle` per driver poll.
    recv_limiter: WorkLimiter,
    /// `NeedsCommit` contexts produced by off-lock `partial_handle`, drained under the state
    /// mutex by `commit_drive`. Reused across polls to keep hot-path allocations at zero.
    outcomes: Vec<NeedsCommit>,
    /// Reused for stateless responses produced off-lock (version negotiation) and under lock
    /// (stateless reset during commit).
    response_buf: Vec<u8>,
    /// Sender used to dispatch stateless responses produced by off-lock `partial_handle`
    /// (primarily version negotiation). Distinct from `State::response_sender`, which covers
    /// API-triggered paths (accept/refuse/retry).
    response_sender: Pin<Box<dyn UdpSender>>,
}

impl EndpointDriver {
    fn new(endpoint: EndpointRef, max_recv_segments: usize) -> Self {
        let socket = endpoint.socket.lock().unwrap();
        let response_sender = socket.inner.create_sender();
        drop(socket);
        let state = endpoint.state.lock().unwrap();
        let max_udp_payload = state.inner.config().get_max_udp_payload_size().min(64 * 1024) as usize;
        drop(state);
        let recv_buf = vec![0u8; max_udp_payload * max_recv_segments * BATCH_SIZE].into_boxed_slice();
        Self {
            endpoint,
            recv_buf,
            recv_limiter: WorkLimiter::new(RECV_TIME_BOUND),
            outcomes: Vec::new(),
            response_buf: Vec::new(),
            response_sender,
        }
    }

    /// Off-lock phase: drain UDP recv into `recv_buf` (briefly holding the socket mutex),
    /// then run `partial_handle` on each datagram without any endpoint mutex held. Drop
    /// and Response outcomes are fully handled here; Commit outcomes are stashed in
    /// `self.outcomes` for the subsequent on-lock commit phase.
    ///
    /// Returns `Ok(keep_going)` where `keep_going` indicates the work limiter interrupted
    /// the loop early (i.e. more recv work is likely available immediately).
    fn partial_drive(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        received_connection_packet: &mut bool,
    ) -> Result<bool, io::Error> {
        let runtime = self.endpoint.runtime.clone();
        let get_time = || runtime.now();
        self.recv_limiter.start_cycle(get_time);

        // Drain prev_socket first (migration path). Datagrams there don't count towards
        // `received_connection_packet`, matching the pre-refactor semantics where any
        // traffic on the *new* socket was what retired the abandoned one.
        if let Err(e) = self.drain_prev_socket(cx, now) {
            // Match legacy behaviour: on error, drop prev_socket but keep going.
            let mut socket = self.endpoint.socket.lock().unwrap();
            socket.prev = None;
            drop(socket);
            tracing::debug!(%e, "dropping prev_socket after recv error");
        }

        let mut keep_going = false;
        loop {
            if !self.drain_one_recv(
                cx,
                now,
                RecvTarget::Main,
                Some(received_connection_packet),
            )? {
                break;
            }
            if !self.recv_limiter.allow_work(get_time) {
                keep_going = true;
                break;
            }
        }

        self.recv_limiter.finish_cycle(get_time);
        Ok(keep_going)
    }

    /// Drain the abandoned (`prev`) socket, best-effort. Returns `Ok(())` on success
    /// (including when no datagrams were available); propagates hard I/O errors so the
    /// caller can drop the socket.
    fn drain_prev_socket(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
    ) -> Result<(), io::Error> {
        // Bounded to avoid a runaway prev_socket starving the main recv loop; the work
        // limiter bound covers the full driver poll, which is fine for our purposes.
        loop {
            let had_prev = self.endpoint.socket.lock().unwrap().prev.is_some();
            if !had_prev {
                return Ok(());
            }
            if !self.drain_one_recv(cx, now, RecvTarget::Prev, None)? {
                return Ok(());
            }
        }
    }

    /// Perform a single `poll_recv` on the specified socket (briefly holding the socket
    /// mutex), then run `partial_handle` on each returned datagram off-lock.
    ///
    /// Returns `Ok(true)` when datagrams were received and processed, `Ok(false)` when
    /// the socket was `Pending` (nothing to do right now). Surfaces fatal I/O errors.
    fn drain_one_recv(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        target: RecvTarget,
        mut received_connection_packet: Option<&mut bool>,
    ) -> Result<bool, io::Error> {
        let mut metas = [RecvMeta::default(); BATCH_SIZE];
        let mut iovs: [IoSliceMut<'_>; BATCH_SIZE] = {
            let chunk_len = self.recv_buf.len() / BATCH_SIZE;
            let mut bufs = self.recv_buf.chunks_mut(chunk_len).map(IoSliceMut::new);
            // self.recv_buf is sized to split into exactly BATCH_SIZE chunks.
            std::array::from_fn(|_| bufs.next().expect("BATCH_SIZE elements"))
        };

        let poll_outcome = loop {
            let mut socket = self.endpoint.socket.lock().unwrap();
            let result = match target {
                RecvTarget::Main => socket.inner.poll_recv(cx, &mut iovs, &mut metas),
                RecvTarget::Prev => match socket.prev.as_mut() {
                    Some(prev) => prev.poll_recv(cx, &mut iovs, &mut metas),
                    None => return Ok(false),
                },
            };
            drop(socket);
            match result {
                Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionReset => {
                    // Ignore ECONNRESET; undefined in QUIC and may be attacker-injected.
                    continue;
                }
                other => break other,
            }
        };

        let msgs = match poll_outcome {
            Poll::Ready(Ok(n)) => n,
            Poll::Pending => return Ok(false),
            Poll::Ready(Err(e)) => return Err(e),
        };

        self.recv_limiter.record_work(msgs);
        for (meta, buf) in metas.iter().zip(iovs.iter()).take(msgs) {
            let mut data: BytesMut = buf[0..meta.len].into();
            while !data.is_empty() {
                let chunk = data.split_to(meta.stride.min(data.len()));
                self.response_buf.clear();
                let outcome = self.endpoint.proto_shared.partial_handle(
                    now,
                    meta.addr,
                    meta.dst_ip,
                    meta.ecn.map(proto_ecn),
                    chunk,
                    &mut self.response_buf,
                );
                match outcome {
                    HandleOutcome::Drop => {}
                    HandleOutcome::Response(transmit) => {
                        respond(transmit, &self.response_buf, &mut self.response_sender);
                    }
                    HandleOutcome::Commit(nc) => {
                        if let Some(flag) = received_connection_packet.as_deref_mut() {
                            *flag = true;
                        }
                        self.outcomes.push(nc);
                    }
                }
            }
        }
        Ok(true)
    }
}

#[derive(Copy, Clone)]
enum RecvTarget {
    Main,
    Prev,
}

impl Future for EndpointDriver {
    type Output = Result<(), io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let now = this.endpoint.runtime.now();

        let mut received_connection_packet = false;
        let mut keep_going = this.partial_drive(cx, now, &mut received_connection_packet)?;

        // Single state-mutex acquisition for commit + event handling.
        let mut endpoint = this.endpoint.state.lock().unwrap();
        if endpoint.driver.is_none() {
            endpoint.driver = Some(cx.waker().clone());
        }

        endpoint.commit_drive(&mut this.outcomes, &mut this.response_buf);
        keep_going |= endpoint.handle_events(cx, &this.endpoint.shared);

        if !endpoint.recv_state.incoming.is_empty() {
            this.endpoint.shared.incoming.notify_waiters();
        }

        if received_connection_packet {
            // Traffic has arrived on the primary socket, so the abandoned one (if any)
            // is no longer needed. We drop it via the *socket* mutex, not under state.
            let had_prev = {
                let mut socket = this.endpoint.socket.lock().unwrap();
                let had = socket.prev.is_some();
                socket.prev = None;
                had
            };
            let _ = had_prev;
        }

        let done = this.endpoint.shared.ref_count.load(Ordering::Relaxed) == 0
            && endpoint.recv_state.connections.is_empty();
        drop(endpoint);

        if done {
            Poll::Ready(Ok(()))
        } else {
            // `wake_by_ref()` is called outside the lock to minimize lock contention on a
            // multithreaded runtime.
            if keep_going {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

impl fmt::Debug for EndpointDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointDriver")
            .field("outcomes", &self.outcomes.len())
            .finish_non_exhaustive()
    }
}

impl Drop for EndpointDriver {
    fn drop(&mut self) {
        let mut endpoint = self.endpoint.state.lock().unwrap();
        endpoint.driver_lost = true;
        self.endpoint.shared.incoming.notify_waiters();
        // Drop all outgoing channels, signaling the termination of the endpoint to the associated
        // connections.
        endpoint.recv_state.connections.senders.clear();
    }
}

#[derive(Debug)]
pub(crate) struct EndpointInner {
    pub(crate) state: Mutex<State>,
    /// UDP socket handle protected by its own mutex, separate from `state`. This lets the
    /// driver do `poll_recv` without holding the state mutex, keeping heavy off-lock work
    /// (`partial_handle`, `partial_accept`) outside both mutexes.
    pub(crate) socket: Mutex<SocketHandle>,
    /// Runtime handle. Lifted out of `state` so the driver can read the current `Instant`
    /// without acquiring the state mutex.
    pub(crate) runtime: Arc<dyn Runtime>,
    pub(crate) shared: Shared,
    /// Read-mostly protocol state cloned out of `state.inner` at construction time. Exposed so
    /// lock-free fast paths (`partial_accept`, `partial_handle`) can run without touching the
    /// main `state` mutex.
    pub(crate) proto_shared: Arc<proto::EndpointShared>,
}

#[derive(Debug)]
pub(crate) struct SocketHandle {
    pub(crate) inner: Box<dyn AsyncUdpSocket>,
    /// During an active migration, `prev` receives traffic until the first packet arrives
    /// on `inner`.
    pub(crate) prev: Option<Box<dyn AsyncUdpSocket>>,
    pub(crate) ipv6: bool,
}

impl EndpointInner {
    pub(crate) fn accept(
        &self,
        incoming: proto::Incoming,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<Connecting, ConnectionError> {
        // Snapshot the bits of mutable endpoint state we need (buffered Initials/0-RTT, RNG
        // seed material, wall-clock) and borrow a scratch buffer from the freelist. This
        // section is intentionally tiny so the main lock is released before the expensive
        // cryptographic and TLS setup work runs below.
        let now = self.runtime.now();
        let init_dst_cid = incoming.init_dst_cid();
        let (rng_seed, buffered, mut response_buffer) = {
            let mut state = self.state.lock().unwrap();
            // Flip the `Incoming(idx)` routing entry to `Accepting(idx)` while
            // we still hold the state mutex, so any datagram arriving for this
            // connection while `partial_accept` runs below gets buffered into
            // the same slab slot instead of racing `commit_handle` into a
            // duplicate `Incoming` that will collide on the initial CID.
            let buffered = state
                .inner
                .take_incoming_buffer(incoming.incoming_idx(), init_dst_cid);
            let mut rng_seed = [0u8; 32];
            state.inner.rng_fill(&mut rng_seed);
            let response_buffer = state.take_response_buffer();
            (rng_seed, buffered, response_buffer)
        };

        // Heavy, off-lock: payload decrypt, transport-parameter build, rustls session setup,
        // `Connection::new`, and first-packet handshake processing.
        let prepared = self.proto_shared.partial_accept(
            incoming,
            now,
            &mut response_buffer,
            server_config,
            rng_seed,
            buffered,
        );

        // Mint a per-connection UDP sender up front so the state-mutex section below
        // doesn't have to touch the socket mutex while holding it.
        let sender = self.socket.lock().unwrap().inner.create_sender();
        let runtime = self.runtime.clone();

        // Short commit section: insert into slab + index, drain buffered datagrams.
        let mut state = self.state.lock().unwrap();
        match state.inner.commit_accept(prepared, &mut response_buffer) {
            Ok((handle, conn)) => {
                state.stats.accepted_handshakes += 1;
                let connecting = state
                    .recv_state
                    .connections
                    .insert(handle, conn, sender, runtime);
                state.return_response_buffer(response_buffer);
                Ok(connecting)
            }
            Err(error) => {
                if let Some(transmit) = error.response {
                    respond(transmit, &response_buffer, &mut state.response_sender);
                }
                state.return_response_buffer(response_buffer);
                Err(error.cause)
            }
        }
    }

    pub(crate) fn refuse(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock().unwrap();
        state.stats.refused_handshakes += 1;
        let mut response_buffer = state.take_response_buffer();
        let transmit = state.inner.refuse(incoming, &mut response_buffer);
        respond(transmit, &response_buffer, &mut state.response_sender);
        state.return_response_buffer(response_buffer);
    }

    pub(crate) fn retry(&self, incoming: proto::Incoming) -> Result<(), proto::RetryError> {
        let mut state = self.state.lock().unwrap();
        let mut response_buffer = state.take_response_buffer();
        let transmit = match state.inner.retry(incoming, &mut response_buffer) {
            Ok(t) => t,
            Err(e) => {
                state.return_response_buffer(response_buffer);
                return Err(e);
            }
        };
        respond(transmit, &response_buffer, &mut state.response_sender);
        state.return_response_buffer(response_buffer);
        Ok(())
    }

    pub(crate) fn ignore(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock().unwrap();
        state.stats.ignored_handshakes += 1;
        state.inner.ignore(incoming);
    }
}

#[derive(Debug)]
pub(crate) struct State {
    /// Sender used for stateless responses triggered from API paths
    /// (`accept`/`refuse`/`retry`). Separate from the driver's own `response_sender`.
    response_sender: Pin<Box<dyn UdpSender>>,
    inner: proto::Endpoint,
    recv_state: RecvState,
    driver: Option<Waker>,
    events: mpsc::UnboundedReceiver<(ConnectionHandle, EndpointEvent)>,
    driver_lost: bool,
    stats: EndpointStats,
    default_client_config: Option<ClientConfig>,
    /// Free-list of byte buffers used to stage stateless responses (initial closes, retries,
    /// version negotiations) from `accept`/`refuse`/`retry`. Keeps a steady-state allocation
    /// count of zero even though every call needs a scratch buffer.
    response_buffers: Vec<Vec<u8>>,
}

/// Maximum number of response buffers kept on the free-list.
const RESPONSE_BUFFER_FREELIST_CAP: usize = 8;

impl State {
    fn take_response_buffer(&mut self) -> Vec<u8> {
        self.response_buffers.pop().unwrap_or_default()
    }

    fn return_response_buffer(&mut self, mut buf: Vec<u8>) {
        if self.response_buffers.len() < RESPONSE_BUFFER_FREELIST_CAP {
            buf.clear();
            self.response_buffers.push(buf);
        }
    }
}

#[derive(Debug)]
pub(crate) struct Shared {
    incoming: Notify,
    idle: Notify,
    /// Number of live handles that can be used to initiate or handle I/O; excludes the driver
    ref_count: AtomicUsize,
}

impl State {
    /// On-lock commit phase: apply each `NeedsCommit` prepared off-lock by the driver.
    /// Drains `outcomes` (left empty for reuse). `response_buf` is cleared and reused for
    /// per-datagram stateless responses.
    fn commit_drive(&mut self, outcomes: &mut Vec<NeedsCommit>, response_buf: &mut Vec<u8>) {
        for nc in outcomes.drain(..) {
            response_buf.clear();
            let event = self
                .inner
                .commit_handle(HandleOutcome::Commit(nc), response_buf);
            match event {
                Some(proto::DatagramEvent::NewConnection(incoming)) => {
                    if self.recv_state.connections.close.is_none() {
                        self.recv_state.incoming.push_back(incoming);
                    } else {
                        let transmit = self.inner.refuse(incoming, response_buf);
                        respond(transmit, response_buf, &mut self.response_sender);
                    }
                }
                Some(proto::DatagramEvent::ConnectionEvent(handle, event)) => {
                    // Ignoring errors from dropped connections that haven't yet been cleaned up.
                    let _ = self
                        .recv_state
                        .connections
                        .senders
                        .get_mut(&handle)
                        .unwrap()
                        .send(ConnectionEvent::Proto(event));
                }
                Some(proto::DatagramEvent::Response(transmit)) => {
                    respond(transmit, response_buf, &mut self.response_sender);
                }
                None => {}
            }
        }
    }

    fn handle_events(&mut self, cx: &mut Context<'_>, shared: &Shared) -> bool {
        for _ in 0..IO_LOOP_BOUND {
            let (ch, event) = match self.events.poll_recv(cx) {
                Poll::Ready(Some(x)) => x,
                Poll::Ready(None) => unreachable!("EndpointInner owns one sender"),
                Poll::Pending => {
                    return false;
                }
            };

            if event.is_drained() {
                self.recv_state.connections.senders.remove(&ch);
                if self.recv_state.connections.is_empty() {
                    shared.idle.notify_waiters();
                }
            }
            let Some(event) = self.inner.handle_event(ch, event) else {
                continue;
            };
            // Ignoring errors from dropped connections that haven't yet been cleaned up
            let _ = self
                .recv_state
                .connections
                .senders
                .get_mut(&ch)
                .unwrap()
                .send(ConnectionEvent::Proto(event));
        }

        true
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for incoming in self.recv_state.incoming.drain(..) {
            self.inner.ignore(incoming);
        }
    }
}

fn respond(
    transmit: proto::Transmit,
    response_buffer: &[u8],
    sender: &mut Pin<Box<dyn UdpSender>>,
) {
    // Send if there's kernel buffer space; otherwise, drop it
    //
    // As an endpoint-generated packet, we know this is an
    // immediate, stateless response to an unconnected peer,
    // one of:
    //
    // - A version negotiation response due to an unknown version
    // - A `CLOSE` due to a malformed or unwanted connection attempt
    // - A stateless reset due to an unrecognized connection
    // - A `Retry` packet due to a connection attempt when
    //   `use_retry` is set
    //
    // In each case, a well-behaved peer can be trusted to retry a
    // few times, which is guaranteed to produce the same response
    // from us. Repeated failures might at worst cause a peer's new
    // connection attempt to time out, which is acceptable if we're
    // under such heavy load that there's never room for this code
    // to transmit. This is morally equivalent to the packet getting
    // lost due to congestion further along the link, which
    // similarly relies on peer retries for recovery.

    // Copied from rust 1.85's std::task::Waker::noop() implementation for backwards compatibility
    const NOOP: RawWaker = {
        const VTABLE: RawWakerVTable = RawWakerVTable::new(
            // Cloning just returns a new no-op raw waker
            |_| NOOP,
            // `wake` does nothing
            |_| {},
            // `wake_by_ref` does nothing
            |_| {},
            // Dropping does nothing as we don't allocate anything
            |_| {},
        );
        RawWaker::new(std::ptr::null(), &VTABLE)
    };
    // SAFETY: Copied from rust stdlib, the NOOP waker is thread-safe and doesn't violate the RawWakerVTable contract,
    // it doesn't access the data pointer at all.
    let waker = unsafe { Waker::from_raw(NOOP) };
    let mut cx = Context::from_waker(&waker);
    _ = sender.as_mut().poll_send(
        &udp_transmit(&transmit, &response_buffer[..transmit.size]),
        &mut cx,
    );
}

#[inline]
fn proto_ecn(ecn: udp::EcnCodepoint) -> proto::EcnCodepoint {
    match ecn {
        udp::EcnCodepoint::Ect0 => proto::EcnCodepoint::Ect0,
        udp::EcnCodepoint::Ect1 => proto::EcnCodepoint::Ect1,
        udp::EcnCodepoint::Ce => proto::EcnCodepoint::Ce,
    }
}

#[derive(Debug)]
struct ConnectionSet {
    /// Senders for communicating with the endpoint's connections
    senders: FxHashMap<ConnectionHandle, mpsc::UnboundedSender<ConnectionEvent>>,
    /// Stored to give out clones to new ConnectionInners
    sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    /// Set if the endpoint has been manually closed
    close: Option<(VarInt, Bytes)>,
}

impl ConnectionSet {
    fn insert(
        &mut self,
        handle: ConnectionHandle,
        conn: proto::Connection,
        sender: Pin<Box<dyn UdpSender>>,
        runtime: Arc<dyn Runtime>,
    ) -> Connecting {
        let (send, recv) = mpsc::unbounded_channel();
        if let Some((error_code, ref reason)) = self.close {
            send.send(ConnectionEvent::Close {
                error_code,
                reason: reason.clone(),
            })
            .unwrap();
        }
        self.senders.insert(handle, send);
        Connecting::new(handle, conn, self.sender.clone(), recv, sender, runtime)
    }

    fn is_empty(&self) -> bool {
        self.senders.is_empty()
    }
}

fn ensure_ipv6(x: SocketAddr) -> SocketAddrV6 {
    match x {
        SocketAddr::V6(x) => x,
        SocketAddr::V4(x) => SocketAddrV6::new(x.ip().to_ipv6_mapped(), x.port(), 0, 0),
    }
}

pin_project! {
    /// Future produced by [`Endpoint::accept`]
    pub struct Accept<'a> {
        endpoint: &'a Endpoint,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for Accept<'_> {
    type Output = Option<Incoming>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut endpoint = this.endpoint.inner.state.lock().unwrap();
        if endpoint.driver_lost {
            return Poll::Ready(None);
        }
        if let Some(incoming) = endpoint.recv_state.incoming.pop_front() {
            // Release the mutex lock on endpoint so cloning it doesn't deadlock
            drop(endpoint);
            let incoming = Incoming::new(incoming, this.endpoint.inner.clone());
            return Poll::Ready(Some(incoming));
        }
        if endpoint.recv_state.connections.close.is_some() {
            return Poll::Ready(None);
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures we didn't race with readiness
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.endpoint.inner.shared.incoming.notified()),
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct EndpointRef(Arc<EndpointInner>);

impl EndpointRef {
    pub(crate) fn new(
        socket: Box<dyn AsyncUdpSocket>,
        inner: proto::Endpoint,
        ipv6: bool,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let (sender, events) = mpsc::unbounded_channel();
        let recv_state = RecvState::new(sender);
        let response_sender = socket.create_sender();
        let proto_shared = inner.shared().clone();
        Self(Arc::new(EndpointInner {
            shared: Shared {
                incoming: Notify::new(),
                idle: Notify::new(),
                ref_count: AtomicUsize::new(0),
            },
            proto_shared,
            runtime,
            socket: Mutex::new(SocketHandle {
                inner: socket,
                prev: None,
                ipv6,
            }),
            state: Mutex::new(State {
                response_sender,
                inner,
                events,
                driver: None,
                driver_lost: false,
                recv_state,
                stats: EndpointStats::default(),
                default_client_config: None,
                response_buffers: Vec::new(),
            }),
        }))
    }
}

impl Clone for EndpointRef {
    fn clone(&self) -> Self {
        self.0.shared.ref_count.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for EndpointRef {
    fn drop(&mut self) {
        if self.shared.ref_count.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }

        let endpoint = &mut *self.0.state.lock().unwrap();
        // If the driver is about to be on its own, ensure it can shut down if the last
        // connection is gone.
        if let Some(task) = endpoint.driver.take() {
            task.wake();
        }
    }
}

impl std::ops::Deref for EndpointRef {
    type Target = EndpointInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// State directly involved in handling incoming packets.
///
/// Since the ingress-off-lock refactor, the UDP receive scratch (`recv_buf`, `recv_limiter`)
/// lives on `EndpointDriver` instead of here, so `RecvState` is purely a routing/bookkeeping
/// surface shared under the state mutex.
#[derive(Debug)]
struct RecvState {
    incoming: VecDeque<proto::Incoming>,
    connections: ConnectionSet,
}

impl RecvState {
    fn new(sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>) -> Self {
        Self {
            connections: ConnectionSet {
                senders: FxHashMap::default(),
                sender,
                close: None,
            },
            incoming: VecDeque::new(),
        }
    }
}
