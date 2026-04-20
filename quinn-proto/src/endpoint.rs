use std::{
    collections::{HashMap, hash_map},
    convert::TryFrom,
    fmt, mem,
    net::{IpAddr, SocketAddr},
    ops::{Index, IndexMut},
    sync::{Arc, RwLock},
};

use bytes::{BufMut, Bytes, BytesMut};
use rand::{Rng, RngCore, SeedableRng, rngs::StdRng};
use rustc_hash::FxHashMap;
use slab::Slab;
use thiserror::Error;
use tracing::{debug, error, trace, warn};

use crate::{
    Duration, INITIAL_MTU, Instant, MAX_CID_SIZE, MIN_INITIAL_SIZE, RESET_TOKEN_SIZE, ResetToken,
    Side, Transmit, TransportConfig, TransportError,
    cid_generator::ConnectionIdGenerator,
    coding::BufMutExt,
    config::{ClientConfig, EndpointConfig, ServerConfig},
    connection::{Connection, ConnectionError, SideArgs},
    crypto::{self, Keys, UnsupportedVersion},
    frame,
    packet::{
        FixedLengthConnectionIdParser, Header, InitialHeader, InitialPacket, PacketDecodeError,
        PacketNumber, PartialDecode, ProtectedInitialHeader,
    },
    shared::{
        ConnectionEvent, ConnectionEventInner, ConnectionId, DatagramConnectionEvent, EcnCodepoint,
        EndpointEvent, EndpointEventInner, IssuedCid,
    },
    token::{IncomingToken, InvalidRetryTokenError, Token, TokenPayload},
    transport_parameters::{PreferredAddress, TransportParameters},
};

/// Read-mostly state shared between the endpoint's driver, its per-connection tasks, and any
/// lock-free fast paths such as [`Endpoint::partial_handle`] and [`Endpoint::partial_accept`].
///
/// Held by the `Endpoint` itself *and* cloned into the owning runtime (e.g. `quinn::EndpointRef`)
/// so callers can perform the read-only preparation stage of a datagram or `accept` pipeline
/// without taking the main endpoint mutex.
pub struct EndpointShared {
    pub(crate) config: Arc<EndpointConfig>,
    /// Current `ServerConfig`, updated by `set_server_config`.
    ///
    /// Guarded by an `RwLock` so it can be snapshotted lock-free-ish (read locks are uncontended
    /// because `set_server_config` is rare). The lock is orthogonal to the main endpoint mutex;
    /// taking it does not count against the per-datagram lock budget.
    pub(crate) server_config: RwLock<Option<Arc<ServerConfig>>>,
    pub(crate) local_cid_generator: Arc<dyn ConnectionIdGenerator>,
    /// Whether the underlying UDP socket promises not to fragment packets
    pub(crate) allow_mtud: bool,
}

impl EndpointShared {
    /// Access the endpoint-wide configuration
    pub fn config(&self) -> &Arc<EndpointConfig> {
        &self.config
    }

    /// Snapshot the current server configuration (if any).
    ///
    /// Cheap: takes a read lock on the server-config slot and clones the inner `Arc`.
    pub fn server_config_snapshot(&self) -> Option<Arc<ServerConfig>> {
        self.server_config.read().unwrap().clone()
    }

    /// Read-only preparation stage of datagram processing.
    ///
    /// Intended to run *without* the endpoint's main mutex so that potentially expensive work
    /// (packet decoding, initial-key derivation, version negotiation) does not extend the
    /// critical section. The caller must pass the resulting [`HandleOutcome`] to
    /// [`Endpoint::commit_handle`], which completes the work by mutating endpoint state under
    /// the usual mutex.
    ///
    /// Single-threaded callers can simply invoke [`Endpoint::handle`], which wires the two
    /// stages together without any change to the lock count.
    pub fn partial_handle(
        &self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
        data: BytesMut,
        buf: &mut Vec<u8>,
    ) -> HandleOutcome {
        let datagram_len = data.len();
        let (first_decode, remaining) = match PartialDecode::new(
            data,
            &FixedLengthConnectionIdParser::new(self.local_cid_generator.cid_len()),
            &self.config.supported_versions,
            self.config.grease_quic_bit,
        ) {
            Ok(pair) => pair,
            Err(PacketDecodeError::UnsupportedVersion {
                src_cid,
                dst_cid,
                version,
            }) => {
                if self.server_config.read().unwrap().is_none() {
                    debug!("dropping packet with unsupported version");
                    return HandleOutcome::Drop;
                }
                trace!("sending version negotiation");
                Header::VersionNegotiate {
                    // VN's random bit must be unpredictable enough that endpoints cannot detect
                    // a forged reply. Thread-local CSPRNG is sufficient and avoids contending on
                    // the endpoint RNG (which remains behind the main mutex).
                    random: rand::rng().random::<u8>() | 0x40,
                    src_cid: dst_cid,
                    dst_cid: src_cid,
                }
                .encode(buf);
                // Grease with a reserved version
                buf.write::<u32>(match version {
                    0x0a1a_2a3a => 0x0a1a_2a4a,
                    _ => 0x0a1a_2a3a,
                });
                for &version in &self.config.supported_versions {
                    buf.write(version);
                }
                return HandleOutcome::Response(Transmit {
                    destination: remote,
                    ecn: None,
                    size: buf.len(),
                    segment_size: None,
                    src_ip: local_ip,
                });
            }
            Err(e) => {
                trace!("malformed header: {}", e);
                return HandleOutcome::Drop;
            }
        };

        let event = DatagramConnectionEvent {
            now,
            remote,
            ecn,
            first_decode,
            remaining,
        };
        let addresses = FourTuple { remote, local_ip };

        // Attempt to derive Initial keys off the endpoint mutex when this packet could start
        // a new connection. If it turns out to route to an existing Incoming buffer (a rare
        // re-send case), the keys are discarded during commit; that minor waste preserves the
        // one-lock-per-datagram invariant without a speculative index lookup.
        let initial_keys = match (
            event.first_decode.initial_header(),
            self.server_config.read().unwrap().as_ref(),
        ) {
            (Some(header), Some(server_config)) if datagram_len >= MIN_INITIAL_SIZE as usize => {
                match server_config
                    .crypto
                    .initial_keys(header.version, event.first_decode.dst_cid())
                {
                    Ok(keys) => Some(keys),
                    Err(UnsupportedVersion) => {
                        debug!(
                            "ignoring initial packet version {:#x} unsupported by cryptographic layer",
                            header.version
                        );
                        return HandleOutcome::Drop;
                    }
                }
            }
            _ => None,
        };

        HandleOutcome::Commit(NeedsCommit {
            addresses,
            event,
            datagram_len,
            initial_keys,
        })
    }

    /// Read-only preparation stage of `accept`.
    ///
    /// Runs the heavy, CPU-bound portion of an accept (Initial payload decrypt, transport
    /// parameter assembly, rustls session setup, `Connection::new`, and the first in-handshake
    /// packet processing) using only `EndpointShared` plus caller-supplied context. Intended to
    /// execute *without* the endpoint's main mutex, so multithreaded runtimes can accept
    /// connections concurrently.
    ///
    /// The returned [`PreparedAccept`] is opaque and must be passed to
    /// [`Endpoint::commit_accept`] to finalise state. `buffered` / `incoming_buffer_total_bytes`
    /// must be obtained via [`Endpoint::take_incoming_buffer`] before calling this function;
    /// `rng_seed` must be filled via [`Endpoint::rng_fill`] (or any CSPRNG) so that the new
    /// `Connection`'s internal RNG is properly seeded.
    pub fn partial_accept(
        &self,
        mut incoming: Incoming,
        now: Instant,
        buf: &mut Vec<u8>,
        server_config: Option<Arc<ServerConfig>>,
        rng_seed: [u8; 32],
        buffered: BufferedIncoming,
    ) -> PreparedAccept {
        let BufferedIncoming {
            datagrams: buffered,
            total_bytes: incoming_buffer_total_bytes,
        } = buffered;
        let remote_address_validated = incoming.remote_address_validated();
        incoming.improper_drop_warner.dismiss();

        let packet_number = incoming.packet.header.number.expand(0);
        let InitialHeader {
            src_cid,
            dst_cid,
            version,
            ..
        } = incoming.packet.header;

        let server_config = server_config.unwrap_or_else(|| {
            self.server_config_snapshot()
                .expect("server_config required for partial_accept")
        });

        if server_config
            .transport
            .max_idle_timeout
            .is_some_and(|timeout| {
                incoming.received_at + Duration::from_millis(timeout.into()) <= now
            })
        {
            debug!("abandoning accept of stale initial");
            return PreparedAccept {
                outcome: PreparedAcceptOutcome::Failed(FailedAccept {
                    incoming_idx: incoming.incoming_idx,
                    init_cid: dst_cid,
                    cause: ConnectionError::TimedOut,
                    response: None,
                }),
            };
        }

        if incoming
            .crypto
            .packet
            .remote
            .decrypt(
                packet_number,
                &incoming.packet.header_data,
                &mut incoming.packet.payload,
            )
            .is_err()
        {
            debug!(packet_number, "failed to authenticate initial packet");
            return PreparedAccept {
                outcome: PreparedAcceptOutcome::Failed(FailedAccept {
                    incoming_idx: incoming.incoming_idx,
                    init_cid: dst_cid,
                    cause: TransportError::PROTOCOL_VIOLATION("authentication failed").into(),
                    response: None,
                }),
            };
        }

        // Mint the connection's CIDs lock-free. Commit will re-check for collisions under the
        // main mutex; genuine collisions are astronomically rare for the default 8-byte CID and
        // the commit-side guard refuses gracefully when they do happen.
        let loc_cid = self.local_cid_generator.generate_cid();
        let mut pref_addr_cid = None;

        // Thread-local CSPRNG for unguessable transport-parameter tokens. The endpoint's seeded
        // `StdRng` is reserved for per-connection seed material (supplied via `rng_seed`).
        let mut params_rng = rand::rng();
        let mut params = TransportParameters::new(
            &server_config.transport,
            &self.config,
            &*self.local_cid_generator,
            loc_cid,
            Some(&server_config),
            &mut params_rng,
        );
        params.stateless_reset_token = Some(ResetToken::new(&*self.config.reset_key, loc_cid));
        params.original_dst_cid = Some(incoming.token.orig_dst_cid);
        params.retry_src_cid = incoming.token.retry_src_cid;
        if server_config.has_preferred_address() {
            let cid = self.local_cid_generator.generate_cid();
            pref_addr_cid = Some(cid);
            params.preferred_address = Some(PreferredAddress {
                address_v4: server_config.preferred_address_v4,
                address_v6: server_config.preferred_address_v6,
                connection_id: cid,
                stateless_reset_token: ResetToken::new(&*self.config.reset_key, cid),
            });
        }

        let tls = server_config.crypto.clone().start_session(version, &params);
        let transport_config = server_config.transport.clone();
        let side_args = SideArgs::Server {
            server_config,
            pref_addr_cid,
            path_validated: remote_address_validated,
        };
        let side = side_args.side();

        let mut conn = Connection::new(
            self.config.clone(),
            transport_config,
            dst_cid,
            loc_cid,
            src_cid,
            incoming.addresses.remote,
            incoming.addresses.local_ip,
            tls,
            &*self.local_cid_generator,
            incoming.received_at,
            version,
            self.allow_mtud,
            rng_seed,
            side_args,
        );

        match conn.handle_first_packet(
            incoming.received_at,
            incoming.addresses.remote,
            incoming.ecn,
            packet_number,
            incoming.packet,
            incoming.rest,
        ) {
            Ok(()) => PreparedAccept {
                outcome: PreparedAcceptOutcome::Ready(Box::new(ReadyAccept {
                    conn,
                    init_cid: dst_cid,
                    loc_cid,
                    pref_addr_cid,
                    addresses: incoming.addresses,
                    side,
                    incoming_idx: incoming.incoming_idx,
                    incoming_buffer_total_bytes,
                    buffered,
                })),
            },
            Err(e) => {
                debug!("handshake failed: {}", e);
                let response = match &e {
                    ConnectionError::TransportError(te) => Some(self.initial_close(
                        version,
                        incoming.addresses,
                        &incoming.crypto,
                        src_cid,
                        te.clone(),
                        buf,
                    )),
                    _ => None,
                };
                PreparedAccept {
                    outcome: PreparedAcceptOutcome::Failed(FailedAccept {
                        incoming_idx: incoming.incoming_idx,
                        init_cid: dst_cid,
                        cause: e,
                        response,
                    }),
                }
            }
        }
    }

    /// Build an Initial-space close packet.
    ///
    /// Uses only shared state (the CID generator for the source CID, and the peer-chosen
    /// `crypto` keys for AEAD), so it can run on lock-free paths such as `partial_accept`.
    pub(crate) fn initial_close(
        &self,
        version: u32,
        addresses: FourTuple,
        crypto: &Keys,
        remote_id: ConnectionId,
        reason: TransportError,
        buf: &mut Vec<u8>,
    ) -> Transmit {
        // We don't need to worry about CID collisions in initial closes because the peer
        // shouldn't respond, and if it does, and the CID collides, we'll just drop the
        // unexpected response.
        let local_id = self.local_cid_generator.generate_cid();
        let number = PacketNumber::U8(0);
        let header = Header::Initial(InitialHeader {
            dst_cid: remote_id,
            src_cid: local_id,
            number,
            token: Bytes::new(),
            version,
        });

        let partial_encode = header.encode(buf);
        let max_len =
            INITIAL_MTU as usize - partial_encode.header_len - crypto.packet.local.tag_len();
        frame::Close::from(reason).encode(buf, max_len);
        buf.resize(buf.len() + crypto.packet.local.tag_len(), 0);
        partial_encode.finish(buf, &*crypto.header.local, Some((0, &*crypto.packet.local)));
        Transmit {
            destination: addresses.remote,
            ecn: None,
            size: buf.len(),
            segment_size: None,
            src_ip: addresses.local_ip,
        }
    }
}

impl fmt::Debug for EndpointShared {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("EndpointShared")
            .field("config", &self.config)
            .field("allow_mtud", &self.allow_mtud)
            .finish_non_exhaustive()
    }
}

/// The main entry point to the library
///
/// This object performs no I/O whatsoever. Instead, it consumes incoming packets and
/// connection-generated events via `handle` and `handle_event`.
pub struct Endpoint {
    shared: Arc<EndpointShared>,
    rng: StdRng,
    index: ConnectionIndex,
    connections: Slab<ConnectionMeta>,
    /// Time at which a stateless reset was most recently sent
    last_stateless_reset: Option<Instant>,
    /// Buffered Initial and 0-RTT messages for pending incoming connections
    incoming_buffers: Slab<IncomingBuffer>,
    all_incoming_buffers_total_bytes: u64,
}

impl Endpoint {
    /// Create a new endpoint
    ///
    /// `allow_mtud` enables path MTU detection when requested by `Connection` configuration for
    /// better performance. This requires that outgoing packets are never fragmented, which can be
    /// achieved via e.g. the `IPV6_DONTFRAG` socket option.
    pub fn new(
        config: Arc<EndpointConfig>,
        server_config: Option<Arc<ServerConfig>>,
        allow_mtud: bool,
    ) -> Self {
        let rng = config
            .rng_seed
            .map_or_else(StdRng::from_os_rng, StdRng::from_seed);
        // Convert the factory-produced `Box<dyn ConnectionIdGenerator>` into an `Arc` so the
        // generator can be consulted from lock-free paths via `EndpointShared`.
        let local_cid_generator: Arc<dyn ConnectionIdGenerator> =
            (config.connection_id_generator_factory.as_ref())().into();
        let shared = Arc::new(EndpointShared {
            config,
            server_config: RwLock::new(server_config),
            local_cid_generator,
            allow_mtud,
        });
        Self {
            shared,
            rng,
            index: ConnectionIndex::default(),
            connections: Slab::new(),
            last_stateless_reset: None,
            incoming_buffers: Slab::new(),
            all_incoming_buffers_total_bytes: 0,
        }
    }

    /// Access the read-mostly state shared between the driver and lock-free fast paths.
    ///
    /// Callers may clone the returned `Arc` to perform the preparation stage of datagram or
    /// accept pipelines without taking the endpoint's main mutex.
    pub fn shared(&self) -> &Arc<EndpointShared> {
        &self.shared
    }

    /// Replace the server configuration, affecting new incoming connections only
    pub fn set_server_config(&mut self, server_config: Option<Arc<ServerConfig>>) {
        *self.shared.server_config.write().unwrap() = server_config;
    }

    /// Process `EndpointEvent`s emitted from related `Connection`s
    ///
    /// In turn, processing this event may return a `ConnectionEvent` for the same `Connection`.
    pub fn handle_event(
        &mut self,
        ch: ConnectionHandle,
        event: EndpointEvent,
    ) -> Option<ConnectionEvent> {
        use EndpointEventInner::*;
        match event.0 {
            NeedIdentifiers(now, n) => {
                return Some(self.send_new_identifiers(now, ch, n));
            }
            ResetToken(remote, token) => {
                if let Some(old) = self.connections[ch].reset_token.replace((remote, token)) {
                    self.index.connection_reset_tokens.remove(old.0, old.1);
                }
                if self.index.connection_reset_tokens.insert(remote, token, ch) {
                    warn!("duplicate reset token");
                }
            }
            RetireConnectionId(now, seq, allow_more_cids) => {
                if let Some(cid) = self.connections[ch].loc_cids.remove(&seq) {
                    trace!("peer retired CID {}: {}", seq, cid);
                    self.index.retire(cid);
                    if allow_more_cids {
                        return Some(self.send_new_identifiers(now, ch, 1));
                    }
                }
            }
            Drained => {
                if let Some(conn) = self.connections.try_remove(ch.0) {
                    self.index.remove(&conn);
                } else {
                    // This indicates a bug in downstream code, which could cause spurious
                    // connection loss instead of this error if the CID was (re)allocated prior to
                    // the illegal call.
                    error!(id = ch.0, "unknown connection drained");
                }
            }
        }
        None
    }

    /// Process an incoming UDP datagram
    ///
    /// Convenience wrapper that internally composes [`EndpointShared::partial_handle`] (read-mostly
    /// work) and [`Endpoint::commit_handle`] (state mutation). Single-threaded callers pay
    /// exactly the same number of mutex acquisitions as before because both phases run under
    /// the same borrow of `self`.
    pub fn handle(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
        data: BytesMut,
        buf: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        let outcome = self
            .shared
            .partial_handle(now, remote, local_ip, ecn, data, buf);
        self.commit_handle(outcome, buf)
    }

    /// Finish processing a datagram prepared by [`EndpointShared::partial_handle`].
    ///
    /// Performs all state-mutating work (routing lookup, buffer admission, slab insertion,
    /// stateless-reset bookkeeping) that requires exclusive access to the endpoint.
    pub fn commit_handle(
        &mut self,
        outcome: HandleOutcome,
        buf: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        let NeedsCommit {
            addresses,
            event,
            datagram_len,
            initial_keys,
        } = match outcome {
            HandleOutcome::Drop => return None,
            HandleOutcome::Response(t) => return Some(DatagramEvent::Response(t)),
            HandleOutcome::Commit(inner) => inner,
        };

        let dst_cid = event.first_decode.dst_cid();

        if let Some(route_to) = self.index.get(&addresses, &event.first_decode) {
            // Handle packet on existing connection
            match route_to {
                // `Accepting(idx)` means an off-lock `partial_accept` is in
                // flight for the same `incoming_idx`; the datagram is buffered
                // into the same slab slot so `commit_accept` can replay it
                // into the freshly-created `Connection`, instead of this path
                // creating a duplicate `Incoming` that would later collide on
                // the initial CID.
                RouteDatagramTo::Incoming(incoming_idx)
                | RouteDatagramTo::Accepting(incoming_idx) => {
                    let incoming_buffer = &mut self.incoming_buffers[incoming_idx];
                    let server_config = self
                        .shared
                        .server_config
                        .read()
                        .unwrap()
                        .as_ref()
                        .expect("server_config must exist when an Incoming buffer is present")
                        .clone();

                    if incoming_buffer
                        .total_bytes
                        .checked_add(datagram_len as u64)
                        .is_some_and(|n| n <= server_config.incoming_buffer_size)
                        && self
                            .all_incoming_buffers_total_bytes
                            .checked_add(datagram_len as u64)
                            .is_some_and(|n| n <= server_config.incoming_buffer_size_total)
                    {
                        incoming_buffer.datagrams.push(event);
                        incoming_buffer.total_bytes += datagram_len as u64;
                        self.all_incoming_buffers_total_bytes += datagram_len as u64;
                    }

                    None
                }
                RouteDatagramTo::Connection(ch) => Some(DatagramEvent::ConnectionEvent(
                    ch,
                    ConnectionEvent(ConnectionEventInner::Datagram(event)),
                )),
            }
        } else if event.first_decode.initial_header().is_some() {
            // Potentially create a new connection. If `partial_handle` already derived the
            // initial keys off-lock, reuse them; otherwise fall back to the legacy path which
            // will re-derive under the current lock. This keeps the lock budget unchanged.
            match initial_keys {
                Some(crypto) => {
                    let Some(server_config) = self.shared.server_config_snapshot() else {
                        debug!("packet for unrecognized connection {}", dst_cid);
                        return self
                            .stateless_reset(event.now, datagram_len, addresses, dst_cid, buf)
                            .map(DatagramEvent::Response);
                    };
                    self.handle_first_packet_with_keys(
                        datagram_len,
                        event,
                        addresses,
                        &server_config,
                        crypto,
                        buf,
                    )
                }
                None => self.handle_first_packet(datagram_len, event, addresses, buf),
            }
        } else if event.first_decode.has_long_header() {
            debug!(
                "ignoring non-initial packet for unknown connection {}",
                dst_cid
            );
            None
        } else if !event.first_decode.is_initial()
            && self.shared.local_cid_generator.validate(dst_cid).is_err()
        {
            debug!("dropping packet with invalid CID");
            None
        } else if dst_cid.is_empty() {
            trace!("dropping unrecognized short packet without ID");
            None
        } else {
            // If we got this far, we're receiving a seemingly valid packet for an unknown
            // connection. Send a stateless reset if possible.
            self.stateless_reset(event.now, datagram_len, addresses, dst_cid, buf)
                .map(DatagramEvent::Response)
        }
    }

    fn stateless_reset(
        &mut self,
        now: Instant,
        inciting_dgram_len: usize,
        addresses: FourTuple,
        dst_cid: ConnectionId,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        if self
            .last_stateless_reset
            .is_some_and(|last| last + self.shared.config.min_reset_interval > now)
        {
            debug!("ignoring unexpected packet within minimum stateless reset interval");
            return None;
        }

        /// Minimum amount of padding for the stateless reset to look like a short-header packet
        const MIN_PADDING_LEN: usize = 5;

        // Prevent amplification attacks and reset loops by ensuring we pad to at most 1 byte
        // smaller than the inciting packet.
        let max_padding_len = match inciting_dgram_len.checked_sub(RESET_TOKEN_SIZE) {
            Some(headroom) if headroom > MIN_PADDING_LEN => headroom - 1,
            _ => {
                debug!(
                    "ignoring unexpected {} byte packet: not larger than minimum stateless reset size",
                    inciting_dgram_len
                );
                return None;
            }
        };

        debug!(
            "sending stateless reset for {} to {}",
            dst_cid, addresses.remote
        );
        self.last_stateless_reset = Some(now);
        // Resets with at least this much padding can't possibly be distinguished from real packets
        const IDEAL_MIN_PADDING_LEN: usize = MIN_PADDING_LEN + MAX_CID_SIZE;
        let padding_len = if max_padding_len <= IDEAL_MIN_PADDING_LEN {
            max_padding_len
        } else {
            self.rng
                .random_range(IDEAL_MIN_PADDING_LEN..max_padding_len)
        };
        buf.reserve(padding_len + RESET_TOKEN_SIZE);
        buf.resize(padding_len, 0);
        self.rng.fill_bytes(&mut buf[0..padding_len]);
        buf[0] = 0b0100_0000 | (buf[0] >> 2);
        buf.extend_from_slice(&ResetToken::new(&*self.shared.config.reset_key, dst_cid));

        debug_assert!(buf.len() < inciting_dgram_len);

        Some(Transmit {
            destination: addresses.remote,
            ecn: None,
            size: buf.len(),
            segment_size: None,
            src_ip: addresses.local_ip,
        })
    }

    /// Initiate a connection
    pub fn connect(
        &mut self,
        now: Instant,
        config: ClientConfig,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<(ConnectionHandle, Connection), ConnectError> {
        if self.cids_exhausted() {
            return Err(ConnectError::CidsExhausted);
        }
        if remote.port() == 0 || remote.ip().is_unspecified() {
            return Err(ConnectError::InvalidRemoteAddress(remote));
        }
        if !self.shared.config.supported_versions.contains(&config.version) {
            return Err(ConnectError::UnsupportedVersion);
        }

        let remote_id = (config.initial_dst_cid_provider)();
        trace!(initial_dcid = %remote_id);

        let ch = ConnectionHandle(self.connections.vacant_key());
        let loc_cid = self.new_cid(ch);
        let params = TransportParameters::new(
            &config.transport,
            &self.shared.config,
            &*self.shared.local_cid_generator,
            loc_cid,
            None,
            &mut self.rng,
        );
        let tls = config
            .crypto
            .start_session(config.version, server_name, &params)?;

        let conn = self.add_connection(
            ch,
            config.version,
            remote_id,
            loc_cid,
            remote_id,
            FourTuple {
                remote,
                local_ip: None,
            },
            now,
            tls,
            config.transport,
            SideArgs::Client {
                token_store: config.token_store,
                server_name: server_name.into(),
            },
        );
        Ok((ch, conn))
    }

    fn send_new_identifiers(
        &mut self,
        now: Instant,
        ch: ConnectionHandle,
        num: u64,
    ) -> ConnectionEvent {
        let mut ids = vec![];
        for _ in 0..num {
            let id = self.new_cid(ch);
            let meta = &mut self.connections[ch];
            let sequence = meta.cids_issued;
            meta.cids_issued += 1;
            meta.loc_cids.insert(sequence, id);
            ids.push(IssuedCid {
                sequence,
                id,
                reset_token: ResetToken::new(&*self.shared.config.reset_key, id),
            });
        }
        ConnectionEvent(ConnectionEventInner::NewIdentifiers(ids, now))
    }

    /// Generate a connection ID for `ch`
    fn new_cid(&mut self, ch: ConnectionHandle) -> ConnectionId {
        loop {
            let cid = self.shared.local_cid_generator.generate_cid();
            if cid.is_empty() {
                // Zero-length CID; nothing to track
                debug_assert_eq!(self.shared.local_cid_generator.cid_len(), 0);
                return cid;
            }
            if let hash_map::Entry::Vacant(e) = self.index.connection_ids.entry(cid) {
                e.insert(ch);
                break cid;
            }
        }
    }

    fn handle_first_packet(
        &mut self,
        datagram_len: usize,
        event: DatagramConnectionEvent,
        addresses: FourTuple,
        buf: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        let dst_cid = event.first_decode.dst_cid();

        let Some(server_config) = self.shared.server_config_snapshot() else {
            debug!("packet for unrecognized connection {}", dst_cid);
            return self
                .stateless_reset(event.now, datagram_len, addresses, dst_cid, buf)
                .map(DatagramEvent::Response);
        };

        if datagram_len < MIN_INITIAL_SIZE as usize {
            debug!("ignoring short initial for connection {}", dst_cid);
            return None;
        }

        let header = event.first_decode.initial_header().unwrap();
        let crypto = match server_config.crypto.initial_keys(header.version, dst_cid) {
            Ok(keys) => keys,
            Err(UnsupportedVersion) => {
                // This probably indicates that the user set supported_versions incorrectly in
                // `EndpointConfig`.
                debug!(
                    "ignoring initial packet version {:#x} unsupported by cryptographic layer",
                    header.version
                );
                return None;
            }
        };

        self.handle_first_packet_with_keys(
            datagram_len,
            event,
            addresses,
            &server_config,
            crypto,
            buf,
        )
    }

    /// Finish processing an initial packet whose initial keys have already been derived.
    ///
    /// Split out of `handle_first_packet` so `partial_handle` / `commit_handle` can amortise
    /// initial-key derivation outside the endpoint lock.
    fn handle_first_packet_with_keys(
        &mut self,
        _datagram_len: usize,
        event: DatagramConnectionEvent,
        addresses: FourTuple,
        server_config: &Arc<ServerConfig>,
        crypto: Keys,
        buf: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        let header = event.first_decode.initial_header().unwrap();
        if let Err(reason) = self.early_validate_first_packet(header, server_config) {
            return Some(DatagramEvent::Response(self.shared.initial_close(
                header.version,
                addresses,
                &crypto,
                header.src_cid,
                reason,
                buf,
            )));
        }

        let packet = match event.first_decode.finish(Some(&*crypto.header.remote)) {
            Ok(packet) => packet,
            Err(e) => {
                trace!("unable to decode initial packet: {}", e);
                return None;
            }
        };

        if !packet.reserved_bits_valid() {
            debug!("dropping connection attempt with invalid reserved bits");
            return None;
        }

        let Header::Initial(header) = packet.header else {
            panic!("non-initial packet in handle_first_packet()");
        };

        let token = match IncomingToken::from_header(&header, server_config, addresses.remote) {
            Ok(token) => token,
            Err(InvalidRetryTokenError) => {
                debug!("rejecting invalid retry token");
                return Some(DatagramEvent::Response(self.shared.initial_close(
                    header.version,
                    addresses,
                    &crypto,
                    header.src_cid,
                    TransportError::INVALID_TOKEN(""),
                    buf,
                )));
            }
        };

        let incoming_idx = self.incoming_buffers.insert(IncomingBuffer::default());
        self.index
            .insert_initial_incoming(header.dst_cid, incoming_idx);

        Some(DatagramEvent::NewConnection(Incoming {
            received_at: event.now,
            addresses,
            ecn: event.ecn,
            packet: InitialPacket {
                header,
                header_data: packet.header_data,
                payload: packet.payload,
            },
            rest: event.remaining,
            crypto,
            token,
            incoming_idx,
            improper_drop_warner: IncomingImproperDropWarner,
        }))
    }

    /// Attempt to accept this incoming connection (an error may still occur)
    ///
    /// Convenience wrapper around [`EndpointShared::partial_accept`] + [`Endpoint::commit_accept`].
    /// Runs the whole pipeline under the `&mut self` borrow, preserving the historical
    /// single-borrow semantics and allocation count for single-threaded callers. Multithreaded
    /// runtimes (e.g. `quinn`) should invoke the two stages separately so the heavy middle work
    /// runs without the endpoint mutex held.
    // box err to avoid clippy::result_large_err
    pub fn accept(
        &mut self,
        incoming: Incoming,
        now: Instant,
        buf: &mut Vec<u8>,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<(ConnectionHandle, Connection), Box<AcceptError>> {
        let init_dst_cid = incoming.init_dst_cid();
        let buffered = self.take_incoming_buffer(incoming.incoming_idx, init_dst_cid);
        let mut rng_seed = [0u8; 32];
        self.rng.fill_bytes(&mut rng_seed);
        let prepared = self.shared.clone().partial_accept(
            incoming,
            now,
            buf,
            server_config,
            rng_seed,
            buffered,
        );
        self.commit_accept(prepared, buf)
    }

    /// Pre-accept helper: move buffered 0-RTT/Initial datagrams out of the `Incoming` slot **and**
    /// flip its routing entry to [`RouteDatagramTo::Accepting`] so datagrams arriving during the
    /// off-lock accept window are appended to the same slab slot.
    ///
    /// Returns an opaque [`BufferedIncoming`] containing the drained datagram vector plus the
    /// number of bytes it represented, so [`Endpoint::commit_accept`] can finalise the
    /// accounting when it later removes the slab slot. Intended for `quinn`-style callers that
    /// pull this data under the endpoint mutex, then run [`EndpointShared::partial_accept`]
    /// off-lock, then call [`Endpoint::commit_accept`] under the mutex again.
    ///
    /// `init_dst_cid` is the peer-chosen destination CID from the Initial that opened this
    /// `Incoming` (see [`Incoming::init_dst_cid`]); a zero-length CID turns the routing flip
    /// into a no-op, matching the original `insert_initial_incoming` behaviour.
    pub fn take_incoming_buffer(
        &mut self,
        incoming_idx: usize,
        init_dst_cid: ConnectionId,
    ) -> BufferedIncoming {
        let buffer = &mut self.incoming_buffers[incoming_idx];
        let datagrams = mem::take(&mut buffer.datagrams);
        // `buffer.total_bytes` is intentionally left unchanged: during the
        // off-lock window, `commit_handle` may append more datagrams and their
        // bytes will accumulate on top of the existing total. Both the
        // per-incoming and the endpoint-wide byte counters stay in sync with
        // whatever `buffer.total_bytes` currently reflects, and `commit_accept`
        // subtracts exactly that when the slot is finally removed.
        let total_bytes = buffer.total_bytes;
        if !init_dst_cid.is_empty() {
            // Rewrite the `Incoming(idx)` routing entry to `Accepting(idx)`.
            // The slot still exists, so any in-flight datagram hitting
            // `commit_handle` will follow the `Accepting` arm and buffer into
            // the same slab slot we are about to feed into `partial_accept`.
            self.index
                .connection_ids_initial
                .insert(init_dst_cid, RouteDatagramTo::Accepting(incoming_idx));
        }
        BufferedIncoming {
            datagrams,
            total_bytes,
        }
    }

    /// Pre-accept helper: draw `dst.len()` random bytes from the endpoint-local deterministic
    /// RNG.
    ///
    /// `quinn`'s multithreaded accept pipeline uses this to pre-seed `Connection`'s RNG before
    /// handing work to [`EndpointShared::partial_accept`], keeping the seeded-RNG contract of
    /// [`EndpointConfig::rng_seed`] intact.
    pub fn rng_fill(&mut self, dst: &mut [u8]) {
        self.rng.fill_bytes(dst);
    }

    /// Finalise an [`Incoming`] whose heavy work was done by
    /// [`EndpointShared::partial_accept`].
    ///
    /// Performs only the small, state-mutating half of the accept pipeline: releases the
    /// `Incoming`'s slab entry, inserts the new connection into the endpoint index, and drains
    /// the buffered Initial/0-RTT datagrams into the fresh `Connection`.
    // box err to avoid clippy::result_large_err
    pub fn commit_accept(
        &mut self,
        prepared: PreparedAccept,
        _buf: &mut Vec<u8>,
    ) -> Result<(ConnectionHandle, Connection), Box<AcceptError>> {
        match prepared.outcome {
            PreparedAcceptOutcome::Failed(failed) => {
                let buffer = self.incoming_buffers.remove(failed.incoming_idx);
                self.all_incoming_buffers_total_bytes -= buffer.total_bytes;
                self.index.remove_initial(failed.init_cid);
                Err(Box::new(AcceptError {
                    cause: failed.cause,
                    response: failed.response,
                }))
            }
            PreparedAcceptOutcome::Ready(ready) => {
                let ReadyAccept {
                    mut conn,
                    init_cid,
                    loc_cid,
                    pref_addr_cid,
                    addresses,
                    side,
                    incoming_idx,
                    incoming_buffer_total_bytes,
                    buffered,
                } = *ready;

                // Under-lock rechecks. These are rare; when they fire we cannot rebuild a
                // CONNECTION_REFUSED initial close because the Initial keys were moved into
                // `conn`, so we drop the optional response (documented regression).
                if self.cids_exhausted() {
                    debug!("refusing connection: cids exhausted at commit time");
                    let buffer = self.incoming_buffers.remove(incoming_idx);
                    self.all_incoming_buffers_total_bytes -= buffer.total_bytes;
                    self.index.remove_initial(init_cid);
                    return Err(Box::new(AcceptError {
                        cause: ConnectionError::CidsExhausted,
                        response: None,
                    }));
                }

                let loc_cid_needs_insert = !loc_cid.is_empty();
                if loc_cid_needs_insert && self.index.connection_ids.contains_key(&loc_cid) {
                    debug!("refusing connection: loc_cid collision at commit time");
                    let buffer = self.incoming_buffers.remove(incoming_idx);
                    self.all_incoming_buffers_total_bytes -= buffer.total_bytes;
                    self.index.remove_initial(init_cid);
                    return Err(Box::new(AcceptError {
                        cause: ConnectionError::CidsExhausted,
                        response: None,
                    }));
                }
                if pref_addr_cid
                    .as_ref()
                    .is_some_and(|cid| self.index.connection_ids.contains_key(cid))
                {
                    debug!("refusing connection: pref_addr_cid collision at commit time");
                    let buffer = self.incoming_buffers.remove(incoming_idx);
                    self.all_incoming_buffers_total_bytes -= buffer.total_bytes;
                    self.index.remove_initial(init_cid);
                    return Err(Box::new(AcceptError {
                        cause: ConnectionError::CidsExhausted,
                        response: None,
                    }));
                }

                let ch = ConnectionHandle(self.connections.vacant_key());
                if loc_cid_needs_insert {
                    self.index.connection_ids.insert(loc_cid, ch);
                }
                if let Some(cid) = pref_addr_cid {
                    self.index.connection_ids.insert(cid, ch);
                }

                let mut cids_issued = 0;
                let mut loc_cids = FxHashMap::default();
                loc_cids.insert(cids_issued, loc_cid);
                cids_issued += 1;
                if let Some(cid) = pref_addr_cid {
                    debug_assert_eq!(cids_issued, 1, "preferred address cid seq must be 1");
                    loc_cids.insert(cids_issued, cid);
                    cids_issued += 1;
                }

                let id = self.connections.insert(ConnectionMeta {
                    init_cid,
                    cids_issued,
                    loc_cids,
                    addresses,
                    side,
                    reset_token: None,
                });
                debug_assert_eq!(id, ch.0, "connection handle allocation out of sync");
                self.index.insert_conn(addresses, loc_cid, ch, side);
                // `insert_initial` overwrites the `Accepting(idx)` entry with
                // `Connection(ch)`, so any datagram arriving after this point
                // will be routed directly to the live connection via
                // `ConnectionEvent` instead of being appended to the soon-to-be
                // -removed slot.
                self.index.insert_initial(init_cid, ch);

                // `incoming_buffer_total_bytes` is the snapshot taken at the
                // start of the off-lock window; `buffer.total_bytes` is the
                // current slot size, which may be larger if `commit_handle`
                // appended more datagrams via the `Accepting` route while
                // `partial_accept` was running. Subtract the live value so
                // endpoint-wide accounting stays correct, and replay the
                // during-window datagrams *after* the pre-window ones to
                // preserve arrival order.
                let buffer = self.incoming_buffers.remove(incoming_idx);
                let _ = incoming_buffer_total_bytes; // retained for the opaque carrier type
                self.all_incoming_buffers_total_bytes -= buffer.total_bytes;

                for event in buffered {
                    conn.handle_event(ConnectionEvent(ConnectionEventInner::Datagram(event)));
                }
                for event in buffer.datagrams {
                    conn.handle_event(ConnectionEvent(ConnectionEventInner::Datagram(event)));
                }

                trace!(id = ch.0, icid = %init_cid, "new connection");
                Ok((ch, conn))
            }
        }
    }

    /// Check if we should refuse a connection attempt regardless of the packet's contents
    fn early_validate_first_packet(
        &self,
        header: &ProtectedInitialHeader,
        server_config: &ServerConfig,
    ) -> Result<(), TransportError> {
        if self.cids_exhausted() || self.incoming_buffers.len() >= server_config.max_incoming {
            return Err(TransportError::CONNECTION_REFUSED(""));
        }

        // RFC9000 §7.2 dictates that initial (client-chosen) destination CIDs must be at least 8
        // bytes. If this is a Retry packet, then the length must instead match our usual CID
        // length. If we ever issue non-Retry address validation tokens via `NEW_TOKEN`, then we'll
        // also need to validate CID length for those after decoding the token.
        if header.dst_cid.len() < 8
            && (header.token_pos.is_empty()
                || header.dst_cid.len() != self.shared.local_cid_generator.cid_len())
        {
            debug!(
                "rejecting connection due to invalid DCID length {}",
                header.dst_cid.len()
            );
            return Err(TransportError::PROTOCOL_VIOLATION(
                "invalid destination CID length",
            ));
        }

        Ok(())
    }

    /// Reject this incoming connection attempt
    pub fn refuse(&mut self, incoming: Incoming, buf: &mut Vec<u8>) -> Transmit {
        self.clean_up_incoming(&incoming);
        incoming.improper_drop_warner.dismiss();

        self.shared.initial_close(
            incoming.packet.header.version,
            incoming.addresses,
            &incoming.crypto,
            incoming.packet.header.src_cid,
            TransportError::CONNECTION_REFUSED(""),
            buf,
        )
    }

    /// Respond with a retry packet, requiring the client to retry with address validation
    ///
    /// Errors if `incoming.may_retry()` is false.
    pub fn retry(&mut self, incoming: Incoming, buf: &mut Vec<u8>) -> Result<Transmit, RetryError> {
        if !incoming.may_retry() {
            return Err(RetryError(Box::new(incoming)));
        }

        self.clean_up_incoming(&incoming);
        incoming.improper_drop_warner.dismiss();

        let server_config = self
            .shared
            .server_config_snapshot()
            .expect("server_config required for retry");

        // First Initial
        // The peer will use this as the DCID of its following Initials. Initial DCIDs are
        // looked up separately from Handshake/Data DCIDs, so there is no risk of collision
        // with established connections. In the unlikely event that a collision occurs
        // between two connections in the initial phase, both will fail fast and may be
        // retried by the application layer.
        let loc_cid = self.shared.local_cid_generator.generate_cid();

        let payload = TokenPayload::Retry {
            address: incoming.addresses.remote,
            orig_dst_cid: incoming.packet.header.dst_cid,
            issued: server_config.time_source.now(),
        };
        let token = Token::new(payload, &mut self.rng).encode(&*server_config.token_key);

        let header = Header::Retry {
            src_cid: loc_cid,
            dst_cid: incoming.packet.header.src_cid,
            version: incoming.packet.header.version,
        };

        let encode = header.encode(buf);
        buf.put_slice(&token);
        buf.extend_from_slice(&server_config.crypto.retry_tag(
            incoming.packet.header.version,
            incoming.packet.header.dst_cid,
            buf,
        ));
        encode.finish(buf, &*incoming.crypto.header.local, None);

        Ok(Transmit {
            destination: incoming.addresses.remote,
            ecn: None,
            size: buf.len(),
            segment_size: None,
            src_ip: incoming.addresses.local_ip,
        })
    }

    /// Ignore this incoming connection attempt, not sending any packet in response
    ///
    /// Doing this actively, rather than merely dropping the [`Incoming`], is necessary to prevent
    /// memory leaks due to state within [`Endpoint`] tracking the incoming connection.
    pub fn ignore(&mut self, incoming: Incoming) {
        self.clean_up_incoming(&incoming);
        incoming.improper_drop_warner.dismiss();
    }

    /// Clean up endpoint data structures associated with an `Incoming`.
    fn clean_up_incoming(&mut self, incoming: &Incoming) {
        self.index.remove_initial(incoming.packet.header.dst_cid);
        let incoming_buffer = self.incoming_buffers.remove(incoming.incoming_idx);
        self.all_incoming_buffers_total_bytes -= incoming_buffer.total_bytes;
    }

    fn add_connection(
        &mut self,
        ch: ConnectionHandle,
        version: u32,
        init_cid: ConnectionId,
        loc_cid: ConnectionId,
        rem_cid: ConnectionId,
        addresses: FourTuple,
        now: Instant,
        tls: Box<dyn crypto::Session>,
        transport_config: Arc<TransportConfig>,
        side_args: SideArgs,
    ) -> Connection {
        let mut rng_seed = [0; 32];
        self.rng.fill_bytes(&mut rng_seed);
        let side = side_args.side();
        let pref_addr_cid = side_args.pref_addr_cid();
        let conn = Connection::new(
            self.shared.config.clone(),
            transport_config,
            init_cid,
            loc_cid,
            rem_cid,
            addresses.remote,
            addresses.local_ip,
            tls,
            &*self.shared.local_cid_generator,
            now,
            version,
            self.shared.allow_mtud,
            rng_seed,
            side_args,
        );

        let mut cids_issued = 0;
        let mut loc_cids = FxHashMap::default();

        loc_cids.insert(cids_issued, loc_cid);
        cids_issued += 1;

        if let Some(cid) = pref_addr_cid {
            debug_assert_eq!(cids_issued, 1, "preferred address cid seq must be 1");
            loc_cids.insert(cids_issued, cid);
            cids_issued += 1;
        }

        let id = self.connections.insert(ConnectionMeta {
            init_cid,
            cids_issued,
            loc_cids,
            addresses,
            side,
            reset_token: None,
        });
        debug_assert_eq!(id, ch.0, "connection handle allocation out of sync");

        self.index.insert_conn(addresses, loc_cid, ch, side);

        conn
    }

    /// Access the configuration used by this endpoint
    pub fn config(&self) -> &EndpointConfig {
        &self.shared.config
    }

    /// Number of connections that are currently open
    pub fn open_connections(&self) -> usize {
        self.connections.len()
    }

    /// Counter for the number of bytes currently used
    /// in the buffers for Initial and 0-RTT messages for pending incoming connections
    pub fn incoming_buffer_bytes(&self) -> u64 {
        self.all_incoming_buffers_total_bytes
    }

    #[cfg(test)]
    pub(crate) fn known_connections(&self) -> usize {
        let x = self.connections.len();
        debug_assert_eq!(x, self.index.connection_ids_initial.len());
        // Not all connections have known reset tokens
        debug_assert!(x >= self.index.connection_reset_tokens.0.len());
        // Not all connections have unique remotes, and 0-length CIDs might not be in use.
        debug_assert!(x >= self.index.incoming_connection_remotes.len());
        debug_assert!(x >= self.index.outgoing_connection_remotes.len());
        x
    }

    #[cfg(test)]
    pub(crate) fn known_cids(&self) -> usize {
        self.index.connection_ids.len()
    }

    /// Whether we've used up 3/4 of the available CID space
    ///
    /// We leave some space unused so that `new_cid` can be relied upon to finish quickly. We don't
    /// bother to check when CID longer than 4 bytes are used because 2^40 connections is a lot.
    fn cids_exhausted(&self) -> bool {
        let cid_len = self.shared.local_cid_generator.cid_len();
        if cid_len == 0 || cid_len > 4 {
            return false;
        }

        // Keep this architecture-independent: on 32-bit targets, 2usize.pow(32) overflows.
        let bits = (cid_len * 8) as u32;
        let space = 1u64 << bits;
        let reserve = 1u64 << (bits - 2);
        let len = self.index.connection_ids.len() as u64;

        len > (space - reserve)
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("Endpoint")
            .field("rng", &self.rng)
            .field("index", &self.index)
            .field("connections", &self.connections)
            .field("shared", &self.shared)
            // incoming_buffers too large
            .field("incoming_buffers.len", &self.incoming_buffers.len())
            .field(
                "all_incoming_buffers_total_bytes",
                &self.all_incoming_buffers_total_bytes,
            )
            .finish()
    }
}

/// Buffered Initial and 0-RTT messages for a pending incoming connection
#[derive(Default)]
struct IncomingBuffer {
    datagrams: Vec<DatagramConnectionEvent>,
    total_bytes: u64,
}

/// Part of protocol state incoming datagrams can be routed to
#[derive(Copy, Clone, Debug)]
enum RouteDatagramTo {
    /// Associated with a pre-accept `Incoming` that has not yet had its
    /// buffered datagrams drained.
    Incoming(usize),
    /// Associated with an `Incoming` whose buffered datagrams are being drained
    /// off-lock by `EndpointShared::partial_accept`. Datagrams arriving during
    /// this window are appended to the same slab slot so they can be replayed
    /// into the fresh `Connection` by `commit_accept`, instead of being
    /// reprocessed as (possibly duplicate) new Initials by `commit_handle`.
    Accepting(usize),
    Connection(ConnectionHandle),
}

/// Maps packets to existing connections
#[derive(Default, Debug)]
struct ConnectionIndex {
    /// Identifies connections based on the initial DCID the peer utilized
    ///
    /// Uses a standard `HashMap` to protect against hash collision attacks.
    ///
    /// Used by the server, not the client.
    connection_ids_initial: HashMap<ConnectionId, RouteDatagramTo>,
    /// Identifies connections based on locally created CIDs
    ///
    /// Uses a cheaper hash function since keys are locally created
    connection_ids: FxHashMap<ConnectionId, ConnectionHandle>,
    /// Identifies incoming connections with zero-length CIDs
    ///
    /// Uses a standard `HashMap` to protect against hash collision attacks.
    incoming_connection_remotes: HashMap<FourTuple, ConnectionHandle>,
    /// Identifies outgoing connections with zero-length CIDs
    ///
    /// We don't yet support explicit source addresses for client connections, and zero-length CIDs
    /// require a unique four-tuple, so at most one client connection with zero-length local CIDs
    /// may be established per remote. We must omit the local address from the key because we don't
    /// necessarily know what address we're sending from, and hence receiving at.
    ///
    /// Uses a standard `HashMap` to protect against hash collision attacks.
    outgoing_connection_remotes: HashMap<SocketAddr, ConnectionHandle>,
    /// Reset tokens provided by the peer for the CID each connection is currently sending to
    ///
    /// Incoming stateless resets do not have correct CIDs, so we need this to identify the correct
    /// recipient, if any.
    connection_reset_tokens: ResetTokenTable,
}

impl ConnectionIndex {
    /// Associate an incoming connection with its initial destination CID
    fn insert_initial_incoming(&mut self, dst_cid: ConnectionId, incoming_key: usize) {
        if dst_cid.is_empty() {
            return;
        }
        self.connection_ids_initial
            .insert(dst_cid, RouteDatagramTo::Incoming(incoming_key));
    }

    /// Remove an association with an initial destination CID
    fn remove_initial(&mut self, dst_cid: ConnectionId) {
        if dst_cid.is_empty() {
            return;
        }
        let removed = self.connection_ids_initial.remove(&dst_cid);
        debug_assert!(removed.is_some());
    }

    /// Associate a connection with its initial destination CID
    fn insert_initial(&mut self, dst_cid: ConnectionId, connection: ConnectionHandle) {
        if dst_cid.is_empty() {
            return;
        }
        self.connection_ids_initial
            .insert(dst_cid, RouteDatagramTo::Connection(connection));
    }

    /// Associate a connection with its first locally-chosen destination CID if used, or otherwise
    /// its current 4-tuple
    fn insert_conn(
        &mut self,
        addresses: FourTuple,
        dst_cid: ConnectionId,
        connection: ConnectionHandle,
        side: Side,
    ) {
        match dst_cid.len() {
            0 => match side {
                Side::Server => {
                    self.incoming_connection_remotes
                        .insert(addresses, connection);
                }
                Side::Client => {
                    self.outgoing_connection_remotes
                        .insert(addresses.remote, connection);
                }
            },
            _ => {
                self.connection_ids.insert(dst_cid, connection);
            }
        }
    }

    /// Discard a connection ID
    fn retire(&mut self, dst_cid: ConnectionId) {
        self.connection_ids.remove(&dst_cid);
    }

    /// Remove all references to a connection
    fn remove(&mut self, conn: &ConnectionMeta) {
        if conn.side.is_server() {
            self.remove_initial(conn.init_cid);
        }
        for cid in conn.loc_cids.values() {
            self.connection_ids.remove(cid);
        }
        self.incoming_connection_remotes.remove(&conn.addresses);
        self.outgoing_connection_remotes
            .remove(&conn.addresses.remote);
        if let Some((remote, token)) = conn.reset_token {
            self.connection_reset_tokens.remove(remote, token);
        }
    }

    /// Find the existing connection that `datagram` should be routed to, if any
    fn get(&self, addresses: &FourTuple, datagram: &PartialDecode) -> Option<RouteDatagramTo> {
        if !datagram.dst_cid().is_empty() {
            if let Some(&ch) = self.connection_ids.get(&datagram.dst_cid()) {
                return Some(RouteDatagramTo::Connection(ch));
            }
        }
        if datagram.is_initial() || datagram.is_0rtt() {
            if let Some(&ch) = self.connection_ids_initial.get(&datagram.dst_cid()) {
                return Some(ch);
            }
        }
        if datagram.dst_cid().is_empty() {
            if let Some(&ch) = self.incoming_connection_remotes.get(addresses) {
                return Some(RouteDatagramTo::Connection(ch));
            }
            if let Some(&ch) = self.outgoing_connection_remotes.get(&addresses.remote) {
                return Some(RouteDatagramTo::Connection(ch));
            }
        }
        let data = datagram.data();
        if data.len() < RESET_TOKEN_SIZE {
            return None;
        }
        self.connection_reset_tokens
            .get(addresses.remote, &data[data.len() - RESET_TOKEN_SIZE..])
            .cloned()
            .map(RouteDatagramTo::Connection)
    }
}

#[derive(Debug)]
pub(crate) struct ConnectionMeta {
    init_cid: ConnectionId,
    /// Number of local connection IDs that have been issued in NEW_CONNECTION_ID frames.
    cids_issued: u64,
    loc_cids: FxHashMap<u64, ConnectionId>,
    /// Remote/local addresses the connection began with
    ///
    /// Only needed to support connections with zero-length CIDs, which cannot migrate, so we don't
    /// bother keeping it up to date.
    addresses: FourTuple,
    side: Side,
    /// Reset token provided by the peer for the CID we're currently sending to, and the address
    /// being sent to
    reset_token: Option<(SocketAddr, ResetToken)>,
}

/// Internal identifier for a `Connection` currently associated with an endpoint
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct ConnectionHandle(pub usize);

impl From<ConnectionHandle> for usize {
    fn from(x: ConnectionHandle) -> Self {
        x.0
    }
}

impl Index<ConnectionHandle> for Slab<ConnectionMeta> {
    type Output = ConnectionMeta;
    fn index(&self, ch: ConnectionHandle) -> &ConnectionMeta {
        &self[ch.0]
    }
}

impl IndexMut<ConnectionHandle> for Slab<ConnectionMeta> {
    fn index_mut(&mut self, ch: ConnectionHandle) -> &mut ConnectionMeta {
        &mut self[ch.0]
    }
}

/// Output of [`EndpointShared::partial_handle`].
///
/// Passed unchanged to [`Endpoint::commit_handle`]. Callers must not inspect or modify it
/// beyond forwarding it; all relevant state is internal.
// The `Commit` variant is intentionally stored inline to eliminate the per-datagram
// `Box<NeedsCommit>` allocation that would otherwise sit on the ingress hot path. In
// quinn's driver loop `HandleOutcome` is moved into a caller-owned `Vec<NeedsCommit>`
// for the commit phase, so the enum size difference never propagates to a long-lived
// container and the pre-refactor allocation profile of `proto::Endpoint::handle` is
// restored.
#[allow(clippy::large_enum_variant)]
pub enum HandleOutcome {
    /// Datagram should be silently dropped. Commit stage is a no-op.
    Drop,
    /// Endpoint has a stateless response (e.g. version negotiation) ready in the shared
    /// caller-provided buffer.
    Response(Transmit),
    /// Datagram requires state-mutating commit work.
    Commit(NeedsCommit),
}

/// Context passed from [`EndpointShared::partial_handle`] to [`Endpoint::commit_handle`].
///
/// Opaque to callers.
pub struct NeedsCommit {
    addresses: FourTuple,
    event: DatagramConnectionEvent,
    datagram_len: usize,
    /// Pre-derived initial keys, populated when `partial_handle` concluded that this datagram
    /// is a well-formed server-side Initial.
    initial_keys: Option<Keys>,
}

impl fmt::Debug for NeedsCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeedsCommit")
            .field("addresses", &self.addresses)
            .field("datagram_len", &self.datagram_len)
            .field("initial_keys", &self.initial_keys.is_some())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for HandleOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Drop => f.debug_tuple("Drop").finish(),
            Self::Response(_) => f.debug_tuple("Response").finish(),
            Self::Commit(_) => f.debug_tuple("Commit").finish(),
        }
    }
}

/// Output of [`EndpointShared::partial_accept`].
///
/// Passed unchanged to [`Endpoint::commit_accept`]. Callers must not inspect or modify it
/// beyond forwarding it; all relevant state is internal.
pub struct PreparedAccept {
    outcome: PreparedAcceptOutcome,
}

impl fmt::Debug for PreparedAccept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedAccept")
            .field(
                "kind",
                &match &self.outcome {
                    PreparedAcceptOutcome::Ready(_) => "Ready",
                    PreparedAcceptOutcome::Failed(_) => "Failed",
                },
            )
            .finish()
    }
}

/// Opaque handle for datagrams that were buffered against an [`Incoming`] while it was pending.
///
/// Produced by [`Endpoint::take_incoming_buffer`] and consumed by
/// [`EndpointShared::partial_accept`]. Callers never need to look inside.
pub struct BufferedIncoming {
    datagrams: Vec<DatagramConnectionEvent>,
    total_bytes: u64,
}

impl fmt::Debug for BufferedIncoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BufferedIncoming")
            .field("datagrams", &self.datagrams.len())
            .field("total_bytes", &self.total_bytes)
            .finish()
    }
}

enum PreparedAcceptOutcome {
    /// Heavy work succeeded; commit must insert the connection into the endpoint.
    ///
    /// Boxed to keep `PreparedAccept` small when moved across the accept boundary.
    Ready(Box<ReadyAccept>),
    /// Heavy work failed (stale, decrypt error, handshake error); commit must clean up the
    /// `Incoming` and surface the error.
    Failed(FailedAccept),
}

struct ReadyAccept {
    conn: Connection,
    init_cid: ConnectionId,
    loc_cid: ConnectionId,
    pref_addr_cid: Option<ConnectionId>,
    addresses: FourTuple,
    side: Side,
    incoming_idx: usize,
    incoming_buffer_total_bytes: u64,
    /// Buffered datagrams (Initials and 0-RTT) pre-drained by
    /// [`Endpoint::take_incoming_buffer`] so they can be handed to the fresh connection in
    /// commit without touching the endpoint's `incoming_buffers` slab again.
    buffered: Vec<DatagramConnectionEvent>,
}

struct FailedAccept {
    incoming_idx: usize,
    init_cid: ConnectionId,
    cause: ConnectionError,
    response: Option<Transmit>,
}

/// Event resulting from processing a single datagram
pub enum DatagramEvent {
    /// The datagram is redirected to its `Connection`
    ConnectionEvent(ConnectionHandle, ConnectionEvent),
    /// The datagram may result in starting a new `Connection`
    NewConnection(Incoming),
    /// Response generated directly by the endpoint
    Response(Transmit),
}

/// An incoming connection for which the server has not yet begun its part of the handshake.
pub struct Incoming {
    received_at: Instant,
    addresses: FourTuple,
    ecn: Option<EcnCodepoint>,
    packet: InitialPacket,
    rest: Option<BytesMut>,
    crypto: Keys,
    token: IncomingToken,
    incoming_idx: usize,
    improper_drop_warner: IncomingImproperDropWarner,
}

impl Incoming {
    /// The local IP address which was used when the peer established the connection
    ///
    /// This has the same behavior as [`Connection::local_ip`].
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.addresses.local_ip
    }

    /// The peer's UDP address
    pub fn remote_address(&self) -> SocketAddr {
        self.addresses.remote
    }

    /// Whether the socket address that is initiating this connection has been validated
    ///
    /// This means that the sender of the initial packet has proved that they can receive traffic
    /// sent to `self.remote_address()`.
    ///
    /// If `self.remote_address_validated()` is false, `self.may_retry()` is guaranteed to be true.
    /// The inverse is not guaranteed.
    pub fn remote_address_validated(&self) -> bool {
        self.token.validated
    }

    /// Whether it is legal to respond with a retry packet
    ///
    /// If `self.remote_address_validated()` is false, `self.may_retry()` is guaranteed to be true.
    /// The inverse is not guaranteed.
    pub fn may_retry(&self) -> bool {
        self.token.retry_src_cid.is_none()
    }

    /// The original destination connection ID sent by the client
    pub fn orig_dst_cid(&self) -> ConnectionId {
        self.token.orig_dst_cid
    }

    /// Index of the `Incoming` slot in the owning endpoint.
    ///
    /// Intended for pre-accept bookkeeping by multithreaded runtimes (e.g. pulling the buffered
    /// datagrams out with [`Endpoint::take_incoming_buffer`]). Most users should not need this.
    pub fn incoming_idx(&self) -> usize {
        self.incoming_idx
    }

    /// Destination CID chosen by the peer in the Initial packet that created this `Incoming`.
    ///
    /// This is the key under which the routing table entry for this incoming connection is
    /// stored. Multithreaded runtimes need it to arm the split-window `Accepting` route so that
    /// retransmitted Initials / 0-RTT packets arriving while `partial_accept` is running get
    /// buffered into the same slot instead of being re-admitted as a second `Incoming`.
    #[doc(hidden)]
    pub fn init_dst_cid(&self) -> ConnectionId {
        self.packet.header.dst_cid
    }
}

impl fmt::Debug for Incoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("addresses", &self.addresses)
            .field("ecn", &self.ecn)
            // packet doesn't implement debug
            // rest is too big and not meaningful enough
            .field("token", &self.token)
            .field("incoming_idx", &self.incoming_idx)
            // improper drop warner contains no information
            .finish_non_exhaustive()
    }
}

struct IncomingImproperDropWarner;

impl IncomingImproperDropWarner {
    fn dismiss(self) {
        mem::forget(self);
    }
}

impl Drop for IncomingImproperDropWarner {
    fn drop(&mut self) {
        warn!(
            "quinn_proto::Incoming dropped without passing to Endpoint::accept/refuse/retry/ignore \
               (may cause memory leak and eventual inability to accept new connections)"
        );
    }
}

/// Errors in the parameters being used to create a new connection
///
/// These arise before any I/O has been performed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConnectError {
    /// The endpoint can no longer create new connections
    ///
    /// Indicates that a necessary component of the endpoint has been dropped or otherwise disabled.
    #[error("endpoint stopping")]
    EndpointStopping,
    /// The connection could not be created because not enough of the CID space is available
    ///
    /// Try using longer connection IDs
    #[error("CIDs exhausted")]
    CidsExhausted,
    /// The given server name was malformed
    #[error("invalid server name: {0}")]
    InvalidServerName(String),
    /// The remote [`SocketAddr`] supplied was malformed
    ///
    /// Examples include attempting to connect to port 0, or using an inappropriate address family.
    #[error("invalid remote address: {0}")]
    InvalidRemoteAddress(SocketAddr),
    /// No default client configuration was set up
    ///
    /// Use `Endpoint::connect_with` to specify a client configuration.
    #[error("no default client config")]
    NoDefaultClientConfig,
    /// The local endpoint does not support the QUIC version specified in the client configuration
    #[error("unsupported QUIC version")]
    UnsupportedVersion,
}

/// Error type for attempting to accept an [`Incoming`]
#[derive(Debug)]
pub struct AcceptError {
    /// Underlying error describing reason for failure
    pub cause: ConnectionError,
    /// Optional response to transmit back
    pub response: Option<Transmit>,
}

/// Error for attempting to retry an [`Incoming`] which already bears a token from a previous retry
#[derive(Debug, Error)]
#[error("retry() with validated Incoming")]
pub struct RetryError(Box<Incoming>);

impl RetryError {
    /// Get the [`Incoming`]
    pub fn into_incoming(self) -> Incoming {
        *self.0
    }
}

/// Reset Tokens which are associated with peer socket addresses
///
/// The standard `HashMap` is used since both `SocketAddr` and `ResetToken` are
/// peer generated and might be usable for hash collision attacks.
#[derive(Default, Debug)]
struct ResetTokenTable(HashMap<SocketAddr, HashMap<ResetToken, ConnectionHandle>>);

impl ResetTokenTable {
    fn insert(&mut self, remote: SocketAddr, token: ResetToken, ch: ConnectionHandle) -> bool {
        self.0
            .entry(remote)
            .or_default()
            .insert(token, ch)
            .is_some()
    }

    fn remove(&mut self, remote: SocketAddr, token: ResetToken) {
        use std::collections::hash_map::Entry;
        match self.0.entry(remote) {
            Entry::Vacant(_) => {}
            Entry::Occupied(mut e) => {
                e.get_mut().remove(&token);
                if e.get().is_empty() {
                    e.remove_entry();
                }
            }
        }
    }

    fn get(&self, remote: SocketAddr, token: &[u8]) -> Option<&ConnectionHandle> {
        let token = ResetToken::from(<[u8; RESET_TOKEN_SIZE]>::try_from(token).ok()?);
        self.0.get(&remote)?.get(&token)
    }
}

/// Identifies a connection by the combination of remote and local addresses
///
/// Including the local ensures good behavior when the host has multiple IP addresses on the same
/// subnet and zero-length connection IDs are in use.
#[derive(Hash, Eq, PartialEq, Debug, Copy, Clone)]
pub(crate) struct FourTuple {
    remote: SocketAddr,
    // A single socket can only listen on a single port, so no need to store it explicitly
    local_ip: Option<IpAddr>,
}
