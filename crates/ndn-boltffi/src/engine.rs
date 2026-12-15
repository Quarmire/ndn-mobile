//! [`NdnEngine`] — embedded NDN forwarder for Android and iOS.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use boltffi::export;
use tokio::runtime::Runtime;

use bytes::Bytes;
use ndn_app::{Connection, Consumer, InProcConnection, Producer, Subscriber};
use ndn_face::local::InProcHandle;
use ndn_mobile::{MobileEngine, MobileEngineBuilder};
use ndn_packet::Name;

use crate::handlers::{
    NdnApprovalGate, NdnEnclaveBackend, NdnInterestHandler, NdnMembershipHandler, NdnPinHandler,
    NdnRecoverySigner, NdnSampleHandler,
};
use crate::identity_core::IdentityCore;
use crate::types::{
    NdnActionClass, NdnCertValidity, NdnContext, NdnData, NdnDelegationScope, NdnEngineConfig,
    NdnEnrollConfig, NdnEnrolledIdentity, NdnError, NdnFaceSpec, NdnIdentity, NdnLinkMode,
    NdnLinkReport, NdnLinksConfig, NdnMembership, NdnRecoveredIdentity, NdnRelay, NdnRenewal,
    NdnRevocation, NdnSample, into_security_profile,
};

/// Why a link call cannot work in this build.
#[cfg(not(all(unix, feature = "identity")))]
fn links_unavailable() -> NdnError {
    NdnError::engine("QUIC links need the identity feature (on by default) on a unix target")
}

/// `$body` on the running links (bound to `$links`), inside the engine's
/// runtime (link calls spawn tasks), or why it cannot run: links do not
/// run, or this build has none (`$arg`s are then unused).
macro_rules! on_links {
    ($self:ident, [$($arg:ident),*], |$links:ident| $body:expr) => {{
        #[cfg(all(unix, feature = "identity"))]
        {
            match $self.links.lock().as_ref() {
                Some($links) => {
                    let _runtime = $self.rt.enter();
                    $body
                }
                None => Err(NdnError::engine("links do not run: call start_links first")),
            }
        }
        #[cfg(not(all(unix, feature = "identity")))]
        {
            $(let _ = $arg;)*
            Err(links_unavailable())
        }
    }};
}

/// Embedded NDN forwarder with an owned Tokio runtime. Construct once at app
/// startup, then drive it through `fetch` / `get` / `serve` / `subscribe`.
///
/// BoltFFI's object model can't pass or cross-create exported objects (a
/// deliberate trade for zero per-object marshalling), so consumer/producer/
/// subscriber operations are methods on this one object rather than separate
/// handles. The rich typed `Consumer` / `Producer` / `Subscriber` remain in
/// `ndn-app` for native Rust callers.
pub struct NdnEngine {
    pub(crate) inner: Mutex<Option<MobileEngine>>,
    /// Shared with every derived consumer/producer.
    pub(crate) rt: Arc<Runtime>,
    /// Primary handle from `builder.build()`; consumed by the first `fetch`.
    default_handle: Mutex<Option<InProcHandle>>,
    /// Shared consumer connection — one lazily-opened in-proc app face that
    /// every consumer verb (`fetch` / `get` / `fetch_object*`) runs over. The
    /// `ObjectFetch` builder consumes its `Consumer`, so consumers are per-call
    /// wrappers over this one connection; holding this lock across each
    /// blocking fetch keeps the verbs serialized, exactly as the pre-builder
    /// shared-`Consumer` slot did (see [`Self::with_consumer`]).
    consumer_conn: Mutex<Option<Arc<dyn Connection>>>,
    /// Identity + signing + trust-context state, run over an in-proc connection
    /// to this engine's own embedded forwarder. The shared core that both
    /// `NdnEngine` and `NdnClient` delegate identity operations to; shared
    /// with the links, which present its identity.
    identity_core: Arc<IdentityCore>,
    /// The QUIC links this device hosts; `Some` between
    /// [`Self::start_links`] and [`Self::stop_links`].
    #[cfg(all(unix, feature = "identity"))]
    links: parking_lot::Mutex<Option<crate::links::PhoneLinks>>,
    /// Engine-side receive end of the Wi-Fi Aware (NAN) seam; `Some` once
    /// [`Self::attach_wifi_aware`] has been called. `nan_deliver_followup` /
    /// `nan_on_match` push the radio's events into it.
    #[cfg(feature = "wifi-aware")]
    nan_seam: Mutex<Option<crate::wifi_aware::NanSeam>>,
    /// Engine-side receive end of the BLE seam; `Some` once [`Self::attach_ble`]
    /// has been called. `ble_deliver_frame` pushes scanned adverts into it.
    #[cfg(feature = "ble")]
    ble_seam: Mutex<Option<crate::ble::BleSeam>>,
    /// Nearby-peer discovery: the presence table + the live serve guard for the
    /// `/localhost/discovery/peers` dataset. `Some` once `start_discovery` ran.
    discovery: Mutex<
        Option<(
            Arc<crate::discovery::DiscoveryState>,
            ndn_app::demux::ServeGuard,
        )>,
    >,
    /// Tap-to-share producer board (cert + manifest + per-file serve loops).
    /// `None` until [`Self::start_offer_board`].
    offer_board: Mutex<Option<Arc<crate::offer::OfferBoard>>>,
    /// Bulk-fetch progress for [`Self::fetch_object_to_fd`], polled by a UI
    /// thread while the (blocking) fetch runs. Reset at the start of each fetch.
    fetch_received: Arc<std::sync::atomic::AtomicU64>,
    fetch_total: Arc<std::sync::atomic::AtomicU64>,
    /// This node's current AP-assigned IPv4 (from the platform's WifiManager), for
    /// raising same-AP InfraTunnel bulk faces. `None` until [`Self::set_infra_addr`].
    local_infra_addr: Mutex<Option<String>>,
    /// Peers we've already raised (or attempted) an InfraTunnel face to, so the
    /// per-beacon `note_peer` attaches at most once. Cleared on an address change.
    infra_peers: Mutex<std::collections::HashSet<String>>,
    /// A Wi-Fi-network-bound UDP socket fd from the platform (bound to our AP
    /// address + the Wi-Fi `Network`, so it egresses Wi-Fi not the default
    /// network). Consumed by the first InfraTunnel attach. `None` → no same-AP
    /// bulk face is raised and the peer stays on the coordination radios.
    infra_socket_fd: Mutex<Option<i32>>,
}

#[export]
impl NdnEngine {
    /// Blocking; errors with [`NdnError::Engine`] on runtime / setup failure.
    pub fn new(config: NdnEngineConfig) -> Result<Self, NdnError> {
        crate::init_platform_tracing();
        let threads = (config.pipeline_threads as usize).max(1);
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(threads)
                .enable_all()
                .build()
                .map_err(NdnError::engine)?,
        );

        let (mobile_engine, default_handle) = rt.block_on(build_engine(config))?;

        // An in-process connection to this engine's own embedded forwarder backs
        // the shared identity core, so identity ops route over the same generic
        // `Connection` seam the cross-process `NdnClient` uses. The registering
        // variant writes the FIB on `register_prefix` (the in-proc rib/register),
        // so a served `serve_remote_signer` prefix actually routes back to it.
        // Face allocation spawns the face task, so build it inside the runtime.
        let id_conn = {
            let _guard = rt.enter();
            mobile_engine.new_registering_app_connection()
        };
        // Contexts the app adopts land in the forwarder validator's keyring:
        // Data under an adopted namespace (a CA's answer during enrollment,
        // a member's content) validates against its context's anchors.
        let keyring = mobile_engine.engine().keyring().unwrap_or_default();
        let identity_core = Arc::new(IdentityCore::new(rt.clone(), id_conn, keyring));

        Ok(Self {
            inner: Mutex::new(Some(mobile_engine)),
            rt,
            default_handle: Mutex::new(Some(default_handle)),
            consumer_conn: Mutex::new(None),
            identity_core,
            #[cfg(all(unix, feature = "identity"))]
            links: parking_lot::Mutex::new(None),
            #[cfg(feature = "wifi-aware")]
            nan_seam: Mutex::new(None),
            #[cfg(feature = "ble")]
            ble_seam: Mutex::new(None),
            discovery: Mutex::new(None),
            offer_board: Mutex::new(None),
            fetch_received: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            fetch_total: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            local_infra_addr: Mutex::new(None),
            infra_peers: Mutex::new(std::collections::HashSet::new()),
            infra_socket_fd: Mutex::new(None),
        })
    }

    /// Pause network face I/O; in-process traffic keeps flowing. Call from
    /// `Activity.onStop` / `applicationDidEnterBackground`.
    pub fn suspend_network_faces(&self) {
        let mut guard = self.inner.lock().unwrap();
        if let Some(engine) = guard.as_mut() {
            engine.suspend_network_faces();
        }
    }

    /// Inverse of [`Self::suspend_network_faces`]; call from
    /// `Activity.onResume` / `applicationWillEnterForeground`.
    pub fn resume_network_faces(&self) {
        let mut guard = self.inner.lock().unwrap();
        if let Some(engine) = guard.as_mut() {
            self.rt.block_on(engine.resume_network_faces());
        }
    }

    /// Drains in-flight packets; the engine is unusable after this returns.
    /// Linked devices are told first that this one is going. When the links
    /// refuse to stop ([`Self::stop_links`]) nothing is stopped and the
    /// refusal is logged.
    pub fn shutdown(&self) {
        if let Err(refused) = self.stop_links() {
            tracing::error!("the engine is not shut down: {refused}");
            return;
        }
        #[cfg(feature = "identity")]
        self.identity_core.close();
        if let Some(engine) = self.inner.lock().unwrap().take() {
            self.rt.block_on(engine.shutdown());
        }
    }

    // ── QUIC links: relays, link modes, lifecycle, network changes ──

    /// Start hosting QUIC links with the node identity's key, showing the
    /// app's membership in each trusted prefix it holds on every link:
    /// admitted from the
    /// adopted trust contexts like any device's, through the relays the
    /// user adds ([`Self::add_relay`]) and — with
    /// `config.use_namespace_relays` — those the namespaces' trust contexts
    /// list, with direct paths to other members where the networks allow.
    /// `config.socket_fd`, when given, is a UDP socket the platform bound to
    /// the network to use; the engine owns it from here on. Returns this
    /// device's link key fingerprint (what another device names as its
    /// expected key). Errors when no identity is loaded, the identity
    /// cannot link (an enclave key that signs only asynchronously), the
    /// socket cannot be used, or links already run. Requires the `identity`
    /// feature.
    pub fn start_links(&self, config: NdnLinksConfig) -> Result<String, NdnError> {
        #[cfg(all(unix, feature = "identity"))]
        {
            let mut slot = self.links.lock();
            if slot.is_some() {
                return Err(NdnError::engine(
                    "links already run: call stop_links first to start them with another configuration",
                ));
            }
            let engine = self
                .inner
                .lock()
                .unwrap()
                .as_ref()
                .map(|e| e.engine().clone())
                .ok_or_else(|| NdnError::engine("engine shut down"))?;
            let _guard = self.rt.enter();
            let links = crate::links::PhoneLinks::start(
                &self.identity_core,
                &engine,
                config,
                tokio_util::sync::CancellationToken::new(),
            )?;
            let key = links.report().key.unwrap_or_default();
            *slot = Some(links);
            Ok(key)
        }
        #[cfg(not(all(unix, feature = "identity")))]
        {
            let _ = config;
            Err(links_unavailable())
        }
    }

    /// Stop the links: linked devices are told this one is going, link
    /// faces and their routes go. No-op when links do not run. Refused,
    /// the links still running, when called from a task of the links: call
    /// it from the app's own thread.
    pub fn stop_links(&self) -> Result<(), NdnError> {
        #[cfg(all(unix, feature = "identity"))]
        {
            let links = self.links.lock().take();
            if let Some(links) = links
                && let Err(refused) = self.rt.block_on(links.shutdown())
            {
                *self.links.lock() = Some(links);
                return Err(refused);
            }
        }
        Ok(())
    }

    /// Use another relay: identified by its expected key (a relay of
    /// another namespace — a community relay or hosted service) or its
    /// device name (a relay of this device's namespace), reached at its
    /// endpoints, in `relay.mode`. Errors say why a relay is not added (a
    /// label in use, a malformed key, no endpoint).
    pub fn add_relay(&self, relay: NdnRelay) -> Result<bool, NdnError> {
        on_links!(self, [relay], |links| links.add_relay(relay).map(|()| true))
    }

    /// Stop using the relay (or the namespace-listed relay) called `label`:
    /// its link closes and its routes go.
    pub fn remove_relay(&self, label: String) -> Result<bool, NdnError> {
        on_links!(self, [label], |links| links
            .remove_relay(&label)
            .map(|()| true))
    }

    /// Change when the link to `label` is up (see [`NdnLinkMode`]).
    pub fn set_link_mode(&self, label: String, mode: NdnLinkMode) -> Result<bool, NdnError> {
        on_links!(self, [label, mode], |links| links
            .set_mode(&label, &mode)
            .map(|()| true))
    }

    /// Link to `label` now, whatever its mode (an `Off` link stays up until
    /// [`Self::disconnect_link`]; an `OnDemand` one until it idles).
    pub fn connect_link(&self, label: String) -> Result<bool, NdnError> {
        on_links!(self, [label], |links| links.connect(&label).map(|()| true))
    }

    /// Close the link to `label` now; it links again as its mode says.
    pub fn disconnect_link(&self, label: String) -> Result<bool, NdnError> {
        on_links!(self, [label], |links| links
            .disconnect(&label)
            .map(|()| true))
    }

    /// The app became active (`true`: foreground, `Activity.onStart` /
    /// `applicationDidBecomeActive`) or went to the background (`false`).
    /// `OnDemand` links link while active; in the background they close
    /// after their idle time and link again when there is something to
    /// send. `Always` and `Off` links are unaffected. No-op when links do
    /// not run.
    pub fn set_app_active(&self, active: bool) {
        #[cfg(all(unix, feature = "identity"))]
        if let Some(links) = self.links.lock().as_ref() {
            let _runtime = self.rt.enter();
            links.set_active(active);
        }
        #[cfg(not(all(unix, feature = "identity")))]
        let _ = active;
    }

    /// Give the relay `label` an opaque wake token (a platform push token):
    /// when Interests arrive for this device while it is not linked, the
    /// relay hands the token to its deployer's notifier, which wakes the
    /// app. `None` withdraws it.
    pub fn set_wake_token(&self, label: String, token: Option<Vec<u8>>) -> Result<bool, NdnError> {
        on_links!(self, [label, token], |links| links
            .set_wake_token(&label, token)
            .map(|()| true))
    }

    /// The device moved to another network (Wi-Fi ↔ cellular, a new
    /// address). `socket_fd`: a UDP socket the platform bound to the new
    /// network (the engine owns it from here on); `None`: a fresh socket.
    /// Links migrate to it, dropped ones are dialled again and direct paths
    /// punched again now.
    pub fn network_changed(&self, socket_fd: Option<i32>) -> Result<bool, NdnError> {
        on_links!(self, [socket_fd], |links| links
            .network_changed(socket_fd)
            .map(|()| true))
    }

    /// This device's links: each relay and device, its mode, the paths
    /// reaching it, its direct path's state and why. Errors when links do
    /// not run.
    pub fn link_status(&self) -> Result<NdnLinkReport, NdnError> {
        on_links!(self, [], |links| Ok(links.report()))
    }

    /// Blocking fetch; returns the full Data (name + content). Blocks up to the
    /// Interest lifetime (~4.5 s). Calls are serialized through one shared
    /// app face — issue them from a background thread.
    pub fn fetch(&self, name: String) -> Result<NdnData, NdnError> {
        let parsed: Name = name.parse().map_err(|_| NdnError::invalid_name(&name))?;
        self.with_consumer(|mut consumer| self.rt.block_on(consumer.fetch(parsed)))?
            .map(NdnData::from_packet)
            .map_err(|e| NdnError::from_app(e, &name))
    }

    /// Like [`Self::fetch`] but returns just the `Content` bytes.
    pub fn get(&self, name: String) -> Result<Vec<u8>, NdnError> {
        let parsed: Name = name.parse().map_err(|_| NdnError::invalid_name(&name))?;
        self.with_consumer(|mut consumer| self.rt.block_on(consumer.get(parsed)))?
            .map(|b| b.to_vec())
            .map_err(|e| NdnError::from_app(e, &name))
    }

    /// RDR whole-object fetch: discovers `<name>/32=metadata`, then pulls and
    /// reassembles every `<name>/v=<ver>/seg=<n>` segment into the full content.
    /// Use this (not [`Self::get`]) for files / multi-segment objects. Blocking —
    /// run on a worker thread; serialized through the one shared consumer.
    pub fn fetch_object(&self, name: String) -> Result<Vec<u8>, NdnError> {
        let parsed: Name = name.parse().map_err(|_| NdnError::invalid_name(&name))?;
        self.with_consumer(|mut consumer| self.rt.block_on(consumer.fetch_object(parsed)))?
            .map(|b| b.to_vec())
            .map_err(|e| NdnError::from_app(e, &name))
    }

    /// Verified whole-object fetch — the **secure** counterpart to
    /// [`Self::fetch_object`]: metadata + every segment are verified before
    /// reassembly; unsigned/untrusted is refused. A name under an adopted
    /// trust context is judged by that context alone; a person's name
    /// (`/user/<hash>/…`) whose namespace is not adopted is refused (adopt it
    /// by its anchor link first); any other name by this node's own
    /// certificates and those pinned via [`Self::pin_trust_anchor`].
    pub fn fetch_object_verified(&self, name: String) -> Result<Vec<u8>, NdnError> {
        let parsed: Name = name.parse().map_err(|_| NdnError::invalid_name(&name))?;
        let validator = std::sync::Arc::new(self.identity_core.build_validator());
        self.with_consumer(|consumer| {
            self.rt
                .block_on(consumer.object(parsed).verify(validator).fetch())
        })?
        .map(|b| b.to_vec())
        .map_err(|e| NdnError::from_app(e, &name))
    }

    /// Verified bulk fetch that **streams to a descriptor, engine-side**. The
    /// caller (a leaf over Binder, or a native bench) passes the object `name`,
    /// a forwarding `hint`, and a writable `fd`; this fetches and verifies every
    /// segment over the engine's *in-process* connection and writes it to `fd` as
    /// it lands. Unlike the leaf's [`NdnClient::fetch_object_to_fd`], the bytes
    /// never cross the IPC seam and verification runs on the engine's multi-thread
    /// runtime — this is the bulk data plane the offer/file fetch should use.
    /// Returns total bytes written; progress polls the same getters as the leaf.
    #[cfg(unix)]
    pub fn fetch_object_to_fd(&self, name: String, hint: String, fd: i32) -> Result<u64, NdnError> {
        use std::os::fd::FromRawFd;
        use std::sync::atomic::Ordering;
        let parsed: Name = name.parse().map_err(|_| NdnError::invalid_name(&name))?;
        let hint_name: Name = hint.parse().map_err(|_| NdnError::invalid_name(&hint))?;
        let validator = std::sync::Arc::new(self.identity_core.build_validator());
        // SAFETY: caller detached ownership of a writable fd; we adopt it once.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let received = Arc::clone(&self.fetch_received);
        let total = Arc::clone(&self.fetch_total);
        let result = self.with_consumer(|consumer| {
            self.fetch_received.store(0, Ordering::Relaxed);
            self.fetch_total.store(0, Ordering::Relaxed);
            self.rt.block_on(
                consumer
                    .object(parsed)
                    .verify(validator)
                    .hint([hint_name])
                    .progress(move |r, t| {
                        total.store(t, Ordering::Relaxed);
                        received.store(r, Ordering::Relaxed);
                    })
                    .to_file(&file),
            )
        })?;
        tracing::debug!(
            target: "ndn_boltffi::engine",
            %name, %hint,
            result = ?result.as_ref().map(|n| *n),
            segs_total = self.fetch_total.load(Ordering::Relaxed),
            segs_recv = self.fetch_received.load(Ordering::Relaxed),
            "fetch_object_to_fd done"
        );
        result.map_err(|e| NdnError::from_app(e, &name))
    }

    /// Segments received so far by the in-flight [`Self::fetch_object_to_fd`].
    /// Poll alongside [`Self::fetch_progress_total`] from a UI thread; reads
    /// atomics outside the fetch lock. Reset to 0 at the start of each fetch.
    pub fn fetch_progress_received(&self) -> u64 {
        self.fetch_received
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Total segments in the object being fetched (0 until metadata lands).
    pub fn fetch_progress_total(&self) -> u64 {
        self.fetch_total.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Pin a certificate (Data wire) as a trust anchor for
    /// [`Self::fetch_object_verified`], for names no adopted trust context
    /// governs and outside every person's `/user/<hash>` namespace.
    pub fn pin_trust_anchor(&self, cert_wire: Vec<u8>) -> Result<bool, NdnError> {
        self.identity_core.pin_trust_anchor(cert_wire)
    }

    /// RDR whole-object publish: segments `content` under `<name>/v=<ver>` and
    /// serves it (metadata + segments) until the engine connection closes —
    /// blocking, run on a worker thread. `chunk_size == 0` uses the 8 KiB
    /// default. Signed with the identity `name` chooses (see [`sign`](Self::sign))
    /// when the app holds any identity. Pairs with
    /// [`Self::fetch_object_verified`]; the core of file sharing over the node.
    pub fn publish_object(
        &self,
        name: String,
        content: Vec<u8>,
        chunk_size: u32,
    ) -> Result<bool, NdnError> {
        self.identity_core
            .publish_object(name, content, chunk_size as usize)
    }

    /// Attach a **Wi-Fi Aware (NAN)** coordination face — AP-independent peer
    /// Wi-Fi, the real AirDrop transport. The platform radio (Android
    /// `WifiAwareManager`) is supplied as `backend`; the engine drives it to
    /// broadcast NDN follow-ups and to publish/subscribe NDN `service`.
    ///
    /// This makes the node a full forwarding peer with no AP and no gateway:
    /// Interests/Data flow over NAN exactly as over any other face. Call once,
    /// after the engine is running and Wi-Fi Aware is available/permitted. The
    /// app then drives the receive side by calling [`Self::nan_deliver_followup`]
    /// from its NAN message callback and [`Self::nan_on_match`] from discovery.
    ///
    /// Errors if the `wifi-aware` feature was not compiled in (the trait + this
    /// binding always exist so the FFI surface is stable, but the NAN bearer is
    /// gated). The method is intentionally kept in this one `#[export] impl`:
    /// boltffi emits each method's extern wrapper unconditionally, so a
    /// per-method `#[cfg]` would leave a dangling wrapper, and a second
    /// `#[export] impl` block collides on the generated `_free` — hence the
    /// always-present signature with a feature-gated body.
    pub fn attach_wifi_aware(
        &self,
        service: String,
        backend: Box<dyn crate::wifi_aware::NdnNanBackend>,
    ) -> Result<bool, NdnError> {
        #[cfg(feature = "wifi-aware")]
        {
            use ndn_face_wifi_aware::{NanBackend, NanServiceName};
            let (ffi, seam) = crate::wifi_aware::make_seam(backend);
            let mut guard = self.inner.lock().unwrap();
            let engine = guard
                .as_mut()
                .ok_or_else(|| NdnError::engine("engine is shut down"))?;
            // add_face spawns the NAN face I/O task and publish/subscribe touch
            // the platform radio — both want the ambient runtime.
            self.rt.block_on(async {
                engine.attach_wifi_aware(Arc::clone(&ffi) as Arc<dyn NanBackend>);
                let svc = NanServiceName(service);
                ffi.publish(&svc).await.ok();
                ffi.subscribe(&svc).await.ok();
            });
            *self.nan_seam.lock().unwrap() = Some(seam);
            Ok(true)
        }
        #[cfg(not(feature = "wifi-aware"))]
        {
            let _ = (service, backend);
            Err(NdnError::engine("wifi-aware feature not enabled"))
        }
    }

    /// Deliver a follow-up frame the NAN radio received into the engine's NAN
    /// face (the engine ← app half of the seam). Call from the app's
    /// `onMessageReceived` callback. `peer` is the sender's 6-byte NAN MAC
    /// (empty if unknown); `rssi` is dBm (0 = unknown). No-op if Wi-Fi Aware
    /// isn't attached / not compiled in.
    pub fn nan_deliver_followup(&self, frame: Vec<u8>, peer: Vec<u8>, rssi: i32) {
        #[cfg(feature = "wifi-aware")]
        if let Some(seam) = self.nan_seam.lock().unwrap().as_ref() {
            seam.deliver_followup(frame, peer, rssi);
        }
        #[cfg(not(feature = "wifi-aware"))]
        let _ = (frame, peer, rssi);
    }

    /// Record that a peer (6-byte NAN MAC) was discovered advertising `service`.
    /// Call from the app's subscribe/discovery callback. No-op if Wi-Fi Aware
    /// isn't attached / not compiled in.
    pub fn nan_on_match(&self, service: String, peer: Vec<u8>) {
        #[cfg(feature = "wifi-aware")]
        if let Some(seam) = self.nan_seam.lock().unwrap().as_ref() {
            seam.on_match(service, peer);
        }
        #[cfg(not(feature = "wifi-aware"))]
        let _ = (service, peer);
    }

    /// Attach a connectionless **BLE advertising** face — the widest-support
    /// named-radio face (BLE is near-universal). The platform radio (Android
    /// `BluetoothLeAdvertiser` + `BluetoothLeScanner`) is supplied as `backend`;
    /// the engine drives it to broadcast NDN frames, and the app pushes scanned
    /// advertisements back in via [`Self::ble_deliver_frame`].
    ///
    /// Complements Wi-Fi Aware: attach BOTH and the node forwards over each at
    /// once (the broadcast strategy fans Interests over all). BLE is the
    /// universal floor (presence/discovery, small Interest/Data); Wi-Fi Aware is
    /// the high-throughput path where available. Errors if the `ble` feature was
    /// not compiled in. (Kept in the one `#[export] impl` with a feature-gated
    /// body — see [`Self::attach_wifi_aware`] for why.)
    pub fn attach_ble(
        &self,
        backend: Box<dyn crate::ble::NdnBleBackend>,
    ) -> Result<bool, NdnError> {
        #[cfg(feature = "ble")]
        {
            use ndn_phy_ble::AdvBackend;
            let (ffi, seam) = crate::ble::make_seam(backend);
            let mut guard = self.inner.lock().unwrap();
            let engine = guard
                .as_mut()
                .ok_or_else(|| NdnError::engine("engine is shut down"))?;
            // add_face spawns the BLE face I/O task → wants the ambient runtime.
            self.rt
                .block_on(async { engine.attach_ble(Arc::clone(&ffi) as Arc<dyn AdvBackend>) });
            *self.ble_seam.lock().unwrap() = Some(seam);
            Ok(true)
        }
        #[cfg(not(feature = "ble"))]
        {
            let _ = backend;
            Err(NdnError::engine("ble feature not enabled"))
        }
    }

    /// Deliver a scanned BLE advertisement into the engine's BLE face (the engine
    /// ← app half of the seam). Call from the app's scan callback. `addr` is the
    /// sender's 6-byte BD_ADDR (empty if unknown/randomized); `rssi` is dBm
    /// (0 = unknown). No-op if BLE isn't attached / not compiled in.
    pub fn ble_deliver_frame(&self, frame: Vec<u8>, addr: Vec<u8>, rssi: i32) {
        #[cfg(feature = "ble")]
        if let Some(seam) = self.ble_seam.lock().unwrap().as_ref() {
            seam.deliver_frame(frame, addr, rssi);
        }
        #[cfg(not(feature = "ble"))]
        let _ = (frame, addr, rssi);
    }

    /// Start **nearby-peer discovery**: record this node's own presence
    /// (`node_id` + human `label`) and serve the peer table as an NDN dataset at
    /// `/localhost/discovery/peers`. A leaf (e.g. Ripple) fetches that name over
    /// the seam to render its "nearby" list — no side-channel API. The platform
    /// radios feed observed peers in via [`Self::note_peer`]. Idempotent: a second
    /// call replaces the presence record and the dataset server.
    pub fn start_discovery(&self, node_id: String, label: String) -> bool {
        // Declare our own routable `/ndn/node/<id>` prefix as a producer region,
        // so a peer fetching our identity-named content with
        // `ForwardingHint = /ndn/node/<id>` (tap-to-share) has the hint stripped
        // here and the Interest delivered by name to the local producer.
        if let Ok(prefix) = crate::discovery::peer_node_prefix(&node_id).parse::<Name>()
            && let Some(engine) = self.inner.lock().unwrap().as_ref()
        {
            engine.add_producer_region(&prefix);
        }
        let state = crate::discovery::new_state(node_id, label);
        // Registers the dataset prefix (FIB) and spawns the server task — needs
        // the runtime for both.
        let guard = self.rt.block_on(crate::discovery::serve_peers_dataset(
            &self.identity_core.demux,
            Arc::clone(&state),
        ));
        *self.discovery.lock().unwrap() = Some((state, guard));
        true
    }

    /// Record (or refresh) a nearby peer the radio observed — `id` + human
    /// `label` from its presence beacon, the `face` it was heard on ("ble",
    /// "wifi-aware", …), `rssi` in dBm (0 = unknown), and the peer's AP-assigned
    /// IPv4 if its beacon carried one (empty = none). Call from the platform
    /// discovery callbacks. No-op if [`Self::start_discovery`] hasn't run.
    pub fn note_peer(
        &self,
        id: String,
        label: String,
        face: String,
        rssi: i32,
        infra_addr: String,
    ) {
        if id.is_empty() {
            return;
        }
        let infra = (!infra_addr.is_empty()).then(|| infra_addr.clone());
        if let Some((state, _)) = self.discovery.lock().unwrap().as_ref() {
            state.note_peer(id.clone(), label, face.clone(), rssi, infra.clone());
        }
        // Cost-aware "route to deliver": install a route to the peer's node prefix
        // toward the radio it was heard on, so a fetch to it takes the best face
        // instead of flooding every radio (`/` stays multicast for first-contact).
        if let Ok(prefix) = crate::discovery::peer_node_prefix(&id).parse::<Name>()
            && let Some(engine) = self.inner.lock().unwrap().as_ref()
        {
            engine.note_peer_route(&prefix, &face);
            // Same-AP bulk fallback: if the peer advertised an address on our
            // subnet and we haven't already raised one, attach an InfraTunnel face
            // so a file fetch rides a real Wi-Fi unicast link, not the radios.
            if let Some(peer_ip) = infra.as_deref() {
                self.maybe_attach_infra_tunnel(&id, &prefix, peer_ip, engine);
            }
        }
    }

    /// Tell the engine its current AP-assigned IPv4 (from the platform's
    /// `WifiManager`), so it can raise same-AP InfraTunnel bulk faces to peers on
    /// the same subnet. Empty clears it; a change re-arms the per-peer attach.
    pub fn set_infra_addr(&self, ipv4: String) {
        let mut guard = self.local_infra_addr.lock().unwrap();
        let next = (!ipv4.is_empty()).then_some(ipv4);
        if *guard != next {
            *guard = next;
            self.infra_peers.lock().unwrap().clear();
        }
    }

    /// Hand the engine a **Wi-Fi-network-bound** UDP socket fd (the platform binds
    /// it to our AP address + the Wi-Fi `Network` so it routes over Wi-Fi, which a
    /// Rust-bound socket can't guarantee). The first same-subnet peer adopts it as
    /// the InfraTunnel bulk face. Without it, no same-AP face is raised and peers
    /// stay on the coordination radios. Takes ownership of the fd.
    pub fn set_infra_socket(&self, fd: i32) {
        let prev = self.infra_socket_fd.lock().unwrap().replace(fd);
        // Replaced an unused fd — close it so we don't leak the descriptor.
        #[cfg(unix)]
        if let Some(old) = prev {
            use std::os::fd::FromRawFd;
            // SAFETY: a replaced, not-yet-adopted fd we own; close it exactly once.
            unsafe { drop(std::fs::File::from_raw_fd(old)) };
        }
        #[cfg(not(unix))]
        drop(prev);
        self.infra_peers.lock().unwrap().clear();
    }

    /// Verified whole-object fetch steered by an NDNLPv2 **ForwardingHint** —
    /// like [`Self::fetch_object_verified`] but every Interest carries `hint`
    /// (a routable delegation, e.g. a peer's `/ndn/node/<peerId>`), so content
    /// named under the peer's own identity is forwarded toward it and stripped
    /// at the peer's node. The cross-peer fetch for tap-to-share.
    pub fn fetch_object_verified_hinted(
        &self,
        name: String,
        hint: String,
    ) -> Result<Vec<u8>, NdnError> {
        let parsed: Name = name.parse().map_err(|_| NdnError::invalid_name(&name))?;
        let hint_name: Name = hint.parse().map_err(|_| NdnError::invalid_name(&hint))?;
        let validator = std::sync::Arc::new(self.identity_core.build_validator());
        self.with_consumer(|consumer| {
            self.rt.block_on(
                consumer
                    .object(parsed)
                    .verify(validator)
                    .hint([hint_name])
                    .fetch(),
            )
        })?
        .map(|b| b.to_vec())
        .map_err(|e| NdnError::from_app(e, &name))
    }

    // ── Tap-to-share offer board ────────────────────────────────────────────

    /// Start the tap-to-share **offer board** for this node's discovery
    /// `node_id`: serve the offerer cert at `/ndn/node/<id>/cert` and a signed
    /// manifest at `/ndn/node/<id>/offers`. Idempotent. Requires a loaded
    /// identity. Pair with [`Self::add_offer`].
    pub fn start_offer_board(&self, node_id: String) -> Result<bool, NdnError> {
        #[cfg(feature = "identity")]
        {
            // Ensure our routable `/ndn/node/<id>` is a producer region, so a peer
            // fetching a file with `ForwardingHint=/ndn/node/<id>` has the hint
            // stripped here and the Interest delivered by name to the board's
            // producer — even if start_discovery hasn't run. Idempotent.
            if let Ok(prefix) = crate::discovery::peer_node_prefix(&node_id).parse::<Name>()
                && let Some(engine) = self.inner.lock().unwrap().as_ref()
            {
                engine.add_producer_region(&prefix);
            }
            let board = self.identity_core.start_offer_board(node_id)?;
            *self.offer_board.lock().unwrap() = Some(board);
            Ok(true)
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = node_id;
            Err(NdnError::engine(
                "identity feature not enabled in this build",
            ))
        }
    }

    /// Become the producer of record for `public_name`, serving it as a
    /// signed RDR object whose segment content is streamed from a keyless
    /// leaf over `source_prefix` (the leaf's internal content prefix). This
    /// node signs each segment locally, with the identity `public_name`
    /// chooses (see [`sign`](Self::sign)) — the leaf never signs and is never
    /// on the per-segment path ("bulk off the seam", producer side). `size` is the
    /// file's length. The leaf calls this over the seam (Layer 4 AIDL) after it
    /// has begun serving `source_prefix` via a streaming producer.
    pub fn register_object_relay(
        &self,
        public_name: String,
        source_prefix: String,
        size: u64,
    ) -> Result<bool, NdnError> {
        #[cfg(feature = "identity")]
        {
            let public: Name = public_name
                .parse()
                .map_err(|_| NdnError::invalid_name(&public_name))?;
            let source: Name = source_prefix
                .parse()
                .map_err(|_| NdnError::invalid_name(&source_prefix))?;
            // The relayed object is Data under `public`: signed by the
            // identity its name chooses (refused, saying why, when the app
            // only follows the trusted prefix covering it or no identity of
            // it covers it).
            let signer = self.identity_core.signer_for(&public)?;
            let guard = self.inner.lock().unwrap();
            let engine = guard
                .as_ref()
                .ok_or_else(|| NdnError::engine("engine shut down"))?;
            // Enter the engine's Tokio runtime: the relay's setup spawns tasks
            // (TokioRuntime::spawn == tokio::spawn, which panics without an
            // ambient runtime), and this is called on a binder thread.
            let _enter = self.rt.enter();
            // 8 KiB segments — the proven-good RDR chunk for the offer board.
            engine.spawn_object_relay(public, source, size, 8192, signer);
            Ok(true)
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = (public_name, source_prefix, size);
            Err(NdnError::engine(
                "identity feature not enabled in this build",
            ))
        }
    }

    /// Offer a file: serve `content` as a signed RDR object under this node's
    /// identity and add it to the manifest. Returns the routable object name.
    /// Requires [`Self::start_offer_board`] first.
    pub fn add_offer(
        &self,
        file_id: String,
        display_name: String,
        mime: String,
        content: Vec<u8>,
    ) -> Result<String, NdnError> {
        match self.offer_board.lock().unwrap().clone() {
            Some(board) => board.add_offer(file_id, display_name, mime, content),
            None => Err(NdnError::engine(
                "offer board not started — call start_offer_board first",
            )),
        }
    }

    /// Stop offering `file_id`; returns whether one was removed.
    pub fn remove_offer(&self, file_id: String) -> Result<bool, NdnError> {
        Ok(self
            .offer_board
            .lock()
            .unwrap()
            .clone()
            .map(|board| board.remove_offer(&file_id))
            .unwrap_or(false))
    }

    /// This node's current offerings as JSON (for its own UI). Empty when no
    /// board is running.
    pub fn list_offers(&self) -> String {
        self.offer_board
            .lock()
            .unwrap()
            .clone()
            .map(|board| board.list_offers())
            .unwrap_or_else(|| "{\"node\":\"\",\"offers\":[]}".to_string())
    }

    /// Blocking producer loop: registers `prefix` and dispatches each Interest
    /// to `handler`, returning the handler's bytes (or dropping on `None`).
    /// Returns when the engine connection closes. Run on a background thread.
    pub fn serve(
        &self,
        prefix: String,
        handler: Box<dyn NdnInterestHandler>,
    ) -> Result<bool, NdnError> {
        // Non-unit `Ok` dodges the boltffi 0.25 `Result<(), E>` FFI segfault —
        // see [`load_identity`](Self::load_identity).
        let name: Name = prefix
            .parse()
            .map_err(|_| NdnError::invalid_name(&prefix))?;
        let producer = self.register_producer_internal(name)?;
        let handler: Arc<dyn NdnInterestHandler> = handler.into();
        self.rt
            .block_on(producer.serve(move |interest, responder| {
                let name = interest.name.to_string();
                let result = handler.handle_interest(name).map(Bytes::from);
                async move {
                    if let Some(wire) = result {
                        responder.respond_bytes(wire).await.ok();
                    }
                }
            }))
            .map(|()| true)
            .map_err(NdnError::engine)
    }

    /// Mount one half of a host-created `socketpair()` as a local **app face** —
    /// the cross-process seam for the VpnService / Network-Extension split. The
    /// engine runs in the tunnel process; the host passes the engine-side fd
    /// here, and the UI process wraps the other half with [`NdnClient::from_fd`]
    /// and speaks NDN to this engine over it. Call once per UI client at face
    /// setup. Returns true on success. Unix only.
    #[cfg(unix)]
    pub fn mount_app_fd(&self, fd: i32) -> Result<bool, NdnError> {
        let engine_guard = self.inner.lock().unwrap();
        let engine = engine_guard
            .as_ref()
            .ok_or_else(|| NdnError::engine("engine is shut down"))?;
        // Adopting the fd builds a tokio UnixStream and `add_face` spawns the
        // face I/O task — both need an ambient runtime with the IO driver.
        self.rt.block_on(async {
            engine
                .mount_app_fd(fd as std::os::fd::RawFd)
                .map(|_| true)
                .map_err(|e| NdnError::engine(format!("mount app fd: {e}")))
        })
    }

    /// Adopt an app-established **Wi-Fi Aware NDP** (Network Data Path) UDP
    /// socket as a high-throughput bulk face to a discovered peer (the WS3 fast
    /// path). The Android `NanRadio` negotiates the NDP
    /// (`WifiAwareManager.requestNetwork`), binds a UDP socket on the resulting
    /// IPv6 link-local network, then calls this with the socket's `fd`, the
    /// peer's link-local address `peer_ip` + its interface `scope_id`, and the
    /// agreed `peer_port`. The engine wraps the fd as a `UdpFace` and routes
    /// `/ndn/node/<node_id>` over it at UDP cost (10), so `BestRoute` moves the
    /// peer's traffic onto this reliable, high-throughput link while the
    /// connectionless Wi-Fi Aware / BLE faces stay for discovery + fallback.
    ///
    /// `node_id` is the peer's discovery id (its `/ndn/node/<id>` prefix). Takes
    /// ownership of `fd`. Returns the new face id. Unix only; no-op-safe to call
    /// once the NDP is up. Errors if the engine is shut down or the address is
    /// unparseable.
    #[cfg(unix)]
    pub fn attach_ndp_face(
        &self,
        node_id: String,
        fd: i32,
        peer_ip: String,
        peer_port: u32,
        scope_id: u32,
    ) -> Result<u64, NdnError> {
        let prefix: Name = crate::discovery::peer_node_prefix(&node_id)
            .parse()
            .map_err(|_| NdnError::invalid_name(crate::discovery::peer_node_prefix(&node_id)))?;
        let ip: std::net::Ipv6Addr = peer_ip
            .parse()
            .map_err(|_| NdnError::engine(format!("unparseable NDP peer IPv6 '{peer_ip}'")))?;
        let peer = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            ip,
            peer_port as u16,
            0,
            scope_id,
        ));
        let guard = self.inner.lock().unwrap();
        let engine = guard
            .as_ref()
            .ok_or_else(|| NdnError::engine("engine is shut down"))?;
        self.rt.block_on(async {
            engine
                .attach_ndp_face(&prefix, fd as std::os::fd::RawFd, peer)
                .map(|id| id.0)
                .map_err(|e| NdnError::engine(format!("attach NDP face: {e}")))
        })
    }

    /// Tear down an NDP bulk face by its id (from [`Self::attach_ndp_face`]) when
    /// the platform reports the Wi-Fi Aware network lost. Removes the face + its
    /// FIB nexthops so routing falls back to the coordination radios until the
    /// NDP is re-established. No-op if the engine is shut down. Unix only.
    #[cfg(unix)]
    pub fn detach_ndp_face(&self, face_id: u64) {
        if let Some(engine) = self.inner.lock().unwrap().as_ref() {
            engine.detach_ndp_face(face_id);
        }
    }

    /// Adopt an app-bound UDP socket as a high-throughput **Wi-Fi Direct** bulk
    /// face to a peer on the P2P group subnet. After NAN/BLE discovery, the
    /// Android `WifiP2pManager` forms an autonomous group (5 GHz); both phones
    /// land on `192.168.49.0/24`. The app binds a UDP socket on the P2P
    /// interface and calls this with the socket `fd`, the peer's IPv4 `peer_ip`,
    /// and the agreed `peer_port`. The engine wraps the fd as a `UdpFace` tagged
    /// `wifi-direct` and routes `/ndn/node/<node_id>` over it at cost 8 — below
    /// NDP/LAN UDP (10) and well below Wi-Fi Aware (20) / BLE (50) — so
    /// `BestRoute` moves bulk Data onto the fast 5 GHz link while the
    /// connectionless radios stay for discovery + fallback. The group-owner
    /// election and DHCP stay entirely in the Kotlin glue, below this Face.
    ///
    /// `node_id` is the peer's discovery id (`/ndn/node/<id>`). Takes ownership
    /// of `fd`. Returns the new face id. Detach with [`Self::detach_ndp_face`]
    /// (it removes any bulk face by id) when the group is torn down. Unix only.
    #[cfg(unix)]
    pub fn attach_wifi_direct_face(
        &self,
        node_id: String,
        fd: i32,
        peer_ip: String,
        peer_port: u32,
    ) -> Result<u64, NdnError> {
        let prefix: Name = crate::discovery::peer_node_prefix(&node_id)
            .parse()
            .map_err(|_| NdnError::invalid_name(crate::discovery::peer_node_prefix(&node_id)))?;
        let ip: std::net::IpAddr = peer_ip.parse().map_err(|_| {
            NdnError::engine(format!("unparseable Wi-Fi Direct peer ip '{peer_ip}'"))
        })?;
        let peer = std::net::SocketAddr::new(ip, peer_port as u16);
        let guard = self.inner.lock().unwrap();
        let engine = guard
            .as_ref()
            .ok_or_else(|| NdnError::engine("engine is shut down"))?;
        self.rt.block_on(async {
            engine
                .attach_wifi_direct_face(&prefix, fd as std::os::fd::RawFd, peer)
                .map(|id| id.0)
                .map_err(|e| NdnError::engine(format!("attach Wi-Fi Direct face: {e}")))
        })
    }

    /// Attach a **Wi-Fi Direct one-to-many** face: join the NDN multicast group
    /// on the P2P interface whose local IPv4 is `local_ip`, and install the
    /// multicast strategy at `/` so one Interest fans to every peer in the group
    /// and the Data collapses back via PIT aggregation — the "seed a file to the
    /// room" path. Wi-Fi multicast frames run at the basic rate and are un-ACKed,
    /// so use this for coordination + Interests (and FEC-coded one-to-many bulk);
    /// 1:1 bulk uses [`Self::attach_wifi_direct_face`]. Returns the face id.
    /// Unix only.
    #[cfg(unix)]
    pub fn attach_wifi_direct_multicast_face(&self, local_ip: String) -> Result<u64, NdnError> {
        let ip: std::net::Ipv4Addr = local_ip.parse().map_err(|_| {
            NdnError::engine(format!("unparseable Wi-Fi Direct local IPv4 '{local_ip}'"))
        })?;
        let guard = self.inner.lock().unwrap();
        let engine = guard
            .as_ref()
            .ok_or_else(|| NdnError::engine("engine is shut down"))?;
        self.rt.block_on(async {
            engine
                .attach_wifi_direct_multicast_face(ip)
                .await
                .map(|id| id.0)
                .map_err(|e| NdnError::engine(format!("attach Wi-Fi Direct multicast face: {e}")))
        })
    }

    /// Blocking SVS subscribe loop: delivers each publication in `group_prefix`
    /// to `handler` until the subscription ends. Run on a background thread.
    pub fn subscribe(
        &self,
        group_prefix: String,
        handler: Box<dyn NdnSampleHandler>,
    ) -> Result<bool, NdnError> {
        let group: Name = group_prefix
            .parse()
            .map_err(|_| NdnError::invalid_name(&group_prefix))?;
        let local_name = group
            .clone()
            .append(format!("node-{}", std::process::id()).as_bytes());
        let handle = self.alloc_app_handle()?;
        let conn: Arc<dyn Connection> = Arc::new(InProcConnection::new(handle));
        let _guard = self.rt.enter();
        let mut sub = Subscriber::from_connection(conn, group, local_name, Default::default())
            .map_err(NdnError::engine)?;
        while let Some(sample) = self.rt.block_on(sub.recv()) {
            handler.on_sample(NdnSample::from_sample(sample));
        }
        Ok(true)
    }

    // ── Trust contexts (§6: the participant's memberships) ─────────────────

    /// Adopt a trust context the app persisted — the offline path, which
    /// fetches nothing: its signed `context_data`, the `namespace` and
    /// anchor `fingerprint` it pins. The context is adopted only if its
    /// signature verifies under the pinned anchor and it roots `namespace`
    /// (TOFU); its anchors then become trusted for that namespace. A
    /// mismatched pin, a tampered context, or a version strictly older than
    /// one already held is an error. A prefix new to the app is told to the
    /// membership watchers as `adopted`
    /// ([`watch_memberships`](Self::watch_memberships)), as every adoption
    /// is — a launch restoring the persisted contexts included.
    ///
    /// At launch, pass back the record the host persisted
    /// ([`NdnContext`](crate::types::NdnContext)): `context_data`,
    /// `expected_fingerprint` and `earlier`. `earlier` is empty except for a
    /// self-certifying namespace (`/user/<hash>`), which is taken only from
    /// its genesis: its versions from version 1 on, oldest first, are
    /// adopted first, each by continuity from the one before (the
    /// fingerprint is not checked for them: the name is). Such a genesis is
    /// taken here without checking the network, and the result says so
    /// (`offline_genesis`).
    ///
    /// A scanned anchor envelope
    /// ([`NdnTrustEnvelope::Anchor`](crate::types::NdnTrustEnvelope::Anchor))
    /// goes through [`adopt_context_link`](Self::adopt_context_link), which
    /// adopts a self-certifying namespace not held by name — version 1
    /// fetched and compared with an inline one, a different one refused as
    /// a fork — instead of trusting the link's own version 1.
    pub fn adopt_context(
        &self,
        context_data: Vec<u8>,
        namespace: String,
        fingerprint: Vec<u8>,
        earlier: Vec<Vec<u8>>,
    ) -> Result<NdnContext, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = self
                .inner
                .lock()
                .unwrap()
                .as_ref()
                .map(|inner| inner.engine().clone());
            // Shut down: nobody watches any more.
            if let Some(engine) = engine {
                return self.identity_core.adopt_context_on(
                    &engine,
                    context_data,
                    namespace,
                    fingerprint,
                    earlier,
                );
            }
        }
        self.identity_core
            .adopt_context(context_data, namespace, fingerprint, earlier)
    }

    /// Adopt the namespace a scanned `ndn-trust://anchor` link names —
    /// including a link that carries only the namespace and the expected
    /// fingerprint: the context is then fetched by name through this engine
    /// (it needs a link and a route toward a node serving the context), checked against the expected
    /// fingerprint and the link's version, and adopted. A self-certifying
    /// namespace (`/user/<hash>`) needs no fingerprint: its link may carry
    /// its name alone; its version 1 is fetched and checked against the
    /// name, and the newest reached from it by continuity. The engine holds
    /// it in memory only: persist the returned `context_data`,
    /// `expected_fingerprint` and `earlier` and pass them to
    /// [`adopt_context`](Self::adopt_context) at every launch. Blocking.
    /// Requires the `identity` feature (on by default).
    pub fn adopt_context_link(&self, link_uri: String) -> Result<NdnContext, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            self.identity_core.adopt_context_link(&engine, link_uri)
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = link_uri;
            Err(NdnError::engine(
                "adopt_context_link requires the `identity` feature",
            ))
        }
    }

    /// Check the held trust contexts (only `namespace`, when given) for a
    /// newer version — how a revocation made on the namespace's root device
    /// reaches this app — through this engine (it needs a link and a route
    /// for the namespace toward a forwarder that holds it). A version is
    /// adopted only if it is newer and signed by an anchor of the version
    /// held; a refused or failed check changes nothing. For each `updated`
    /// entry, persist its `context` (signed context + root fingerprint) in
    /// place of the stored one and re-adopt it with
    /// [`adopt_context`](Self::adopt_context) at launch. Call it when the app
    /// comes to the foreground or periodically (the `ndn-fwd` daemon checks
    /// every `[security] context_refresh_secs`). Blocking. Requires the
    /// `identity` feature (on by default).
    pub fn refresh_contexts(
        &self,
        namespace: Option<String>,
    ) -> Result<Vec<crate::types::NdnContextRefresh>, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            self.identity_core.refresh_contexts(&engine, namespace)
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = namespace;
            Err(NdnError::engine(
                "refresh_contexts requires the `identity` feature",
            ))
        }
    }

    /// Enroll this device with the CA a scanned `ndn-trust://invite` link
    /// names, as `<namespace>/<role>/<device>` (`device`: 1–63 letters,
    /// digits, `-`, `_`, `.`). The namespace's trust context is adopted first
    /// if it is not held (checked against the invite's root fingerprint); a
    /// fresh key is generated on this device, certified with the invite's
    /// token, and the certificate's chain to the root is checked. On success
    /// the identity is added beside the app's others (subsequent [`sign`](Self::sign)
    /// works for names under it; enrolling never changes the node identity) and
    /// the result carries a password-encrypted SafeBag and, when the context
    /// was adopted on the way, `adopted_context` — both for the host to
    /// persist (re-adopt the context with [`adopt_context`](Self::adopt_context)
    /// at launch). A failure that still adopted the context is
    /// `NdnError::EnrollmentFailed` carrying it. The engine needs a face and a
    /// route for the namespace toward a forwarder that serves it. Blocking;
    /// requires the `identity` feature.
    pub fn enroll_with_invite(
        &self,
        invite_uri: String,
        device: String,
        persist_password: Vec<u8>,
    ) -> Result<NdnEnrolledIdentity, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            self.identity_core
                .enroll_with_invite(&engine, invite_uri, device, persist_password)
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = (invite_uri, device, persist_password);
            Err(NdnError::engine(
                "enroll_with_invite requires the `identity` feature",
            ))
        }
    }

    /// Ask to enroll this device as `<namespace>/<role>/<device>` on an
    /// admin's approval — the app's `ndn-fwd enroll <anchor link> --role
    /// admin|node`. `link_uri` is the namespace's `ndn-trust://anchor` link
    /// (or, for a namespace that wants an invite AND an approval, the
    /// invite); the trust context is adopted first if it is not held
    /// (checked against the link's expected fingerprint), else the held one
    /// must be signed by that root. `role` must be one the context puts
    /// under approval (its enrollment hint; `admin` and `node` by default):
    /// any other is refused saying which path to use (an invite,
    /// [`enroll_with_invite`](Self::enroll_with_invite)). A fresh key asks
    /// the namespace's CA; the request is recorded in `storage_dir` (the
    /// app's private files directory; under `requests/`) with the key sealed
    /// under `persist_password`, so [`poll_enrollment`](Self::poll_enrollment)
    /// finishes it, across restarts. Asking again while a request for the
    /// identity is pending answers with that request (no second key).
    /// Usually [`NdnApprovalOutcome::Pending`]: show its `request.code` so
    /// the approving admin can compare it. A refusal is
    /// `NdnError::EnrollmentFailed` (carrying any context adopted on the way;
    /// nothing is kept for the key). Blocking; requires the `identity`
    /// feature.
    pub fn request_enrollment(
        &self,
        storage_dir: String,
        link_uri: String,
        role: String,
        device: String,
        persist_password: Vec<u8>,
    ) -> Result<crate::types::NdnApprovalOutcome, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            self.identity_core.request_enrollment(
                &engine,
                storage_dir,
                link_uri,
                role,
                device,
                persist_password,
            )
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = (storage_dir, link_uri, role, device, persist_password);
            Err(NdnError::engine(
                "request_enrollment requires the `identity` feature",
            ))
        }
    }

    /// Wait up to `wait_secs` for the namespace CA's decision on the request
    /// recorded in `storage_dir` under `request` (its request id or key
    /// name), with the `persist_password` it was made with. The CA holds a
    /// status Interest for the request and answers it the moment an admin
    /// decides, so this returns at once on a decision; with nothing decided
    /// it returns `Pending` when `wait_secs` end (`0`: look once, now). An
    /// app calls it at launch and then in a loop from a background thread
    /// or coroutine (e.g. `wait_secs = 300`) while the request is pending;
    /// the waiting costs one small Interest per 30 s. The outcome:
    /// - `Pending`: still waiting (`detail` says when the CA could not be
    ///   reached this time).
    /// - `Issued`: the certificate is installed and loaded as after
    ///   [`enroll_with_invite`](Self::enroll_with_invite); persist
    ///   `identity.safebag` and `identity.issuers`. Asking about the
    ///   request again reports it again.
    /// - `Denied` / `Expired` / `Failed`: the request ended, the reason says
    ///   why and what to do; the key was deleted. A denial or an expiry is
    ///   acted on only when the CA's key signed it.
    ///
    /// An `Err` changes nothing (an unknown request, a wrong password, an
    /// unreadable storage directory). Blocking (up to `wait_secs`, plus the
    /// certificate's fetch once approved); requires the `identity` feature.
    pub fn poll_enrollment(
        &self,
        storage_dir: String,
        request: String,
        wait_secs: u32,
        persist_password: Vec<u8>,
    ) -> Result<crate::types::NdnApprovalOutcome, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            self.identity_core.poll_enrollment(
                &engine,
                storage_dir,
                request,
                wait_secs,
                persist_password,
            )
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = (storage_dir, request, wait_secs, persist_password);
            Err(NdnError::engine(
                "poll_enrollment requires the `identity` feature",
            ))
        }
    }

    /// The requests for an admin's approval recorded in `storage_dir`
    /// (pending and ended), oldest first — the app's `ndn-fwd enroll
    /// --status`. Requires the `identity` feature.
    pub fn enrollment_requests(
        &self,
        storage_dir: String,
    ) -> Result<Vec<crate::types::NdnEnrollmentRequest>, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            self.identity_core.enrollment_requests(&engine, storage_dir)
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = storage_dir;
            Err(NdnError::engine(
                "enrollment_requests requires the `identity` feature",
            ))
        }
    }

    /// The requests waiting for an admin's approval at the CA of each
    /// namespace the app is an admin of — each asked as the app's identity
    /// there, which must be a current, unrevoked admin certificate of a
    /// namespace whose trust context is held (with none, refused here,
    /// saying why for each identity). Pass as `issuers` the
    /// issuer certificates persisted with the admin identity
    /// (`NdnEnrolledIdentity::issuers`): the CA checks the admin key's chain
    /// with them. Refusals by the CA carry its reason and what to do.
    /// Blocking; requires the `identity` feature.
    pub fn list_pending_approvals(
        &self,
        issuers: Vec<Vec<u8>>,
    ) -> Result<Vec<crate::types::NdnPendingApproval>, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            self.identity_core.list_pending_approvals(&engine, issuers)
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = issuers;
            Err(NdnError::engine(
                "list_pending_approvals requires the `identity` feature",
            ))
        }
    }

    /// Approve the pending request `target` — its request id or the
    /// six-digit verification code the requesting device shows — as the
    /// app's admin identity of the request's namespace (see
    /// [`list_pending_approvals`](Self::list_pending_approvals) for
    /// `issuers`): the approval is signed by the admin key and pushed to the
    /// CA, which issues the certificate at the requester's next poll.
    /// Returns the request as the CA now holds it. Blocking; requires the
    /// `identity` feature.
    pub fn approve_request(
        &self,
        target: String,
        issuers: Vec<Vec<u8>>,
    ) -> Result<crate::types::NdnPendingApproval, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            self.identity_core
                .decide_request(&engine, target, ndn_cert::Decision::Approve, issuers)
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = (target, issuers);
            Err(NdnError::engine(
                "approve_request requires the `identity` feature",
            ))
        }
    }

    /// Deny the pending request `target` (request id or verification code)
    /// as the app's admin identity of its namespace, with `reason` — the requester sees it.
    /// As [`approve_request`](Self::approve_request) otherwise. Blocking;
    /// requires the `identity` feature.
    pub fn deny_request(
        &self,
        target: String,
        reason: String,
        issuers: Vec<Vec<u8>>,
    ) -> Result<crate::types::NdnPendingApproval, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            self.identity_core.decide_request(
                &engine,
                target,
                ndn_cert::Decision::Deny { reason },
                issuers,
            )
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = (target, reason, issuers);
            Err(NdnError::engine(
                "deny_request requires the `identity` feature",
            ))
        }
    }

    /// Renew the certificate in `safebag` (the bag the host persisted from
    /// an enrollment or an earlier renewal) at its namespace's CA, before it
    /// expires: the CA re-certifies the same key on proof of the current
    /// certificate — no invite. Pass as `issuers` the issuer certificates
    /// persisted beside the bag (`NdnEnrolledIdentity::issuers` of that
    /// enrollment or renewal; empty = none kept, undecodable entries are
    /// skipped): after the namespace's root device is replaced through a
    /// recovery kit, the namespace's CA runs a later CA key, nobody else may
    /// serve the CA certificate that issued this one, and the new CA renews it
    /// only with this chain. The outcome:
    /// - [`NdnRenewal::Renewed`]: the identity is loaded with the new
    ///   certificate; persist its SafeBag (same key, same `password`) and
    ///   `issuers` in place of the old ones.
    /// - [`NdnRenewal::Refused`]: retrying cannot help — an expired
    ///   certificate, a key the CA revoked or a role it does not renew
    ///   (guests, by default); the device then needs a new invite.
    /// - [`NdnRenewal::Failed`]: the CA was unreachable or the device key
    ///   could not sign; retry later.
    ///
    /// An `Err` means the arguments cannot be used (an unreadable SafeBag, a
    /// wrong password): retrying with the same ones cannot help. The
    /// namespace's trust context must be adopted (the new certificate's
    /// chain is checked) and the engine needs a route toward the CA.
    /// Schedule it with [`certificate_validity`](Self::certificate_validity).
    /// Blocking; requires the `identity` feature.
    pub fn renew_certificate(
        &self,
        safebag: Vec<u8>,
        password: Vec<u8>,
        issuers: Vec<Vec<u8>>,
    ) -> Result<NdnRenewal, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            self.identity_core
                .renew_certificate(&engine, safebag, password, issuers)
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = (safebag, password, issuers);
            Err(NdnError::engine(
                "renew_certificate requires the `identity` feature",
            ))
        }
    }

    /// The validity of the node identity's current certificate — when it
    /// expires and when to renew it — so the host can schedule
    /// [`renew_certificate`](Self::renew_certificate). Errors, saying what
    /// to do, when no identity is loaded or no certificate of its key is
    /// held or reachable. Every identity's: [`identities`](Self::identities).
    pub fn certificate_validity(&self) -> Result<NdnCertValidity, NdnError> {
        self.identity_core.certificate_validity()
    }

    /// Every identity the app signs as — one per trusted prefix it is a
    /// member of, and any self-issued one — with its certificate, its
    /// validity (schedule each one's [`renew_certificate`](Self::renew_certificate)
    /// from it) and which is the node identity.
    pub fn identities(&self) -> Vec<NdnIdentity> {
        self.identity_core.identities()
    }

    /// Make `identity` (one the app holds) its node identity: what it signs
    /// its own traffic as — the principal operations (`principal_*`,
    /// delegations, recovery, revocation), RemoteSigner responses,
    /// `announce_prefix` and the link key. Otherwise the first identity the
    /// app held is; enrolling elsewhere never changes it. The choice lasts
    /// while the engine runs: persist it and choose it again at launch, after
    /// loading the identities. Refused, saying what to do, for an identity
    /// the app holds no key of.
    pub fn set_node_identity(&self, identity: String) -> Result<bool, NdnError> {
        self.identity_core.set_node_identity(identity)
    }

    /// How the app takes part in each trusted prefix it holds: `following`
    /// (adopted only: it verifies the prefix's Data and cannot publish under
    /// it) or `member` (its role, the identity and key it signs the prefix's
    /// Data with, and until when) — the `ndn-fwd` daemon's
    /// `security/memberships`. Errors only when the engine is shut down.
    /// Requires the `identity` feature.
    pub fn memberships(&self) -> Result<Vec<NdnMembership>, NdnError> {
        #[cfg(feature = "identity")]
        {
            let engine = {
                let guard = self.inner.lock().unwrap();
                guard
                    .as_ref()
                    .ok_or_else(|| NdnError::engine("engine is shut down"))?
                    .engine()
                    .clone()
            };
            Ok(self.identity_core.memberships(&engine))
        }
        #[cfg(not(feature = "identity"))]
        {
            Err(NdnError::engine(
                "memberships requires the `identity` feature",
            ))
        }
    }

    /// Blocking loop: hand each change of the app's membership in a trusted
    /// prefix — adopted, enrolled, renewed, revoked, root changed, as the
    /// app's adopt-by-link, enrollment, approval, renewal and refresh calls
    /// make them — to `handler`, until [`shutdown`](Self::shutdown). Run on
    /// a background thread. A handler that falls far behind misses changes:
    /// read [`memberships`](Self::memberships) for the current state.
    /// Requires the `identity` feature.
    pub fn watch_memberships(
        &self,
        handler: Box<dyn NdnMembershipHandler>,
    ) -> Result<bool, NdnError> {
        #[cfg(feature = "identity")]
        {
            self.identity_core.watch_memberships(handler)
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = handler;
            Err(NdnError::engine(
                "watch_memberships requires the `identity` feature",
            ))
        }
    }

    /// List the adopted trust contexts (§6 home: "what contexts am I in").
    pub fn list_contexts(&self) -> Vec<NdnContext> {
        self.identity_core.list_contexts()
    }

    /// Forget (leave) a context by namespace; returns whether one was removed.
    pub fn forget_context(&self, namespace: String) -> Result<bool, NdnError> {
        self.identity_core.forget_context(namespace)
    }

    // ── Identities + signing (native-only; the `identity` feature) ──
    // The phone holds an identity in each trusted prefix it is a member of
    // and signs each packet with the one its name chooses; the node identity
    // signs its own traffic (management commands, RemoteSigner responses).
    // BoltFFI's one-object model means these are methods on the engine, not a
    // separate handle.

    /// Restore a **software** identity from a password-encrypted `SafeBag`
    /// (the bytes the device persisted) and add it to the identities the app
    /// signs as; the others stay. Load every persisted one at launch. The key
    /// is held in memory and used by [`sign`](Self::sign) for names under it.
    /// For an enclave-held key the platform layer owns the key and signs
    /// through a custodian instead. Blocking; errors with
    /// [`NdnError::Identity`] on a bad bag / password / key name. Requires the
    /// `identity` feature (native builds); otherwise errors "feature not enabled".
    //
    // The method is always present (BoltFFI generates its FFI glue unconditionally
    // — a per-method `#[cfg]` would leave a dangling extern); only the *body* is
    // feature-gated, since it pulls ndn-mobile's enroll (not wasm-safe).
    pub fn load_identity(
        &self,
        safebag: Vec<u8>,
        password: Vec<u8>,
        key_name: String,
    ) -> Result<String, NdnError> {
        // Returns the loaded principal's `did:ndn` (so the caller doesn't need a
        // follow-up `principal_did`). NB: the return type is deliberately *not*
        // `Result<(), _>` — boltffi 0.25 maps a `Result<(), E>` export to a
        // `void` Kotlin/Swift binding while the native `.so` still returns the
        // encoded result by value, so the FFI call writes the result to a
        // garbage sret pointer and segfaults. A non-unit `Ok` dodges that.
        self.identity_core
            .load_identity(safebag, password, key_name)
    }

    /// Whether the app holds any identity.
    pub fn has_identity(&self) -> bool {
        self.identity_core.has_identity()
    }

    /// Sign `region`, the signed portion of a packet named `name` (a Data
    /// packet or a signed Interest), with the identity `name` chooses: a
    /// management command (`/localhost/…`, `/localhop/…`) is the node's own
    /// traffic, signed by the node identity; under a trusted prefix the app
    /// holds, its identity in that prefix (never another prefix's key);
    /// under none, the identity whose name is the longest prefix of `name`.
    /// Refused with [`NdnError::NoSigningIdentity`], saying why and what to
    /// do, when the app only follows the prefix covering `name` or no
    /// identity of it covers `name`. Blocking.
    pub fn sign(&self, name: String, region: Vec<u8>) -> Result<Vec<u8>, NdnError> {
        self.identity_core.sign(name, region)
    }

    /// Run NDNCERT enrollment (the `pin` challenge) and **load** the issued
    /// identity for signing. `pin_handler` is called once when the CA asks for
    /// the PIN; on success the identity is added (subsequent [`sign`](Self::sign)
    /// works) and the result carries a password-encrypted SafeBag for the host to
    /// persist. A route to the CA prefix must already exist (a gateway peer +
    /// route). Blocking; requires the `identity` feature.
    pub fn enroll(
        &self,
        config: NdnEnrollConfig,
        pin_handler: Box<dyn NdnPinHandler>,
    ) -> Result<NdnEnrolledIdentity, NdnError> {
        #[cfg(feature = "identity")]
        {
            let ca: Name = config
                .ca_prefix
                .parse()
                .map_err(|_| NdnError::invalid_name(config.ca_prefix.clone()))?;
            let identity: Name = config
                .identity
                .parse()
                .map_err(|_| NdnError::invalid_name(config.identity.clone()))?;
            let cfg = ndn_mobile::enroll::EnrollConfig::new(ca, identity)
                .validity_secs(config.validity_secs);

            let guard = self.inner.lock().unwrap();
            let engine = guard
                .as_ref()
                .ok_or_else(|| NdnError::engine("engine is shut down"))?;
            let enrolled = self
                .rt
                .block_on(engine.enroll_pin(cfg, move |req| async move {
                    pin_handler.provide_pin(req.request_id)
                }))
                .map_err(NdnError::identity)?;
            drop(guard);

            let bag = enrolled
                .to_safebag(&config.persist_password)
                .map_err(NdnError::identity)?;
            let node_identity = self
                .identity_core
                .set_identity(enrolled.signer(), enrolled.certificate())?;
            Ok(NdnEnrolledIdentity {
                key_name: enrolled.key_name().to_string(),
                cert_name: enrolled.cert_name().to_string(),
                certificate: enrolled.certificate().map(|b| b.to_vec()),
                safebag: bag.encode().to_vec(),
                adopted_context: None,
                issuers: Vec::new(),
                node_identity,
            })
        }
        #[cfg(not(feature = "identity"))]
        {
            let _ = (config, pin_handler);
            Err(NdnError::Identity {
                msg: "identity feature not enabled in this build".into(),
            })
        }
    }

    /// Run NDNCERT enrollment via the **`token`** challenge (the "scan an
    /// invitation" flow) and **load** the issued identity. `token` is the
    /// invitation token carried by an `ndn-trust://invite/…` envelope; no
    /// interactive prompt is needed. On success the identity is added and the
    /// result carries a password-encrypted SafeBag to persist. A route to the CA
    /// prefix must already exist. Blocking; requires the `identity` feature.
    pub fn enroll_with_token(
        &self,
        config: NdnEnrollConfig,
        token: String,
    ) -> Result<NdnEnrolledIdentity, NdnError> {
        self.identity_core.enroll_with_token(config, token)
    }

    /// Enroll a **hardware-backed** key with the CA via the token challenge: the
    /// enclave key (behind `enclave`) is certified by `config.ca_prefix` and
    /// installed. Signing the NDNCERT requests prompts biometric per signature.
    /// No SafeBag (non-exportable); the key persists in hardware. Requires the
    /// `identity` feature.
    pub fn enroll_with_token_enclave(
        &self,
        config: NdnEnrollConfig,
        token: String,
        enclave: Box<dyn NdnEnclaveBackend>,
    ) -> Result<NdnEnrolledIdentity, NdnError> {
        self.identity_core
            .enroll_with_token_enclave(config, token, enclave)
    }

    /// Generate a **self-signed** local identity (no CA) for a fresh device,
    /// add it to the identities the app signs as, and return a persistable SafeBag. The device can
    /// then be *sponsored* — a principal delegates a scope to this name (§3). A
    /// long-lived device key (no CA renewal path). Requires the `identity` feature.
    pub fn generate_identity(
        &self,
        name: String,
        persist_password: Vec<u8>,
    ) -> Result<NdnEnrolledIdentity, NdnError> {
        self.identity_core.generate_identity(name, persist_password)
    }

    /// Generate a **hardware-backed** identity for `name`: the private key lives
    /// in the device enclave (Android StrongBox / iOS Secure Enclave) behind
    /// `enclave` and never leaves it — signing is biometric per use. Self-signs
    /// its certificate with the enclave key (one biometric prompt now) and
    /// adds it. There is no SafeBag (non-exportable); the key persists in
    /// hardware and the host re-binds the backend on next launch. Requires the
    /// `identity` feature.
    pub fn generate_identity_enclave(
        &self,
        name: String,
        enclave: Box<dyn NdnEnclaveBackend>,
    ) -> Result<NdnEnrolledIdentity, NdnError> {
        self.identity_core.generate_identity_enclave(name, enclave)
    }

    /// Re-bind a hardware identity after restart: rebuild the enclave-backed
    /// signer for the persisted `key_name` (no new key, no self-sign, **no
    /// biometric**) and add it with `certificate`, the certificate the
    /// host persisted for it (`NdnEnrolledIdentity::certificate` of its
    /// generation, enrollment or renewal; refused when it is not a
    /// certificate of `key_name` certifying the enclave's public key). Its
    /// KeyLocator names the key, so verifiers resolve the newest valid
    /// certificate — a renewed certificate needs no re-bind. With no
    /// certificate, or once it has expired, the newest one is fetched by key
    /// name when first needed and taken only when it chains to an adopted
    /// trust context; none is ever minted here. The enclave key persists in
    /// hardware; the host passes the same backend. Requires the `identity`
    /// feature.
    pub fn load_identity_enclave(
        &self,
        key_name: String,
        enclave: Box<dyn NdnEnclaveBackend>,
        certificate: Option<Vec<u8>>,
    ) -> Result<bool, NdnError> {
        self.identity_core
            .load_identity_enclave(key_name, enclave, certificate)
    }

    /// Serve **one** RemoteSigner request (the phone-as-second-factor): decode the
    /// `WireSignRequest`, render a spoof-proof summary from its signed region, ask
    /// `gate` (the platform biometric prompt), and — if approved — sign the region
    /// with the node identity. Returns the `WireSignResponse` wire (Approved with
    /// the signature, or Denied) for the host to send back over its transport.
    /// The host owns the channel (BLE / Wi-Fi Aware / socket); this is the
    /// single-shot core. Blocking; requires the `identity` feature + an identity.
    pub fn respond_to_sign_request(
        &self,
        request: Vec<u8>,
        gate: Box<dyn NdnApprovalGate>,
    ) -> Result<Vec<u8>, NdnError> {
        self.identity_core.respond_to_sign_request(request, gate)
    }

    /// Serve a **RemoteSigner responder** at `prefix` (the phone-as-fob, over the
    /// shared forwarder): each incoming Interest carries a `WireSignRequest` in
    /// its application parameters; this decodes it, consults the §7 scoped-signing
    /// policy (a live grant auto-approves, sensitive actions always prompt via
    /// `gate`), signs the region with the node identity, and answers with the
    /// `WireSignResponse` as the Data content. Unlike [`Self::respond_to_sign_request`]
    /// the signing is `await`ed *inside* the serve loop (no nested `block_on`), so
    /// the whole responder runs safely on one background thread. Blocking; returns
    /// when the engine connection closes. Run on a background thread. Requires the
    /// `identity` feature + an identity.
    #[cfg(feature = "identity")]
    pub fn serve_remote_signer(
        &self,
        prefix: String,
        gate: Box<dyn NdnApprovalGate>,
    ) -> Result<bool, NdnError> {
        self.identity_core.serve_remote_signer(prefix, gate)
    }

    /// Announce a served prefix to the upstream gateway so Interests for it route
    /// back to this node — NFD **remote prefix registration**. Sends a signed
    /// `/localhop/nfd/rib/register` command (no FaceId → the gateway installs the
    /// route for the *requesting* face, i.e. this node's peer face) over the
    /// engine; the default route carries it one hop to the gateway. The command
    /// is signed by the node identity; the gateway validates it against its
    /// localhop trust anchors (a CA-issued operator cert validates against the
    /// CA anchor `ndn-fwd` auto-installs for a `[ca]`). Returns true on a
    /// 2xx `ControlResponse`. Without this, a served `<id>/signer` responder is
    /// only reachable if the operator adds the route on the gateway by hand.
    /// Requires the `identity` feature, an identity, and a gateway peer.
    #[cfg(feature = "identity")]
    pub fn announce_prefix(&self, prefix: String) -> Result<bool, NdnError> {
        self.identity_core.announce_prefix(prefix)
    }

    /// Open a §7 scoped-signing grant: auto-approve `action` requests (no
    /// biometric prompt) for `ttl_secs`, until [`Self::stop_signing_scope`], or
    /// until the engine restarts. `ttl_secs` is clamped to a 24h hard ceiling
    /// (no "forever"). Sensitive commands (trust anchors, policy, approve/deny,
    /// revoke) are always-ask and ignore the grant. Requires the `identity`
    /// feature.
    pub fn grant_signing_scope(
        &self,
        action: NdnActionClass,
        ttl_secs: u64,
    ) -> Result<u32, NdnError> {
        // Returns the number of active grants after this one. The non-unit `Ok`
        // is also required to avoid the boltffi 0.25 `Result<(), E>` segfault —
        // see [`load_identity`](Self::load_identity).
        self.identity_core.grant_signing_scope(action, ttl_secs)
    }

    /// The node identity's `did:ndn` URI (the technical identifier).
    /// Errors if no identity is loaded. Requires the `identity` feature.
    pub fn principal_did(&self) -> Result<String, NdnError> {
        self.identity_core.principal_did()
    }

    /// The node identity's human-readable NDN name (e.g.
    /// `/ndn/mobile/alice`) — the name-centric §6.2 signer-line identifier to
    /// show in UIs. Errors if no identity is loaded. Requires the `identity`
    /// feature.
    pub fn principal_name(&self) -> Result<String, NdnError> {
        self.identity_core.principal_name()
    }

    /// The node identity's raw public key — the bytes a verifier feeds to
    /// [`verify_delegation`](Self::verify_delegation) / [`sign_delegated`](Self::sign_delegated)
    /// (and that a sponsor puts in an `ndn-trust://delegation/…` envelope). Errors
    /// if no identity is loaded.
    pub fn principal_public_key(&self) -> Result<Vec<u8>, NdnError> {
        self.identity_core.principal_public_key()
    }

    /// The node identity's current certificate — the unit a paired operator
    /// console imports to provision a **remote signer**
    /// (`provision_remote_signer_from_cert`): it carries the operator name,
    /// public key, and algorithm, and doubles as the TOFU trust anchor for the
    /// signatures the console will receive. It is the certificate the identity
    /// was installed with (a self-issued identity's own self-certificate, a
    /// CA-issued or renewed one), else the newest one of its key fetched by key
    /// name that chains to an adopted trust context; it is never minted here.
    /// Errors, saying what to do, when none is held or reachable. Requires the
    /// `identity` feature + an identity.
    #[cfg(feature = "identity")]
    pub fn principal_cert_wire(&self) -> Result<Vec<u8>, NdnError> {
        self.identity_core.principal_cert_wire()
    }

    /// Derive the Ed25519 **public** key (32 bytes) from a 32-byte recovery
    /// **seed** — the pubkey to pass to [`make_recoverable`](Self::make_recoverable).
    /// The host generates the seed (the secret to back up), commits the pubkey,
    /// and later restores with the seed.
    pub fn recovery_public_key(&self, recovery_seed: Vec<u8>) -> Result<Vec<u8>, NdnError> {
        self.identity_core.recovery_public_key(recovery_seed)
    }

    /// Issue a signed device delegation: grant `scope` to the `device`
    /// namespace, signed by the node identity. Returns the
    /// `SignedDelegation` wire for the host to hand to the device (which
    /// presents it; any verifier checks it against this principal's key).
    /// `device` must be under the principal's namespace. Requires the
    /// `identity` feature.
    pub fn add_device(
        &self,
        device: String,
        scope: NdnDelegationScope,
    ) -> Result<Vec<u8>, NdnError> {
        self.identity_core.add_device(device, scope)
    }

    /// **Device side**: verify a `SignedDelegation` received from a principal
    /// against the principal's public key, returning the scope it grants (what
    /// names this device may sign for). Errors if the wire is malformed or the
    /// signature/namespace doesn't check out. Requires the `identity` feature.
    pub fn verify_delegation(
        &self,
        delegation_wire: Vec<u8>,
        principal_pubkey: Vec<u8>,
    ) -> Result<NdnDelegationScope, NdnError> {
        self.identity_core
            .verify_delegation(delegation_wire, principal_pubkey)
    }

    /// **Device side**: sign `region` with this device's node identity, but
    /// only if `delegation_wire` (verified against `principal_pubkey`)
    /// authorizes the region's leading Name. Closes the delegation loop: the
    /// device acts on the principal's behalf strictly within the granted scope,
    /// refusing out-of-scope names. Requires the `identity` feature + a loaded
    /// (device) identity.
    pub fn sign_delegated(
        &self,
        region: Vec<u8>,
        delegation_wire: Vec<u8>,
        principal_pubkey: Vec<u8>,
    ) -> Result<Vec<u8>, NdnError> {
        self.identity_core
            .sign_delegated(region, delegation_wire, principal_pubkey)
    }

    /// Convenience over [`sign_delegated`](Self::sign_delegated): build the
    /// to-be-signed region from `name` (TLV-encoded so it's the scope-checked
    /// leading Name) plus `payload`, then sign it under the delegation. Errors if
    /// `name` is outside the granted scope. Requires the `identity` feature.
    pub fn sign_delegated_named(
        &self,
        name: String,
        payload: Vec<u8>,
        delegation_wire: Vec<u8>,
        principal_pubkey: Vec<u8>,
    ) -> Result<Vec<u8>, NdnError> {
        self.identity_core
            .sign_delegated_named(name, payload, delegation_wire, principal_pubkey)
    }

    /// Make the node identity **recoverable** by committing to an out-of-band
    /// recovery key, and return the recovery **bundle** (the backup bytes the
    /// host stores — cloud / paper / another device). `recovery_pubkey` is a
    /// 32-byte Ed25519 public key the user holds the private half of elsewhere;
    /// only it can later authorize recovery. The bundle carries no private keys.
    /// Requires the `identity` feature + an identity.
    ///
    /// (The fresh-device *restore* from a bundle is a follow-on — it has its own
    /// operational-key persistence flow.)
    pub fn make_recoverable(&self, recovery_pubkey: Vec<u8>) -> Result<Vec<u8>, NdnError> {
        self.identity_core.make_recoverable(recovery_pubkey)
    }

    /// **Fresh-device restore**: recover the identity from a backup `bundle`
    /// plus the user's 32-byte Ed25519 `recovery_seed` (the private half of the
    /// key `make_recoverable` committed to). Generates a fresh ECDSA-P256
    /// operational key under `identity_name`, has the recovery key authorize it,
    /// loads it into the engine, and returns the key plus a `persist_password`-
    /// encrypted SafeBag to store and the updated recovery bundle.
    ///
    /// `identity_name` must match the bundle's principal (recovery preserves the
    /// identity, swaps the key). The new key gets a self-signed cert; the DID
    /// proof chain in the returned bundle is its authorization. Requires the
    /// `identity` feature.
    pub fn restore_identity(
        &self,
        bundle: Vec<u8>,
        recovery_seed: Vec<u8>,
        identity_name: String,
        persist_password: Vec<u8>,
    ) -> Result<NdnRecoveredIdentity, NdnError> {
        self.identity_core
            .restore_identity(bundle, recovery_seed, identity_name, persist_password)
    }

    /// Like [`Self::restore_identity`], but the recovery key never enters this
    /// device: `recovery_signer` (an enclave / a second device) signs the new
    /// key-state via callback. The secure restore path. Requires the `identity`
    /// feature.
    pub fn restore_identity_remote(
        &self,
        bundle: Vec<u8>,
        identity_name: String,
        persist_password: Vec<u8>,
        recovery_signer: Box<dyn NdnRecoverySigner>,
    ) -> Result<NdnRecoveredIdentity, NdnError> {
        self.identity_core.restore_identity_remote(
            bundle,
            identity_name,
            persist_password,
            recovery_signer,
        )
    }

    /// Self-revoke the node identity: sign a [`RevocationRecord`] declaring
    /// the loaded key dead (`reason` e.g. "compromised") and return its wire to
    /// publish. Any verifier that trusts the key will honor it. Requires the
    /// `identity` feature + an identity.
    pub fn revoke_identity(&self, reason: String) -> Result<Vec<u8>, NdnError> {
        self.identity_core.revoke_identity(reason)
    }

    /// Verify a received [`RevocationRecord`] against the signer's public key
    /// and return what it revokes. Feed `revoked` into the verifier's
    /// revocation list. Requires the `identity` feature.
    pub fn verify_revocation(
        &self,
        record: Vec<u8>,
        signer_pubkey: Vec<u8>,
    ) -> Result<NdnRevocation, NdnError> {
        self.identity_core.verify_revocation(record, signer_pubkey)
    }

    /// "Tap Stop" — revoke all active scoped-signing grants; subsequent
    /// requests prompt the biometric gate again. No-op without a loaded scope.
    pub fn stop_signing_scope(&self) {
        self.identity_core.stop_signing_scope()
    }

    /// How many scoped-signing grants are live right now (0 when none / off
    /// the `identity` feature). For a "scope active" indicator.
    pub fn active_signing_scopes(&self) -> u32 {
        self.identity_core.active_signing_scopes()
    }
}

/// The fixed UDP port both ends bind for the same-AP [`FaceKind::InfraTunnel`]
/// bulk fallback (after NDP's 7654 and Wi-Fi Direct's 7655).
const INFRA_PORT: u16 = 7656;

/// True if two IPv4 dotted-quads share a /24 — a cheap "same AP / same LAN"
/// test before raising an InfraTunnel face to a peer's advertised address.
fn same_subnet24(a: &str, b: &str) -> bool {
    fn prefix(s: &str) -> Option<&str> {
        s.rsplit_once('.').map(|(net, _host)| net)
    }
    matches!((prefix(a), prefix(b)), (Some(x), Some(y)) if x == y)
}

impl NdnEngine {
    /// Raise a same-AP [`FaceKind::InfraTunnel`] bulk face to `peer_ip` if we know
    /// our own AP address, the peer is on our /24, and we haven't already. Called
    /// per beacon from [`Self::note_peer`]; `engine` is the already-locked inner
    /// engine. Best-effort — a failure just leaves the peer on the radios.
    fn maybe_attach_infra_tunnel(
        &self,
        id: &str,
        prefix: &Name,
        peer_ip: &str,
        engine: &MobileEngine,
    ) {
        let Some(local_ip) = self.local_infra_addr.lock().unwrap().clone() else {
            return;
        };
        if !same_subnet24(&local_ip, peer_ip) {
            return;
        }
        let Ok(peer) = format!("{peer_ip}:{INFRA_PORT}").parse::<SocketAddr>() else {
            return;
        };
        if !self.infra_peers.lock().unwrap().insert(id.to_string()) {
            return; // already raised (or attempted) for this peer
        }
        // Adopt the platform's Wi-Fi-bound socket (one per device). Without it,
        // leave the peer unreserved so a later beacon (after set_infra_socket) can
        // still raise the face, and stay on the coordination radios meanwhile.
        let Some(fd) = self.infra_socket_fd.lock().unwrap().take() else {
            self.infra_peers.lock().unwrap().remove(id);
            return;
        };
        let _rt = self.rt.enter();
        match engine.attach_infra_tunnel_fd(prefix, fd, peer) {
            Ok(fid) => {
                tracing::info!(%prefix, %peer, ?fid, "InfraTunnel bulk face up (Wi-Fi-bound, same-AP)")
            }
            Err(e) => {
                tracing::warn!(%prefix, %peer, error = %e, "InfraTunnel attach failed; staying on the radios");
                self.infra_peers.lock().unwrap().remove(id);
            }
        }
    }

    /// Lock the shared consumer connection — opened over the primary in-proc
    /// handle on first use — and hand `run` a fresh [`Consumer`] over it. The
    /// lock is held across `run`, so the blocking consumer verbs stay
    /// serialized; the connection (one app face) is shared, while the
    /// `Consumer` wrapper is per-call because the `ObjectFetch` builder
    /// consumes its consumer.
    fn with_consumer<T>(&self, run: impl FnOnce(Consumer) -> T) -> Result<T, NdnError> {
        let mut guard = self.consumer_conn.lock().unwrap();
        if guard.is_none() {
            let conn: Arc<dyn Connection> =
                Arc::new(InProcConnection::new(self.take_consumer_handle()?));
            *guard = Some(conn);
        }
        let consumer = Consumer::new(Arc::clone(guard.as_ref().unwrap()));
        Ok(run(consumer))
    }

    /// First call returns the primary handle; later calls allocate fresh ones.
    pub(crate) fn take_consumer_handle(&self) -> Result<InProcHandle, NdnError> {
        let mut guard = self.default_handle.lock().unwrap();
        if let Some(h) = guard.take() {
            return Ok(h);
        }
        let engine_guard = self.inner.lock().unwrap();
        let engine = engine_guard
            .as_ref()
            .ok_or_else(|| NdnError::engine("engine is shut down"))?;
        let (_, h) = engine.new_app_handle();
        Ok(h)
    }

    pub(crate) fn alloc_app_handle(&self) -> Result<InProcHandle, NdnError> {
        let engine_guard = self.inner.lock().unwrap();
        let engine = engine_guard
            .as_ref()
            .ok_or_else(|| NdnError::engine("engine is shut down"))?;
        let (_, h) = engine.new_app_handle();
        Ok(h)
    }

    pub(crate) fn register_producer_internal(&self, name: Name) -> Result<Producer, NdnError> {
        let engine_guard = self.inner.lock().unwrap();
        let engine = engine_guard
            .as_ref()
            .ok_or_else(|| NdnError::engine("engine is shut down"))?;
        // Registering spawns the producer face's I/O task, which needs the
        // ambient runtime; `serve` is called from a host thread outside it.
        let _rt = self.rt.enter();
        Ok(engine.register_producer(name))
    }
}

async fn build_engine(config: NdnEngineConfig) -> Result<(MobileEngine, InProcHandle), NdnError> {
    let mut builder: MobileEngineBuilder = MobileEngine::builder()
        .cs_capacity_mb(config.cs_capacity_mb as usize)
        .pipeline_threads(config.pipeline_threads as usize)
        .security_profile(into_security_profile(config.security_profile));

    // Mount NFD-compatible management so a client over a face (the UI process on
    // the socketpair seam) can register prefixes and drive `/localhost/nfd/...`.
    // `/localhost` is scope-gated to local faces, so only app faces can manage —
    // network (gateway) faces can't. Open (no command validator); the seam peer
    // is the same app's UI process.
    #[cfg(feature = "management")]
    {
        builder = builder.with_management();
    }

    // The face set: bring up each declared face. A node is a forwarder over
    // whatever faces it is given — a local multicast face by default, optional
    // TCP uplink faces, serial — not a client of one gateway.
    let mut had_uplink = false;
    for face in &config.faces {
        match face {
            NdnFaceSpec::Multicast { iface } => {
                let addr: Ipv4Addr = iface.parse().map_err(|_| NdnError::invalid_addr(iface))?;
                builder = builder.with_udp_multicast(addr);
            }
            NdnFaceSpec::Uplink { address } => {
                let addr: SocketAddr = address
                    .parse()
                    .map_err(|_| NdnError::invalid_addr(address))?;
                // Persistent TCP face — survives NAT, `adb reverse`-tunnelable.
                builder = builder.with_tcp_peer(addr);
                had_uplink = true;
            }
            NdnFaceSpec::Serial { port, baud } => {
                builder = builder.with_serial(port.clone(), *baud);
            }
        }
    }

    if let Some(node_name) = config.node_name {
        let name: Name = node_name
            .parse()
            .map_err(|_| NdnError::invalid_name(&node_name))?;
        builder = builder.with_discovery(name);
    }

    #[cfg(any(feature = "fjall", feature = "sqlite-cs"))]
    if let Some(path) = config.persistent_cs_path {
        builder = builder.with_persistent_cs(path);
    }
    #[cfg(not(any(feature = "fjall", feature = "sqlite-cs")))]
    if config.persistent_cs_path.is_some() {
        tracing::warn!(
            "NdnEngineConfig.persistent_cs_path set but no persistent-CS feature \
             ('fjall' or 'sqlite-cs') is enabled; falling back to in-memory cache"
        );
    }

    let had_multicast = config
        .faces
        .iter()
        .any(|f| matches!(f, NdnFaceSpec::Multicast { .. }));

    // A node with a broadcast/mesh bearer (multicast — and, attached at runtime,
    // Wi-Fi Aware / BLE) is a mesh peer, not a single-uplink leaf: it can't know
    // which bearer reaches a given peer, so it must fan each not-locally-served
    // Interest over ALL of them. That's `Multicast` strategy. `BestRoute` (the
    // default) would forward to just one nexthop of `/` — e.g. the local
    // multicast face — and never try the NAN face to a peer on another network.
    // A pure uplink leaf keeps `BestRoute`.
    if had_multicast {
        builder = builder.with_strategy(ndn_mobile::MobileStrategy::Multicast);
    }

    let (engine, handle) = builder.build().await.map_err(NdnError::engine)?;

    // A multicast face is added unrouted: serving over it needs only a prefix
    // registration, but FETCHING needs an outbound route to it. Install `/` →
    // multicast so the node is symmetric — any Interest not served locally
    // broadcasts to peers on the group. This is what makes a local-first node a
    // full participant (publish AND fetch), not just a producer.
    if had_multicast {
        engine.route_to_multicast(ndn_packet::name!("/"));
    }

    // An uplink is a default route out: install `/` toward each TCP-uplink peer so
    // enroll / fetch / join Interests that aren't satisfied locally forward out
    // (peers connect a face but don't install a route themselves).
    if had_uplink {
        let root: Name = "/".parse().map_err(|_| NdnError::engine("bad root name"))?;
        for peer in engine.peers() {
            engine.route_to_peer(root.clone(), &peer, 0);
        }
    }
    Ok((engine, handle))
}

#[cfg(all(test, feature = "identity"))]
mod identity_tests {
    use super::*;
    use crate::types::NdnSecurityProfile;
    use ndn_packet::encode::DataBuilder;
    use ndn_security::{EcdsaP256Signer, Signer};

    fn test_config() -> NdnEngineConfig {
        NdnEngineConfig {
            cs_capacity_mb: 1,
            security_profile: NdnSecurityProfile::Default,
            faces: Vec::new(),
            node_name: None,
            pipeline_threads: 1,
            persistent_cs_path: None,
        }
    }

    /// The VpnService / Network-Extension seam: `mount_app_fd` adopts one half
    /// of a `socketpair()` as a `FaceKind::App` face; a `NdnClient` over the
    /// other half registers a prefix (NFD `rib/register` over the seam) and
    /// serves it, and an engine-side fetch routes across the seam to that
    /// client and back. Exercises the full Remote↔Local data + management path.
    #[cfg(feature = "management")]
    #[test]
    fn mount_app_fd_seam_carries_management_and_data() {
        use crate::client::NdnClient;
        use crate::handlers::NdnInterestHandler;
        use ndn_packet::encode::DataBuilder;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let engine = std::sync::Arc::new(NdnEngine::new(test_config()).unwrap());
        let (a, b) = UnixStream::pair().unwrap();
        engine.mount_app_fd(a.into_raw_fd()).unwrap();

        // UI side: a client over the other half registers /seam over the seam and
        // serves it. The handler returns a Data packet named after the Interest.
        let client = NdnClient::from_fd(b.into_raw_fd()).unwrap();
        struct H;
        impl NdnInterestHandler for H {
            fn handle_interest(&self, name: String) -> Option<Vec<u8>> {
                let n: Name = name.parse().ok()?;
                Some(DataBuilder::new(n, b"world").build().to_vec())
            }
        }
        std::thread::spawn(move || {
            let _ = client.serve("/seam".to_string(), Box::new(H));
        });
        std::thread::sleep(Duration::from_millis(500));

        // Engine-side fetch routes across the seam to the UI client and back.
        let content = engine
            .get("/seam/hello".to_string())
            .expect("fetch over the seam");
        assert_eq!(content, b"world");

        engine.shutdown();
    }

    /// Mirrors the Android Anchor path that's failing on-device: a `NdnClient`
    /// over the seam serves a SIGNED **RDR object** via `publish_object` (not the
    /// single-Data `serve`), and an engine-side `fetch_object` (RDR metadata +
    /// segments) routes across the seam to it. If this is green on host but the
    /// phone isn't, the gap is NAN-specific, not the seam producer path.
    #[cfg(feature = "management")]
    #[test]
    fn publish_object_over_seam_round_trips() {
        use crate::client::NdnClient;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let engine = std::sync::Arc::new(NdnEngine::new(test_config()).unwrap());
        let (a, b) = UnixStream::pair().unwrap();
        engine.mount_app_fd(a.into_raw_fd()).unwrap();

        let client = NdnClient::from_fd(b.into_raw_fd()).unwrap();
        client
            .generate_identity("/seam/share".to_string(), b"pw".to_vec())
            .expect("generate identity over the seam");
        let payload: Vec<u8> = (0..5_000u32).map(|i| (i % 251) as u8).collect();
        let to_publish = payload.clone();
        std::thread::spawn(move || {
            let _ = client.publish_object("/seam/share/file".to_string(), to_publish, 0);
        });
        std::thread::sleep(Duration::from_millis(500));

        let got = engine
            .fetch_object("/seam/share/file".to_string())
            .expect("RDR fetch over the seam must reach the client producer");
        assert_eq!(got, payload, "round-tripped RDR content must match");

        engine.shutdown();
    }

    /// The full Android Anchor topology on host: two engines linked by a
    /// loopback NAN bearer; engine A serves a SIGNED RDR object via a `NdnClient`
    /// over its seam (the producer the phone runs in its UI process), and engine
    /// B fetches it — the Interest egresses B over NAN, reaches A, must route to
    /// A's seam producer and come back. Reproduces (or clears) the on-device
    /// "A receives the Interest over NAN but never serves the Data" failure.
    #[cfg(feature = "wifi-aware")]
    #[cfg(feature = "management")]
    #[test]
    fn rdr_object_round_trips_between_two_engines_over_loopback_nan() {
        use crate::client::NdnClient;
        use crate::wifi_aware::NdnNanBackend;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::sync::Mutex as StdMutex;
        use std::time::Duration;

        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();

        // A loopback NAN radio: broadcast → the peer engine's NAN inbox. The peer
        // is set after both engines exist (chicken-and-egg).
        struct LoopbackNan {
            peer: Arc<StdMutex<Option<Arc<NdnEngine>>>>,
        }
        impl NdnNanBackend for LoopbackNan {
            fn broadcast(&self, frame: Vec<u8>) {
                if let Some(peer) = self.peer.lock().unwrap().clone() {
                    peer.nan_deliver_followup(frame, Vec::new(), 0);
                }
            }
            fn publish(&self, _service: String) {}
            fn subscribe(&self, _service: String) {}
        }

        let peer_of_a: Arc<StdMutex<Option<Arc<NdnEngine>>>> = Arc::new(StdMutex::new(None));
        let peer_of_b: Arc<StdMutex<Option<Arc<NdnEngine>>>> = Arc::new(StdMutex::new(None));

        // No multicast face → the only `/` route is the NAN face (BestRoute), so
        // the transfer is unambiguously over the loopback NAN bearer. A forwarder
        // is NOT the trust authority and can't hold (or fetch over NAN) every
        // producer's cert, so its data-path validation is Disabled: it forwards
        // signed Data without dropping it. The END consumer makes the trust
        // decision below (fetch_object_verified against the pinned producer cert).
        // `Default`/`AcceptSigned` would drop A's Data at B (can't resolve the cert).
        let mut cfg = test_config();
        cfg.security_profile = NdnSecurityProfile::Disabled;
        let engine_a = Arc::new(NdnEngine::new(cfg.clone()).unwrap());
        let engine_b = Arc::new(NdnEngine::new(cfg).unwrap());
        *peer_of_a.lock().unwrap() = Some(engine_b.clone()); // A broadcasts → B
        *peer_of_b.lock().unwrap() = Some(engine_a.clone()); // B broadcasts → A
        engine_a
            .attach_wifi_aware("ndn".to_string(), Box::new(LoopbackNan { peer: peer_of_a }))
            .unwrap();
        engine_b
            .attach_wifi_aware("ndn".to_string(), Box::new(LoopbackNan { peer: peer_of_b }))
            .unwrap();

        // A's producer: a NdnClient over A's seam serves a signed RDR object.
        let (a0, a1) = UnixStream::pair().unwrap();
        engine_a.mount_app_fd(a0.into_raw_fd()).unwrap();
        let producer = NdnClient::from_fd(a1.into_raw_fd()).unwrap();
        producer
            .generate_identity("/ndn/airdrop/alice".to_string(), b"pw".to_vec())
            .unwrap();
        // A's cert (carries A's public key) — what B pins to verify A's Data.
        let producer_cert: Arc<StdMutex<Option<Vec<u8>>>> = Arc::new(StdMutex::new(Some(
            producer.principal_cert_wire().expect("producer cert wire"),
        )));
        let payload: Vec<u8> = (0..3_000u32).map(|i| (i % 251) as u8).collect();
        let to_publish = payload.clone();
        std::thread::spawn(move || {
            let _ = producer.publish_object("/ndn/airdrop/alice/hi".to_string(), to_publish, 0);
        });
        std::thread::sleep(Duration::from_millis(600));

        // B's consumer is a SEPARATE NdnClient over B's seam (exactly like the
        // phone's UI process), which pins A's cert and does the VERIFIED fetch —
        // the END-TO-END trust decision the forwarder doesn't make. The Interest
        // egresses B over NAN → A's seam producer → back, and every segment + the
        // metadata is checked against A's pinned cert. Secure by default: signed
        // on publish, verified on fetch, forwarders merely relay.
        let (c0, c1) = UnixStream::pair().unwrap();
        engine_b.mount_app_fd(c0.into_raw_fd()).unwrap();
        let consumer = NdnClient::from_fd(c1.into_raw_fd()).unwrap();
        let a_cert = producer_cert
            .lock()
            .unwrap()
            .clone()
            .expect("producer cert");
        assert!(consumer.pin_trust_anchor(a_cert).unwrap());
        let got = consumer
            .fetch_object_verified("/ndn/airdrop/alice/hi".to_string())
            .expect("verified RDR fetch over the seam must cross NAN and validate");
        assert_eq!(
            got, payload,
            "verified content round-tripped over loopback NAN must match"
        );

        engine_a.shutdown();
        engine_b.shutdown();
    }

    /// BLE counterpart of the two-engine NAN round-trip: two engines linked by a
    /// loopback BLE advertising face; A serves a SIGNED RDR object over its seam,
    /// B fetches and VERIFIES it across the BLE link. Proves the BLE face carries
    /// the full secure object plane the same as Wi-Fi Aware — the two faces are
    /// interchangeable to the app and usable in tandem.
    #[cfg(feature = "ble")]
    #[cfg(feature = "management")]
    #[test]
    fn rdr_object_round_trips_between_two_engines_over_loopback_ble() {
        use crate::ble::NdnBleBackend;
        use crate::client::NdnClient;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::sync::Mutex as StdMutex;
        use std::time::Duration;

        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();

        // A loopback BLE radio: an advertised frame reaches the PEER engine's scan
        // inbox (a node never hears its own adverts — half-duplex), never itself.
        struct LoopbackBle {
            peer: Arc<StdMutex<Option<Arc<NdnEngine>>>>,
        }
        impl NdnBleBackend for LoopbackBle {
            fn broadcast(&self, frame: Vec<u8>) {
                if let Some(peer) = self.peer.lock().unwrap().clone() {
                    peer.ble_deliver_frame(frame, Vec::new(), 0);
                }
            }
        }

        let peer_of_a: Arc<StdMutex<Option<Arc<NdnEngine>>>> = Arc::new(StdMutex::new(None));
        let peer_of_b: Arc<StdMutex<Option<Arc<NdnEngine>>>> = Arc::new(StdMutex::new(None));

        // Forwarders relay signed Data (Disabled); the END consumer verifies.
        let mut cfg = test_config();
        cfg.security_profile = NdnSecurityProfile::Disabled;
        let engine_a = Arc::new(NdnEngine::new(cfg.clone()).unwrap());
        let engine_b = Arc::new(NdnEngine::new(cfg).unwrap());
        *peer_of_a.lock().unwrap() = Some(engine_b.clone());
        *peer_of_b.lock().unwrap() = Some(engine_a.clone());
        engine_a
            .attach_ble(Box::new(LoopbackBle { peer: peer_of_a }))
            .unwrap();
        engine_b
            .attach_ble(Box::new(LoopbackBle { peer: peer_of_b }))
            .unwrap();

        // A's producer over A's seam serves a signed RDR object.
        let (a0, a1) = UnixStream::pair().unwrap();
        engine_a.mount_app_fd(a0.into_raw_fd()).unwrap();
        let producer = NdnClient::from_fd(a1.into_raw_fd()).unwrap();
        producer
            .generate_identity("/ndn/airdrop/bob".to_string(), b"pw".to_vec())
            .unwrap();
        let a_cert = producer.principal_cert_wire().expect("producer cert wire");
        // Smaller payload: BLE extended-adv MTU (~245 B) means more LP fragments,
        // so keep the loopback test quick while still exercising fragmentation.
        let payload: Vec<u8> = (0..1_500u32).map(|i| (i % 251) as u8).collect();
        let to_publish = payload.clone();
        std::thread::spawn(move || {
            let _ = producer.publish_object("/ndn/airdrop/bob/file".to_string(), to_publish, 0);
        });
        std::thread::sleep(Duration::from_millis(600));

        // B's consumer over B's seam pins A's cert and does the VERIFIED fetch.
        let (c0, c1) = UnixStream::pair().unwrap();
        engine_b.mount_app_fd(c0.into_raw_fd()).unwrap();
        let consumer = NdnClient::from_fd(c1.into_raw_fd()).unwrap();
        assert!(consumer.pin_trust_anchor(a_cert).unwrap());
        let got = consumer
            .fetch_object_verified("/ndn/airdrop/bob/file".to_string())
            .expect("verified RDR fetch must cross BLE and validate against the pinned cert");
        assert_eq!(
            got, payload,
            "verified content round-tripped over loopback BLE must match"
        );

        engine_a.shutdown();
        engine_b.shutdown();
    }

    /// Nearby-peer discovery: noted peers appear in the `/localhost/discovery/
    /// peers` NDN dataset a leaf fetches; self and empty ids are excluded.
    #[test]
    fn discovery_dataset_lists_noted_peers() {
        // The node forwards/serves without dropping (Disabled), like the phone.
        let mut cfg = test_config();
        cfg.security_profile = NdnSecurityProfile::Disabled;
        let engine = NdnEngine::new(cfg).unwrap();
        assert!(engine.start_discovery("node-a".to_string(), "Alice's S23".to_string()));
        engine.note_peer(
            "node-b".to_string(),
            "Bob's Pixel".to_string(),
            "ble".to_string(),
            -55,
            String::new(),
        );
        engine.note_peer(
            "node-c".to_string(),
            "Carol".to_string(),
            "wifi-aware".to_string(),
            -70,
            String::new(),
        );
        // Our own id and empty ids never list.
        engine.note_peer(
            "node-a".to_string(),
            "me".to_string(),
            "ble".to_string(),
            0,
            String::new(),
        );
        engine.note_peer(
            String::new(),
            "ghost".to_string(),
            "ble".to_string(),
            0,
            String::new(),
        );

        let json = String::from_utf8(
            engine
                .get("/localhost/discovery/peers".to_string())
                .expect("fetch the discovery dataset"),
        )
        .unwrap();
        assert!(json.contains("\"id\":\"node-b\""), "{json}");
        assert!(json.contains("Bob's Pixel"), "{json}");
        assert!(json.contains("\"id\":\"node-c\""), "{json}");
        assert!(json.contains("\"ble\""));
        assert!(json.contains("\"rssi\":-55"));
        // node-a is us: it appears under "self", never in the peers array.
        let peers_part = json.split("\"peers\":").nth(1).expect("peers array");
        assert!(
            !peers_part.contains("node-a"),
            "self must not be a peer: {json}"
        );
        assert!(!json.contains("ghost"), "empty-id peer must not appear");
        engine.shutdown();
    }

    /// The native UI loads a persisted operator identity into the engine and
    /// signs through it — the FFI surface for the operator console / RemoteSigner.
    #[test]
    fn load_identity_then_sign() {
        let key_name = "/ndn/mobile/alice/KEY/v=1";
        let kn: Name = key_name.parse().unwrap();
        let signer = EcdsaP256Signer::from_seed(&[4u8; 32], kn.clone()).unwrap();
        let cert = DataBuilder::new(kn.clone(), b"cert").build();
        let bag =
            ndn_security::safebag::SafeBag::encrypt(cert, &signer.to_pkcs8_der().unwrap(), b"pw")
                .unwrap();
        let bytes = bag.encode().to_vec();

        let engine = NdnEngine::new(test_config()).unwrap();
        assert!(!engine.has_identity());
        // Wrong password fails cleanly.
        assert!(
            engine
                .load_identity(bytes.clone(), b"wrong".to_vec(), key_name.to_string())
                .is_err()
        );
        // Correct load → the engine signs through the identity: names under
        // it, and management commands (the node's own traffic).
        engine
            .load_identity(bytes, b"pw".to_vec(), key_name.to_string())
            .unwrap();
        assert!(engine.has_identity());
        for name in ["/ndn/mobile/alice/doc", "/localhost/nfd/rib/register"] {
            let sig = engine
                .sign(name.into(), b"a signed packet".to_vec())
                .unwrap();
            assert!(!sig.is_empty());
        }
        // A name no identity covers is refused, saying why.
        assert!(matches!(
            engine.sign("/ndn/other/doc".into(), b"x".to_vec()),
            Err(NdnError::NoSigningIdentity { follows: None, .. })
        ));
        engine.shutdown();
    }

    /// A file recovery kit is a SafeBag too, but of a namespace's recovery
    /// key: the parsed bag keeps the kit's namespace and expected
    /// fingerprint, and `load_identity` refuses to make it the operator.
    #[test]
    fn load_identity_refuses_a_namespace_recovery_kit() {
        let ns: Name = "/home/bob".parse().unwrap();
        let seed = ndn_cert::RecoverySeed::generate().unwrap();
        let anchor = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(ndn_cert::recovery_anchor(std::sync::Arc::new(
                seed.signer(&ns),
            )))
            .unwrap();
        let passphrase = ndn_cert::RootSecret::new(b"kit passphrase".to_vec());
        let public = ndn_cert::KitPublic {
            fingerprint: Some([7; 32]),
            lineage: Vec::new(),
            written_secs: None,
            endpoints: Vec::new(),
        };
        let uri = ndn_cert::seal_file_kit(&seed, &anchor, &ns, &public, &passphrase).unwrap();
        let crate::types::NdnTrustEnvelope::Bag {
            key_name,
            safebag,
            namespace,
            fingerprint,
            ..
        } = crate::NdnTrust::parse(uri).unwrap()
        else {
            panic!("a file kit is a bag");
        };
        assert_eq!(namespace.as_deref(), Some("/home/bob"));
        assert_eq!(fingerprint, Some(vec![7; 32]));

        let engine = NdnEngine::new(test_config()).unwrap();
        let err = engine
            .load_identity(safebag, b"kit passphrase".to_vec(), key_name)
            .unwrap_err();
        assert!(format!("{err:?}").contains("recovery kit"), "{err:?}");
        assert!(!engine.has_identity());
        engine.shutdown();
    }

    /// The phone-as-second-factor: a desktop's `WireSignRequest` is gated by the
    /// (mock) biometric approval, signed by the loaded identity, and answered with
    /// a `WireSignResponse` — approved with a signature, or denied.
    #[test]
    fn remote_signer_responds_under_approval_and_denial() {
        use ndn_security::custodian::{WireSignRequest, WireSignResponse};

        let key_name = "/ndn/mobile/alice/KEY/v=1";
        let kn: Name = key_name.parse().unwrap();
        let signer = EcdsaP256Signer::from_seed(&[6u8; 32], kn.clone()).unwrap();
        let cert = DataBuilder::new(kn.clone(), b"cert").build();
        let bag =
            ndn_security::safebag::SafeBag::encrypt(cert, &signer.to_pkcs8_der().unwrap(), b"pw")
                .unwrap();
        let engine = NdnEngine::new(test_config()).unwrap();
        engine
            .load_identity(bag.encode().to_vec(), b"pw".to_vec(), key_name.to_string())
            .unwrap();

        let request = WireSignRequest {
            req_id: 42,
            region: bytes::Bytes::from_static(b"a command to sign"),
        }
        .encode()
        .to_vec();

        struct Approve;
        impl NdnApprovalGate for Approve {
            fn approve(&self, _summary: String) -> bool {
                true
            }
        }
        let resp = engine
            .respond_to_sign_request(request.clone(), Box::new(Approve))
            .unwrap();
        match WireSignResponse::decode(&resp).unwrap() {
            WireSignResponse::Approved { req_id, signature } => {
                assert_eq!(req_id, 42);
                assert!(!signature.is_empty());
            }
            WireSignResponse::Denied { .. } => panic!("should be approved"),
        }

        struct Deny;
        impl NdnApprovalGate for Deny {
            fn approve(&self, _summary: String) -> bool {
                false
            }
        }
        let resp = engine
            .respond_to_sign_request(request, Box::new(Deny))
            .unwrap();
        assert!(matches!(
            WireSignResponse::decode(&resp).unwrap(),
            WireSignResponse::Denied { req_id: 42 }
        ));

        engine.shutdown();
    }

    /// The serve-based RemoteSigner responder (`serve_remote_signer`): a consumer
    /// sends a `WireSignRequest` as an Interest's application parameters to the
    /// `…/signer` prefix; the responder signs it within a live scoped grant and
    /// answers with the `WireSignResponse` as Data content — the exact NDN path
    /// the dashboard's transport drives, exercised here over an in-proc face.
    #[test]
    fn serve_remote_signer_answers_a_sign_interest() {
        use ndn_packet::encode::InterestBuilder;
        use ndn_security::custodian::{WireSignRequest, WireSignResponse};
        use std::sync::Arc;
        use std::time::Duration;

        let key_name = "/ndn/mobile/alice/KEY/v=1";
        let kn: Name = key_name.parse().unwrap();
        let signer = EcdsaP256Signer::from_seed(&[9u8; 32], kn.clone()).unwrap();
        let cert = DataBuilder::new(kn.clone(), b"cert").build();
        let bag =
            ndn_security::safebag::SafeBag::encrypt(cert, &signer.to_pkcs8_der().unwrap(), b"pw")
                .unwrap();
        let engine = Arc::new(NdnEngine::new(test_config()).unwrap());
        engine
            .load_identity(bag.encode().to_vec(), b"pw".to_vec(), key_name.to_string())
            .unwrap();
        // Open a Route grant so in-scope requests auto-approve (deny-gate below).
        engine
            .grant_signing_scope(NdnActionClass::Route, 900)
            .unwrap();

        struct Deny;
        impl NdnApprovalGate for Deny {
            fn approve(&self, _summary: String) -> bool {
                false
            }
        }
        // The responder serve loop runs until shutdown — on its own thread.
        let responder = engine.clone();
        std::thread::spawn(move || {
            let _ = responder
                .serve_remote_signer("/ndn/mobile/alice/signer".to_string(), Box::new(Deny));
        });
        std::thread::sleep(Duration::from_millis(300));

        // A consumer sends an in-scope Route command sign request.
        let region: Name = "/localhost/nfd/rib/register".parse().unwrap();
        let wire = WireSignRequest {
            req_id: 7,
            region: region.encode_to_tlv(),
        }
        .encode();
        let prefix: Name = "/ndn/mobile/alice/signer".parse().unwrap();
        let data = engine
            .rt
            .block_on(async {
                // app-handle allocation spawns → run inside the runtime.
                let handle = engine.alloc_app_handle().unwrap();
                let mut consumer = Consumer::from_handle(handle);
                let builder = InterestBuilder::new(prefix)
                    .app_parameters(wire.to_vec())
                    .lifetime(Duration::from_secs(5));
                consumer.fetch_with(builder).await
            })
            .expect("signer responds with Data");
        let resp = WireSignResponse::decode(data.content().expect("non-empty response")).unwrap();
        assert!(
            matches!(resp, WireSignResponse::Approved { req_id: 7, .. }),
            "expected approval over the face, got {resp:?}"
        );

        engine.shutdown();
    }

    /// RDR object surface: `publish_object` serves a multi-segment object (it
    /// registers the name + answers metadata/segment Interests on a worker
    /// thread), and `fetch_object` discovers the metadata and reassembles every
    /// segment back into the original bytes — the file-sharing path, end to end
    /// over an in-proc engine. Unsigned here (no identity) → DigestSha256.
    #[test]
    fn publish_object_round_trips_through_fetch_object() {
        use std::sync::Arc;
        use std::time::Duration;

        let engine = Arc::new(NdnEngine::new(test_config()).unwrap());
        // > 8 KiB so it spans several segments through the metadata/FinalBlockID
        // discovery path, not just a single chunk.
        let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();

        let producer = engine.clone();
        let to_publish = payload.clone();
        std::thread::spawn(move || {
            // chunk_size 0 → 8 KiB default → 3 segments for 20 000 bytes.
            let _ = producer.publish_object("/share/file.bin".to_string(), to_publish, 0);
        });
        std::thread::sleep(Duration::from_millis(300));

        let got = engine
            .fetch_object("/share/file.bin".to_string())
            .expect("fetch_object reassembles the published object");
        assert_eq!(
            got, payload,
            "round-tripped object content must be identical"
        );

        engine.shutdown();
    }

    /// Secure object plane: with an identity loaded, `publish_object` SIGNS every
    /// segment, and `fetch_object_verified` reassembles it only after verifying
    /// each against the node's own self-cert anchor — the secure-by-default file
    /// path, end to end over an in-proc engine. (generate_identity's self-cert
    /// is `<key>/self/<version>`; the KeyLocator names the key, which the
    /// validator resolves to that anchor.)
    #[test]
    fn signed_publish_object_round_trips_through_verified_fetch() {
        use std::sync::Arc;
        use std::time::Duration;

        let engine = Arc::new(NdnEngine::new(test_config()).unwrap());
        // Identity named so the object sits hierarchically under it.
        engine
            .generate_identity("/share/secure".to_string(), b"pw".to_vec())
            .expect("generate identity");
        let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();

        let producer = engine.clone();
        let to_publish = payload.clone();
        std::thread::spawn(move || {
            let _ = producer.publish_object("/share/secure/file".to_string(), to_publish, 0);
        });
        std::thread::sleep(Duration::from_millis(300));

        let got = engine
            .fetch_object_verified("/share/secure/file".to_string())
            .expect("verified fetch of a SIGNED object must succeed");
        assert_eq!(
            got, payload,
            "verified round-tripped content must be identical"
        );

        engine.shutdown();
    }

    /// §7 scoped signing: a live Route grant auto-approves a route command even
    /// when the gate would deny (the gate is never consulted) — but a Sensitive
    /// command still falls through to the (denying) gate.
    #[test]
    fn scoped_grant_auto_approves_bypassing_the_gate() {
        let key_name = "/ndn/mobile/alice/KEY/v=1";
        let kn: Name = key_name.parse().unwrap();
        let signer = EcdsaP256Signer::from_seed(&[7u8; 32], kn.clone()).unwrap();
        let cert = DataBuilder::new(kn.clone(), b"cert").build();
        let bag =
            ndn_security::safebag::SafeBag::encrypt(cert, &signer.to_pkcs8_der().unwrap(), b"pw")
                .unwrap();
        let engine = NdnEngine::new(test_config()).unwrap();
        engine
            .load_identity(bag.encode().to_vec(), b"pw".to_vec(), key_name.to_string())
            .unwrap();

        // A gate that always denies — so any approval must come from the scope.
        struct Deny;
        impl NdnApprovalGate for Deny {
            fn approve(&self, _summary: String) -> bool {
                false
            }
        }

        let sign_req = |region: &Name| {
            ndn_security::custodian::WireSignRequest {
                req_id: 7,
                region: region.encode_to_tlv(),
            }
            .encode()
            .to_vec()
        };

        // Before any grant: the denying gate wins → Denied.
        assert_eq!(engine.active_signing_scopes(), 0);
        let route_name: Name = "/localhost/nfd/rib/register".parse().unwrap();
        let r = engine
            .respond_to_sign_request(sign_req(&route_name), Box::new(Deny))
            .unwrap();
        assert!(matches!(
            ndn_security::custodian::WireSignResponse::decode(&r).unwrap(),
            ndn_security::custodian::WireSignResponse::Denied { .. }
        ));

        // Grant route edits for 15m → auto-approves despite the denying gate.
        engine
            .grant_signing_scope(NdnActionClass::Route, 900)
            .unwrap();
        assert_eq!(engine.active_signing_scopes(), 1);
        let r = engine
            .respond_to_sign_request(sign_req(&route_name), Box::new(Deny))
            .unwrap();
        assert!(matches!(
            ndn_security::custodian::WireSignResponse::decode(&r).unwrap(),
            ndn_security::custodian::WireSignResponse::Approved { req_id: 7, .. }
        ));

        // A Sensitive command still falls through to the denying gate.
        let sensitive_name: Name = "/localhost/nfd/security/anchor-add".parse().unwrap();
        let r = engine
            .respond_to_sign_request(sign_req(&sensitive_name), Box::new(Deny))
            .unwrap();
        assert!(matches!(
            ndn_security::custodian::WireSignResponse::decode(&r).unwrap(),
            ndn_security::custodian::WireSignResponse::Denied { .. }
        ));

        // Stop → route edits prompt (and get denied) again.
        engine.stop_signing_scope();
        assert_eq!(engine.active_signing_scopes(), 0);
        let r = engine
            .respond_to_sign_request(sign_req(&route_name), Box::new(Deny))
            .unwrap();
        assert!(matches!(
            ndn_security::custodian::WireSignResponse::decode(&r).unwrap(),
            ndn_security::custodian::WireSignResponse::Denied { .. }
        ));

        engine.shutdown();
    }

    /// The principal/device surface: the loaded identity exposes a DID, and
    /// add_device issues a SignedDelegation the device can present and any
    /// verifier checks against the principal's key. Out-of-namespace is refused.
    #[test]
    fn add_device_issues_a_verifiable_delegation() {
        let key_name = "/ndn/mobile/alice/KEY/v=1";
        let kn: Name = key_name.parse().unwrap();
        let signer = EcdsaP256Signer::from_seed(&[8u8; 32], kn.clone()).unwrap();
        let pubkey = signer.public_key().unwrap().to_vec();
        let cert = DataBuilder::new(kn.clone(), b"cert").build();
        let bag =
            ndn_security::safebag::SafeBag::encrypt(cert, &signer.to_pkcs8_der().unwrap(), b"pw")
                .unwrap();
        let engine = NdnEngine::new(test_config()).unwrap();
        engine
            .load_identity(bag.encode().to_vec(), b"pw".to_vec(), key_name.to_string())
            .unwrap();

        // Principal DID — the §6.2 signer-line identifier.
        let did = engine.principal_did().unwrap();
        assert!(!did.is_empty(), "principal DID present");

        // Issue a delegation to a device under the principal's namespace.
        let scope = NdnDelegationScope {
            sign_patterns: vec!["/ndn/mobile/alice/device/laptop/<**rest>".to_string()],
            unwrap_for: true,
            enroll: false,
            mgmt: false,
        };
        let wire = engine
            .add_device("/ndn/mobile/alice/device/laptop".to_string(), scope)
            .unwrap();

        // The wire decodes and verifies against the principal's public key.
        let deleg = ndn_identity::SignedDelegation::decode(&wire).expect("decode");
        assert_eq!(
            deleg.subordinate.to_string(),
            "/ndn/mobile/alice/device/laptop"
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let granted = rt.block_on(deleg.verify(&pubkey)).expect("verify");
        assert!(granted.unwrap_for);
        assert!(granted.sign[0].matches(
            &"/ndn/mobile/alice/device/laptop/data".parse().unwrap(),
            &mut std::collections::HashMap::new()
        ));

        // A device outside the principal's namespace is refused.
        let bad = NdnDelegationScope {
            sign_patterns: vec![],
            unwrap_for: false,
            enroll: false,
            mgmt: false,
        };
        assert!(
            engine
                .add_device("/other/device/x".to_string(), bad)
                .is_err()
        );

        engine.shutdown();
    }

    /// The device side: a device verifies a delegation it received and signs
    /// strictly within the granted scope — in-scope names succeed, out-of-scope
    /// are refused.
    #[test]
    fn sign_delegated_enforces_a_received_grant() {
        use ndn_identity::{CapabilitySet, SignedDelegation};
        use ndn_security::trust_schema::NamePattern;
        use ndn_security::{KeyChain, SecurityManager};
        use std::sync::Arc;

        // A principal issues a delegation scoped to /ndn/lab/device/*.
        let mgr = Arc::new(SecurityManager::new());
        let pkey: Name = "/ndn/lab/KEY/k0".parse().unwrap();
        mgr.generate_ed25519(pkey.clone()).unwrap();
        let principal_pubkey = mgr
            .get_signer_sync(&pkey)
            .unwrap()
            .public_key()
            .unwrap()
            .to_vec();
        let principal = KeyChain::from_parts(mgr, "/ndn/lab".parse().unwrap(), pkey);
        let scope = CapabilitySet {
            sign: vec![NamePattern::parse("/ndn/lab/device/<**rest>").unwrap()],
            unwrap_for: false,
            enroll: false,
            mgmt: false,
        };
        let wire = SignedDelegation::issue(&principal, "/ndn/lab/device".parse().unwrap(), scope)
            .unwrap()
            .encode()
            .to_vec();

        // The device loads its own (unrelated) key and receives the delegation.
        let dkey = "/ndn/mobile/alice/KEY/v=1";
        let dkn: Name = dkey.parse().unwrap();
        let dsigner = EcdsaP256Signer::from_seed(&[5u8; 32], dkn.clone()).unwrap();
        let cert = DataBuilder::new(dkn.clone(), b"cert").build();
        let bag =
            ndn_security::safebag::SafeBag::encrypt(cert, &dsigner.to_pkcs8_der().unwrap(), b"pw")
                .unwrap();
        let engine = NdnEngine::new(test_config()).unwrap();
        engine
            .load_identity(bag.encode().to_vec(), b"pw".to_vec(), dkey.to_string())
            .unwrap();

        // verify_delegation surfaces what the device may sign.
        let view = engine
            .verify_delegation(wire.clone(), principal_pubkey.clone())
            .unwrap();
        assert_eq!(view.sign_patterns.len(), 1);

        // In-scope name signs with the device key; out-of-scope is refused.
        let in_region = "/ndn/lab/device/data/1"
            .parse::<Name>()
            .unwrap()
            .encode_to_tlv()
            .to_vec();
        let sig = engine
            .sign_delegated(in_region, wire.clone(), principal_pubkey.clone())
            .expect("in-scope signs");
        assert!(!sig.is_empty());

        let out_region = "/ndn/lab/secret"
            .parse::<Name>()
            .unwrap()
            .encode_to_tlv()
            .to_vec();
        assert!(
            engine
                .sign_delegated(out_region, wire, principal_pubkey)
                .is_err(),
            "out-of-scope must be refused"
        );

        engine.shutdown();
    }

    /// make_recoverable commits the loaded identity to a recovery key and yields
    /// a backup bundle that a fresh device can actually recover from.
    #[test]
    fn make_recoverable_yields_a_working_backup() {
        let key_name = "/ndn/mobile/alice/KEY/v=1";
        let kn: Name = key_name.parse().unwrap();
        let signer = EcdsaP256Signer::from_seed(&[3u8; 32], kn.clone()).unwrap();
        let cert = DataBuilder::new(kn.clone(), b"cert").build();
        let bag =
            ndn_security::safebag::SafeBag::encrypt(cert, &signer.to_pkcs8_der().unwrap(), b"pw")
                .unwrap();
        let engine = NdnEngine::new(test_config()).unwrap();
        engine
            .load_identity(bag.encode().to_vec(), b"pw".to_vec(), key_name.to_string())
            .unwrap();

        // A user-held recovery key (private half stays with them).
        let rk = ndn_security::Ed25519Signer::from_seed(&[1u8; 32], "/r/KEY/r".parse().unwrap());
        let bundle = engine
            .make_recoverable(rk.public_key_bytes().to_vec())
            .unwrap();

        // The bundle is a recoverable genesis (one proof, recovery committed).
        let history = ndn_identity::recovery_bundle::decode_history(&bundle).unwrap();
        assert_eq!(history.len(), 1);
        assert!(history[0].recovery.is_some());

        // A fresh device recovers from the bundle alone + the recovery key.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let recovered = rt
            .block_on(ndn_identity::Identity::recover_from_bundle(
                &bundle,
                ndn_security::KeyChain::ephemeral("/ndn/mobile/alice").unwrap(),
                &[(0, &rk)],
            ))
            .expect("recover from the produced bundle");
        assert_eq!(recovered.current_key_state().unwrap().seq, 1);

        // A non-32-byte recovery key is rejected.
        assert!(engine.make_recoverable(vec![0u8; 16]).is_err());

        engine.shutdown();
    }

    /// Full recovery loop across devices: device A makes its identity
    /// recoverable; a fresh device B restores from the bundle + recovery seed,
    /// can sign immediately, and the returned SafeBag reloads on a later launch.
    #[test]
    fn restore_round_trips_through_a_fresh_device() {
        // Device A: load an identity, commit to a recovery key, get the bundle.
        let key_name = "/ndn/mobile/alice/KEY/v=1";
        let kn: Name = key_name.parse().unwrap();
        let signer = EcdsaP256Signer::from_seed(&[2u8; 32], kn.clone()).unwrap();
        let cert = DataBuilder::new(kn.clone(), b"cert").build();
        let bag =
            ndn_security::safebag::SafeBag::encrypt(cert, &signer.to_pkcs8_der().unwrap(), b"pw")
                .unwrap();
        let device_a = NdnEngine::new(test_config()).unwrap();
        device_a
            .load_identity(bag.encode().to_vec(), b"pw".to_vec(), key_name.to_string())
            .unwrap();

        let recovery_seed = [4u8; 32];
        let rk =
            ndn_security::Ed25519Signer::from_seed(&recovery_seed, "/r/KEY/r".parse().unwrap());
        let bundle = device_a
            .make_recoverable(rk.public_key_bytes().to_vec())
            .unwrap();

        // Device B (fresh, no identity): restore from bundle + recovery seed.
        let device_b = NdnEngine::new(test_config()).unwrap();
        assert!(!device_b.has_identity());
        let restored = device_b
            .restore_identity(
                bundle.clone(),
                recovery_seed.to_vec(),
                "/ndn/mobile/alice".to_string(),
                b"newpw".to_vec(),
            )
            .expect("restore");
        // The recovered key is loaded and can sign immediately.
        assert!(device_b.has_identity());
        assert!(
            !device_b
                .sign("/ndn/mobile/alice/after".into(), b"after recovery".to_vec())
                .unwrap()
                .is_empty()
        );

        // The returned bundle carries the recovery link (genesis + recovery).
        let history = ndn_identity::recovery_bundle::decode_history(&restored.bundle).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].seq, 1);

        // The returned SafeBag persists and reloads on a later launch.
        let device_b_relaunch = NdnEngine::new(test_config()).unwrap();
        device_b_relaunch
            .load_identity(restored.safebag, b"newpw".to_vec(), restored.key_name)
            .expect("recovered SafeBag reloads");
        assert!(device_b_relaunch.has_identity());

        // A wrong-length recovery seed is rejected.
        assert!(
            device_b
                .restore_identity(
                    bundle,
                    vec![0u8; 16],
                    "/ndn/mobile/alice".into(),
                    b"x".to_vec()
                )
                .is_err()
        );

        device_a.shutdown();
        device_b.shutdown();
        device_b_relaunch.shutdown();
    }

    /// Secure restore: the recovery key signs via callback (never enters the
    /// restoring device). Equivalent outcome to the seed path; a refusing
    /// callback fails the restore.
    #[test]
    fn restore_via_callback_recovery_signer() {
        use ndn_security::{Ed25519Signer, Signer};

        // Device A: recoverable identity committed to a recovery key.
        let key_name = "/ndn/mobile/alice/KEY/v=1";
        let kn: Name = key_name.parse().unwrap();
        let signer = EcdsaP256Signer::from_seed(&[2u8; 32], kn.clone()).unwrap();
        let cert = DataBuilder::new(kn.clone(), b"cert").build();
        let bag =
            ndn_security::safebag::SafeBag::encrypt(cert, &signer.to_pkcs8_der().unwrap(), b"pw")
                .unwrap();
        let device_a = NdnEngine::new(test_config()).unwrap();
        device_a
            .load_identity(bag.encode().to_vec(), b"pw".to_vec(), key_name.to_string())
            .unwrap();
        let rk = Ed25519Signer::from_seed(&[4u8; 32], "/r/KEY/r".parse().unwrap());
        let bundle = device_a
            .make_recoverable(rk.public_key_bytes().to_vec())
            .unwrap();

        // The recovery key lives behind a callback (here, a local Ed25519 key).
        struct LocalRecovery(Ed25519Signer);
        impl NdnRecoverySigner for LocalRecovery {
            fn sign(&self, challenge: Vec<u8>) -> Vec<u8> {
                self.0
                    .sign_sync(&challenge)
                    .map(|b| b.to_vec())
                    .unwrap_or_default()
            }
        }
        struct Refuse;
        impl NdnRecoverySigner for Refuse {
            fn sign(&self, _challenge: Vec<u8>) -> Vec<u8> {
                Vec::new() // refuse
            }
        }

        let device_b = NdnEngine::new(test_config()).unwrap();
        let restored = device_b
            .restore_identity_remote(
                bundle.clone(),
                "/ndn/mobile/alice".to_string(),
                b"pw".to_vec(),
                Box::new(LocalRecovery(Ed25519Signer::from_seed(
                    &[4u8; 32],
                    "/r/KEY/r".parse().unwrap(),
                ))),
            )
            .expect("callback restore");
        assert!(device_b.has_identity());
        assert!(
            !device_b
                .sign("/ndn/mobile/alice/x".into(), b"x".to_vec())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            ndn_identity::recovery_bundle::decode_history(&restored.bundle)
                .unwrap()
                .len(),
            2
        );

        // A refusing callback fails the restore.
        let device_c = NdnEngine::new(test_config()).unwrap();
        assert!(
            device_c
                .restore_identity_remote(
                    bundle,
                    "/ndn/mobile/alice".to_string(),
                    b"pw".to_vec(),
                    Box::new(Refuse),
                )
                .is_err()
        );

        device_a.shutdown();
        device_b.shutdown();
        device_c.shutdown();
    }

    /// The loaded identity self-revokes; the record verifies against its key and
    /// surfaces the revoked name + reason, and a wrong key is rejected.
    #[test]
    fn self_revoke_then_verify() {
        let key_name = "/ndn/mobile/alice/KEY/v=1";
        let kn: Name = key_name.parse().unwrap();
        let signer = EcdsaP256Signer::from_seed(&[2u8; 32], kn.clone()).unwrap();
        let pubkey = signer.public_key().unwrap().to_vec();
        let cert = DataBuilder::new(kn.clone(), b"cert").build();
        let bag =
            ndn_security::safebag::SafeBag::encrypt(cert, &signer.to_pkcs8_der().unwrap(), b"pw")
                .unwrap();
        let engine = NdnEngine::new(test_config()).unwrap();
        engine
            .load_identity(bag.encode().to_vec(), b"pw".to_vec(), key_name.to_string())
            .unwrap();

        let wire = engine.revoke_identity("compromised".to_string()).unwrap();
        let rev = engine.verify_revocation(wire.clone(), pubkey).unwrap();
        assert!(rev.self_revocation);
        assert_eq!(rev.reason, "compromised");
        assert_eq!(rev.revoked, key_name);

        // A wrong key fails verification.
        let other = EcdsaP256Signer::from_seed(&[9u8; 32], kn).unwrap();
        assert!(
            engine
                .verify_revocation(wire, other.public_key().unwrap().to_vec())
                .is_err()
        );

        engine.shutdown();
    }
}

#[cfg(all(test, not(feature = "identity")))]
mod enroll_surface_tests {
    use super::*;
    use crate::handlers::NdnPinHandler;
    use crate::types::NdnSecurityProfile;

    struct NoPin;
    impl NdnPinHandler for NoPin {
        fn provide_pin(&self, _request_id: String) -> String {
            String::new()
        }
    }

    /// Without the `identity` feature the enroll surface still exists and degrades
    /// to an error (not a panic). The full NDNCERT flow needs a live CA and is
    /// integration-tested via the testbed, like ndn-mobile's enroll.
    #[test]
    fn enroll_without_identity_feature_errors_gracefully() {
        let cfg = NdnEngineConfig {
            cs_capacity_mb: 1,
            security_profile: NdnSecurityProfile::Default,
            faces: Vec::new(),
            node_name: None,
            pipeline_threads: 1,
            persistent_cs_path: None,
        };
        let engine = NdnEngine::new(cfg).unwrap();
        let ec = NdnEnrollConfig {
            ca_prefix: "/ndn".into(),
            identity: "/ndn/mobile/alice".into(),
            validity_secs: 86_400,
            persist_password: b"pw".to_vec(),
        };
        assert!(matches!(
            engine.enroll(ec, Box::new(NoPin)),
            Err(NdnError::Identity { .. })
        ));
        engine.shutdown();
    }
}

#[cfg(test)]
mod context_tests {
    use super::*;
    use crate::types::NdnSecurityProfile;
    use crate::types::NdnTrustEnvelope;
    use ndn_security::{SecurityManager, SignedTrustContext};
    use ndn_trust_envelope::TrustEnvelope;

    fn cfg() -> NdnEngineConfig {
        NdnEngineConfig {
            cs_capacity_mb: 1,
            security_profile: NdnSecurityProfile::Default,
            faces: Vec::new(),
            node_name: None,
            pipeline_threads: 1,
            persistent_cs_path: None,
        }
    }

    /// A namespace's context at `version` revoking `revoked`, signed by the
    /// root key `<ns>/KEY/root` in `mgr` (generated on first use), and the
    /// root anchor it lists.
    fn signed_context(
        mgr: &SecurityManager,
        ns: &str,
        version: u64,
        revoked: &[&str],
    ) -> (ndn_packet::Data, ndn_security::Certificate) {
        let key: ndn_packet::Name = format!("{ns}/KEY/root").parse().unwrap();
        if mgr.get_signer_sync(&key).is_err() {
            mgr.generate_ed25519(key.clone()).unwrap();
        }
        let signer = mgr.get_signer_sync(&key).unwrap();
        let anchor = mgr
            .issue_self_signed(&key, signer.public_key().unwrap(), u64::MAX)
            .unwrap();
        let mut ctx = SignedTrustContext::hierarchical(ns.parse().unwrap()).with_version(version);
        for r in revoked {
            ctx = ctx.with_revocation(r.parse().unwrap());
        }
        ctx.add_anchor(anchor.clone());
        (ctx.sign_into_data(signer.as_ref()).unwrap(), anchor)
    }

    /// A namespace's root-signed context at `version`, as the
    /// `ndn-trust://anchor` URI it would show in a QR (namespace + fingerprint pin + signed Data).
    fn namespace_envelope(mgr: &SecurityManager, ns: &str, version: u64) -> String {
        let (data, anchor) = signed_context(mgr, ns, version, &[]);
        TrustEnvelope::Anchor {
            namespace: Some(ns.to_string()),
            fingerprint: Some(ndn_cert::anchor_fingerprint(&anchor)),
            version: Some(version),
            context_data: Some(data.raw().clone()),
            context_content: None,
        }
        .to_uri()
    }

    /// What a host does with a scanned QR: parse, then adopt with the pins.
    fn scan_and_adopt(engine: &NdnEngine, uri: &str) -> Result<NdnContext, NdnError> {
        let NdnTrustEnvelope::Anchor {
            namespace,
            fingerprint,
            context_data,
            ..
        } = crate::NdnTrust::parse(uri.to_string()).unwrap()
        else {
            panic!("expected an anchor envelope");
        };
        engine.adopt_context(
            context_data.expect("inline context"),
            namespace,
            fingerprint.expect("pinned fingerprint"),
            Vec::new(),
        )
    }

    /// The participant model: adopt contexts, list them, anti-rollback on
    /// re-adoption, and forget.
    #[test]
    fn adopt_list_forget_contexts() {
        let engine = NdnEngine::new(cfg()).unwrap();
        assert!(engine.list_contexts().is_empty());
        let bob = SecurityManager::new();

        let adopted = scan_and_adopt(&engine, &namespace_envelope(&bob, "/home/bob", 2)).unwrap();
        assert_eq!(adopted.namespace, "/home/bob");
        assert_eq!(adopted.version, 2);
        assert!(adopted.enforces_hierarchy);

        let list = engine.list_contexts();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].namespace, "/home/bob");

        // Adopting a second context is additive.
        let acme = SecurityManager::new();
        scan_and_adopt(&engine, &namespace_envelope(&acme, "/work/acme", 1)).unwrap();
        assert_eq!(engine.list_contexts().len(), 2);

        // Anti-rollback: a strictly older version is refused (an error); held stays 2.
        assert!(scan_and_adopt(&engine, &namespace_envelope(&bob, "/home/bob", 1)).is_err());
        let held = engine.list_contexts();
        let bob_ctx = held.iter().find(|c| c.namespace == "/home/bob").unwrap();
        assert_eq!(bob_ctx.version, 2);

        // Forget removes one; forgetting again is a no-op.
        assert!(engine.forget_context("/home/bob".to_string()).unwrap());
        assert_eq!(engine.list_contexts().len(), 1);
        assert!(!engine.forget_context("/home/bob".to_string()).unwrap());

        engine.shutdown();
    }

    /// `adopt_context` used to adopt any decodable content with no TOFU check
    /// and ignore a refused adoption. Now a mismatched pin, a wrong namespace,
    /// a context signed by a key other than the pinned anchor, and an unsigned
    /// legacy payload are all refused and nothing is adopted.
    #[test]
    fn adopt_context_refuses_mismatches() {
        let engine = NdnEngine::new(cfg()).unwrap();
        let NdnTrustEnvelope::Anchor {
            namespace,
            fingerprint: Some(fingerprint),
            context_data: Some(context_data),
            ..
        } = crate::NdnTrust::parse(namespace_envelope(&SecurityManager::new(), "/home/bob", 1))
            .unwrap()
        else {
            unreachable!()
        };

        // Wrong fingerprint (another root's pin).
        assert!(matches!(
            engine.adopt_context(
                context_data.clone(),
                namespace.clone(),
                vec![0u8; 32],
                Vec::new()
            ),
            Err(NdnError::Identity { .. })
        ));
        // Wrong namespace.
        assert!(matches!(
            engine.adopt_context(
                context_data.clone(),
                "/home/eve".into(),
                fingerprint.clone(),
                Vec::new()
            ),
            Err(NdnError::Identity { .. })
        ));
        // A context signed by an impostor, presented with Bob's real pin.
        let NdnTrustEnvelope::Anchor {
            context_data: Some(forged),
            ..
        } = crate::NdnTrust::parse(namespace_envelope(&SecurityManager::new(), "/home/bob", 1))
            .unwrap()
        else {
            unreachable!()
        };
        assert!(matches!(
            engine.adopt_context(forged, namespace.clone(), fingerprint.clone(), Vec::new()),
            Err(NdnError::Identity { .. })
        ));
        // Truncated pin.
        assert!(
            engine
                .adopt_context(
                    context_data.clone(),
                    namespace.clone(),
                    vec![1, 2, 3],
                    Vec::new()
                )
                .is_err()
        );
        assert!(engine.list_contexts().is_empty(), "nothing adopted");

        // Unsigned legacy content never reaches adopt_context.
        let legacy = TrustEnvelope::Anchor {
            namespace: Some("/home/bob".into()),
            fingerprint: Some([0u8; 32]),
            version: Some(1),
            context_data: None,
            context_content: Some(
                SignedTrustContext::hierarchical("/home/bob".parse().unwrap()).encode_content(),
            ),
        };
        assert!(crate::NdnTrust::parse(legacy.to_uri()).is_err());

        // The genuine triple is adopted.
        engine
            .adopt_context(context_data, namespace, fingerprint, Vec::new())
            .unwrap();
        assert_eq!(engine.list_contexts().len(), 1);
        engine.shutdown();
    }

    /// The engine keeps adopted contexts in memory only: every adoption
    /// hands the host the signed context and the fingerprint it was checked
    /// against, and a fresh engine (the next launch) adopts them again.
    #[test]
    fn an_adopted_context_can_be_persisted_and_adopted_at_launch() {
        let bob = SecurityManager::new();
        let uri = namespace_envelope(&bob, "/home/bob", 3);
        type Adopt = fn(&NdnEngine, &str) -> Result<NdnContext, NdnError>;
        let adopts: [Adopt; 2] = [
            |e, uri| scan_and_adopt(e, uri),
            |e, uri| e.adopt_context_link(uri.to_string()),
        ];
        for adopt in adopts {
            let engine = NdnEngine::new(cfg()).unwrap();
            let adopted = adopt(&engine, &uri).unwrap();
            engine.shutdown();

            let next_launch = NdnEngine::new(cfg()).unwrap();
            let again = next_launch
                .adopt_context(
                    adopted.context_data.expect("signed context returned"),
                    adopted.namespace,
                    adopted.expected_fingerprint.expect("fingerprint returned"),
                    adopted.earlier,
                )
                .unwrap();
            assert_eq!((again.namespace.as_str(), again.version), ("/home/bob", 3));
            next_launch.shutdown();
        }
    }

    /// A fingerprint-only anchor link parses (without inline context) so the
    /// host can route it to `adopt_context_link`.
    #[test]
    fn a_fingerprint_only_anchor_parses() {
        let link = TrustEnvelope::Anchor {
            namespace: Some("/home/bob".into()),
            fingerprint: Some([7u8; 32]),
            version: Some(2),
            context_data: None,
            context_content: None,
        };
        let NdnTrustEnvelope::Anchor {
            namespace,
            fingerprint,
            context_data,
            ..
        } = crate::NdnTrust::parse(link.to_uri()).unwrap()
        else {
            panic!("expected an anchor envelope");
        };
        assert_eq!(namespace, "/home/bob");
        assert_eq!(fingerprint, Some(vec![7u8; 32]));
        assert!(context_data.is_none());
    }

    /// `refresh_contexts` adopts an update signed by the held root and hands
    /// the host its signed bytes to persist; a higher version signed by
    /// another key claiming the namespace is refused and the held version
    /// stays.
    #[test]
    fn refresh_adopts_only_updates_signed_by_the_held_root() {
        use crate::handlers::NdnInterestHandler;
        use ndn_packet::encode::DataBuilder;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        const NS: &str = "/home/bob";
        let revoked = "/home/bob/member/phone/KEY/k1";
        let bob = SecurityManager::new();
        let (v2, anchor) = signed_context(&bob, NS, 2, &[revoked]);
        // Another root whose key is also named /home/bob/KEY/root.
        let (forged_v3, _) = signed_context(&SecurityManager::new(), NS, 3, &[]);

        /// What a forwarder holding the namespace serves: the RDR metadata
        /// naming its newest version, and that signed context.
        fn serving(context: &ndn_packet::Data) -> Vec<(String, Vec<u8>)> {
            let versioned = (*context.name).clone();
            let version = versioned.components().last().unwrap().as_version().unwrap();
            let meta_name = ndn_cert::rdr_metadata_name(&NS.parse().unwrap());
            let meta = DataBuilder::new(
                meta_name.clone().append_version(version).append_segment(0),
                &versioned.encode_to_tlv(),
            )
            .build();
            vec![
                (meta_name.to_string(), meta.to_vec()),
                (versioned.to_string(), context.raw().to_vec()),
            ]
        }
        struct Upstream {
            phase: Arc<AtomicUsize>,
            phases: Vec<Vec<(String, Vec<u8>)>>,
        }
        impl NdnInterestHandler for Upstream {
            fn handle_interest(&self, name: String) -> Option<Vec<u8>> {
                self.phases[self.phase.load(Ordering::SeqCst)]
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, wire)| wire.clone())
            }
        }

        let engine = Arc::new(NdnEngine::new(cfg()).unwrap());
        scan_and_adopt(&engine, &namespace_envelope(&bob, NS, 1)).unwrap();
        let phase = Arc::new(AtomicUsize::new(0));
        let upstream = Upstream {
            phase: Arc::clone(&phase),
            phases: vec![serving(&v2), serving(&forged_v3)],
        };
        let producer = Arc::clone(&engine);
        std::thread::spawn(move || {
            let _ = producer.serve(NS.to_string(), Box::new(upstream));
        });
        std::thread::sleep(Duration::from_millis(500));

        // The root's v2 is adopted; the host gets the signed bytes.
        let refreshed = engine.refresh_contexts(Some(NS.to_string())).unwrap();
        let [r] = refreshed.as_slice() else {
            panic!("one namespace checked: {refreshed:?}")
        };
        assert_eq!(
            (r.state.as_str(), r.held_version, r.version),
            ("updated", 1, 2),
            "{}",
            r.detail
        );
        assert_eq!(r.revoked, vec![revoked.to_string()]);
        let persisted = r.context.clone().expect("updated context returned");
        assert_eq!(persisted.context_data.as_deref(), Some(v2.raw().as_ref()));
        assert_eq!(
            persisted.expected_fingerprint.as_deref(),
            Some(ndn_cert::anchor_fingerprint(&anchor).as_slice())
        );
        assert_eq!(engine.list_contexts()[0].version, 2);

        // A higher version signed by another root is refused.
        phase.store(1, Ordering::SeqCst);
        let refreshed = engine.refresh_contexts(None).unwrap();
        let [r] = refreshed.as_slice() else {
            panic!("one namespace checked: {refreshed:?}")
        };
        assert_eq!(
            (r.state.as_str(), r.held_version, r.version),
            ("failed", 2, 2),
            "{}",
            r.detail
        );
        // Refused (by the forwarder's expectation or the continuity check),
        // not merely unreachable.
        assert!(
            r.detail
                .contains("refused a trust-context update for /home/bob"),
            "{}",
            r.detail
        );
        assert!(r.context.is_none());
        assert_eq!(
            engine.list_contexts()[0].version,
            2,
            "the held version stays"
        );
        engine.shutdown();

        // The next launch re-adopts what the host persisted.
        let next_launch = NdnEngine::new(cfg()).unwrap();
        let again = next_launch
            .adopt_context(
                persisted.context_data.unwrap(),
                persisted.namespace,
                persisted.expected_fingerprint.unwrap(),
                persisted.earlier,
            )
            .unwrap();
        assert_eq!(again.version, 2);
        next_launch.shutdown();
    }

    /// A person's self-certifying namespace `/user/<hash>`: their Ed25519
    /// root key `K` (from `seed`) in `mgr`, the name it makes, and its anchor.
    fn person(
        mgr: &SecurityManager,
        seed: u8,
    ) -> (
        ndn_packet::Name,
        ndn_packet::Name,
        ndn_security::Certificate,
    ) {
        let seed = [seed; 32];
        let pk = ndn_security::Ed25519Signer::from_seed(&seed, ndn_packet::Name::root())
            .public_key_bytes();
        let ns = ndn_security::self_certifying::self_certifying_name(&pk);
        let key = ns.clone().append("KEY").append("root");
        mgr.generate_ed25519_from_seed(key.clone(), &seed).unwrap();
        let anchor = mgr
            .issue_self_signed(&key, Bytes::copy_from_slice(&pk), u64::MAX)
            .unwrap();
        (ns, key, anchor)
    }

    /// An Ed25519 key `key` in `mgr` and its self-signed anchor.
    fn root_of(mgr: &SecurityManager, key: &ndn_packet::Name) -> ndn_security::Certificate {
        mgr.generate_ed25519(key.clone()).unwrap();
        let pk = mgr.get_signer_sync(key).unwrap().public_key().unwrap();
        mgr.issue_self_signed(key, pk, u64::MAX).unwrap()
    }

    /// Version `version` of `ns` listing `anchors`, signed by `signer` in `mgr`.
    fn version_of(
        mgr: &SecurityManager,
        ns: &ndn_packet::Name,
        version: u64,
        anchors: &[&ndn_security::Certificate],
        signer: &ndn_packet::Name,
    ) -> ndn_packet::Data {
        let ctx = SignedTrustContext::hierarchical(ns.clone()).with_version(version);
        for a in anchors {
            ctx.add_anchor((*a).clone());
        }
        ctx.sign_into_data(mgr.get_signer_sync(signer).unwrap().as_ref())
            .unwrap()
    }

    /// Serve `versions` of `ns` on `engine`, as a forwarder holding it does:
    /// each by its versioned name, and the RDR metadata naming the last.
    /// The producer is registered before this returns.
    fn serve_versions(engine: &NdnEngine, ns: &ndn_packet::Name, versions: &[ndn_packet::Data]) {
        use ndn_packet::encode::DataBuilder;
        let newest = (*versions.last().unwrap().name).clone();
        let meta_name = ndn_cert::rdr_metadata_name(ns);
        let meta = DataBuilder::new(
            meta_name
                .clone()
                .append_version(newest.components().last().unwrap().as_version().unwrap())
                .append_segment(0),
            &newest.encode_to_tlv(),
        )
        .build();
        let mut answers = vec![(meta_name.to_string(), meta)];
        for v in versions {
            answers.push((v.name.to_string(), v.raw().clone()));
        }
        let producer = engine.register_producer_internal(ns.clone()).unwrap();
        engine.rt.spawn(async move {
            let _ = producer
                .serve(move |interest, responder| {
                    let name = interest.name.to_string();
                    let wire = answers
                        .iter()
                        .find(|(n, _)| *n == name)
                        .map(|(_, w)| w.clone());
                    async move {
                        if let Some(wire) = wire {
                            responder.respond_bytes(wire).await.ok();
                        }
                    }
                })
                .await;
        });
    }

    /// The name-only anchor link of `ns` (`ndn-fwd init --self-certifying`
    /// prints it as `anchor_uri_name`).
    fn name_link(ns: &ndn_packet::Name) -> String {
        TrustEnvelope::Anchor {
            namespace: Some(ns.to_string()),
            fingerprint: None,
            version: None,
            context_data: None,
            context_content: None,
        }
        .to_uri()
    }

    /// A phone adopts a self-certifying `/user/<hash>` namespace from its
    /// name alone — no fingerprint: the scanned link parses, version 1 is
    /// fetched and checked against the name, and the newest is reached from
    /// it across a change of root. The next launch takes it again from what
    /// the host persisted.
    #[test]
    fn a_self_certifying_name_is_adopted_by_name_alone() {
        let mgr = SecurityManager::new();
        let (ns, k, k_anchor) = person(&mgr, 1);
        let r = ns.clone().append("KEY").append("r2");
        let r_anchor = root_of(&mgr, &r);
        // v1 the genesis; v2 adds the new root R (signed by K); v3 drops K
        // (signed by R): v3 follows from v2, not from v1.
        let versions = [
            version_of(&mgr, &ns, 1, &[&k_anchor], &k),
            version_of(&mgr, &ns, 2, &[&k_anchor, &r_anchor], &k),
            version_of(&mgr, &ns, 3, &[&r_anchor], &r),
        ];
        let engine = NdnEngine::new(cfg()).unwrap();
        serve_versions(&engine, &ns, &versions);

        let link = name_link(&ns);
        let NdnTrustEnvelope::Anchor {
            namespace,
            fingerprint,
            context_data,
            ..
        } = crate::NdnTrust::parse(link.clone()).unwrap()
        else {
            panic!("expected an anchor envelope");
        };
        assert_eq!(namespace, ns.to_string());
        assert_eq!((fingerprint, context_data), (None, None));
        let adopted = engine.adopt_context_link(link).unwrap();
        assert_eq!(
            (adopted.namespace.as_str(), adopted.version),
            (namespace.as_str(), 3)
        );
        // The host is handed the genesis and the version walked through.
        assert_eq!(
            adopted.earlier,
            vec![versions[0].raw().to_vec(), versions[1].raw().to_vec()]
        );
        engine.shutdown();

        // The next launch takes it again only from its genesis: the newest
        // alone is refused, the persisted record is taken.
        let next_launch = NdnEngine::new(cfg()).unwrap();
        let context_data = adopted.context_data.expect("signed context returned");
        let fingerprint = adopted.expected_fingerprint.expect("fingerprint returned");
        let alone = next_launch.adopt_context(
            context_data.clone(),
            namespace.clone(),
            fingerprint.clone(),
            Vec::new(),
        );
        assert!(
            matches!(&alone, Err(NdnError::Identity { msg }) if msg.contains("version 1")),
            "{alone:?}"
        );
        let again = next_launch
            .adopt_context(
                context_data,
                namespace,
                fingerprint,
                adopted.earlier.clone(),
            )
            .unwrap();
        assert_eq!(again.version, 3);
        assert_eq!(again.earlier, adopted.earlier);
        next_launch.shutdown();
    }

    /// A genesis not signed by the key the name hashes — here the victim's
    /// anchor listed beside the forger's, who signs — is refused, by name
    /// and as a persisted record, and nothing is adopted.
    #[test]
    fn a_forged_genesis_of_a_self_certifying_name_is_refused() {
        let victim = SecurityManager::new();
        let (ns, _, k_anchor) = person(&victim, 1);
        let forger = SecurityManager::new();
        let evil = ns.clone().append("KEY").append("evil");
        let evil_anchor = root_of(&forger, &evil);
        let forged = version_of(&forger, &ns, 1, &[&k_anchor, &evil_anchor], &evil);
        let forged_v2 = version_of(&forger, &ns, 2, &[&evil_anchor], &evil);
        let engine = NdnEngine::new(cfg()).unwrap();
        serve_versions(&engine, &ns, &[forged]);

        let by_name = engine.adopt_context_link(name_link(&ns));
        assert!(
            matches!(&by_name, Err(NdnError::Identity { msg }) if msg.contains("genesis")),
            "{by_name:?}"
        );
        let stored = engine.adopt_context(
            forged_v2.raw().to_vec(),
            ns.to_string(),
            ndn_cert::anchor_fingerprint(&evil_anchor).to_vec(),
            vec![
                version_of(&forger, &ns, 1, &[&k_anchor, &evil_anchor], &evil)
                    .raw()
                    .to_vec(),
            ],
        );
        assert!(
            matches!(&stored, Err(NdnError::Identity { msg }) if msg.contains("genesis")),
            "{stored:?}"
        );
        assert!(engine.list_contexts().is_empty(), "nothing adopted");
        engine.shutdown();
    }

    /// Data named `name`, signed by the key `key` in `mgr`.
    fn signed_data(mgr: &SecurityManager, name: &str, key: &ndn_packet::Name) -> ndn_packet::Data {
        let signer = mgr.get_signer_sync(key).unwrap();
        let name: ndn_packet::Name = name.parse().unwrap();
        let wire = ndn_packet::encode::DataBuilder::new(name, b"photo").sign_sync(
            signer.sig_type(),
            Some(signer.key_name()),
            |region| signer.sign_sync(region).unwrap(),
        );
        ndn_packet::Data::decode(wire).unwrap()
    }

    /// A phone holding Alice's self-certifying `/user/<hAlice>` (adopted
    /// from her genesis) with Carol pinned for tap-to-share: the verified
    /// fetch's validator judges Alice's names by Alice's context, so Data
    /// under them signed by Carol's pinned key is refused, and Alice's own
    /// content verifies. A person's namespace the phone does not hold is
    /// judged by no pin either: it is refused, saying to adopt it first.
    #[test]
    fn a_pinned_peer_cannot_sign_in_a_held_person_namespace() {
        let alice = SecurityManager::new();
        let (alice_ns, alice_key, alice_anchor) = person(&alice, 1);
        let carol = SecurityManager::new();
        let (carol_ns, carol_key, carol_anchor) = person(&carol, 2);
        let engine = NdnEngine::new(cfg()).unwrap();
        engine
            .adopt_context(
                version_of(&alice, &alice_ns, 1, &[&alice_anchor], &alice_key)
                    .raw()
                    .to_vec(),
                alice_ns.to_string(),
                ndn_cert::anchor_fingerprint(&alice_anchor).to_vec(),
                Vec::new(),
            )
            .expect("Alice's genesis adopted");
        assert!(
            engine
                .pin_trust_anchor(carol_anchor.data_wire().unwrap().to_vec())
                .unwrap()
        );

        let validator = engine.identity_core.build_validator();
        let verdict = |data: ndn_packet::Data| engine.rt.block_on(validator.validate_chain(&data));
        let photo = format!("{alice_ns}/photo");
        let forged = verdict(signed_data(&carol, &photo, &carol_key));
        assert!(
            matches!(forged, ndn_security::ValidationResult::Invalid(_)),
            "Carol's key signing in Alice's namespace: {forged:?}"
        );
        let genuine = verdict(signed_data(&alice, &photo, &alice_key));
        assert!(
            matches!(genuine, ndn_security::ValidationResult::Valid(_)),
            "Alice's own content: {genuine:?}"
        );
        // Carol's own namespace is not held: her pinned key does not vouch
        // for it either, and the refusal names the namespace to adopt.
        let unheld = verdict(signed_data(&carol, &format!("{carol_ns}/note"), &carol_key));
        match unheld {
            ndn_security::ValidationResult::Invalid(e) => assert!(
                e.to_string().contains(&carol_ns.to_string()),
                "the refusal names {carol_ns}: {e}"
            ),
            other => panic!("an unheld person's namespace verified: {other:?}"),
        }
        engine.shutdown();
    }

    /// A scanned link carrying an inline version 1 of a self-certifying
    /// namespace not held is adopted by name: Alice's genesis key stolen,
    /// the thief's own version 1 inline is compared with the version 1 her
    /// devices serve and refused as a fork. The offline path
    /// (`adopt_context`, what the app persisted) takes a version 1 without
    /// the network and says so; an adoption by name does not.
    #[test]
    fn an_inline_genesis_is_compared_with_the_served_one() {
        let alice = SecurityManager::new();
        let (ns, k, k_anchor) = person(&alice, 1);
        let thief_key = ns.clone().append("KEY").append("thief");
        let thief_anchor = root_of(&alice, &thief_key);
        let genuine = version_of(&alice, &ns, 1, &[&k_anchor], &k);
        let forked = version_of(&alice, &ns, 1, &[&k_anchor, &thief_anchor], &k);
        let link = |v1: &ndn_packet::Data| {
            TrustEnvelope::Anchor {
                namespace: Some(ns.to_string()),
                fingerprint: None,
                version: None,
                context_data: Some(v1.raw().clone()),
                context_content: None,
            }
            .to_uri()
        };

        let engine = NdnEngine::new(cfg()).unwrap();
        serve_versions(&engine, &ns, std::slice::from_ref(&genuine));
        let refused = engine.adopt_context_link(link(&forked));
        assert!(
            matches!(&refused, Err(NdnError::Identity { msg }) if msg.contains("fork")),
            "{refused:?}"
        );
        assert!(engine.list_contexts().is_empty(), "nothing adopted");
        let adopted = engine.adopt_context_link(link(&genuine)).unwrap();
        assert_eq!(adopted.version, 1);
        assert_eq!(adopted.offline_genesis, None, "version 1 was fetched");
        engine.shutdown();

        let offline = NdnEngine::new(cfg()).unwrap();
        let restored = offline
            .adopt_context(
                genuine.raw().to_vec(),
                ns.to_string(),
                ndn_cert::anchor_fingerprint(&k_anchor).to_vec(),
                Vec::new(),
            )
            .unwrap();
        assert_eq!(
            restored.offline_genesis.as_deref(),
            Some(ndn_cert::LinkAdoption::OFFLINE_GENESIS_NOTE)
        );
        offline.shutdown();
    }
}

#[cfg(all(test, feature = "identity"))]
mod enclave_identity_tests {
    use super::*;
    use crate::handlers::{NdnEnclaveBackend, NdnInterestHandler};
    use crate::types::{NdnRenewal, NdnSecurityProfile};
    use ndn_security::{Certificate, EcdsaP256Signer, SecurityManager, SignedTrustContext, Signer};
    use std::time::Duration;

    fn cfg() -> NdnEngineConfig {
        NdnEngineConfig {
            cs_capacity_mb: 1,
            security_profile: NdnSecurityProfile::Default,
            faces: Vec::new(),
            node_name: None,
            pipeline_threads: 1,
            persistent_cs_path: None,
        }
    }

    /// A device enclave in software: the key lives in `0`.
    struct SoftEnclave(Arc<EcdsaP256Signer>);
    impl NdnEnclaveBackend for SoftEnclave {
        fn is_available(&self) -> bool {
            true
        }
        fn public_key(&self) -> Vec<u8> {
            self.0.public_key().unwrap().to_vec()
        }
        fn sign(&self, region: Vec<u8>) -> Vec<u8> {
            self.0.sign_sync(&region).unwrap().to_vec()
        }
    }

    /// Serves the certificates it holds by name (CanBePrefix).
    struct Serving(Vec<Certificate>);
    impl NdnInterestHandler for Serving {
        fn handle_interest(&self, name: String) -> Option<Vec<u8>> {
            let name: Name = name.parse().ok()?;
            let cert = self.0.iter().find(|c| c.name.has_prefix(&name))?;
            Some(cert.data_wire()?.to_vec())
        }
    }

    /// The namespace `/lab`: its root key `/lab/KEY/root` (Ed25519, in the
    /// returned manager), its anchor, and its signed trust context.
    struct Lab {
        root: SecurityManager,
        root_key: Name,
        anchor: Certificate,
        context: ndn_packet::Data,
    }

    impl Lab {
        fn new() -> Self {
            let root = SecurityManager::new();
            let root_key: Name = "/lab/KEY/root".parse().unwrap();
            root.generate_ed25519(root_key.clone()).unwrap();
            let signer = root.get_signer_sync(&root_key).unwrap();
            let anchor = root
                .issue_self_signed(&root_key, signer.public_key().unwrap(), u64::MAX)
                .unwrap();
            let ctx = SignedTrustContext::hierarchical("/lab".parse().unwrap()).with_version(1);
            ctx.add_anchor(anchor.clone());
            let context = ctx.sign_into_data(signer.as_ref()).unwrap();
            Self {
                root,
                root_key,
                anchor,
                context,
            }
        }

        fn adopt(&self, engine: &NdnEngine) {
            engine
                .adopt_context(
                    self.context.raw().to_vec(),
                    "/lab".into(),
                    ndn_cert::anchor_fingerprint(&self.anchor).to_vec(),
                    Vec::new(),
                )
                .unwrap();
        }
    }

    /// A certificate for `subject` certifying `public_key`, signed by
    /// `issuer` (a key in `mgr`), valid for `validity_ms`.
    fn certify(
        mgr: &SecurityManager,
        subject: &Name,
        public_key: bytes::Bytes,
        issuer: &Name,
        validity_ms: u64,
    ) -> Certificate {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(mgr.certify_as(
                subject,
                public_key,
                issuer,
                validity_ms,
                ndn_security::cert_name::NDNCERT_ISSUER,
                None,
            ))
            .unwrap()
    }

    /// An engine serving `certs` under `/lab` (the namespace's CA and repo).
    fn launch_serving(certs: Vec<Certificate>) -> Arc<NdnEngine> {
        let engine = Arc::new(NdnEngine::new(cfg()).unwrap());
        let producer = Arc::clone(&engine);
        std::thread::spawn(move || {
            let _ = producer.serve("/lab".into(), Box::new(Serving(certs)));
        });
        std::thread::sleep(Duration::from_millis(500));
        engine
    }

    fn enclave_key() -> Arc<EcdsaP256Signer> {
        Arc::new(EcdsaP256Signer::generate("/lab/enclave/KEY/hw".parse().unwrap()).unwrap())
    }

    /// A certificate fetched by key name is taken only when it certifies the
    /// key and chains to the root of an adopted trust context: an impostor's
    /// certificate, one certifying another public key, or a genuine one with
    /// no context adopted is not recorded — and nothing is minted instead.
    #[test]
    fn a_fetched_certificate_is_taken_only_when_it_chains_to_an_adopted_context() {
        let lab = Lab::new();
        let key = enclave_key();
        let key_name: Name = "/lab/alice/KEY/hw".parse().unwrap();
        let public_key = key.public_key().unwrap();
        let genuine = certify(
            &lab.root,
            &key_name,
            public_key.clone(),
            &lab.root_key,
            3_600_000,
        );

        let eve = SecurityManager::new();
        let eve_key: Name = "/lab/KEY/eve".parse().unwrap();
        eve.generate_ecdsa_p256(eve_key.clone()).unwrap();
        let eve_cert = eve
            .issue_self_signed(
                &eve_key,
                eve.get_signer_sync(&eve_key).unwrap().public_key().unwrap(),
                u64::MAX,
            )
            .unwrap();
        let forged = certify(&eve, &key_name, public_key, &eve_key, 3_600_000);
        let other = EcdsaP256Signer::generate(key_name.clone()).unwrap();
        let other_key = certify(
            &lab.root,
            &key_name,
            other.public_key().unwrap(),
            &lab.root_key,
            3_600_000,
        );

        let refused: [(&str, Vec<Certificate>, bool); 3] = [
            (
                "signed by an impostor",
                vec![forged, eve_cert, lab.anchor.clone()],
                true,
            ),
            (
                "certifying another public key",
                vec![other_key, lab.anchor.clone()],
                true,
            ),
            (
                "chaining to no adopted context",
                vec![genuine.clone(), lab.anchor.clone()],
                false,
            ),
        ];
        for (case, served, adopt) in refused {
            let engine = launch_serving(served);
            if adopt {
                lab.adopt(&engine);
            }
            engine
                .load_identity_enclave(
                    key_name.to_string(),
                    Box::new(SoftEnclave(Arc::clone(&key))),
                    None,
                )
                .unwrap();
            assert!(
                engine.principal_cert_wire().is_err(),
                "a certificate {case} was taken"
            );
            assert!(
                engine.certificate_validity().is_err(),
                "a certificate {case} was recorded"
            );
            engine.shutdown();
        }

        let engine = launch_serving(vec![genuine.clone(), lab.anchor.clone()]);
        lab.adopt(&engine);
        engine
            .load_identity_enclave(key_name.to_string(), Box::new(SoftEnclave(key)), None)
            .unwrap();
        let genuine_wire = genuine.data_wire().unwrap().to_vec();
        assert_eq!(engine.principal_cert_wire().unwrap(), genuine_wire);
        assert_eq!(
            engine.certificate_validity().unwrap().cert_name,
            genuine.name.to_string()
        );
        engine.shutdown();
    }

    /// A self-issued enclave identity's certificate is its own
    /// self-certificate, made once at generation. Re-bound at a later launch,
    /// an enclave identity uses the certificate the host persisted — a CA
    /// certificate stays the one served and reported, never hidden by a
    /// minted one — and with none held or reachable it has no certificate
    /// at all rather than a made-up one.
    #[test]
    fn a_persisted_certificate_is_never_hidden_by_a_minted_one() {
        let key = enclave_key();
        let engine = NdnEngine::new(cfg()).unwrap();
        let generated = engine
            .generate_identity_enclave("/lab/alice".into(), Box::new(SoftEnclave(Arc::clone(&key))))
            .unwrap();
        let self_cert = generated.certificate.clone().expect("a self-certificate");
        assert_eq!(engine.principal_cert_wire().unwrap(), self_cert);
        assert_eq!(
            engine.principal_cert_wire().unwrap(),
            self_cert,
            "made once"
        );
        engine.shutdown();

        // The namespace's CA certifies the enclave key.
        let lab = Lab::new();
        let key_name: Name = generated.key_name.parse().unwrap();
        let issued = certify(
            &lab.root,
            &key_name,
            key.public_key().unwrap(),
            &lab.root_key,
            3_600_000,
        );
        let issued_wire = issued.data_wire().unwrap().to_vec();
        let enclave = || Box::new(SoftEnclave(Arc::clone(&key)));

        // Offline, nothing persisted: no certificate, none minted.
        let offline = NdnEngine::new(cfg()).unwrap();
        offline
            .load_identity_enclave(generated.key_name.clone(), enclave(), None)
            .unwrap();
        assert!(offline.principal_cert_wire().is_err());
        assert!(offline.certificate_validity().is_err());
        offline.shutdown();

        // Offline with the persisted CA certificate: it is the one used.
        let next_launch = NdnEngine::new(cfg()).unwrap();
        next_launch
            .load_identity_enclave(
                generated.key_name.clone(),
                enclave(),
                Some(issued_wire.clone()),
            )
            .unwrap();
        for _ in 0..2 {
            assert_eq!(next_launch.principal_cert_wire().unwrap(), issued_wire);
            let validity = next_launch.certificate_validity().unwrap();
            assert_eq!(validity.cert_name, issued.name.to_string());
            assert_eq!(
                validity.valid_until_secs,
                issued.valid_until / 1_000_000_000
            );
        }
        next_launch.shutdown();

        // A self-issued identity is re-bound with its own self-certificate.
        let relaunch = NdnEngine::new(cfg()).unwrap();
        relaunch
            .load_identity_enclave(
                generated.key_name.clone(),
                enclave(),
                Some(self_cert.clone()),
            )
            .unwrap();
        assert_eq!(relaunch.principal_cert_wire().unwrap(), self_cert);

        // A certificate of another key, or not certifying the enclave's key,
        // is refused.
        let other = EcdsaP256Signer::generate("/lab/bob/KEY/hw".parse().unwrap()).unwrap();
        let bobs = certify(
            &lab.root,
            other.key_name(),
            other.public_key().unwrap(),
            &lab.root_key,
            3_600_000,
        );
        let not_this_key = certify(
            &lab.root,
            &key_name,
            other.public_key().unwrap(),
            &lab.root_key,
            3_600_000,
        );
        for wire in [
            bobs.data_wire().unwrap().to_vec(),
            not_this_key.data_wire().unwrap().to_vec(),
            vec![1, 2, 3],
        ] {
            assert!(
                relaunch
                    .load_identity_enclave(generated.key_name.clone(), enclave(), Some(wire))
                    .is_err()
            );
        }
        relaunch.shutdown();
    }

    /// A renewal's outcome keeps the daemon's distinction: a CA that cannot
    /// be reached is a retryable failure, an expired certificate a refusal,
    /// and an unusable SafeBag or password an error before anything is sent.
    /// As on the daemon, only a device key of a namespace whose trust
    /// context is held, certified by its CA, is renewed.
    #[test]
    fn renewal_outcomes_say_whether_retrying_can_help() {
        use ndn_security::safebag::SafeBag;

        let lab = Lab::new();
        let ca_key: Name = "/lab/CA/KEY/ca".parse().unwrap();
        lab.root.generate_ecdsa_p256(ca_key.clone()).unwrap();
        let device = EcdsaP256Signer::generate("/lab/member/alice/KEY/k".parse().unwrap()).unwrap();
        let pkcs8 = device.to_pkcs8_der().unwrap();
        let bag = |validity_ms| {
            let cert = certify(
                &lab.root,
                device.key_name(),
                device.public_key().unwrap(),
                &ca_key,
                validity_ms,
            );
            SafeBag::encrypt(cert.data_wire().unwrap(), &pkcs8, b"pw")
                .unwrap()
                .encode()
                .to_vec()
        };
        let current = bag(3_600_000);
        let expired = bag(1);
        std::thread::sleep(Duration::from_millis(10));

        // No face: the CA cannot be reached.
        let engine = NdnEngine::new(cfg()).unwrap();
        lab.adopt(&engine);
        assert!(
            matches!(
                engine.renew_certificate(current.clone(), b"pw".to_vec(), Vec::new()),
                Ok(NdnRenewal::Failed { .. })
            ),
            "an unreachable CA is retryable"
        );
        assert!(matches!(
            engine.renew_certificate(expired, b"pw".to_vec(), Vec::new()),
            Ok(NdnRenewal::Refused { .. })
        ));
        assert!(
            engine
                .renew_certificate(current, b"wrong".to_vec(), Vec::new())
                .is_err()
        );
        assert!(
            engine
                .renew_certificate(vec![1, 2, 3], b"pw".to_vec(), Vec::new())
                .is_err()
        );
        assert!(
            !engine.has_identity(),
            "nothing is loaded without a renewal"
        );
        engine.shutdown();
    }
}
