//! Connections that outlive a job.
//!
//! Every job used to build a fresh fleet and QUIT every socket at the end,
//! so each job paid, per connection: a TCP handshake, a TLS handshake, two
//! sequential AUTHINFO round-trips, and then the first BODY - about five
//! round-trips, ~400 ms on a transatlantic path. On top of that came the
//! spawn ramp (150 ms x connection index, so the 30th connection started
//! 4.35 s late) and, worst of all, TCP slow start on every flow.
//!
//! Slow start is the expensive one and the reason this is not just a
//! latency micro-optimisation. A fresh flow begins at an initial window of
//! ~10 packets and needs several RTTs to climb to the path's rate; a
//! connection that has already been carrying data is sitting in congestion
//! avoidance with a grown window and resumes at full speed instantly. For
//! a 300 MB episode - a few seconds of transfer - the ramp WAS most of the
//! download.
//!
//! Design notes:
//!
//! - **Only fully-drained connections are parked, and every drained one
//!   is.** A connection is reusable exactly when it has no unread
//!   pipelined responses on the socket, so drainedness is the whole
//!   test: the pipeline shed, the promote shed, a protocol error and a
//!   read stall all deliberately abandon in-flight responses and MUST
//!   close, while a worker sitting at the reuse point with an empty
//!   pipeline parks however its run ended.
//!
//!   The second half of that used to read "aborts close too", and the
//!   25-26 Aug 2026 live-daemon incident is what it cost. The abort flag
//!   is not only the user's stop button - it is also the defer
//!   watchdog's teeth and the job-switch seam, and the workers those
//!   find on a server with nothing fetchable are idle by definition. So
//!   every defer quit 9-13 authenticated sessions to one provider and
//!   the next job redialled them seconds later; against a per-account
//!   40-session cap whose server holds torn-down sessions for minutes,
//!   the storm kept its own wall up ("502 connection limit (40)
//!   reached", for hours, across a restart). Nothing was gained by it
//!   either: a job that ENDS parks and a graceful pause parks, so the
//!   old rule only meant that finishing a job and stopping one left the
//!   account in different states.
//!
//!   Wanting the account back for real is a different operation and has
//!   its own switch: going offline and shutting down call
//!   [`WarmPool::set_accepting`]`(false)` and [`WarmPool::clear`], and
//!   `give` closes whatever arrives after that. No exit has to guess.
//!
//! - **Validated on the way out, not on the way in.** `take` sends a DATE
//!   and requires the response before handing the connection over, so a
//!   caller can treat a checkout exactly like a fresh connect and every
//!   existing error path keeps its meaning. That costs one round-trip
//!   instead of five, and - the point - it keeps the congestion window.
//!   A provider that reaped the socket, an idle-timeout, a NAT eviction
//!   and a redeploy all surface here as "cache miss, connect fresh".
//!
//! - **Idle connections are given back.** A parked connection holds a slot
//!   against the account's connection limit, which the user's other
//!   clients also draw on, so they are evicted after `max_idle`. The
//!   keepalive tick doubles as the reaper.
//!
//! - **An idle ACCOUNT is released, not just an idle connection.**
//!   `max_idle` ages out each session from its own park time; the
//!   release policy below acts on a whole server once no job has touched
//!   THAT server for a while, and trims it down to its own floor. Per
//!   account in both halves, clock and timeout: a provider that caps
//!   CONCURRENT DISTINCT SOURCE IPS per account counts only its own
//!   account, so traffic on a second provider must not hold the first
//!   one's slots - see [`WarmPool::set_release_policies`].

use crate::sync::MutexExt;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use crate::config::ServerConfig;
use crate::nntp::Connection;

/// How often the keepalive tick runs. Providers commonly drop an idle
/// NNTP session somewhere between two and ten minutes, and RFC 3977 lets
/// a server close whenever it likes, so this stays well inside the
/// shortest timeout we have seen.
///
/// `pub(crate)` because the pool's IDLE WORKERS probe on the same
/// cadence (`pool::session::idle_turn`): a worker whose server has
/// nothing fetchable holds its connection in a 25 ms look-again loop and
/// never touches the socket, which is the same silence this tick exists
/// to break for parked connections. Measured live, 25 Aug 2026: a
/// backbone with 100% of the job's articles missing FIN'd all nine of a
/// job's idle sessions and the sockets sat in CLOSE_WAIT indefinitely,
/// reported as nine live connections. One shared constant keeps the two
/// reapers from drifting apart.
pub(crate) const KEEPALIVE_EVERY: Duration = Duration::from_secs(60);

// THE FOUR IDLE/PARK LIMITS BELOW LIVE IN `config` since 3 Sep 2026
// (nzbkit split lane 1), re-exported here so every
// `nzbkit::warmpool::MAX_PER_SERVER` and every in-crate `warmpool::`
// path is unchanged. They are what `Config` VALIDATES and CLAMPS
// against - `idle_release_policy` reads three of them and a config
// test holds the two timeouts inside `DEFAULT_MAX_IDLE` - so with them
// declared here the configuration layer had to reach UP into the
// connection pool for them, which is the one edge that stopped `config`
// and the whole pool cluster being separable. Their doc comments moved
// with them; the rationale for each number is at its declaration.
pub use crate::config::{
    CAPPED_IDLE_RELEASE, DEFAULT_IDLE_RELEASE, DEFAULT_MAX_IDLE, MAX_PER_SERVER,
};

/// Bound on the DATE that validates a parked connection, instead of the
/// protocol-wide 60 s command timeout it used to inherit.
///
/// A parked flow is precisely what a NAT/CGNAT idle eviction or a
/// firewall restart black-holes without an RST or a FIN: the write still
/// succeeds locally and the answer never comes. At the command timeout
/// that cost a full minute per corpse, serially, in both the checkout and
/// the keepalive - a pool of 64 could stall a checkout for an hour while
/// the tick, due again every minute, never caught up with itself.
///
/// Nothing is lost by giving up early here: the fallback is a fresh
/// connect, which is what a dead session needs anyway. But it must stay
/// well clear of a merely slow provider, which is why this is seconds and
/// not the 40-160 ms a warm validate actually measures.
///
/// `pub(crate)` for the same reason as [`KEEPALIVE_EVERY`]: the idle
/// workers' probe faces the identical black-holed-flow shape and must
/// give up on the same bound.
pub(crate) const VALIDATE_TIMEOUT: Duration = Duration::from_secs(8);

struct Parked {
    conn: Connection,
    /// Invalidation generation at park time. A keepalive or checkout that
    /// crosses `clear`/`retain_servers` may finish its DATE afterwards, but
    /// must not resurrect or return the superseded session.
    generation: u64,
    /// When this connection last completed a command successfully - the
    /// park itself counts, since the pool only parks drained sessions.
    fresh_at: Instant,
    /// When it entered the cache, for `max_idle` eviction.
    parked_at: Instant,
}

/// Close a whole set of parked sessions at once.
///
/// A fleet-wide goodbye is the same shape as the keepalive's fleet-wide
/// ping, and needs the same treatment for the same reason. `quit` is
/// bounded (500 ms when this was measured; `nntp::quit_bound`, 150 ms by
/// default since), so a black-holed path costs that per session and
/// SERIALLY it multiplies: measured 8.0 s for 16 sessions on a mute peer,
/// linear in the count. Production parks 64 PER SERVER, so one server
/// costs 32 s and a six-server config over three minutes - more than
/// three times the interval `tick` is due again in, so the reaper could
/// never catch up with itself, which is the exact stall the batched ping
/// exists to stop. `retain_servers` is worse: the daemon awaits it on the
/// way into EVERY job, so a credential change could stall the next
/// download's first byte by half a minute.
///
/// Concurrently the whole batch costs one bound. Nothing here is ordered
/// and nothing reads a result - these sessions are already out of the map
/// and their only remaining job is to say goodbye.
async fn quit_all(parked: Vec<Parked>) {
    let mut set = tokio::task::JoinSet::new();
    for p in parked {
        set.spawn(async move { p.conn.quit().await });
    }
    while set.join_next().await.is_some() {}
}

#[derive(Default)]
pub struct WarmStats {
    pub(crate) hits: AtomicU64,
    pub(crate) misses: AtomicU64,
    pub(crate) parked: AtomicU64,
    pub(crate) evicted: AtomicU64,
    pub(crate) reaped: AtomicU64,
    /// Closed by the idle-release policy, as opposed to aged out one by
    /// one by `max_idle` (`evicted`). Separated because they answer
    /// different questions: `evicted` says sessions are outliving their
    /// usefulness, `released` says the account was handed back.
    pub released: AtomicU64,
}

pub struct WarmPool {
    idle: Mutex<HashMap<String, Vec<Parked>>>,
    /// The identity keys the last `retain_servers` kept, `None` until the
    /// first reconciliation (= everything is allowed). Consulted by
    /// `give` under the map lock: a park landing AFTER a config reload
    /// re-created its removed key via `entry().or_default()` stamped with
    /// the CURRENT generation, so the reap fence built for in-flight DATE
    /// crossers could not touch it and a stale-password session sat on
    /// the provider's cap for up to `max_idle`.
    retained: std::sync::Mutex<Option<std::collections::HashSet<String>>>,
    /// Whether the pool will take new connections at all.
    ///
    /// `clear` is a one-shot drain, and a drain alone cannot express
    /// "offline": a job winding down gracefully parks its fleet from
    /// the drained exits by design, so every worker that reaches the
    /// park AFTER the drain refills the pool the drain just emptied,
    /// and nothing re-runs it. The daemon drops this first and then
    /// clears, so the sessions stay gone until it comes back online.
    ///
    /// Deliberately NOT touched by `clear`/`retain_servers`: those are
    /// config-change tools, and latching the flag there would leave a
    /// password change silently running cold until the next
    /// offline/online round trip.
    accepting: AtomicBool,
    generation: AtomicU64,
    max_idle: Duration,
    /// Most connections parked per server. Never exceeds the account's
    /// own limit, because the fleet that parks them was already sized by
    /// it, but capped explicitly so a config that shrinks `connections`
    /// cannot leave a bigger old fleet parked.
    per_server: usize,
    /// Per-server idle-release policy, keyed exactly as `idle` is.
    ///
    /// Keyed rather than global because a server is an ACCOUNT: each
    /// provider counts its own limit against its own account, and two
    /// servers share nothing. A single policy would either shorten a lax
    /// provider's timeout for no benefit or leave a strict one's lockout
    /// in place.
    ///
    /// Empty until the daemon installs one, so a pool built by a caller
    /// that knows nothing about the setting (the CLI, a test) releases
    /// nothing and behaves exactly as it did before.
    ///
    /// A std mutex, not the async one guarding `idle`: this is only ever
    /// swapped wholesale or cloned, never held across an await, and it
    /// has to be settable from the sync config paths (a server saved
    /// from the dashboard runs on a blocking handler thread). Making it
    /// async would have forced those to spawn a task just to store two
    /// numbers.
    release: std::sync::Mutex<HashMap<String, crate::config::ReleasePolicy>>,
    /// Last time a job touched each ACCOUNT, in either direction. A
    /// checkout and a park are both "a job is using this account", and
    /// idleness has to mean neither has happened - measuring only
    /// checkouts would call a pool idle in the middle of the job that
    /// just filled it.
    ///
    /// "A JOB" is load-bearing in that sentence, and `give_spare` is
    /// what holds it: a background dialler's park is not a job, so the
    /// standing reserve's refills leave this alone.
    ///
    /// ONE std mutex over the whole thing, not a second lock beside the
    /// map: never held across an await, and the tick clones it before
    /// taking the map lock, exactly as it does `release`.
    last_activity: std::sync::Mutex<Activity>,
    /// Sessions the keepalive has taken OUT of `idle` to ping, per key
    /// (NP-12). They are still parked as far as anyone counting the floor
    /// is concerned - the reserve reads [`WarmPool::parked_for`] - and a
    /// ping can take up to `VALIDATE_TIMEOUT`, during which the reserve
    /// used to read the gap as a shortfall, dial duplicates, and then
    /// watch the pinged ones come back past its spares. Only ever
    /// changed and read while `idle` is held (always `idle` first), so
    /// the two figures agree.
    in_ping: std::sync::Mutex<HashMap<String, usize>>,
    pub(crate) stats: WarmStats,
}

/// The idle-release clock, one reading per ACCOUNT.
///
/// Per key because the predicate it feeds is per key:
/// [`WarmPool::release_if_idle`] applies each server's OWN `after`. A
/// single pool-wide reading made the threshold per server and the clock
/// global, so continuous traffic on a flatrate primary deferred a block
/// account's release for as long as the daemon stayed busy - the exact
/// lockout `idle_release_secs` exists to end, on the two-server config
/// that function's own doc names as its worked example.
#[derive(Clone)]
struct Activity {
    /// The reading for an account nothing has touched yet: when the pool
    /// was built.
    ///
    /// Not "infinitely idle", which would release the fleet of an
    /// account no job has reached yet and stand its reserve down before
    /// it ever dialled; and not "now", which would hold such a fleet for
    /// the life of the daemon. It is precisely what the single clock
    /// said about an untouched account, since that one was stamped
    /// `Instant::now()` at construction too - so this is the old
    /// behaviour restricted to a key, not a new rule about unused
    /// accounts.
    born: Instant,
    /// One stamp per account key, keyed exactly as `idle` is, created by
    /// the first job checkout or job park on that key and pruned with
    /// the key itself by `retain_servers`.
    per_key: HashMap<String, Instant>,
}

impl Activity {
    /// How long since a job touched THIS account.
    fn idle_for(&self, k: &str) -> Duration {
        self.per_key.get(k).unwrap_or(&self.born).elapsed()
    }

    /// How long since a job touched ANY account, which is the pool-wide
    /// reading [`WarmPool::idle_for`] publishes: the most recent stamp
    /// in the map, or the pool's birth if no job has used it at all.
    fn idle_for_any(&self) -> Duration {
        self.per_key
            .values()
            .map(Instant::elapsed)
            .min()
            .unwrap_or_else(|| self.born.elapsed())
    }
}

/// Identity of a reusable session. Credentials are part of it: a
/// connection authenticated as the old user must never be handed out
/// after the config changes. Hashed rather than stored so the password
/// never sits in a map key that might reach a log or a debug dump.
fn key(s: &ServerConfig) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.username.hash(&mut h);
    s.password.hash(&mut h);
    s.socks5.hash(&mut h);
    // TODO 358: the HTTP proxy is a route exactly as `socks5` is. A
    // parked DIRECT session handed out after a proxy was added would
    // carry on bypassing it.
    s.http_proxy.hash(&mut h);
    s.bind_ip.hash(&mut h);
    // SO_RCVBUF is applied at the dial and never again, so a session
    // parked before the setting moved would serve the job on the old
    // window - a measured throughput knob (see the field's doc) that a
    // change would then not reach until every parked session aged out.
    s.rcvbuf.hash(&mut h);
    // §291: the preference decides which of the host's addresses the
    // socket is actually connected to, so a parked IPv4 session must not
    // be handed out after the server is flipped to prefer IPv6 - same
    // reasoning as `bind_ip` above.
    s.address_family.hash(&mut h);
    // §291: and the TLS name, because a parked session was VERIFIED
    // against whatever that was when it was dialled. Handing it out
    // after the name changed would serve a connection whose peer
    // identity nobody has checked against the name now configured.
    s.tls_hostname.hash(&mut h);
    format!("{}:{}:{}:{:016x}", s.host, s.port, s.tls, h.finish())
}

impl WarmPool {
    /// Build a pool and spawn its keepalive/reaper tick. Hold the `Arc`
    /// for as long as connections should stay warm - the tick stops when
    /// the last strong reference goes.
    pub fn new(max_idle: Duration, per_server: usize) -> Arc<WarmPool> {
        let pool = Arc::new(WarmPool {
            idle: Mutex::new(HashMap::new()),
            retained: std::sync::Mutex::new(None),
            accepting: AtomicBool::new(true),
            generation: AtomicU64::new(0),
            max_idle,
            per_server,
            release: std::sync::Mutex::new(HashMap::new()),
            last_activity: std::sync::Mutex::new(Activity {
                born: Instant::now(),
                per_key: HashMap::new(),
            }),
            in_ping: std::sync::Mutex::new(HashMap::new()),
            stats: WarmStats::default(),
        });
        let weak = Arc::downgrade(&pool);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(KEEPALIVE_EVERY).await;
                let Some(p) = weak.upgrade() else { return };
                p.tick().await;
            }
        });
        pool
    }

    /// Install each server's idle-release policy, replacing whatever was
    /// installed before.
    ///
    /// `policy.after` is how long the pool must go untouched before it
    /// trims that server; `None` disables releasing for it, which is the
    /// right answer for a NAS or seedbox that is the account's only
    /// consumer - there is nobody to hand the slots back TO, and holding
    /// them costs that install nothing.
    ///
    /// `policy.keep` is the floor the trim releases DOWN TO, not to
    /// zero, so a job arriving after the timeout still starts on a warm
    /// session while the rest of that server's slots are free.
    ///
    /// One caveat decides that floor, and it is the whole reason this
    /// exists: a provider that caps concurrent distinct SOURCE IPS
    /// (UsenetExpress at 2, Giganews and Newshosting at 1) counts the
    /// HOST, not the socket. Against those, keeping one connection
    /// occupies exactly as much of the cap as keeping sixty, so a floor
    /// of 1 frees nothing at all and the floor must be 0. A floor above
    /// zero is only meaningful where the limit being shared is a
    /// connection COUNT.
    ///
    /// Note the interaction with `max_idle`, which still applies to
    /// whatever survives: the floor is kept for the rest of that
    /// session's `max_idle`, not forever. So this can only ever shorten
    /// how long the account is occupied - there is no setting here that
    /// makes the pool hold a connection indefinitely.
    ///
    /// A server absent from `servers` keeps no policy and is never
    /// released by this path. That is deliberate rather than an
    /// oversight: a server the config no longer lists is
    /// `retain_servers`' business, which closes it outright instead of
    /// trimming it to a floor.
    pub fn set_release_policies(&self, servers: &[ServerConfig]) {
        let next: HashMap<String, crate::config::ReleasePolicy> = servers
            .iter()
            .map(|s| (key(s), s.idle_release_policy()))
            .collect();
        *self.release.lock_ok() = next;
    }

    /// One server's installed policy, for the dashboard and for tests.
    pub fn release_policy(&self, server: &ServerConfig) -> Option<crate::config::ReleasePolicy> {
        self.release.lock_ok().get(&key(server)).copied()
    }

    /// Open or close the pool to new parks.
    ///
    /// Closing is what "go offline" needs on top of [`Self::clear`]:
    /// the drain empties the map, this stops the workers still winding
    /// down from filling it again a moment later. Reopening is the
    /// load-bearing half - a flag left down silently costs every later
    /// job the 4.5-14.3x cold start with no visible symptom - so the
    /// only caller that closes it must be the one that reopens it.
    ///
    /// Sync, like `set_release_policies` and for the same reason: the
    /// daemon's offline switch runs on a blocking API handler thread.
    pub fn set_accepting(&self, yes: bool) {
        self.accepting.store(yes, Ordering::Release);
    }

    /// Is the pool taking parks? For the dashboard and for tests.
    pub fn accepting(&self) -> bool {
        self.accepting.load(Ordering::Acquire)
    }

    /// Stamp ONE account's clock. The caller has the key already, and
    /// that is the point: activity is attributed to the account it
    /// happened on, so a busy server cannot hold another server's fleet
    /// past its own timeout.
    fn touch(&self, k: &str) {
        let now = Instant::now();
        let mut a = self.last_activity.lock_ok();
        match a.per_key.get_mut(k) {
            Some(t) => *t = now,
            None => {
                a.per_key.insert(k.to_owned(), now);
            }
        }
    }

    /// A live, validated session for `server`, or None to connect fresh.
    ///
    /// The DATE round-trip is the contract: callers get a connection that
    /// has just answered a command, so a checkout is interchangeable with
    /// a connect and no existing error path has to learn about staleness.
    pub async fn take(&self, server: &ServerConfig) -> Option<Connection> {
        // Before the early `?` returns: a checkout that MISSES is still a
        // job reaching for this account, and the release policy must not
        // treat an account that is being hammered with misses as idle.
        // The key is computed first only because the clock is per
        // account now - `key` is pure, so nothing else about the
        // ordering above changed, and a miss still counts exactly as it
        // always did, for the account it missed on.
        let k = key(server);
        self.touch(&k);
        // The bind-address kill switch (TODO 358 item 14) guards every
        // NEW dial; this is its checkout half. A session parked while the
        // tunnel was up is not handed out once the server's bind address
        // has gone down: the whole parked set for this identity is
        // dropped (no QUIT - nothing more is written on a route that may
        // now be the bare line), and the caller's fresh dial then refuses
        // by name. One interface-table read, only for a server that
        // names a `bind_ip`; an unreadable table reads as not-down, as
        // the dial's own check fails open.
        if crate::nntp::route::bind_ip_down(server.bind_ip.as_deref()).is_some() {
            let dead = self.idle.lock().await.remove(&k).unwrap_or_default();
            self.stats
                .reaped
                .fetch_add(dead.len() as u64, Ordering::Relaxed);
            return None;
        }
        loop {
            let mut candidate = {
                let mut idle = self.idle.lock().await;
                let v = idle.get_mut(&k)?;
                // Newest first: the most recently parked connection has
                // the warmest congestion window and the longest time left
                // before any provider idle timeout.
                v.pop()?
            };
            // A candidate that runs out of VALIDATE_TIMEOUT is abandoned
            // with its DATE unanswered on the socket, so it can only be
            // dropped here - never returned, never put back in the map.
            match tokio::time::timeout(VALIDATE_TIMEOUT, candidate.conn.date()).await {
                Ok(Ok(_)) if candidate.generation == self.generation.load(Ordering::Acquire) => {
                    self.stats.hits.fetch_add(1, Ordering::Relaxed);
                    return Some(candidate.conn);
                }
                Ok(Ok(_)) => {
                    // Healthy, but a config change superseded it while
                    // its DATE was out. QUIT rather than drop, like every
                    // other exit here: a provider counting sessions
                    // rather than FINs holds a dropped one against the
                    // cap. It just answered, so the goodbye is one
                    // round-trip, not the mute peer's whole `quit` bound.
                    self.stats.reaped.fetch_add(1, Ordering::Relaxed);
                    candidate.conn.quit().await;
                }
                Err(_) => {
                    // A TIMEOUT is different in kind from a refusal, and
                    // the difference is what bounds this loop. An answer -
                    // even an error - costs a round-trip; silence costs
                    // the whole deadline, and silence is a property of the
                    // PATH, so the rest of this server's parked set is
                    // behind the same black hole. Trying them one by one
                    // would multiply the deadline by `per_server`, which
                    // production builds as 64: eight seconds becomes eight
                    // minutes, and the caller is waiting on a fresh
                    // connect it could have made immediately.
                    //
                    // So the first timeout condemns the whole entry. The
                    // cost of being wrong is a few warm sessions dropped
                    // on a genuine provider stall; the cost of being right
                    // and not acting is the stall this constant exists to
                    // stop.
                    let dead = {
                        let mut idle = self.idle.lock().await;
                        idle.remove(&k).unwrap_or_default()
                    };
                    self.stats
                        .reaped
                        .fetch_add(dead.len() as u64 + 1, Ordering::Relaxed);
                    return None;
                }
                _ => {
                    // Answered, but not usably: a reaped socket (the
                    // superseded-but-healthy case QUITs in the arm above).
                    // That cost one round-trip, so try the next one - a
                    // provider that reaped one probably reaped several.
                    self.stats.reaped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Park a connection that has NO unread responses on its socket.
    ///
    /// Anything else must be closed instead - see the module docs. This
    /// is the JOB's park, and it restarts the idle-release clock; a
    /// background dialler's park is `WarmPool::give_spare`.
    pub async fn give(&self, server: &ServerConfig, conn: Connection) {
        self.park(server, conn, true).await;
    }

    /// Park a connection NO JOB ASKED FOR - `crate::warmreserve`'s
    /// standing floor refilling itself - which is `give` in every respect
    /// except that it does NOT restart the idle-release clock.
    ///
    /// # What the idle clock measures, and why a refill is not it
    ///
    /// `last_activity` is time since a JOB carried traffic on this
    /// account, not time since anything last touched a slot (see its own
    /// field doc). The two readings diverge exactly here, and only the
    /// first is what the trim is for: `idle_release_secs` is the
    /// operator saying "hang up when I am not downloading", so a clock
    /// a background dialler can restart answers a different question
    /// than the one they asked.
    ///
    /// Routing the reserve's park through `give` made that inversion
    /// total rather than partial, because the reserve's floor is
    /// MAINTAINED: `tick` redials whenever `parked < effective`, so every
    /// session the pool lost - to the provider, or to `max_idle`, which
    /// is stamped from `parked_at` and so evicts at 600 s no matter how
    /// many keepalives answered - came back inside 15 s and touched. With
    /// `idle_release_secs` above `max_idle` (a supported setting: the
    /// floor is 60 s and there is no ceiling) that loop is deterministic
    /// on a perfectly healthy provider, and `last_activity` was
    /// POOL-WIDE then while the policies were per key (it is per account
    /// now - see `Activity`), so one reserved server's refills deferred
    /// the release of every OTHER server's parked fleet too. Both
    /// stand-down predicates read this one clock:
    /// `release_if_idle` here, and `warmreserve`'s own `Released` arm.
    ///
    /// # This cannot trim a spare the moment it is parked
    ///
    /// The other horn of that dilemma is closed by a guard that already
    /// exists rather than by anything here: the reserve stands DOWN once
    /// `idle_for >= after`, so it only ever dials inside the window where
    /// the trim is not due. The net semantics are the cleanest available
    /// statement of what a standing reserve is allowed to cost - an
    /// account with a reserve releases on EXACTLY the same clock as one
    /// without, neither later nor sooner. The reserve may not extend the
    /// hold, and it is not punished for existing either.
    pub(crate) async fn give_spare(&self, server: &ServerConfig, conn: Connection) {
        self.park(server, conn, false).await;
    }

    /// `give` and `give_spare`'s shared body. `counts_as_use` is the one
    /// word between them.
    async fn park(&self, server: &ServerConfig, conn: Connection, counts_as_use: bool) {
        let k = key(server);
        // Checked before `touch`: a park the pool is refusing is not a
        // job using this account, so it must not restart that account's
        // idle-release clock for whatever else of ITS OWN is parked.
        //
        // QUIT rather than drop, like the `per_server == 0` branch
        // below: a socket closed without a goodbye leaves a provider
        // that counts sessions rather than FINs still holding the slot,
        // which is the whole occupancy this is trying to give back.
        if !self.accepting() {
            conn.quit().await;
            return;
        }
        if counts_as_use {
            self.touch(&k);
        }
        if self.per_server == 0 {
            conn.quit().await;
            return;
        }
        let mut idle = self.idle.lock().await;
        // Again, now under the map lock. This is what makes the gate
        // airtight rather than merely likely: a park that passed the
        // check above and then waited here cannot slip past a `clear`
        // that took the lock first. The QUIT stays outside the guard,
        // as everywhere else in this module - a mute provider's bounded
        // goodbye held under it would stall every checkout.
        if !self.accepting() {
            drop(idle);
            conn.quit().await;
            return;
        }
        // A key `retain_servers` removed must not reappear: this park's
        // session was authenticated under the OLD config (password, tier),
        // and re-creating the key here would stamp it with the current
        // generation, past the reap fence.
        if self
            .retained
            .lock_ok()
            .as_ref()
            .is_some_and(|keep| !keep.contains(&k))
        {
            drop(idle);
            conn.quit().await;
            return;
        }
        let v = idle.entry(k).or_default();
        if v.len() >= self.per_server {
            drop(idle);
            self.stats.evicted.fetch_add(1, Ordering::Relaxed);
            conn.quit().await;
            return;
        }
        let now = Instant::now();
        let generation = self.generation.load(Ordering::Acquire);
        v.push(Parked {
            conn,
            generation,
            fresh_at: now,
            parked_at: now,
        });
        self.stats.parked.fetch_add(1, Ordering::Relaxed);
    }

    /// Count a checkout that had to connect instead.
    pub fn miss(&self) {
        self.stats.misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Close everything. Call on a config change: a parked connection
    /// authenticated with superseded credentials, or bound to a since
    /// removed source address, must not survive it.
    pub async fn clear(&self) {
        let drained: Vec<Parked> = {
            let mut idle = self.idle.lock().await;
            self.generation.fetch_add(1, Ordering::AcqRel);
            idle.drain().flat_map(|(_, v)| v).collect()
        };
        quit_all(drained).await;
    }

    /// Keep only sessions whose complete server identity still exists in
    /// the freshly loaded config. The daemon reloads config per job; without
    /// this reconciliation, old-password/bind/proxy sessions occupied the
    /// provider's connection cap for up to ten minutes even though their map
    /// key correctly prevented reuse.
    pub async fn retain_servers(&self, servers: &[ServerConfig]) {
        let keep: std::collections::HashSet<String> = servers.iter().map(key).collect();
        let drained: Vec<Parked> = {
            let mut idle = self.idle.lock().await;
            // Published under the map lock so a `give` serialized behind
            // us sees the new set before it can re-create a removed key.
            *self.retained.lock_ok() = Some(keep.clone());
            // The clocks go with the keys. An identity that comes back
            // later reads the pool's birth instant until a job touches
            // it, which is the same reading a key this pool had never
            // seen gets - never "busy", so nothing is held past its
            // timeout on the strength of a stamp made under credentials
            // this config no longer has.
            self.last_activity
                .lock_ok()
                .per_key
                .retain(|k, _| keep.contains(k));
            // Also invalidates DATE calls currently outside the map. It is
            // safe to drop a valid ping crossing a job boundary; it is not
            // safe to let a removed identity reappear after this returns.
            let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
            let stale: Vec<String> = idle
                .keys()
                .filter(|k| !keep.contains(*k))
                .cloned()
                .collect();
            let drained = stale
                .into_iter()
                .filter_map(|k| idle.remove(&k))
                .flatten()
                .collect();
            // Retained sessions crossed the same invalidation boundary while
            // protected by the map lock, so advance their ticket. A checkout
            // or keepalive already outside the map keeps the old generation
            // and is deliberately reaped instead of racing the config reload.
            for parked in idle.values_mut().flatten() {
                parked.generation = generation;
            }
            drained
        };
        quit_all(drained).await;
    }

    /// Number of parked connections, for the dashboard.
    pub async fn idle_count(&self) -> usize {
        self.idle.lock().await.values().map(|v| v.len()).sum()
    }

    /// Parked connections for ONE server identity, which is what the
    /// standing reserve's floor is measured against
    /// (`crate::warmreserve`).
    ///
    /// Per identity and not per host: `key` folds in the credentials and
    /// the route, so a reserve that counted by host would read a
    /// stale-password server's sessions as satisfying its floor and
    /// never dial the ones a job could actually use.
    ///
    /// The reserve treats ANY parked session here as satisfying its
    /// floor, including ones a finished job parked - it is a floor on
    /// how many sit warm, not a private set of its own. That is what
    /// stops it dialling on top of a pool that is already full.
    pub async fn parked_for(&self, server: &ServerConfig) -> usize {
        let k = key(server);
        let idle = self.idle.lock().await;
        // Plus the ones the keepalive is pinging right now (NP-12): out
        // of the map for a round-trip, not out of the pool.
        let pinging = self.in_ping.lock_ok().get(&k).copied().unwrap_or(0);
        idle.get(&k).map_or(0, Vec::len) + pinging
    }

    /// How long since a job last used the pool, on ANY account.
    ///
    /// The pool-wide reading, kept for callers that ask about the pool
    /// rather than about an account. Anything applying a SERVER's
    /// `idle_release_secs` wants [`Self::idle_for_server`] instead: this
    /// one goes to zero whenever any account is busy, which is how a
    /// flatrate primary used to defer a block account's release.
    pub fn idle_for(&self) -> Duration {
        self.last_activity.lock_ok().idle_for_any()
    }

    /// How long since a job last used THIS account, in either direction.
    ///
    /// The reading every per-server idle decision takes: the release
    /// trim here, and `crate::warmreserve`'s stand-down, which is per
    /// server for the same reason the policy is - a server is an
    /// account, and one provider's traffic says nothing about another's.
    ///
    /// An account no job has touched reads as idle since the pool was
    /// built, never as infinitely idle - see `Activity::born`.
    pub fn idle_for_server(&self, server: &ServerConfig) -> Duration {
        self.last_activity.lock_ok().idle_for(&key(server))
    }

    /// Rewind the activity clock, so a test can reach the release
    /// timeout without waiting out five real minutes.
    ///
    /// `pub(crate)` and test-only because `crate::warmreserve` stands
    /// its dialler down on exactly this reading and has to be able to
    /// drive it - the private helper the tests in this file use is not
    /// reachable from another module.
    #[cfg(test)]
    pub(crate) fn rewind_activity(&self, d: Duration) {
        let mut a = self.last_activity.lock_ok();
        let back = |t: &Instant| {
            t.checked_sub(d)
                .expect("monotonic clock older than the rewind")
        };
        a.born = back(&a.born);
        for t in a.per_key.values_mut() {
            *t = back(t);
        }
    }

    /// Trim each server down to ITS OWN floor once the pool has gone
    /// untouched for that server's release timeout, handing those
    /// connection slots (and, for an address-capped provider, the
    /// account itself) back to the operator's other machines.
    ///
    /// Per server throughout - the CLOCK as well as the threshold, which
    /// is what makes the worked example below hold rather than merely
    /// sound right. A server is an account, and one provider's limit
    /// says nothing about another's. A mixed config - a flatrate primary
    /// that does not care, plus a block account at a provider allowing
    /// two addresses - releases the second on its own short timeout
    /// while the first keeps its fleet warm, AND goes on doing so while
    /// the primary is downloading, because the primary's checkouts stamp
    /// only the primary's clock.
    ///
    /// Runs BEFORE the keepalive pings in `tick`, so a session about to
    /// be released does not first spend a round-trip being kept alive.
    ///
    /// Granularity is one keepalive interval, since this is the tick's
    /// passenger: a 300 s timeout releases somewhere in 300-360 s. That
    /// is well inside the tolerance of a setting whose whole purpose is
    /// "a few minutes", and it costs no second timer.
    async fn release_if_idle(&self) {
        let policies = self.release.lock_ok().clone();
        if policies.is_empty() {
            return;
        }
        // Cloned before the map lock, for the reason the policies are:
        // one std mutex, taken and dropped here, never held across the
        // await below. Adding the per-account clocks added no lock and
        // no ordering - they live under the mutex that held the single
        // `Instant`.
        let activity = self.last_activity.lock_ok().clone();
        let surplus: Vec<Parked> = {
            let mut idle = self.idle.lock().await;
            let mut out = Vec::new();
            for (k, v) in idle.iter_mut() {
                // No policy for this key = not a server the daemon last
                // installed one for; leave it to `retain_servers`.
                let Some(p) = policies.get(k) else { continue };
                let Some(after) = p.after else { continue };
                // THIS account's own clock against THIS account's own
                // timeout. Both halves per key or the predicate means
                // nothing: with one clock for the pool, a primary being
                // downloaded from continuously held every other
                // account's fleet open for as long as the daemon was
                // busy.
                if activity.idle_for(k) < after {
                    continue;
                }
                let keep = p.keep;
                if v.len() > keep {
                    // Oldest first. `take` pops from the END, so the tail
                    // holds the most recently parked - the warmest
                    // congestion window and the longest left before the
                    // provider's own idle timeout. Releasing from the
                    // front keeps the best of what the floor allows.
                    out.extend(v.drain(..v.len() - keep));
                }
            }
            // A server trimmed to nothing leaves an empty Vec that `take`
            // would treat as a hit-then-miss; drop the entry outright.
            idle.retain(|_, v| !v.is_empty());
            out
        };
        if surplus.is_empty() {
            return;
        }
        self.stats
            .released
            .fetch_add(surplus.len() as u64, Ordering::Relaxed);
        // Concurrently, for the reason in `quit_all`: a released fleet is
        // the same shape as a cleared one, and serially a black-holed set
        // of 64 would outlast the interval this tick is due again in.
        quit_all(surplus).await;
    }

    /// Keepalive + reap. Releases an idle pool down to its floor, evicts
    /// anything past `max_idle`, then pings whatever has gone quiet for a
    /// keepalive interval and drops what does not answer, so `take`
    /// almost always finds a live session.
    async fn tick(&self) {
        self.release_if_idle().await;
        let now = Instant::now();
        // Take the connections that need work OUT of the map, so the lock
        // is never held across a network round-trip - a slow provider
        // would otherwise stall every worker trying to check one out.
        let mut expired: Vec<Parked> = Vec::new();
        let mut to_ping: Vec<(String, Parked)> = Vec::new();
        // What THIS tick added to `in_ping`, so every count it took is
        // given back even for a ping task that never reports (a panic).
        let mut outstanding: HashMap<String, usize> = HashMap::new();
        {
            let mut idle = self.idle.lock().await;
            for (k, v) in idle.iter_mut() {
                let mut keep = Vec::with_capacity(v.len());
                for p in v.drain(..) {
                    if now.duration_since(p.parked_at) >= self.max_idle {
                        expired.push(p);
                    } else if now.duration_since(p.fresh_at) >= KEEPALIVE_EVERY {
                        *outstanding.entry(k.clone()).or_default() += 1;
                        to_ping.push((k.clone(), p));
                    } else {
                        keep.push(p);
                    }
                }
                *v = keep;
            }
            let mut in_ping = self.in_ping.lock_ok();
            for (k, n) in &outstanding {
                *in_ping.entry(k.clone()).or_default() += n;
            }
        }
        self.stats
            .evicted
            .fetch_add(expired.len() as u64, Ordering::Relaxed);
        quit_all(expired).await;
        // Ping the whole batch at once. One black-holed flow costs a
        // VALIDATE_TIMEOUT, and serially a pool of 64 of them would take
        // far longer to reap than the KEEPALIVE_EVERY interval this tick
        // is due again in - so the reaper could never catch up while
        // `take` went on handing out sessions already known to be dead.
        let mut pings = tokio::task::JoinSet::new();
        for (k, p) in to_ping {
            pings.spawn(async move {
                let mut p = p;
                let alive = matches!(
                    tokio::time::timeout(VALIDATE_TIMEOUT, p.conn.date()).await,
                    Ok(Ok(_))
                );
                (k, p, alive)
            });
        }
        while let Some(joined) = pings.join_next().await {
            // Every report hands its in-flight count back under the map
            // lock, in the SAME hold that re-parks it (or not), so
            // `parked_for` never sees it in neither place.
            if let Ok((k, _, _)) = &joined
                && let Some(n) = outstanding.get_mut(k)
            {
                *n = n.saturating_sub(1);
            }
            match joined {
                Ok((k, _, false)) => {
                    let _idle = self.idle.lock().await;
                    self.ping_done(&k, 1);
                    self.stats.reaped.fetch_add(1, Ordering::Relaxed);
                }
                Ok((k, mut p, true)) => {
                    p.fresh_at = Instant::now();
                    let mut idle = self.idle.lock().await;
                    self.ping_done(&k, 1);
                    // The generation is read UNDER the map lock, because
                    // that is where `clear` and `retain_servers` move it.
                    // Read before the lock, a `clear` taking the lock in
                    // between drained the map behind a check that had
                    // already passed, and this put a superseded session
                    // back into the fresh map - where it sat on a provider
                    // slot until `take` or `max_idle` reaped it.
                    if p.generation != self.generation.load(Ordering::Acquire) {
                        // Alive but superseded while it pinged (see
                        // `take`): say goodbye rather than drop it on the
                        // cap.
                        drop(idle);
                        self.stats.reaped.fetch_add(1, Ordering::Relaxed);
                        p.conn.quit().await;
                        continue;
                    }
                    let v = idle.entry(k).or_default();
                    if v.len() < self.per_server {
                        // Back at its PARKED place, not the end (NP-12):
                        // the release trims from the front as "oldest"
                        // and `take` pops the back as "warmest", and a
                        // pinged session is older than the ones that
                        // stayed in the map while it was out.
                        let at = v.partition_point(|q| q.parked_at <= p.parked_at);
                        v.insert(at, p);
                    } else {
                        drop(idle);
                        self.stats.evicted.fetch_add(1, Ordering::Relaxed);
                        p.conn.quit().await;
                    }
                }
                _ => {
                    self.stats.reaped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        // Whatever a task that never reported still holds.
        let _idle = self.idle.lock().await;
        for (k, n) in outstanding {
            self.ping_done(&k, n);
        }
    }

    /// Give back `n` of `k`'s in-flight keepalive count. Caller holds
    /// `idle` (see `in_ping`).
    fn ping_done(&self, k: &str, n: usize) {
        if n == 0 {
            return;
        }
        let mut in_ping = self.in_ping.lock_ok();
        if let Some(c) = in_ping.get_mut(k) {
            *c = c.saturating_sub(n);
            if *c == 0 {
                in_ping.remove(k);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{Chaos, MockServer};

    async fn server() -> MockServer {
        MockServer::start(Default::default(), Chaos::default()).await
    }

    /// §291: a parked session's identity includes the name it was
    /// VERIFIED against, so flipping `tls_hostname` cannot be answered
    /// out of the pool with a socket whose peer nobody has checked
    /// against the name now configured.
    ///
    /// Pinned rather than left to the comment at `key`, because this is
    /// the failure mode that would never look like a bug: the wrong
    /// session works perfectly, and the certificate check the user just
    /// asked for silently never happened.
    #[test]
    fn a_parked_session_is_not_reused_across_a_change_of_tls_name() {
        let base = bare_config("127.0.0.1:563".parse().expect("addr"));
        let with = ServerConfig {
            tls_hostname: Some("news.cert.example".into()),
            ..base.clone()
        };
        let other = ServerConfig {
            tls_hostname: Some("news.other.example".into()),
            ..base.clone()
        };
        assert_ne!(key(&base), key(&with), "setting the name must re-key");
        assert_ne!(key(&with), key(&other), "changing it must re-key");
        assert_eq!(
            key(&base),
            key(&ServerConfig {
                tls_hostname: None,
                ..base.clone()
            }),
            "and nothing else about it may move"
        );
    }

    /// TODO 358: a parked session's identity includes the HTTP proxy it
    /// was dialled through, so adding, changing or removing one cannot be
    /// answered out of the pool with a session on the old route - a
    /// parked DIRECT session handed out after a proxy is configured would
    /// keep the traffic off the proxy the user just asked for.
    #[test]
    fn a_parked_session_is_not_reused_across_a_change_of_http_proxy() {
        let base = bare_config("127.0.0.1:563".parse().expect("addr"));
        let with = ServerConfig {
            http_proxy: Some("127.0.0.1:8080".into()),
            ..base.clone()
        };
        let other = ServerConfig {
            http_proxy: Some("127.0.0.1:3128".into()),
            ..base.clone()
        };
        assert_ne!(key(&base), key(&with), "adding a proxy must re-key");
        assert_ne!(key(&with), key(&other), "changing it must re-key");
    }

    /// The receive buffer is the same kind of fact (9 Nov 2026 sweep,
    /// A17): SO_RCVBUF is applied at the dial and never again, so a
    /// session parked before the setting moved must not be handed out
    /// after it.
    #[test]
    fn a_parked_session_is_not_reused_across_a_change_of_rcvbuf() {
        let base = bare_config("127.0.0.1:119".parse().expect("addr"));
        let tuned = ServerConfig {
            rcvbuf: Some(4 << 20),
            ..base.clone()
        };
        assert_ne!(key(&base), key(&tuned), "the receive buffer is set at dial");
    }

    /// Points at a bare loopback listener, for the tests that need a peer
    /// they can kill, hold mute or answer on cue - none of which a
    /// MockServer will do.
    fn bare_config(addr: std::net::SocketAddr) -> ServerConfig {
        ServerConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            tls: false,
            username: None,
            password: None,
            connections: 1,
            pin_connections: false,
            rcvbuf: None,
            level: 0,
            group: None,
            retention_days: 0,
            block_bytes: None,
            block_account: false,
            bind_ip: None,
            socks5: None,
            http_proxy: None,
            enabled: true,
            warm_pool: false,
            idle_release_secs: None,
            idle_keep: None,
            max_source_ips: None,
            address_family: Default::default(),
            tls_hostname: None,
            warm_reserve: None,
        }
    }

    /// `bare_config` with an explicit idle-release policy, since the
    /// policy now travels ON the server rather than on the pool.
    fn policy_config(addr: std::net::SocketAddr, secs: Option<u64>, keep: u32) -> ServerConfig {
        ServerConfig {
            idle_release_secs: Some(secs.unwrap_or(0)),
            idle_keep: Some(keep),
            ..bare_config(addr)
        }
    }

    /// A provider that greets and then never says another word, holding
    /// every socket open: the shape a NAT/CGNAT idle eviction or a
    /// firewall restart leaves behind, where the flow is black-holed with
    /// no RST or FIN, our write still succeeds locally and the answer
    /// never comes. Blocking std sockets on their own thread, so the fake
    /// peer keeps working under a paused test clock.
    fn mute_provider() -> std::net::SocketAddr {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            while let Ok((mut s, _)) = listener.accept() {
                let _ = s.write_all(b"200 mock ready\r\n");
                let _ = s.flush();
                held.push(s); // open forever, mute forever
            }
        });
        addr
    }

    /// A provider that answers normally AND counts how many sockets are
    /// still open against it.
    ///
    /// The whole point of the release tests. The pool's own bookkeeping
    /// saying a connection is gone proves nothing to a provider counting
    /// slots against the account - and nothing to the user's laptop
    /// being turned away - unless the socket is actually closed. A
    /// `idle_count == 0` that left five ESTABLISHED sessions on the wire
    /// is precisely the bug being tested for, and only an observer at
    /// the other end can see the difference.
    fn counting_provider() -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, BufReader, Write as _};
        use std::sync::atomic::AtomicUsize;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let live = Arc::new(AtomicUsize::new(0));
        let counter = live.clone();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = listener.accept() {
                let live = counter.clone();
                live.fetch_add(1, Ordering::SeqCst);
                // A thread per session, blocking std sockets: the peer
                // has to keep answering while the test drives the pool,
                // and has to notice a close the moment it happens.
                std::thread::spawn(move || {
                    let _ = s.write_all(b"200 mock ready\r\n");
                    let _ = s.flush();
                    let mut reader = BufReader::new(s.try_clone().expect("dup"));
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => break, // FIN or RST: gone
                            Ok(_) => {}
                        }
                        let quit = line.to_ascii_uppercase().starts_with("QUIT");
                        let reply: &[u8] = if quit {
                            b"205 bye\r\n"
                        } else {
                            b"111 20260731000000\r\n"
                        };
                        if s.write_all(reply).is_err() {
                            break;
                        }
                        let _ = s.flush();
                        if quit {
                            break;
                        }
                    }
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        (addr, live)
    }

    /// Wait (briefly, on the real clock) for the peer's open-session
    /// count to reach `want`, and report what it actually got to. The
    /// close is observed on another thread, so polling for it is the
    /// difference between testing the behaviour and racing it.
    async fn live_settles(live: &std::sync::atomic::AtomicUsize, want: usize) -> usize {
        for _ in 0..200 {
            let n = live.load(Ordering::SeqCst);
            if n == want {
                return n;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        live.load(Ordering::SeqCst)
    }

    /// Age the pool's activity clock by hand. It is a real monotonic
    /// `Instant`, which no test clock moves, so this is the only way to
    /// reach a multi-minute timeout without waiting out minutes.
    fn go_idle_for(pool: &WarmPool, d: Duration) {
        pool.rewind_activity(d);
    }

    /// TODO 358 kill switch: a session parked while the server's bind
    /// address was up is not handed out once that address has gone down.
    /// The dial-side check only guards NEW connections, so without this
    /// the next job's checkout would carry on over a session whose route
    /// the user said must stop when the tunnel does. TEST-NET-1 (RFC
    /// 5737) is on no box, so it reads as down everywhere; the session
    /// itself was dialled without a bind and parked under that key.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_parked_session_is_not_handed_out_once_its_bind_address_is_down() {
        let (addr, live) = counting_provider();
        let plain = bare_config(addr);
        let bound = ServerConfig {
            bind_ip: Some("192.0.2.77".into()),
            ..plain.clone()
        };
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        let (conn, _) = Connection::connect(&plain).await.unwrap();
        pool.give(&bound, conn).await;
        assert_eq!(pool.parked_for(&bound).await, 1);
        assert!(
            pool.take(&bound).await.is_none(),
            "a session behind a downed bind address must not be checked out"
        );
        assert_eq!(pool.parked_for(&bound).await, 0, "and it is not kept");
        assert_eq!(live_settles(&live, 0).await, 0, "the socket is closed");
    }

    /// The headline: an idle pool must hand the SOCKETS back, not merely
    /// forget about them.
    ///
    /// This is the cost the warm pool never priced. Providers that cap
    /// concurrent distinct source IPs per account - UsenetExpress at 2,
    /// Giganews and Newshosting at 1 - count an idle daemon's IP as an
    /// occupied slot for as long as the socket exists, so a home box
    /// doing nothing at all locks the user's laptop, seedbox or bench
    /// machine out of their own account. Internal state is not what the
    /// provider counts, so it is not what this asserts.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_idle_pool_closes_its_sockets_not_just_its_bookkeeping() {
        const N: usize = 5;
        let (addr, live) = counting_provider();
        let sc = policy_config(addr, Some(300), 0);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        pool.set_release_policies(std::slice::from_ref(&sc));

        for _ in 0..N {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        assert_eq!(
            live_settles(&live, N).await,
            N,
            "the provider sees {N} sessions"
        );

        // A pool that was in use a moment ago is not idle, and releasing
        // it would spend the 4.5-14.3x cold-start cost this module
        // exists to avoid.
        pool.tick().await;
        assert_eq!(
            pool.idle_count().await,
            N,
            "a pool still in use must be left alone"
        );
        assert_eq!(live.load(Ordering::SeqCst), N);

        go_idle_for(&pool, Duration::from_secs(301));
        pool.tick().await;

        assert_eq!(pool.idle_count().await, 0);
        assert_eq!(pool.stats.released.load(Ordering::Relaxed), N as u64);
        assert_eq!(
            live_settles(&live, 0).await,
            0,
            "the pool dropped {N} sessions from its map but left them ESTABLISHED \
             on the wire: the account is still locked to this host's IP, which is \
             the entire problem the idle release exists to solve"
        );
    }

    /// Releasing DOWN TO a floor rather than to zero: the next job still
    /// starts on a warm session per server while the rest of the fleet's
    /// slots go back to the account.
    ///
    /// The survivor must be the most recently parked one - the warmest
    /// congestion window, and the longest left before the provider's own
    /// idle timeout - for the same reason `take` pops from the end.
    ///
    /// Worth stating plainly: a floor above zero is only meaningful
    /// against a CONNECTION cap. A provider capping source IPs counts
    /// this host once whether it holds one session or sixty, which is
    /// why the derived default for those is a floor of zero.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_release_floor_keeps_the_warmest_and_frees_the_rest() {
        let (addr, live) = counting_provider();
        let sc = policy_config(addr, Some(120), 1);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        pool.set_release_policies(std::slice::from_ref(&sc));

        for _ in 0..4 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        let newest = {
            let idle = pool.idle.lock().await;
            idle.values()
                .flatten()
                .map(|p| p.parked_at)
                .max()
                .expect("four parked")
        };

        go_idle_for(&pool, Duration::from_secs(121));
        pool.tick().await;

        assert_eq!(
            pool.idle_count().await,
            1,
            "released down to the floor, not to zero"
        );
        assert_eq!(pool.stats.released.load(Ordering::Relaxed), 3);
        assert_eq!(
            live_settles(&live, 1).await,
            1,
            "three of the four sockets must actually be closed"
        );
        {
            let idle = pool.idle.lock().await;
            let kept = idle
                .values()
                .flatten()
                .map(|p| p.parked_at)
                .next()
                .expect("one left");
            assert_eq!(
                kept, newest,
                "the floor kept the OLDEST session: it has the least of the warm \
                 congestion window the pool exists to preserve and the least time \
                 left before the provider reaps it anyway"
            );
        }
        // And it is a session, not a placeholder: a floor that cannot be
        // checked out has kept nothing.
        let mut got = pool.take(&sc).await.expect("the kept session");
        got.date().await.expect("a kept session still speaks NNTP");
    }

    /// The mixed config, and the reason the policy is per SERVER: a
    /// flatrate primary that does not care about idle connections,
    /// alongside a block account at a provider allowing two addresses.
    ///
    /// A server is an ACCOUNT. Each provider counts its own limit
    /// against its own account and the two share nothing, so one
    /// process-wide policy is wrong in both directions - it would either
    /// drag the primary down to the strict account's short timeout and
    /// zero floor, throwing away warm connections on a link that never
    /// had a problem, or leave the strict account's lockout in place.
    ///
    /// Two separate peers, so the socket counts are independent and the
    /// assertion is about real connections rather than bookkeeping.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_strict_server_releases_while_a_lax_one_keeps_its_fleet() {
        let (lax_addr, lax_live) = counting_provider();
        let (strict_addr, strict_live) = counting_provider();
        // The lax one is not due to release for an hour; the strict one
        // is due after two minutes and keeps nothing.
        let lax = policy_config(lax_addr, Some(3600), 4);
        let strict = policy_config(strict_addr, Some(120), 0);

        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        pool.set_release_policies(&[lax.clone(), strict.clone()]);
        for sc in [&lax, &strict] {
            for _ in 0..3 {
                let (conn, _) = Connection::connect(sc).await.unwrap();
                pool.give(sc, conn).await;
            }
        }
        assert_eq!(live_settles(&lax_live, 3).await, 3);
        assert_eq!(live_settles(&strict_live, 3).await, 3);

        // Idle past the strict server's timeout, nowhere near the lax
        // one's.
        go_idle_for(&pool, Duration::from_secs(300));
        pool.tick().await;

        assert_eq!(
            live_settles(&strict_live, 0).await,
            0,
            "the address-capped account must be handed back on its own timeout"
        );
        assert_eq!(
            lax_live.load(Ordering::SeqCst),
            3,
            "the other provider shares nothing with it and must keep its warm \
             fleet: letting the strictest server in the config decide for all of \
             them spends the cold-start cost on links that never had the problem"
        );
        assert_eq!(pool.idle_count().await, 3);
        assert_eq!(pool.stats.released.load(Ordering::Relaxed), 3);
    }

    /// The half `a_strict_server_releases_while_a_lax_one_keeps_its_fleet`
    /// above cannot see: per-account ACTIVITY.
    ///
    /// That test drives the whole pool idle with one `go_idle_for`, so
    /// it pins the per-key `after` and `keep` and is silent on whose
    /// traffic the timeout is measured against. This one moves traffic
    /// on ONE key and leaves the other alone, which is the config
    /// `release_if_idle`'s doc uses as its worked example, in the state
    /// it is actually in most of the time: the flatrate primary is
    /// DOWNLOADING.
    ///
    /// With one clock for the pool, the primary's checkouts restarted
    /// the clock the block account's 120 s was measured against, so the
    /// capped account was handed back only while the daemon had nothing
    /// to do at all - which is not the promise, and not the shape the
    /// setting was written for. The user's laptop stayed locked out of
    /// their own second account for as long as the box was busy.
    ///
    /// On the SOCKETS, for the reason the headline release test gives.
    #[tokio::test(flavor = "multi_thread")]
    async fn traffic_on_one_server_does_not_defer_another_servers_release() {
        let (primary_addr, primary_live) = counting_provider();
        let (capped_addr, capped_live) = counting_provider();
        // The flatrate primary does not care for an hour; the block
        // account at an address-capped provider is due after two minutes
        // and keeps nothing.
        let primary = policy_config(primary_addr, Some(3600), 4);
        let capped = policy_config(capped_addr, Some(120), 0);

        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        pool.set_release_policies(&[primary.clone(), capped.clone()]);
        for sc in [&primary, &capped] {
            for _ in 0..3 {
                let (conn, _) = Connection::connect(sc).await.unwrap();
                pool.give(sc, conn).await;
            }
        }
        assert_eq!(live_settles(&primary_live, 3).await, 3);
        assert_eq!(live_settles(&capped_live, 3).await, 3);

        // Five minutes on: both accounts are well past the capped one's
        // timeout, and nowhere near the primary's.
        go_idle_for(&pool, Duration::from_secs(300));

        // And the primary is still working - a checkout and the park
        // that ends it, which is a job using THAT account and nothing
        // else. It stamps the primary's clock and must not touch the
        // clock the capped account's release is measured against.
        let conn = pool.take(&primary).await.expect("a warm primary session");
        pool.give(&primary, conn).await;
        assert!(
            pool.idle_for_server(&primary) < Duration::from_secs(10),
            "the account a job just used is not idle"
        );
        assert!(
            pool.idle_for_server(&capped) >= Duration::from_secs(300),
            "and the account that job never reached is exactly as idle as it was"
        );

        pool.tick().await;

        assert_eq!(
            live_settles(&capped_live, 0).await,
            0,
            "the address-capped account must be handed back on its own timeout \
             while the primary is downloading: a busy account deferring every \
             other account's release is the lockout the setting exists to end"
        );
        assert_eq!(
            primary_live.load(Ordering::SeqCst),
            3,
            "and the account that is busy keeps its own fleet warm"
        );
        assert_eq!(pool.stats.released.load(Ordering::Relaxed), 3);
    }

    /// The same rule with the policies held IDENTICAL, so activity is
    /// the only difference between the two accounts - and the control
    /// arm for the test above, which cannot distinguish "the capped
    /// account released because its own clock ran" from "it released
    /// because it has the shorter timeout".
    ///
    /// Both directions in one run: the busy account keeps its fleet
    /// through a timeout it would otherwise have reached, and the quiet
    /// one hands its sockets back through traffic that was never its
    /// own. A per-key clock that got either half wrong would trade this
    /// defect for its mirror - releasing a session a busy account is
    /// about to want, and redialling on a provider that counts it.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_servers_on_one_timeout_release_on_their_own_traffic() {
        let (busy_addr, busy_live) = counting_provider();
        let (quiet_addr, quiet_live) = counting_provider();
        let busy = policy_config(busy_addr, Some(120), 0);
        let quiet = policy_config(quiet_addr, Some(120), 0);

        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        pool.set_release_policies(&[busy.clone(), quiet.clone()]);
        for sc in [&busy, &quiet] {
            for _ in 0..3 {
                let (conn, _) = Connection::connect(sc).await.unwrap();
                pool.give(sc, conn).await;
            }
        }
        assert_eq!(live_settles(&busy_live, 3).await, 3);
        assert_eq!(live_settles(&quiet_live, 3).await, 3);

        go_idle_for(&pool, Duration::from_secs(300));
        let conn = pool.take(&busy).await.expect("a warm session");
        pool.give(&busy, conn).await;
        pool.tick().await;

        assert_eq!(
            live_settles(&quiet_live, 0).await,
            0,
            "the account nothing has touched for five minutes is released"
        );
        assert_eq!(
            live_settles(&busy_live, 3).await,
            3,
            "and the account a job was using a moment ago keeps every socket: \
             handing back a session that account is about to want again is the \
             mirror of the defect, not a fix for it"
        );
        assert_eq!(pool.stats.released.load(Ordering::Relaxed), 3);
    }

    /// The off switch. A NAS or seedbox that is the account's only
    /// consumer has nobody to hand the slots back to, so releasing them
    /// is pure cost - it buys a cold start for nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn releasing_can_be_turned_off_entirely() {
        let (addr, live) = counting_provider();
        let sc = policy_config(addr, None, 0);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        pool.set_release_policies(std::slice::from_ref(&sc));
        assert_eq!(pool.release_policy(&sc).expect("installed").after, None);

        for _ in 0..3 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        // Far past any timeout a policy could have set, but still inside
        // `max_idle`, which is a separate mechanism and still applies.
        go_idle_for(&pool, Duration::from_secs(3600));
        pool.tick().await;

        assert_eq!(
            pool.idle_count().await,
            3,
            "nothing may be released with the policy off"
        );
        assert_eq!(pool.stats.released.load(Ordering::Relaxed), 0);
        assert_eq!(live.load(Ordering::SeqCst), 3);
    }

    /// `max_idle` remains the ceiling on ANY held session, whatever the
    /// release policy says. It is what makes the floor safe: "keep one
    /// per server" keeps it for the rest of that session's `max_idle`,
    /// not forever, so no setting reachable here can produce the
    /// indefinite hold the whole change is meant to remove.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_floor_does_not_outlive_max_idle() {
        let (addr, live) = counting_provider();
        let sc = policy_config(addr, Some(120), 2);
        let pool = WarmPool::new(Duration::from_secs(600), 8);
        pool.set_release_policies(std::slice::from_ref(&sc));

        for _ in 0..3 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        // Age the sessions themselves past max_idle, as an hour of
        // sitting there would.
        {
            let mut idle = pool.idle.lock().await;
            for p in idle.values_mut().flatten() {
                p.parked_at = p
                    .parked_at
                    .checked_sub(Duration::from_secs(601))
                    .expect("monotonic clock older than max_idle");
            }
        }
        go_idle_for(&pool, Duration::from_secs(121));
        pool.tick().await;

        assert_eq!(
            pool.idle_count().await,
            0,
            "a floor of 2 must not exempt those two from max_idle - that would \
             turn a bounded 10-minute hold into a permanent one, which is worse \
             than the behaviour this change replaces"
        );
        assert_eq!(live_settles(&live, 0).await, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn take_on_empty_is_a_miss() {
        let srv = server().await;
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        assert!(pool.take(&srv.server_config()).await.is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn parked_connection_comes_back_alive() {
        let srv = server().await;
        let sc = srv.server_config();
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);

        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        assert_eq!(pool.idle_count().await, 1);

        let mut got = pool.take(&sc).await.expect("a parked connection");
        // Usable for real work, not merely non-null: this is the whole
        // contract the pool's worker relies on.
        got.date()
            .await
            .expect("checked-out connection still speaks NNTP");
        assert_eq!(pool.stats.hits.load(Ordering::Relaxed), 1);
        assert_eq!(pool.idle_count().await, 0);
    }

    /// The provider reaped the socket while it was parked. `take` must
    /// report a miss, not hand out a corpse - otherwise the first BODY of
    /// the next job fails and an article burns a retry it never needed.
    /// This is the case the DATE validation exists for, and it is the
    /// normal end state of any connection left idle long enough.
    ///
    /// Driven by a bare listener rather than MockServer: MockServer's
    /// `Drop` aborts only its accept loop, so an already-established
    /// connection would survive and the test would prove nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dead_parked_connection_is_reaped_not_served() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"200 mock ready\r\n").await.unwrap();
            s.flush().await.unwrap();
            s.shutdown().await.ok();
            drop(s);
            let _ = closed_tx.send(());
        });

        let sc = bare_config(addr);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        closed_rx.await.unwrap(); // the peer is definitively gone

        assert!(
            pool.take(&sc).await.is_none(),
            "must not serve a dead session"
        );
        assert_eq!(pool.stats.reaped.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.hits.load(Ordering::Relaxed), 0);
    }

    /// The nastier version of the same end state: the peer is gone but
    /// nothing told us, so the socket still accepts writes and the answer
    /// simply never arrives. A user starting a job over a path whose flows
    /// have been black-holed must not sit and wait for the whole parked
    /// fleet to time out one at a time before the first article moves.
    ///
    /// Paused clock: the validation parks on IO, so tokio auto-advances
    /// straight to whatever deadline bounds it and the test spends no real
    /// time waiting. `waited` is therefore a measurement of the deadline
    /// itself, which is the thing under test.
    #[tokio::test]
    async fn a_black_holed_parked_connection_does_not_stall_a_checkout() {
        let sc = bare_config(mute_provider());
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;

        // Only now: the connect above needs the real clock to complete.
        tokio::time::pause();
        let t0 = tokio::time::Instant::now();
        let got = pool.take(&sc).await;
        let waited = t0.elapsed();

        assert!(got.is_none(), "must not serve a black-holed session");
        assert_eq!(pool.stats.reaped.load(Ordering::Relaxed), 1);
        assert_eq!(pool.idle_count().await, 0, "and must not park it again");
        assert!(
            waited < Duration::from_secs(30),
            "a checkout against a black-holed peer waited {waited:?}: warm-pool \
             validation needs its own short deadline, not the 60 s bound every \
             other command inherits"
        );
    }

    /// A deadline PER CANDIDATE is not a bound: silence is a property of
    /// the path, so when one parked session has been black-holed the rest
    /// of that server's set is behind the same hole, and trying them one
    /// by one multiplies the deadline by `per_server` - which production
    /// builds as 64. Eight seconds becomes eight minutes, while the
    /// caller waits for a fresh connect it could have made at once.
    ///
    /// So the whole entry is condemned on the FIRST timeout. This is the
    /// half a single-connection test cannot see.
    /// Paused clock, same as its sibling above: the validation parks on
    /// IO, so tokio auto-advances to whatever deadline bounds it and
    /// `waited` measures the deadline rather than real time.
    #[tokio::test]
    async fn one_black_holed_session_condemns_the_rest_of_that_server() {
        let sc = bare_config(mute_provider());
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        for _ in 0..6 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        assert_eq!(pool.idle_count().await, 6);

        tokio::time::pause();
        let t0 = tokio::time::Instant::now();
        let got = pool.take(&sc).await;
        let waited = t0.elapsed();

        assert!(got.is_none(), "must not serve a black-holed session");
        assert!(
            waited < VALIDATE_TIMEOUT * 2,
            "six black-holed sessions cost {waited:?}: the checkout paid the \
             deadline once per candidate instead of condemning the set, which \
             is the stall the deadline was added to stop"
        );
        assert_eq!(
            pool.idle_count().await,
            0,
            "and the rest of the set must be gone, not left for the next checkout"
        );
        assert_eq!(pool.stats.reaped.load(Ordering::Relaxed), 6);
    }

    /// The other direction, and the reason the deadline is seconds rather
    /// than the 40-160 ms a warm validate measures: a provider that is
    /// merely slow is still alive, and reaping it would throw away the
    /// congestion window this whole module exists to keep. Real clock -
    /// the peer's delay has to be real to prove anything.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_but_live_provider_is_not_reaped() {
        use std::io::{Read as _, Write as _};
        /// Far beyond a healthy validate, far inside the deadline.
        const SLOW: Duration = Duration::from_millis(1500);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            s.write_all(b"200 mock ready\r\n").expect("greeting");
            s.flush().expect("flush");
            let mut buf = [0u8; 64];
            let mut first = true;
            while matches!(s.read(&mut buf), Ok(n) if n > 0) {
                if first {
                    std::thread::sleep(SLOW);
                    first = false;
                }
                if s.write_all(b"111 20260727000000\r\n").is_err() {
                    break;
                }
                let _ = s.flush();
            }
        });

        let sc = bare_config(addr);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;

        let mut got = pool
            .take(&sc)
            .await
            .expect("a slow provider is not a dead one");
        got.date()
            .await
            .expect("checked-out connection still speaks NNTP");
        assert_eq!(pool.stats.hits.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stats.reaped.load(Ordering::Relaxed), 0);
    }

    /// The keepalive doubles as the reaper, and a fleet of black-holed
    /// flows is exactly when that matters: production parks up to 64 per
    /// server. Validated one at a time against the 60 s command bound, a
    /// pass took longer than the interval it is due again in, so the
    /// reaper could never catch up while `take` went on handing out the
    /// same corpses.
    ///
    /// Paused clock again, so the pings' deadlines pass in virtual time and
    /// the test costs no real time. What is bounded is the whole pass: it
    /// must cost about ONE validation deadline for the batch, not one per
    /// connection.
    #[tokio::test]
    async fn the_keepalive_reaps_a_black_holed_fleet_inside_its_own_interval() {
        let sc = bare_config(mute_provider());
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        for _ in 0..4 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        assert_eq!(pool.idle_count().await, 4);
        // Age the batch into the keepalive's sights by hand: the pool
        // timestamps with a real monotonic clock, which no test clock moves.
        {
            let mut idle = pool.idle.lock().await;
            for p in idle.values_mut().flatten() {
                p.fresh_at = p
                    .fresh_at
                    .checked_sub(KEEPALIVE_EVERY + Duration::from_secs(1))
                    .expect("monotonic clock older than one keepalive interval");
            }
        }

        tokio::time::pause();
        let t0 = tokio::time::Instant::now();
        pool.tick().await;
        let took = t0.elapsed();

        assert_eq!(
            pool.stats.reaped.load(Ordering::Relaxed),
            4,
            "all four are dead"
        );
        assert_eq!(pool.idle_count().await, 0, "nothing dead may stay parked");
        assert!(
            took < VALIDATE_TIMEOUT * 2,
            "one keepalive pass over 4 black-holed sessions took {took:?}: it \
             must bound its pings and run them together, or a pool of 64 can \
             never be reaped inside the {KEEPALIVE_EVERY:?} the tick is due \
             again in"
        );
    }

    /// NP-12: a session out of the map for its keepalive ping is still
    /// parked as far as the reserve's floor is concerned. Counted as zero
    /// for the whole ping (up to `VALIDATE_TIMEOUT`), the reserve read a
    /// shortfall and dialled duplicates on top.
    #[tokio::test]
    async fn a_session_mid_keepalive_still_counts_as_parked() {
        let sc = bare_config(mute_provider());
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        for _ in 0..2 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        {
            let mut idle = pool.idle.lock().await;
            for p in idle.values_mut().flatten() {
                p.fresh_at = p
                    .fresh_at
                    .checked_sub(KEEPALIVE_EVERY + Duration::from_secs(1))
                    .expect("monotonic clock older than one keepalive interval");
            }
        }
        tokio::time::pause();
        let p2 = pool.clone();
        let tick = tokio::spawn(async move { p2.tick().await });
        // Let the tick take both out of the map and start pinging.
        for _ in 0..50 {
            tokio::task::yield_now().await;
            if pool.in_ping.lock_ok().values().sum::<usize>() == 2 {
                break;
            }
        }
        assert_eq!(pool.idle_count().await, 0, "both are out being pinged");
        assert_eq!(
            pool.parked_for(&sc).await,
            2,
            "a session mid-ping is still on the floor"
        );
        tick.await.unwrap();
        assert_eq!(pool.parked_for(&sc).await, 0, "both were dead");
        assert!(pool.in_ping.lock_ok().is_empty(), "every count given back");
    }

    /// NP-12: a pinged session goes back at its PARKED position, so the
    /// map stays oldest-first - the order the release trims by and `take`
    /// pops against.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pinged_session_goes_back_in_parked_order() {
        let srv = server().await;
        let sc = srv.server_config();
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        for _ in 0..2 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Age only the OLDER one into the keepalive's sights.
        {
            let mut idle = pool.idle.lock().await;
            let v = idle.values_mut().next().unwrap();
            assert!(v[0].parked_at < v[1].parked_at);
            v[0].fresh_at = v[0]
                .fresh_at
                .checked_sub(KEEPALIVE_EVERY + Duration::from_secs(1))
                .unwrap();
        }
        pool.tick().await;
        let idle = pool.idle.lock().await;
        let v = idle.values().next().unwrap();
        assert_eq!(v.len(), 2, "the pinged one answered and came back");
        assert!(
            v[0].parked_at <= v[1].parked_at,
            "oldest first, the pinged one included"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn per_server_cap_evicts_the_surplus() {
        let srv = server().await;
        let sc = srv.server_config();
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 2);
        for _ in 0..4 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        assert_eq!(pool.idle_count().await, 2, "capped at per_server");
        assert_eq!(pool.stats.evicted.load(Ordering::Relaxed), 2);
    }

    /// Credentials are part of the identity. A session authenticated as
    /// the OLD user must never be handed out after the config changes,
    /// which would silently keep downloading on a replaced account.
    #[tokio::test(flavor = "multi_thread")]
    async fn changed_credentials_do_not_match_a_parked_session() {
        let srv = server().await;
        let sc = srv.server_config();
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;

        let mut other = sc.clone();
        other.username = Some("someone-else".into());
        assert!(
            pool.take(&other).await.is_none(),
            "different account, different pool"
        );
        // The original entry is untouched.
        assert!(pool.take(&sc).await.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn config_reconciliation_reaps_removed_sessions_but_keeps_valid_ones() {
        let srv = server().await;
        let sc = srv.server_config();
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        for _ in 0..2 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }

        pool.retain_servers(std::slice::from_ref(&sc)).await;
        assert!(
            pool.take(&sc).await.is_some(),
            "a still-configured session survives reconciliation"
        );

        pool.retain_servers(&[]).await;
        assert_eq!(pool.idle_count().await, 0);
        assert!(
            pool.take(&sc).await.is_none(),
            "a removed server cannot leave an idle session behind"
        );
    }

    /// The invalidation gap `clear` alone cannot close: a checkout takes
    /// its candidate OUT of the map before validating it, so for the
    /// length of one DATE round-trip that session exists nowhere `clear`
    /// can reach it. Without the generation fence the DATE simply
    /// succeeds and the checkout hands back a session that the config
    /// change was supposed to have destroyed - authenticated as the old
    /// user, or bound to a source address that is gone.
    ///
    /// Deterministic, not timed: the fake provider tells us when the DATE
    /// has arrived and does not answer until we say so, so the
    /// invalidation is guaranteed to land inside the window.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_checkout_crossing_an_invalidation_is_not_handed_back() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (asked_tx, asked_rx) = tokio::sync::oneshot::channel();
        let (answer_tx, answer_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"200 mock ready\r\n").await.unwrap();
            // Wait for the validation command itself, so "the checkout is
            // mid-flight" is an observed fact rather than a sleep.
            let mut seen = Vec::new();
            let mut buf = [0u8; 64];
            while !seen.windows(4).any(|w| w == b"DATE") {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let _ = asked_tx.send(());
            let _ = answer_rx.await;
            // A perfectly healthy answer. The session is not dead; it is
            // superseded, which is the whole point.
            let _ = s.write_all(b"111 20260727000000\r\n").await;
            let _ = s.flush().await;
            // Hold the socket open until the test drops us.
            std::future::pending::<()>().await;
        });

        let sc = bare_config(addr);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;

        let checkout = {
            let pool = pool.clone();
            let sc = sc.clone();
            tokio::spawn(async move { pool.take(&sc).await })
        };
        asked_rx.await.expect("the checkout must reach its DATE");
        // The config changed while that DATE was in flight.
        pool.clear().await;
        answer_tx.send(()).unwrap();

        assert!(
            checkout.await.unwrap().is_none(),
            "a session invalidated mid-checkout must not be served, however \
             well it answered"
        );
        assert_eq!(pool.stats.hits.load(Ordering::Relaxed), 0);
    }

    /// End to end, and the reason the whole module exists: run two jobs
    /// back to back through the real pool with a shared WarmPool, and the
    /// SECOND job must open no new TCP connections at all.
    ///
    /// Asserted on the mock's `accepted` counter rather than on timing,
    /// because the win this buys - five saved round-trips, a skipped TLS
    /// handshake and an already-open congestion window - is invisible over
    /// loopback where the RTT is ~0. Connection count is the thing that
    /// actually changed; the latency follows from it on a real path.
    ///
    /// The second job is sized to what the first job actually PARKED,
    /// which is not the same as its `connections` budget. A worker whose
    /// siblings have already emptied the queue returns at the `pending ==
    /// 0` guard without ever dialling, so a job opens only as many
    /// connections as its work needed - and under load a starved fleet
    /// degenerates to one busy worker, so a three-connection job routinely
    /// parks one. Letting the second job out-demand the parked set does
    /// not test the pool: the surplus workers find it empty and correctly
    /// dial, which is a cache miss behaving exactly as designed. Reading
    /// `idle_count` as the second job's budget makes the premise a
    /// measured fact instead of a timing accident. (This is why the test
    /// was load-flaky on Windows: the `> 0` check it used to make passed
    /// on a pool of one while three workers went looking.)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_job_opens_no_new_connections() {
        use crate::pool::{ArticleReq, FetchOutcome, PoolConfig, fetch_all_multi};

        let mut articles = std::collections::HashMap::new();
        let data: Vec<u8> = (0..40_000u32).map(|i| i as u8).collect();
        let segs = crate::mock::make_file_articles("w.bin", &data, 8_000, "warm", &mut articles);
        let srv = MockServer::start(articles, Chaos::default()).await;
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);

        let run = |pool: Arc<WarmPool>, connections: usize| {
            let sc = srv.server_config();
            let reqs: Vec<ArticleReq> = segs
                .iter()
                .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
                .collect();
            let n = reqs.len();
            async move {
                let cfg = PoolConfig {
                    connections,
                    ramp_delay: Duration::from_millis(0),
                    warm: Some(pool),
                    ..PoolConfig::default()
                };
                let servers = vec![(sc, cfg)];
                let (tx, mut rx) = tokio::sync::mpsc::channel(64);
                let fetch = tokio::spawn(async move { fetch_all_multi(&servers, reqs, tx).await });
                let mut done = 0usize;
                while let Some(o) = rx.recv().await {
                    if matches!(o, FetchOutcome::Done { .. }) {
                        done += 1;
                    }
                }
                fetch.await.unwrap();
                assert_eq!(done, n, "every article fetched");
            }
        };

        run(pool.clone(), 3).await;
        let after_first = srv.accepted.load(Ordering::Relaxed);
        let misses_after_first = pool.stats.misses.load(Ordering::Relaxed);
        assert!(after_first > 0, "the first job must actually connect");
        let parked = pool.idle_count().await;
        assert!(parked > 0, "the first job must park its connections");

        run(pool.clone(), parked).await;
        assert_eq!(
            srv.accepted.load(Ordering::Relaxed),
            after_first,
            "the second job must reuse parked connections, not dial again"
        );
        // The same statement in the pool's own words, and the one that
        // names the mechanism when it breaks: a worker records a miss on
        // exactly the path that goes on to dial.
        assert_eq!(
            pool.stats.misses.load(Ordering::Relaxed),
            misses_after_first,
            "the second job must not record a single cache miss"
        );
        assert!(pool.stats.hits.load(Ordering::Relaxed) > 0);
    }

    /// A worker claims a parked connection BEFORE the ramp - deliberately,
    /// so a reuse pays no ramp latency - and only then discovers whether
    /// there is any work left for it. When there is not, the session it is
    /// holding is drained and freshly validated, and it must go back in the
    /// pool: dropping it made the pool shrink every time a fleet outran its
    /// work, which is precisely what a loaded machine does to it. Six
    /// back-to-back jobs eroded three parked connections to two, and the
    /// fourth job dialled again with a hit on every single claim.
    ///
    /// Driven by a job with NOTHING to fetch, which is the same state a
    /// straggler wakes into and needs no timing to arrange: every worker
    /// claims, finds `pending == 0`, and retires.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_worker_that_finds_no_work_returns_its_claim_to_the_pool() {
        use crate::pool::{ArticleReq, PoolConfig, fetch_all_multi};

        let srv = server().await;
        let sc = srv.server_config();
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        for _ in 0..3 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        let dialed = srv.accepted.load(Ordering::Relaxed);

        let cfg = PoolConfig {
            connections: 3,
            ramp_delay: Duration::from_millis(0),
            warm: Some(pool.clone()),
            ..PoolConfig::default()
        };
        let servers = vec![(sc.clone(), cfg)];
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let fetch =
            tokio::spawn(
                async move { fetch_all_multi(&servers, Vec::<ArticleReq>::new(), tx).await },
            );
        while rx.recv().await.is_some() {}
        fetch.await.unwrap();

        assert_eq!(
            pool.idle_count().await,
            3,
            "a claim the run had no work for must be parked again, not closed - \
             the warm pool exists to keep these sessions, not to spend them"
        );
        assert_eq!(
            srv.accepted.load(Ordering::Relaxed),
            dialed,
            "and nothing may have been dialled to replace them"
        );
        // Still usable, not merely counted: a re-parked claim has to be a
        // live session or the next job's checkout reaps it right back out.
        let mut got = pool.take(&sc).await.expect("a re-parked claim");
        got.date()
            .await
            .expect("re-parked connection still speaks NNTP");
    }

    /// The goodbye half of the same argument the batched ping makes above.
    /// `quit` is bounded at 500 ms, so a set of black-holed sessions closed
    /// one at a time costs that PER SESSION: measured 8.0 s for 16, linear.
    /// Production parks 64 per server, so one server was 32 s and a
    /// six-server config over three minutes - and `retain_servers`, which
    /// runs this same drain, is awaited on the way into EVERY daemon job,
    /// so a credential change stalled the next download's first byte.
    ///
    /// Real clock, and a mute peer so every goodbye costs the full bound:
    /// what is under test is that the batch costs ONE of them, not N.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_fleet_of_goodbyes_costs_one_bound_not_one_each() {
        const N: usize = 12;
        let sc = bare_config(mute_provider());
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 64);
        for _ in 0..N {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        assert_eq!(pool.idle_count().await, N);

        let t0 = std::time::Instant::now();
        pool.clear().await;
        let took = t0.elapsed();

        assert_eq!(pool.idle_count().await, 0, "clear must close everything");
        // One 500 ms bound plus slack, against N x 500 ms = 6 s serially.
        assert!(
            took < Duration::from_millis(2500),
            "closing {N} black-holed sessions took {took:?}: the goodbyes must \
             run together, or a 64-per-server pool spends half a minute per \
             server saying them - on the path a config reload blocks"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn clear_closes_everything() {
        let srv = server().await;
        let sc = srv.server_config();
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        for _ in 0..3 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        pool.clear().await;
        assert_eq!(pool.idle_count().await, 0);
        assert!(pool.take(&sc).await.is_none());
    }

    /// "Go offline" has to STAY offline.
    ///
    /// `clear` on its own is a one-shot drain, and the job it is racing
    /// parks by design: a graceful pause winds the fleet down through
    /// the pool's drained exits, which hand every connection to `give`.
    /// Those workers finish their in-flight windows over the following
    /// seconds, i.e. after the drain, so an ungated `give` refills the
    /// pool the operator just emptied - up to `MAX_PER_SERVER` sessions
    /// per server, kept alive by the keepalive tick, while the UI and
    /// `/api?mode=queue` both say offline. Against a provider that caps
    /// concurrent source IPs that is the operator's other machine still
    /// locked out minutes after they asked for the account back.
    ///
    /// Asserted at the PROVIDER, not in the map: bookkeeping that says
    /// zero while the sockets are ESTABLISHED is exactly the failure.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_closed_pool_refuses_the_parks_that_land_after_the_drain() {
        let (addr, live) = counting_provider();
        let sc = bare_config(addr);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);

        // A job's fleet, parked and warm.
        for _ in 0..3 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        assert_eq!(
            live_settles(&live, 3).await,
            3,
            "the provider sees the fleet"
        );

        // The operator goes offline: close first, then drain.
        pool.set_accepting(false);
        pool.clear().await;
        assert_eq!(pool.idle_count().await, 0);
        assert_eq!(
            live_settles(&live, 0).await,
            0,
            "the drain hangs up what it drained"
        );

        // The workers still winding down now reach their drained exit
        // and park, well after the drain ran.
        for _ in 0..3 {
            let (conn, _) = Connection::connect(&sc).await.unwrap();
            pool.give(&sc, conn).await;
        }
        assert_eq!(
            pool.idle_count().await,
            0,
            "a park that landed after the pool closed was accepted: offline drained \
             the pool and the tail of the job filled it straight back up"
        );
        assert_eq!(
            live_settles(&live, 0).await,
            0,
            "a refused park must QUIT, not drop: a socket closed without a goodbye \
             is the same occupancy against a provider counting sessions"
        );
        assert!(
            pool.take(&sc).await.is_none(),
            "and nothing may be handed back out"
        );
    }

    /// The same thing under the shape it actually happens in: parks
    /// racing the drain rather than following it politely. A `give` that
    /// passed the flag check and then waited on the map lock must not
    /// slip past the `clear` that took the lock first, which is why the
    /// flag is checked again with the lock held.
    #[tokio::test(flavor = "multi_thread")]
    async fn parks_racing_the_drain_do_not_survive_it() {
        let (addr, live) = counting_provider();
        let sc = bare_config(addr);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, MAX_PER_SERVER);

        // Connect first, park later: the connections exist while the
        // pool is still open, exactly like a draining fleet's.
        let mut conns = Vec::new();
        for _ in 0..8 {
            conns.push(Connection::connect(&sc).await.unwrap().0);
        }
        assert_eq!(live_settles(&live, 8).await, 8);

        pool.set_accepting(false);
        let mut parks = tokio::task::JoinSet::new();
        for conn in conns {
            let (pool, sc) = (pool.clone(), sc.clone());
            parks.spawn(async move { pool.give(&sc, conn).await });
        }
        pool.clear().await;
        while parks.join_next().await.is_some() {}

        assert_eq!(
            pool.idle_count().await,
            0,
            "a racing park outlived the drain"
        );
        assert_eq!(live_settles(&live, 0).await, 0, "and left its socket open");
    }

    /// The load-bearing half of the fix, and the regression nobody would
    /// report: a flag left down kills pooling silently forever after.
    /// Jobs still succeed, they just pay the cold start again, so this
    /// only ever surfaces as a benchmark regression.
    ///
    /// Also pins that a rejected park does not count as "a job using
    /// this account" - it must not reset the idle-release clock for
    /// whatever else is parked.
    #[tokio::test(flavor = "multi_thread")]
    async fn coming_back_online_restores_pooling() {
        let (addr, live) = counting_provider();
        let sc = bare_config(addr);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);

        pool.set_accepting(false);
        go_idle_for(&pool, Duration::from_secs(100));
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        assert_eq!(pool.idle_count().await, 0, "closed means closed");
        assert!(
            pool.idle_for() >= Duration::from_secs(100),
            "a refused park is not a job touching this account, so it must not \
             restart the idle-release clock for whatever is still parked"
        );

        pool.set_accepting(true);
        assert!(pool.accepting());
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        assert_eq!(pool.idle_count().await, 1, "online must park again");
        assert_eq!(live_settles(&live, 1).await, 1);
        let mut got = pool.take(&sc).await.expect("and hand it back out");
        got.date()
            .await
            .expect("a reopened pool's session still speaks NNTP");
    }

    /// A config change is not an offline switch. `clear` and
    /// `retain_servers` exist to drop superseded sessions, and if either
    /// latched the flag a saved password would leave the pool dead until
    /// the next offline/online round trip.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_config_change_does_not_close_the_pool() {
        let srv = server().await;
        let sc = srv.server_config();
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 4);
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;

        pool.clear().await;
        assert!(
            pool.accepting(),
            "clear is a config-change tool, not an off switch"
        );
        pool.retain_servers(std::slice::from_ref(&sc)).await;
        assert!(pool.accepting());

        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        assert_eq!(
            pool.idle_count().await,
            1,
            "pooling must survive a config reload"
        );
    }

    /// A background dialler's park must NOT restart the idle-release
    /// clock - the semantics decided for TODO 313 item 8's standing
    /// reserve, and the sharpest statement of what that clock measures:
    /// time since a JOB carried traffic on this account, never time
    /// since anything last touched a slot.
    ///
    /// The scenario is the deterministic one, which needs no provider
    /// misbehaviour: `max_idle` is stamped from `parked_at` and no
    /// keepalive refreshes it, so an `idle_release_secs` set above it
    /// (supported - the floor is 60 s and there is no ceiling) evicts the
    /// reserve's sessions before the trim is ever due, the reserve
    /// redials inside 15 s, and if that park touched, the operator's
    /// "hang up when I am not downloading" could never fire once for the
    /// life of the daemon. `last_activity` is POOL-WIDE while the
    /// policies are per key, so it would defer every OTHER server's
    /// release too.
    ///
    /// Pinned on the SOCKETS for the reason the headline release test
    /// gives: internal state is not what an address-capped provider
    /// counts. `a_job_park_does_restart_the_idle_release_clock` is this
    /// test's control arm - the two readings must stay different.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_spare_park_does_not_restart_the_idle_release_clock() {
        let (addr, live) = counting_provider();
        let sc = policy_config(addr, Some(300), 0);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        pool.set_release_policies(std::slice::from_ref(&sc));

        // A job parked one and left, nearly five minutes ago.
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        go_idle_for(&pool, Duration::from_secs(299));

        // The reserve refills its floor inside the window - which is the
        // only window it dials in, since it stands down on this same
        // reading once the timeout is reached.
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give_spare(&sc, conn).await;
        assert_eq!(
            pool.idle_count().await,
            2,
            "the spare is parked, not closed"
        );
        assert!(
            pool.idle_for() >= Duration::from_secs(299),
            "a park no job asked for is not a job using this account, so it must \
             not restart the idle-release clock for the whole pool"
        );

        // Two more seconds, and the pool is past its timeout - on the
        // clock it would have had with no reserve at all.
        go_idle_for(&pool, Duration::from_secs(2));
        pool.tick().await;

        assert_eq!(pool.idle_count().await, 0);
        assert_eq!(pool.stats.released.load(Ordering::Relaxed), 2);
        assert_eq!(
            live_settles(&live, 0).await,
            0,
            "a reserve refilling itself deferred the release forever: the account \
             is still locked to this host's IP, which is what the trim exists to end"
        );
    }

    /// The control arm for the test above, and the half that must not be
    /// "fixed" by making every park non-touching: a JOB's park DOES
    /// restart the clock. Measuring only checkouts would call a pool idle
    /// in the middle of the job that just filled it, and releasing a
    /// session a provider counts and then redialling it is worse than
    /// holding it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_job_park_does_restart_the_idle_release_clock() {
        let (addr, live) = counting_provider();
        let sc = policy_config(addr, Some(300), 0);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        pool.set_release_policies(std::slice::from_ref(&sc));

        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        go_idle_for(&pool, Duration::from_secs(299));

        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        assert!(
            pool.idle_for() < Duration::from_secs(10),
            "a job parking a drained session IS the job using this account"
        );

        go_idle_for(&pool, Duration::from_secs(2));
        pool.tick().await;

        assert_eq!(
            pool.idle_count().await,
            2,
            "a pool a job was using two seconds ago is not idle"
        );
        assert_eq!(pool.stats.released.load(Ordering::Relaxed), 0);
        assert_eq!(live_settles(&live, 2).await, 2);
    }

    /// A provider that answers DATE and counts the QUITs it is sent.
    /// `counting_provider` cannot tell a goodbye from a bare drop - both
    /// close the socket - and that difference is what this measures.
    fn quit_counting_provider() -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        quit_counting_provider_slow(Duration::ZERO)
    }

    /// [`quit_counting_provider`] answering every DATE `delay` late, so a
    /// test can act while a probe is out on the wire.
    fn quit_counting_provider_slow(
        delay: Duration,
    ) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, BufReader, Write as _};
        use std::sync::atomic::AtomicUsize;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let quits = Arc::new(AtomicUsize::new(0));
        let counter = quits.clone();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = listener.accept() {
                let quits = counter.clone();
                std::thread::spawn(move || {
                    let _ = s.write_all(b"200 mock ready\r\n");
                    let mut reader = BufReader::new(s.try_clone().expect("dup"));
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        if line.to_ascii_uppercase().starts_with("QUIT") {
                            quits.fetch_add(1, Ordering::SeqCst);
                            let _ = s.write_all(b"205 bye\r\n");
                            break;
                        }
                        std::thread::sleep(delay);
                        if s.write_all(b"111 20260731000000\r\n").is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, quits)
    }

    /// Gemini 14 Oct sweep L4: a parked session whose DATE crossed a
    /// generation bump (`clear` / `retain_servers` while it was out of
    /// the map) answers fine and is superseded. Both `take` and the
    /// keepalive `tick` used to DROP it, which a provider counting
    /// sessions rather than FINs holds against the account cap until
    /// its idle timeout - the occupancy every other exit in this module
    /// QUITs to give back.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_superseded_session_says_goodbye() {
        let (addr, quits) = quit_counting_provider();
        let sc = bare_config(addr);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);

        // `take`: parked, then the generation moves under it.
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        pool.generation.fetch_add(1, Ordering::AcqRel);
        assert!(
            pool.take(&sc).await.is_none(),
            "superseded, never handed out"
        );
        assert_eq!(live_settles(&quits, 1).await, 1, "take dropped it unQUIT");

        // `tick`: due a keepalive, and superseded while it pings.
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        for p in pool.idle.lock().await.values_mut().flatten() {
            p.fresh_at -= KEEPALIVE_EVERY;
        }
        pool.generation.fetch_add(1, Ordering::AcqRel);
        pool.tick().await;
        assert_eq!(pool.idle_count().await, 0);
        assert_eq!(live_settles(&quits, 2).await, 2, "tick dropped it unQUIT");
    }

    /// Sweep 9 Nov 2026 (C): the keepalive's generation check ran BEFORE
    /// it took the map lock, and `clear` moves the generation UNDER that
    /// lock. A `clear` landing between the two drained the map behind a
    /// check that had already passed, and the tick then put the
    /// superseded session back into the fresh map. Driven here exactly:
    /// the DATE is held out, the test takes the lock the way `clear`
    /// does across the moment it answers, and moves the generation
    /// before letting go.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_keepalive_crossing_a_clear_does_not_put_its_session_back() {
        let (addr, quits) = quit_counting_provider_slow(Duration::from_millis(1000));
        let sc = bare_config(addr);
        let pool = WarmPool::new(DEFAULT_MAX_IDLE, 8);
        let (conn, _) = Connection::connect(&sc).await.unwrap();
        pool.give(&sc, conn).await;
        for p in pool.idle.lock().await.values_mut().flatten() {
            p.fresh_at -= KEEPALIVE_EVERY;
        }
        let ticker = {
            let pool = pool.clone();
            tokio::spawn(async move { pool.tick().await })
        };
        // The tick has taken the session out to ping it.
        for _ in 0..200 {
            if pool.idle_count().await == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(pool.idle_count().await, 0, "the keepalive took it out");
        // `clear`, stretched across the DATE's answer: lock, wait for the
        // answer to land, supersede, release.
        let idle = pool.idle.lock().await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        pool.generation.fetch_add(1, Ordering::AcqRel);
        drop(idle);
        ticker.await.unwrap();
        assert_eq!(
            pool.idle_count().await,
            0,
            "a session superseded while it pinged must not go back in the map"
        );
        assert_eq!(live_settles(&quits, 1).await, 1, "and it says goodbye");
    }

    /// A sharded run must leave nothing in the pool that the next job's
    /// checkout cannot use.
    ///
    /// `pool::fetch_all_sharded` drives each shard's workers on a tokio
    /// runtime of its own and drops that runtime when the run returns,
    /// and a tokio socket belongs to the I/O driver of the runtime it was
    /// dialled on: once that driver is shut down, every read and write on
    /// the socket fails with "A Tokio 1.x context was found, but it is
    /// being shutdown", whichever runtime is asking. So a session a shard
    /// DIALLED and then parked is dead on arrival - the next job's DATE
    /// fails, it is reaped as a corpse and dialled again, and on a box big
    /// enough to shard (`get::default_shard_count`) the warm pool did
    /// nothing at all, silently.
    ///
    /// The other half is pinned too: a session the run TOOK out of the
    /// pool was dialled on the pool owner's long-lived runtime, outlives
    /// the shards, and must still go back, or a sharded job would spend
    /// the standing reserve's sessions instead of returning them.
    ///
    /// Plain `#[test]`: the sharded fetch is a blocking call that builds
    /// its own runtimes, so the "daemon" runtime here is built by hand
    /// and the fetch runs on the test thread, as `spawn_blocking` runs it
    /// in production.
    #[test]
    fn a_sharded_run_parks_only_sessions_that_outlive_its_runtimes() {
        use crate::pool::{ArticleReq, FetchOutcome, PoolConfig, fetch_all_sharded};

        let home = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the long-lived runtime");
        let mut articles = HashMap::new();
        let data: Vec<u8> = (0..160_000u32).map(|i| i as u8).collect();
        let segs = crate::mock::make_file_articles("s.bin", &data, 4_000, "shard", &mut articles);
        // A little latency per response keeps every worker busy long
        // enough to need a session, so the shards really do dial.
        let chaos = Chaos {
            delay_ms: 5,
            ..Chaos::default()
        };
        let (srv, pool) = home.block_on(async {
            (
                MockServer::start(articles, chaos).await,
                WarmPool::new(DEFAULT_MAX_IDLE, 16),
            )
        });
        let sc = srv.server_config();
        home.block_on(async {
            for _ in 0..2 {
                let (c, _) = Connection::connect(&sc)
                    .await
                    .expect("dial on the home runtime");
                pool.give(&sc, c).await;
            }
        });
        let accepted_before = srv.accepted.load(Ordering::Relaxed);

        let reqs: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        let n = reqs.len();
        let cfg = PoolConfig {
            connections: 6,
            ramp_delay: Duration::from_millis(0),
            warm: Some(pool.clone()),
            ..PoolConfig::default()
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
        let drain = home.spawn(async move {
            let mut done = 0usize;
            while let Some(o) = rx.recv().await {
                if matches!(o, FetchOutcome::Done { .. }) {
                    done += 1;
                }
            }
            done
        });
        fetch_all_sharded(vec![(sc.clone(), cfg)], reqs, tx, 2, None);
        let done = home.block_on(drain).expect("drain task");
        assert_eq!(done, n, "every article fetched");
        assert!(
            srv.accepted.load(Ordering::Relaxed) > accepted_before,
            "premise: the shards dialled sessions of their own"
        );

        home.block_on(async {
            let parked = pool.idle_count().await;
            let reaped_before = pool.stats.reaped.load(Ordering::Relaxed);
            let mut usable = 0usize;
            while let Some(mut c) = pool.take(&sc).await {
                c.date().await.expect("a checked-out session speaks NNTP");
                usable += 1;
            }
            assert_eq!(
                pool.stats.reaped.load(Ordering::Relaxed),
                reaped_before,
                "a sharded run parked {parked} session(s) and only {usable} passed \
                 checkout: the rest were dialled on a shard runtime that no longer exists"
            );
            assert!(
                usable >= 1,
                "the sessions the run took from the pool must go back to it"
            );
        });
    }
}
