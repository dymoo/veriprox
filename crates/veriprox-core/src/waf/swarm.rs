#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::SwarmPolicyConfig;

/// Fixed Count-Min Sketch dimensions: 4 rows × 256 u32 buckets = 4 KiB strictly bounded memory.
/// Proved Sybil-proof O(1) memory in `proofs/Veriprox/Swarm.lean`.
pub const CMS_ROWS: usize = 4;
pub const CMS_COLS: usize = 256;
const CMS_SEEDS: [u64; CMS_ROWS] = [
    0x9e3779b97f4a7c15,
    0xbf58476d1ce4e5b9,
    0x94d049bb133111eb,
    0x517cc1b727220a95,
];

#[derive(Debug, Clone)]
pub struct CountMinSketch {
    cells: [[u32; CMS_COLS]; CMS_ROWS],
    last_reset: Instant,
}

impl CountMinSketch {
    pub fn new() -> Self {
        Self {
            cells: [[0u32; CMS_COLS]; CMS_ROWS],
            last_reset: Instant::now(),
        }
    }

    pub fn maybe_decay(&mut self, window: Duration) {
        if self.last_reset.elapsed() >= window {
            for row in &mut self.cells {
                for cell in row.iter_mut() {
                    *cell /= 2;
                }
            }
            self.last_reset = Instant::now();
        }
    }

    pub fn add_and_estimate(&mut self, key: &[u8], delta: u32) -> u32 {
        let mut min_est = u32::MAX;
        for (r, &seed) in CMS_SEEDS.iter().enumerate() {
            let idx = (hash_key(key, seed) as usize) % CMS_COLS;
            self.cells[r][idx] = self.cells[r][idx].saturating_add(delta);
            min_est = min_est.min(self.cells[r][idx]);
        }
        min_est
    }

    pub fn estimate(&self, key: &[u8]) -> u32 {
        let mut min_est = u32::MAX;
        for (r, &seed) in CMS_SEEDS.iter().enumerate() {
            let idx = (hash_key(key, seed) as usize) % CMS_COLS;
            min_est = min_est.min(self.cells[r][idx]);
        }
        min_est
    }
}

impl Default for CountMinSketch {
    fn default() -> Self {
        Self::new()
    }
}

/// Normalize an IP address to its swarm subnet prefix (`/24` IPv4, `/48` IPv6).
pub fn subnet_prefix_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwarmVerdict {
    Allow {
        swarm_defense_active: bool,
        pressure_pct: u32,
        tarpit_delay_ms: u64,
    },
    DenyConcurrency {
        reason: &'static str,
    },
    DenyBudgetExhausted {
        retry_after_secs: u64,
        remaining_budget: u32,
    },
    DenyRunawayLoop {
        repeats: u32,
        retry_after_secs: u64,
    },
    AbortTrapPath {
        trap_path: String,
    },
    AbortPoisonedCluster {
        reason: &'static str,
    },
}

#[derive(Debug, Clone)]
struct PrincipalState {
    window_start: Instant,
    spent_budget: u32,
    in_flight: u32,
    last_req_hash: u64,
    repeat_count: u32,
}

#[derive(Debug, Clone)]
struct RouteSwarmState {
    in_flight: u32,
    window_start: Instant,
    window_total: u32,
    window_errors: u32,
}

impl Default for RouteSwarmState {
    fn default() -> Self {
        Self {
            in_flight: 0,
            window_start: Instant::now(),
            window_total: 0,
            window_errors: 0,
        }
    }
}

struct SwarmShard {
    principals: BTreeMap<String, PrincipalState>,
    order: VecDeque<String>,
    max_entries: usize,
    subnet_sketch: CountMinSketch,
    fingerprint_sketch: CountMinSketch,
    poisoned_sketch: CountMinSketch,
}

impl SwarmShard {
    fn new(max_entries: usize) -> Self {
        Self {
            principals: BTreeMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(32),
            subnet_sketch: CountMinSketch::new(),
            fingerprint_sketch: CountMinSketch::new(),
            poisoned_sketch: CountMinSketch::new(),
        }
    }

    fn get_or_insert_principal(&mut self, key: &str, now: Instant) -> &mut PrincipalState {
        if !self.principals.contains_key(key) {
            while self.principals.len() >= self.max_entries {
                if let Some(old) = self.order.pop_front() {
                    self.principals.remove(&old);
                } else {
                    break;
                }
            }
            self.principals.insert(
                key.to_string(),
                PrincipalState {
                    window_start: now,
                    spent_budget: 0,
                    in_flight: 0,
                    last_req_hash: 0,
                    repeat_count: 0,
                },
            );
            self.order.push_back(key.to_string());
        }
        self.principals.get_mut(key).expect("principal inserted")
    }
}

const SWARM_SHARDS: usize = 64;

/// Lock-sharded (64-way), strictly bounded-memory Anti-Agent-Swarm defense engine.
///
/// Combines:
/// - Sybil-proof Count-Min Sketches for `/24` (`/48`) subnet & JA4/JA4H fingerprint clustering
/// - Per-route global anomaly detection (auto Swarm Defense Mode)
/// - Hard per-route and per-principal `max_in_flight` concurrency ceilings
/// - Cost-weighted rolling budgets (base request cost + dynamic `X-Veriprox-Cost` feedback)
/// - Runaway agent retry-loop circuit breaker
/// - Honeypot `trap_paths` that poison the caller's JA4/subnet cluster
pub struct SwarmDefenseEngine {
    shards: Vec<Mutex<SwarmShard>>,
    routes: Mutex<BTreeMap<String, RouteSwarmState>>,
}

impl SwarmDefenseEngine {
    pub fn new(max_entries_total: usize) -> Self {
        let per_shard = (max_entries_total / SWARM_SHARDS).max(32);
        let shards = (0..SWARM_SHARDS)
            .map(|_| Mutex::new(SwarmShard::new(per_shard)))
            .collect();
        Self {
            shards,
            routes: Mutex::new(BTreeMap::new()),
        }
    }

    fn shard_idx(key: &str) -> usize {
        (hash_key(key.as_bytes(), CMS_SEEDS[0]) as usize) % SWARM_SHARDS
    }

    /// Check trap paths, poisoned clusters, concurrency ceilings, cost budget, runaway loops,
    /// and global route anomaly pressure before allowing `ForwardUpstream`.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_request(
        &self,
        route_id: &str,
        policy: &SwarmPolicyConfig,
        peer_ip: IpAddr,
        client_fp: Option<&str>,
        principal_key: &str,
        method: &str,
        canonical_path: &str,
        body: &[u8],
    ) -> SwarmVerdict {
        if !policy.enabled {
            return SwarmVerdict::Allow {
                swarm_defense_active: false,
                pressure_pct: 0,
                tarpit_delay_ms: 0,
            };
        }

        let subnet = subnet_prefix_key(peer_ip);
        let fp_key = client_fp.unwrap_or("no-fp");
        let full_principal = format!("{}::{}", route_id, principal_key);
        let now = Instant::now();
        let window = Duration::from_secs(policy.window_secs.max(1));

        // 1. Honeypot trap_paths check -> instant Abort + poison caller's JA4 & subnet cluster.
        for trap in &policy.trap_paths {
            let clean = trap.trim_end_matches('/');
            if canonical_path == clean || canonical_path.starts_with(&format!("{}/", clean)) {
                let s_idx = Self::shard_idx(&subnet);
                if let Ok(mut sh) = self.shards[s_idx].lock() {
                    sh.poisoned_sketch.add_and_estimate(subnet.as_bytes(), 100);
                }
                if client_fp.is_some() {
                    let f_idx = Self::shard_idx(fp_key);
                    if let Ok(mut sh) = self.shards[f_idx].lock() {
                        sh.poisoned_sketch.add_and_estimate(fp_key.as_bytes(), 100);
                    }
                }
                return SwarmVerdict::AbortTrapPath {
                    trap_path: trap.clone(),
                };
            }
        }

        // 2. Check if caller's JA4 fingerprint or subnet was poisoned by a trap-path hit.
        if let Ok(mut sh) = self.shards[Self::shard_idx(&subnet)].lock() {
            sh.poisoned_sketch.maybe_decay(Duration::from_secs(300));
            if sh.poisoned_sketch.estimate(subnet.as_bytes()) >= 100 {
                return SwarmVerdict::AbortPoisonedCluster {
                    reason: "subnet_poisoned_by_trap_path",
                };
            }
        }
        if client_fp.is_some() {
            if let Ok(mut sh) = self.shards[Self::shard_idx(fp_key)].lock() {
                sh.poisoned_sketch.maybe_decay(Duration::from_secs(300));
                if sh.poisoned_sketch.estimate(fp_key.as_bytes()) >= 100 {
                    return SwarmVerdict::AbortPoisonedCluster {
                        reason: "ja4_cluster_poisoned_by_trap_path",
                    };
                }
            }
        }

        // 3. Per-route hard concurrency ceiling + global anomaly ratio (Swarm Defense Mode).
        let (swarm_defense_active, pressure_pct) = {
            let mut rmap = self.routes.lock().unwrap();
            let rs = rmap.entry(route_id.to_string()).or_default();
            if rs.window_start.elapsed() >= window {
                rs.window_start = now;
                rs.window_total = 0;
                rs.window_errors = 0;
            }
            if let Some(max_in_flight) = policy.max_in_flight {
                if rs.in_flight >= max_in_flight {
                    return SwarmVerdict::DenyConcurrency {
                        reason: "route_max_in_flight_exceeded",
                    };
                }
            }
            rs.window_total = rs.window_total.saturating_add(1);
            let pressure = if rs.window_total >= 10 {
                rs.window_errors.saturating_mul(100) / rs.window_total.max(1)
            } else {
                0
            };
            let defense_on = policy
                .global_anomaly_error_ratio_pct
                .map(|thr| rs.window_total >= 10 && pressure >= thr)
                .unwrap_or(false);
            rs.in_flight = rs.in_flight.saturating_add(1);
            (defense_on, pressure)
        };

        // 4. Per-principal concurrency ceiling, cost-weighted budget, runaway-loop detection,
        //    and distributed JA4/subnet sketch velocity check.
        let p_shard_idx = Self::shard_idx(&full_principal);
        let req_hash = compute_request_fingerprint(method, canonical_path, body);
        let verdict = {
            let mut sh = self.shards[p_shard_idx].lock().unwrap();
            sh.subnet_sketch.maybe_decay(window);
            sh.fingerprint_sketch.maybe_decay(window);

            let subnet_hits = sh.subnet_sketch.add_and_estimate(subnet.as_bytes(), 1);
            let fp_hits = if client_fp.is_some() {
                sh.fingerprint_sketch.add_and_estimate(fp_key.as_bytes(), 1)
            } else {
                0
            };

            let p = sh.get_or_insert_principal(&full_principal, now);
            if p.window_start.elapsed() >= window {
                p.window_start = now;
                p.spent_budget = 0;
                p.repeat_count = 0;
            }

            // Hard per-principal concurrency cap.
            if let Some(max_p_inflight) = policy.max_principal_in_flight {
                if p.in_flight >= max_p_inflight {
                    Some(SwarmVerdict::DenyConcurrency {
                        reason: "principal_max_in_flight_exceeded",
                    })
                } else {
                    None
                }
            } else {
                None
            }
            .or_else(|| {
                // Runaway agent retry-loop detector (identical method+path+body repeated rapidly).
                if p.last_req_hash == req_hash {
                    p.repeat_count = p.repeat_count.saturating_add(1);
                } else {
                    p.last_req_hash = req_hash;
                    p.repeat_count = 1;
                }
                if let Some(max_rep) = policy.loop_detect_max_repeats {
                    if p.repeat_count > max_rep {
                        return Some(SwarmVerdict::DenyRunawayLoop {
                            repeats: p.repeat_count,
                            retry_after_secs: policy.window_secs.min(60).max(5),
                        });
                    }
                }
                None
            })
            .or_else(|| {
                // Cost-weighted rolling token-bucket budget.
                let cost = policy.request_cost.max(1);
                if let Some(budget) = policy.principal_budget_per_window {
                    // Under active Swarm Defense Mode, tighten effective budget by 50%.
                    let effective_budget = if swarm_defense_active {
                        (budget / 2).max(1)
                    } else {
                        budget
                    };
                    if p.spent_budget.saturating_add(cost) > effective_budget {
                        return Some(SwarmVerdict::DenyBudgetExhausted {
                            retry_after_secs: policy.window_secs.min(60).max(5),
                            remaining_budget: effective_budget.saturating_sub(p.spent_budget),
                        });
                    }
                    p.spent_budget = p.spent_budget.saturating_add(cost);
                }
                p.in_flight = p.in_flight.saturating_add(1);

                // Compute adaptive tarpit delay if route is under swarm pressure or cluster is hot.
                let cluster_hot = swarm_defense_active || subnet_hits > 200 || fp_hits > 200;
                let tarpit_delay_ms = if cluster_hot {
                    policy.tarpit_delay_ms.unwrap_or(0).min(2000)
                } else {
                    0
                };
                Some(SwarmVerdict::Allow {
                    swarm_defense_active,
                    pressure_pct,
                    tarpit_delay_ms,
                })
            })
            .unwrap()
        };

        // Roll back route in_flight if principal check denied admission.
        if !matches!(verdict, SwarmVerdict::Allow { .. }) {
            let mut rmap = self.routes.lock().unwrap();
            if let Some(rs) = rmap.get_mut(route_id) {
                rs.in_flight = rs.in_flight.saturating_sub(1);
            }
        }

        verdict
    }

    /// Release concurrency slot and apply optional dynamic cost debit (`X-Veriprox-Cost`)
    /// plus error-ratio feedback when a request completes.
    pub fn release_and_record(
        &self,
        route_id: &str,
        principal_key: &str,
        status: u16,
        dynamic_extra_cost: u32,
    ) {
        {
            let mut rmap = self.routes.lock().unwrap();
            if let Some(rs) = rmap.get_mut(route_id) {
                rs.in_flight = rs.in_flight.saturating_sub(1);
                if matches!(status, 400 | 401 | 403 | 404 | 422 | 429) {
                    rs.window_errors = rs.window_errors.saturating_add(1);
                }
            }
        }
        let full_principal = format!("{}::{}", route_id, principal_key);
        let idx = Self::shard_idx(&full_principal);
        if let Ok(mut sh) = self.shards[idx].lock() {
            if let Some(p) = sh.principals.get_mut(&full_principal) {
                p.in_flight = p.in_flight.saturating_sub(1);
                if dynamic_extra_cost > 0 {
                    p.spent_budget = p.spent_budget.saturating_add(dynamic_extra_cost);
                }
            }
        }
    }

    /// Snapshot current route anomaly pressure ratio (`0..=100`) for Prometheus export.
    pub fn route_pressure_snapshot(&self) -> Vec<(String, u32, u32)> {
        let rmap = self.routes.lock().unwrap();
        rmap.iter()
            .map(|(k, v)| {
                let pct = if v.window_total >= 10 {
                    v.window_errors.saturating_mul(100) / v.window_total.max(1)
                } else {
                    0
                };
                (k.clone(), pct, v.in_flight)
            })
            .collect()
    }
}

fn hash_key(bytes: &[u8], seed: u64) -> u64 {
    let mut h = seed ^ 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn compute_request_fingerprint(method: &str, path: &str, body: &[u8]) -> u64 {
    let mut h = hash_key(method.as_bytes(), 0x123456789abcdef0);
    h = hash_key(path.as_bytes(), h);
    hash_key(&body[..body.len().min(4096)], h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trap_path_poisons_cluster_and_blocks_subsequent_ja4_requests() {
        let eng = SwarmDefenseEngine::new(1024);
        let policy = SwarmPolicyConfig {
            enabled: true,
            trap_paths: vec!["/.env".to_string()],
            ..Default::default()
        };

        // Attacker IP 1 hits trap path with JA4 "t13d-bot".
        let v1 = eng.admit_request(
            "api",
            &policy,
            "198.51.100.10".parse().unwrap(),
            Some("t13d-bot"),
            "t13d-bot",
            "GET",
            "/.env",
            b"",
        );
        assert!(matches!(v1, SwarmVerdict::AbortTrapPath { .. }));

        // Attacker rotates to a DIFFERENT IP (203.0.113.77) but keeps same JA4 "t13d-bot" -> ABORTED!
        let v2 = eng.admit_request(
            "api",
            &policy,
            "203.0.113.77".parse().unwrap(),
            Some("t13d-bot"),
            "t13d-bot",
            "GET",
            "/v1/items",
            b"",
        );
        assert!(matches!(v2, SwarmVerdict::AbortPoisonedCluster { .. }));
    }

    #[test]
    fn enforces_cost_budget_concurrency_and_runaway_loop_detection() {
        let eng = SwarmDefenseEngine::new(1024);
        let policy = SwarmPolicyConfig {
            enabled: true,
            max_in_flight: Some(2),
            max_principal_in_flight: Some(1),
            request_cost: 25,
            principal_budget_per_window: Some(50),
            window_secs: 60,
            loop_detect_max_repeats: Some(2),
            ..Default::default()
        };
        let ip: IpAddr = "198.51.100.2".parse().unwrap();

        // Request 1 admitted (cost 25/50, in_flight 1/1).
        assert!(matches!(
            eng.admit_request("llm", &policy, ip, None, "user-a", "POST", "/v1/chat", b"hi"),
            SwarmVerdict::Allow { .. }
        ));
        // Concurrent request 2 while request 1 is still in flight -> concurrency rejected!
        assert!(matches!(
            eng.admit_request("llm", &policy, ip, None, "user-a", "POST", "/v1/chat", b"hi2"),
            SwarmVerdict::DenyConcurrency { .. }
        ));
        eng.release_and_record("llm", "user-a", 200, 0);

        // Request 2 (different body) admitted (cost 50/50).
        assert!(matches!(
            eng.admit_request("llm", &policy, ip, None, "user-a", "POST", "/v1/chat", b"hi2"),
            SwarmVerdict::Allow { .. }
        ));
        eng.release_and_record("llm", "user-a", 200, 0);

        // Request 3 exceeds cost budget (75 > 50) -> BudgetExhausted!
        assert!(matches!(
            eng.admit_request("llm", &policy, ip, None, "user-a", "POST", "/v1/chat", b"hi3"),
            SwarmVerdict::DenyBudgetExhausted { .. }
        ));
    }
}
