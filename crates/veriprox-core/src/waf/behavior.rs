#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

/// Bounded-memory per-client/per-route behavioral risk-scoring engine.
///
/// Tracks scanner 404 sprays, 401/403 credential-stuffing velocity, and repeat WAF
/// triggers using a strictly bounded FIFO eviction table (`len() <= max_entries`).
#[derive(Debug, Clone)]
pub struct BehaviorEngine {
    max_entries: usize,
    buckets: BTreeMap<(IpAddr, String), BehaviorBucket>,
    insertion_order: VecDeque<(IpAddr, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct BehaviorBucket {
    pub total_requests: u32,
    pub not_found_count: u32,
    pub auth_error_count: u32,
    pub waf_alert_count: u32,
    pub unique_path_hashes: u32,
    last_path_hash: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BehaviorAssessment {
    pub risk_score: u32,
    pub scanner_spray: bool,
    pub credential_stuffing: bool,
    pub repeat_offender: bool,
}

impl BehaviorEngine {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(16),
            buckets: BTreeMap::new(),
            insertion_order: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    fn get_or_insert(&mut self, key: (IpAddr, String)) -> &mut BehaviorBucket {
        if !self.buckets.contains_key(&key) {
            while self.buckets.len() >= self.max_entries {
                if let Some(oldest) = self.insertion_order.pop_front() {
                    self.buckets.remove(&oldest);
                } else {
                    break;
                }
            }
            self.buckets.insert(key.clone(), BehaviorBucket::default());
            self.insertion_order.push_back(key.clone());
        }
        self.buckets
            .get_mut(&key)
            .expect("bucket inserted above")
    }

    /// Observe an incoming request and compute the current behavioral risk boost.
    pub fn assess_request(&mut self, peer_ip: IpAddr, route_id: &str, canonical_path: &str) -> BehaviorAssessment {
        let hash = fnv1a_64(canonical_path.as_bytes());
        let bucket = self.get_or_insert((peer_ip, route_id.to_string()));
        bucket.total_requests = bucket.total_requests.saturating_add(1);
        if bucket.last_path_hash != hash {
            bucket.last_path_hash = hash;
            bucket.unique_path_hashes = bucket.unique_path_hashes.saturating_add(1);
        }

        let mut risk_score = 0u32;
        let mut scanner_spray = false;
        let mut credential_stuffing = false;
        let mut repeat_offender = false;

        // 404 scanner spray heuristic: >= 8 404s and > 60% of requests are 404.
        if bucket.not_found_count >= 8
            && bucket.not_found_count.saturating_mul(10) >= bucket.total_requests.saturating_mul(6)
        {
            scanner_spray = true;
            risk_score = risk_score.saturating_add(45);
        }

        // 401/403 credential stuffing / probing velocity.
        if bucket.auth_error_count >= 10 {
            credential_stuffing = true;
            risk_score = risk_score.saturating_add(50);
        }

        // Repeat WAF offender escalation.
        if bucket.waf_alert_count >= 3 {
            repeat_offender = true;
            risk_score = risk_score.saturating_add(40);
        }

        BehaviorAssessment {
            risk_score,
            scanner_spray,
            credential_stuffing,
            repeat_offender,
        }
    }

    /// Record outcome feedback (status code & whether WAF fired) for bounded behavioral adaptation.
    pub fn record_outcome(&mut self, peer_ip: IpAddr, route_id: &str, status: u16, waf_alerted: bool) {
        let bucket = self.get_or_insert((peer_ip, route_id.to_string()));
        if status == 404 {
            bucket.not_found_count = bucket.not_found_count.saturating_add(1);
        } else if status == 401 || status == 403 {
            bucket.auth_error_count = bucket.auth_error_count.saturating_add(1);
        }
        if waf_alerted {
            bucket.waf_alert_count = bucket.waf_alert_count.saturating_add(1);
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_memory_cap() {
        let mut engine = BehaviorEngine::new(16);
        for i in 0..100u8 {
            let ip: IpAddr = format!("198.51.100.{}", i).parse().unwrap();
            engine.assess_request(ip, "app", "/index");
        }
        assert!(engine.len() <= 16);
    }

    #[test]
    fn detects_404_scanner_spray() {
        let mut engine = BehaviorEngine::new(64);
        let ip: IpAddr = "203.0.113.99".parse().unwrap();
        for i in 0..10 {
            engine.assess_request(ip, "app", &format!("/probe-{}", i));
            engine.record_outcome(ip, "app", 404, false);
        }
        let assessment = engine.assess_request(ip, "app", "/probe-11");
        assert!(assessment.scanner_spray);
        assert!(assessment.risk_score >= 45);
    }
}
