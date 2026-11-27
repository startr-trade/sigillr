//! The freshness rule (R-1) and the in-memory cache that applies it.
//!
//! An answer fetched at `f` with nextUpdate `n` is reused while `now < min(n, f + max_age)`, and
//! `max_age` is at most 1 hour. An answer without nextUpdate is never reused. Both cache layers
//! (this one and the shared `ca_status` row) apply only this rule.

use std::future::Future;
use std::hash::Hash;
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;

/// Until when an answer fetched at `fetched_at` may be reused: `min(next_update, fetched_at +
/// max_age)`, or `None` (not reusable) when the answer has no nextUpdate.
pub fn fresh_until(
    fetched_at: OffsetDateTime,
    next_update: Option<OffsetDateTime>,
    max_age: Duration,
) -> Option<OffsetDateTime> {
    next_update.map(|n| n.min(fetched_at + max_age))
}

/// Whether an answer fresh until `fresh_until` may be reused at `now`: `Some(f)` and `now < f`.
pub fn reusable(fresh_until: Option<OffsetDateTime>, now: OffsetDateTime) -> bool {
    fresh_until.is_some_and(|f| now < f)
}

/// A cached value and until when it may be reused.
#[derive(Debug)]
pub struct Fresh<V> {
    /// The value.
    pub value: Arc<V>,
    /// `None`: used once, never reused.
    pub fresh_until: Option<OffsetDateTime>,
}

impl<V> Clone for Fresh<V> {
    fn clone(&self) -> Self {
        Fresh {
            value: Arc::clone(&self.value),
            fresh_until: self.fresh_until,
        }
    }
}

impl<V> Fresh<V> {
    /// A value that may be reused until `fresh_until`.
    pub fn new(value: V, fresh_until: Option<OffsetDateTime>) -> Self {
        Fresh {
            value: Arc::new(value),
            fresh_until,
        }
    }
}

/// An in-memory cache that hands out an entry only while [`reusable`], and makes concurrent
/// callers of the same key share one fetch.
pub struct FreshCache<K, V> {
    inner: moka::future::Cache<K, Fresh<V>>,
}

impl<K, V> std::fmt::Debug for FreshCache<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreshCache")
            .field("entries", &self.inner.entry_count())
            .finish()
    }
}

impl<K, V> FreshCache<K, V>
where
    K: Hash + Eq + Send + Sync + Clone + 'static,
    V: Send + Sync + 'static,
{
    /// A cache of at most `capacity` entries, each weighing 1.
    pub fn new(capacity: u64, max_age: Duration) -> Self {
        FreshCache {
            inner: moka::future::Cache::builder()
                .max_capacity(capacity)
                .time_to_live(max_age)
                .build(),
        }
    }

    /// A cache whose entries weigh `weigh(value)` each, at most `capacity` in all.
    pub fn weighted(
        capacity: u64,
        max_age: Duration,
        weigh: impl Fn(&V) -> u32 + Send + Sync + 'static,
    ) -> Self {
        FreshCache {
            inner: moka::future::Cache::builder()
                .max_capacity(capacity)
                .time_to_live(max_age)
                .weigher(move |_k, v: &Fresh<V>| weigh(&v.value))
                .build(),
        }
    }

    /// The entry for `key`, if it is reusable at `now`.
    pub async fn get(&self, key: &K, now: OffsetDateTime) -> Option<Fresh<V>> {
        let hit = self.inner.get(key).await?;
        if reusable(hit.fresh_until, now) {
            Some(hit)
        } else {
            self.inner.invalidate(key).await;
            None
        }
    }

    /// Stores `value` for `key` if it is reusable at `now`.
    pub async fn put(&self, key: K, value: Fresh<V>, now: OffsetDateTime) {
        if reusable(value.fresh_until, now) {
            self.inner.insert(key, value).await;
        }
    }

    /// The reusable entry for `key`, or the result of `fetch`. Concurrent callers of one key
    /// share one `fetch`. A result that is not reusable is handed to those callers and then
    /// dropped, so the next caller fetches again.
    pub async fn get_or_fetch<Fut>(&self, key: K, now: OffsetDateTime, fetch: Fut) -> Fresh<V>
    where
        Fut: Future<Output = Fresh<V>>,
    {
        if let Some(hit) = self.get(&key, now).await {
            return hit;
        }
        let got = self.inner.get_with(key.clone(), fetch).await;
        if !reusable(got.fresh_until, now) {
            self.inner.invalidate(&key).await;
        }
        got
    }

    /// Drops every entry.
    pub fn clear(&self) {
        self.inner.invalidate_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use time::macros::datetime;

    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);
    const T0: OffsetDateTime = datetime!(2026-11-22 10:00 UTC);

    fn min(m: i64) -> time::Duration {
        time::Duration::minutes(m)
    }

    /// R-1, the freshness rule, then the checker over a counting `FixtureFetch`: one fetch for
    /// two checks 30 minutes apart, two for checks 61 minutes apart.
    #[tokio::test]
    async fn cached_answer_reused_within_next_update_max_1h() {
        // nextUpdate 7 days out: the 1 h bound wins.
        let f = fresh_until(T0, Some(T0 + time::Duration::days(7)), HOUR);
        assert_eq!(f, Some(T0 + min(60)));
        assert!(reusable(f, T0 + min(59)));
        assert!(!reusable(f, T0 + min(60)));
        // nextUpdate 10 minutes out: it wins.
        let f = fresh_until(T0, Some(T0 + min(10)), HOUR);
        assert!(reusable(f, T0 + min(9)));
        assert!(!reusable(f, T0 + min(10)));
        // No nextUpdate: never reused, not even at once.
        let f = fresh_until(T0, None, HOUR);
        assert_eq!(f, None);
        assert!(!reusable(f, T0));
        // A nextUpdate already past is not reusable.
        assert!(!reusable(fresh_until(T0, Some(T0 - min(1)), HOUR), T0));

        // The checker (the fixture responses' nextUpdate is 7 days out).
        use crate::revocation::tests::{checker_at, serving, subject};
        use crate::revocation::{CaStatus, NoSharedStatus};
        let s = subject("ca_good");
        let f = serving();
        let (c, clock) = checker_at(f.clone(), Arc::new(NoSharedStatus));
        assert!(matches!(c.check(&s, None).await, CaStatus::Good { .. }));
        clock.advance(min(30));
        assert!(matches!(c.check(&s, None).await, CaStatus::Good { .. }));
        assert_eq!(f.calls().len(), 1, "two checks 30 min apart: one fetch");

        let f = serving();
        let (c, clock) = checker_at(f.clone(), Arc::new(NoSharedStatus));
        assert!(matches!(c.check(&s, None).await, CaStatus::Good { .. }));
        clock.advance(min(61));
        assert!(matches!(c.check(&s, None).await, CaStatus::Good { .. }));
        assert_eq!(f.calls().len(), 2, "two checks 61 min apart: two fetches");
    }

    #[tokio::test]
    async fn fresh_cache_hands_out_only_reusable_entries() {
        let cache: FreshCache<u8, &'static str> = FreshCache::new(16, HOUR);
        cache.put(1, Fresh::new("a", Some(T0 + min(10))), T0).await;
        cache.put(2, Fresh::new("b", None), T0).await;
        assert_eq!(*cache.get(&1, T0 + min(9)).await.unwrap().value, "a");
        assert!(cache.get(&1, T0 + min(10)).await.is_none());
        assert!(
            cache.get(&1, T0).await.is_none(),
            "a stale entry is dropped"
        );
        assert!(
            cache.get(&2, T0).await.is_none(),
            "not reusable, never stored"
        );
    }

    #[tokio::test]
    async fn fresh_cache_refetches_when_not_reusable() {
        let cache: FreshCache<u8, u32> = FreshCache::new(16, HOUR);
        let fetches = AtomicUsize::new(0);
        let fetch = |fresh: Option<OffsetDateTime>| {
            let n = fetches.fetch_add(1, Ordering::SeqCst) as u32;
            async move { Fresh::new(n, fresh) }
        };
        let a = cache.get_or_fetch(1, T0, fetch(Some(T0 + min(60)))).await;
        let b = cache.get_or_fetch(1, T0 + min(30), fetch(None)).await;
        assert_eq!((*a.value, *b.value), (0, 0));
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            2,
            "futures are built, one is polled"
        );
        let c = cache.get_or_fetch(1, T0 + min(61), fetch(None)).await;
        assert_eq!(*c.value, 2);
        let d = cache.get_or_fetch(1, T0 + min(61), fetch(None)).await;
        assert_eq!(
            *d.value, 3,
            "an answer that is not reusable is fetched again"
        );
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_fetch() {
        let cache: Arc<FreshCache<u8, u32>> = Arc::new(FreshCache::new(16, HOUR));
        let polled = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let polled = Arc::clone(&polled);
            tasks.push(tokio::spawn(async move {
                cache
                    .get_or_fetch(7, T0, async move {
                        polled.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Fresh::new(42, Some(T0 + min(5)))
                    })
                    .await
            }));
        }
        for t in tasks {
            assert_eq!(*t.await.unwrap().value, 42);
        }
        assert_eq!(polled.load(Ordering::SeqCst), 1);
    }
}
