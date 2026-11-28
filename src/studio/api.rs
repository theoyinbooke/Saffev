//! Studio JSON API + SSE handlers. One handler per route in the contract
//! (see [`crate::studio`] module docs). All return DTOs from [`super::dto`].
//!
//! Every handler reads exclusively through the [`Store`](crate::store::Store)
//! query APIs (and the [`exposure`](crate::exposure) doctor); none touch the
//! request hot path. Errors are mapped to [`dto::ApiError`] envelopes with the
//! status codes specified in the contract (401/403/404/400/500). The control
//! plane fails *loud* here — unlike the proxy, which fails open — because these
//! are operator-facing reads, not inference traffic.

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::Stream;
use tokio::sync::broadcast::error::RecvError;

use crate::brain::{PiiKind, Side};
use crate::store::{
    EngineRecord, HistoryQuery, HistoryRow, PiiFindingRecord, RequestMeta, ResponseMeta,
};
use crate::studio::dto;
use crate::studio::StudioState;

/// Default page size for `/api/history` when the client omits `limit`.
const DEFAULT_HISTORY_LIMIT: u32 = 100;
/// Hard upper bound the server clamps `limit` to.
const MAX_HISTORY_LIMIT: u32 = 500;
/// How many recent rows the Live snapshot returns.
const LIVE_RECENT_LIMIT: u32 = 50;
/// Rolling window (millis) for the "today" KPIs on the Live page (24h).
const TODAY_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------
// Error helper
// ---------------------------------------------------------------------------

/// Compact error wrapper for Studio handlers: boxes [`Response`] (which is over
/// 128 bytes) so `Result<T, ApiErr>` stays small on the stack and satisfies
/// `clippy::result_large_err`.
#[derive(Debug)]
pub struct ApiErr(Box<Response>);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        *self.0
    }
}

impl From<Response> for ApiErr {
    fn from(resp: Response) -> Self {
        Self(Box::new(resp))
    }
}

/// Helper: build an [`dto::ApiError`] response with the given status.
pub fn api_error(status: StatusCode, code: &str, message: &str) -> Response {
    let body = dto::ApiError {
        error: code.to_string(),
        message: message.to_string(),
    };
    (status, Json(body)).into_response()
}

/// Boxed error response helper for Studio `Result<_, ApiErr>` handlers.
fn api_err(status: StatusCode, code: &str, message: &str) -> ApiErr {
    ApiErr(Box::new(api_error(status, code, message)))
}

/// Map any internal `Result` error into a 500 envelope. Used by read handlers.
fn internal(err: impl std::fmt::Display) -> ApiErr {
    api_err(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        &err.to_string(),
    )
}

// ---------------------------------------------------------------------------
// Row -> DTO mapping
// ---------------------------------------------------------------------------

/// Project a store [`HistoryRow`] (+ the distinct PII kinds present) into the
/// wire [`dto::HistoryItem`].
fn history_item(row: &HistoryRow, pii_kinds: Vec<PiiKind>) -> dto::HistoryItem {
    let mut item = item_from_parts(
        &row.request,
        row.response.as_ref(),
        row.pii_count,
        pii_kinds,
    );
    item.safety_flagged = row.safety_count > 0;
    item
}

/// Build a wire [`dto::HistoryItem`] from request (+ optional response) metadata.
/// Shared by the store-row projection AND the proxy's live SSE events so the two
/// stay in lock-step. `latency_ms` falls back to the response's `total_ms` — the
/// request row never carries its own end-to-end time, so without this the Live +
/// History tables and the p50 KPI would always show a blank latency.
pub(crate) fn item_from_parts(
    req: &RequestMeta,
    resp: Option<&ResponseMeta>,
    pii_count: u32,
    pii_kinds: Vec<PiiKind>,
) -> dto::HistoryItem {
    // Decode throughput, derived — only when both inputs exist and time is
    // non-zero (never divide by zero, never fabricate a rate). One decimal.
    let tokens_per_sec = match (
        resp.and_then(|r| r.output_tokens),
        resp.and_then(|r| r.total_ms),
    ) {
        (Some(out), Some(ms)) if ms > 0 => {
            Some((out as f64 / (ms as f64 / 1000.0) * 10.0).round() / 10.0)
        }
        _ => None,
    };

    dto::HistoryItem {
        id: req.id.clone(),
        ts: req.ts,
        source_app: req.source_app.clone(),
        source_confidence: req.source_confidence,
        engine: req.engine.clone(),
        model: req.model.clone(),
        endpoint: req.endpoint.clone(),
        stream: req.stream,
        input_tokens: req.input_tokens,
        input_tokens_src: req.input_tokens_src,
        output_tokens: resp.and_then(|r| r.output_tokens),
        output_tokens_src: resp
            .map(|r| r.output_tokens_src)
            .unwrap_or(req.input_tokens_src),
        latency_ms: req.latency_ms.or_else(|| resp.and_then(|r| r.total_ms)),
        ttft_ms: resp.and_then(|r| r.ttft_ms),
        pii_count,
        pii_kinds,
        status: resp.and_then(|r| r.status),
        error_kind: resp.and_then(|r| r.error_kind.clone()),
        // Live rows don't know their safety status yet (eval is async); the store
        // projection (history_item) sets this, and a Safety stream event updates
        // live rows retroactively.
        safety_flagged: false,
        req_bytes: req.req_bytes,
        user_agent: req.user_agent.clone(),
        content_type: req.content_type.clone(),
        temperature: req.temperature,
        top_p: req.top_p,
        max_tokens: req.max_tokens,
        msg_count: req.msg_count,
        has_system: req.has_system,
        tool_count: req.tool_count,
        resp_bytes: resp.and_then(|r| r.resp_bytes),
        total_ms: resp.and_then(|r| r.total_ms),
        finish_reason: resp.and_then(|r| r.finish_reason.clone()),
        tokens_per_sec,
        // Populated only by the detail handler (costs an engines-table read).
        engine_version: None,
        request_hash: None,
    }
}

/// End-to-end latency for a stored row: the request's own value if set, else the
/// response's measured `total_ms`. Mirrors [`item_from_parts`]'s latency rule so
/// the p50 KPI matches the per-row latency shown in the table.
fn row_latency_ms(row: &HistoryRow) -> Option<u32> {
    row.request
        .latency_ms
        .or_else(|| row.response.as_ref().and_then(|r| r.total_ms))
}

/// Project a store [`PiiFindingRecord`] into the wire [`dto::PiiFindingView`].
pub(crate) fn finding_view(rec: &PiiFindingRecord) -> dto::PiiFindingView {
    dto::PiiFindingView {
        kind: rec.kind,
        label: rec.label.clone(),
        side: rec.side,
        start: rec.start_off,
        end: rec.end_off,
        confidence: rec.confidence,
        action: rec.action,
    }
}

/// Project a store [`EngineRecord`] into the wire [`dto::EngineView`], with a
/// best-effort live `health` string.
fn engine_view(rec: &EngineRecord, health: &str, is_active: bool) -> dto::EngineView {
    dto::EngineView {
        engine: rec.engine.clone(),
        version: rec.version.clone(),
        public_port: rec.public_port,
        shadow_port: rec.shadow_port,
        adoption_state: rec.adoption_state,
        health: health.to_string(),
        is_active,
    }
}

/// Project a freshly-detected [`EngineInfo`] (a running engine with no store row
/// yet — the Cooperative upstream, or a second engine like LM Studio) into the
/// wire [`dto::EngineView`]. The probed port is the engine's real port, so it
/// maps to `public_port` with no shadow.
fn detected_engine_view(
    info: &crate::engine::EngineInfo,
    health: &str,
    is_active: bool,
) -> dto::EngineView {
    dto::EngineView {
        engine: crate::engine::detect::engine_name(info.engine).to_string(),
        version: info.version.clone(),
        public_port: info.port,
        shadow_port: None,
        adoption_state: info.adoption_state,
        health: health.to_string(),
        is_active,
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /api/health`
pub async fn health(State(state): State<StudioState>) -> Json<dto::Health> {
    let cfg = state.config.load();
    // proxy_up: best-effort liveness of the local engine/proxy public port.
    let proxy_up = probe_loopback(cfg.ports.proxy).await;
    Json(dto::Health {
        app: crate::brand::APP_NAME.to_lowercase(),
        version: crate::VERSION.to_string(),
        proxy_up,
        mode: cfg.mode,
    })
}

/// `GET /api/live`
pub async fn live(State(state): State<StudioState>) -> Result<Json<dto::LiveSnapshot>, ApiErr> {
    let now = now_millis();
    let cutoff = now - TODAY_WINDOW_MS;

    // Fetch only the recent page (50 rows) for display, exact 24h KPIs in SQL
    // (no 500-row cap and no per-row correlated subqueries), and PII badges
    // for just the 50 displayed rows.
    let (rows_res, kpis_res) = tokio::join!(
        state.store.history(HistoryQuery {
            q: None,
            pii_only: false,
            failed_only: false,
            limit: Some(LIVE_RECENT_LIMIT),
            before_ts: None,
        }),
        state.store.live_window_kpis(cutoff),
    );
    let rows = rows_res.map_err(internal)?;
    let mut kpis = kpis_res.map_err(internal)?;

    let row_ids: Vec<String> = rows.iter().map(|r| r.request.id.clone()).collect();
    let kinds = state
        .store
        .pii_kinds_for_ids(&row_ids)
        .await
        .unwrap_or_default();
    let recent: Vec<dto::HistoryItem> = rows
        .iter()
        .map(|r| {
            history_item(
                r,
                kinds
                    .get(r.request.id.as_str())
                    .cloned()
                    .unwrap_or_default(),
            )
        })
        .collect();

    let p50_latency_ms = median(&mut kpis.latencies);

    Ok(Json(dto::LiveSnapshot {
        recent,
        requests_today: kpis.requests_today,
        p50_latency_ms,
        pii_findings_today: kpis.pii_findings_today,
        lifetime_requests: kpis.lifetime_requests,
    }))
}

/// `GET /api/history`
pub async fn history(
    State(state): State<StudioState>,
    Query(params): Query<dto::HistoryParams>,
) -> Result<Json<Vec<dto::HistoryItem>>, ApiErr> {
    let limit = params
        .limit
        .unwrap_or(DEFAULT_HISTORY_LIMIT)
        .clamp(1, MAX_HISTORY_LIMIT);

    let rows = state
        .store
        .history(HistoryQuery {
            q: params.q.clone(),
            pii_only: params.pii_only,
            failed_only: params.failed_only,
            limit: Some(limit),
            before_ts: params.before_ts,
        })
        .await
        .map_err(internal)?;

    // Badges need findings for this page's IDs only (avoids scanning weeks of
    // `pii_findings` when paging far back in history).
    let row_ids: Vec<String> = rows.iter().map(|r| r.request.id.clone()).collect();
    let kinds = state
        .store
        .pii_kinds_for_ids(&row_ids)
        .await
        .unwrap_or_default();
    let items: Vec<dto::HistoryItem> = rows
        .iter()
        .map(|r| {
            history_item(
                r,
                kinds
                    .get(r.request.id.as_str())
                    .cloned()
                    .unwrap_or_default(),
            )
        })
        .collect();
    Ok(Json(items))
}

/// `GET /api/history/:id`
pub async fn history_detail(
    State(state): State<StudioState>,
    Path(id): Path<String>,
) -> Result<Json<dto::HistoryDetail>, ApiErr> {
    // Indexed point read — a record stays reachable no matter how far back it
    // sits (the old page-recent-and-match approach 404'd anything older than
    // the newest 500 rows).
    let row = state
        .store
        .history_by_id(&id)
        .await
        .map_err(internal)?
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "not_found", "unknown record id"))?;

    // Findings for this record, projected to views — a per-record point read,
    // not a full findings scan.
    let record_findings = state.store.pii_for(&id).await.map_err(internal)?;
    let findings: Vec<dto::PiiFindingView> = record_findings.iter().map(finding_view).collect();
    let kinds = distinct_kinds(&record_findings, &id);

    let mut item = history_item(&row, kinds);

    // Engine version — DETAIL-ONLY enrichment (one engines-table read per detail
    // open; list paths stay cheap with `engineVersion: null`). Best-effort: an
    // unknown engine simply leaves it null.
    // Integrity attribute: always present on detail (never the body itself).
    item.request_hash = Some(row.request.request_hash.clone());
    if let Ok(engines) = state.store.engines().await {
        item.engine_version = engines
            .iter()
            .find(|e| e.engine == item.engine)
            .and_then(|e| e.version.clone());
    }

    // Safety findings for this record (eval pipeline), projected to views.
    let safety: Vec<dto::SafetyView> = state
        .store
        .safety_for(&id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|s| dto::SafetyView {
            category: s.category,
            verdict: s.verdict,
            guard_model: s.guard_model,
            score: s.score,
        })
        .collect();

    // Quality-judge scores for this record (eval pipeline), projected to views.
    let eval: Vec<dto::EvalView> = state
        .store
        .eval_for(&id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|e| dto::EvalView {
            metric: e.metric,
            band: e.band,
            rationale: e.rationale,
            judge_model: e.judge_model,
        })
        .collect();

    // Payloads are present only when payload storage is on (load live snapshot).
    let payloads_disabled = !state.config.load().payload_storage;
    let (prompt, response) = if payloads_disabled {
        (None, None)
    } else {
        match state.store.payload(&id).await.map_err(internal)? {
            Some(p) => (p.prompt, p.response),
            None => (None, None),
        }
    };

    Ok(Json(dto::HistoryDetail {
        item,
        findings,
        safety,
        eval,
        prompt,
        response,
        payloads_disabled,
    }))
}

/// `GET /api/privacy`
pub async fn privacy(
    State(state): State<StudioState>,
) -> Result<Json<dto::PrivacySummary>, ApiErr> {
    // SQL-aggregated lifetime distribution: exact across all history (never
    // truncates `by_app`/`by_model` to the newest 500 requests) and O(groups)
    // memory instead of loading every `pii_findings` row.
    let agg = state.store.privacy_aggregates().await.map_err(internal)?;
    let by_kind: Vec<dto::PrivacyBucket> = agg
        .by_kind
        .into_iter()
        .map(|(kind, count, request_count, response_count)| dto::PrivacyBucket {
            kind,
            count,
            request_count,
            response_count,
        })
        .collect();
    let by_app: Vec<dto::NamedCount> = agg
        .by_app
        .into_iter()
        .map(|(name, count)| dto::NamedCount { name, count })
        .collect();
    let by_model: Vec<dto::NamedCount> = agg
        .by_model
        .into_iter()
        .map(|(name, count)| dto::NamedCount { name, count })
        .collect();

    let masking = &state.config.load().masking;
    Ok(Json(dto::PrivacySummary {
        by_kind,
        by_app,
        by_model,
        total: agg.total,
        // Reflect the opt-in masking switch (§7.6) AND whether it's dry-run, so
        // the Privacy page can say "observing" vs "redacting".
        masking_enabled: masking.enabled,
        masking_dry_run: masking.dry_run,
    }))
}

/// `GET /api/quality` — the eval pipeline's safety/quality summary + time series.
pub async fn quality(
    State(state): State<StudioState>,
    Query(params): Query<AnalyticsParams>,
) -> Result<Json<dto::QualityReport>, ApiErr> {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::Ordering::Relaxed;

    let cfg = state.config.load();
    let now = now_millis();
    let range_ms = params
        .range_ms
        .unwrap_or(ANALYTICS_DEFAULT_RANGE_MS)
        .clamp(ANALYTICS_MIN_RANGE_MS, ANALYTICS_MAX_RANGE_MS);
    let start = now - range_ms;
    let bucket_ms = analytics_bucket_ms(range_ms);
    let n_buckets = ((range_ms + bucket_ms - 1) / bucket_ms).max(1) as usize;
    let bidx =
        |ts: i64| -> usize { (((ts - start) / bucket_ms).max(0) as usize).min(n_buckets - 1) };

    // Safety findings in the window → by category + per-bucket distinct-flagged.
    let safety = state
        .store
        .safety_findings(Some(start))
        .await
        .map_err(internal)?;
    let mut by_cat: BTreeMap<String, u64> = BTreeMap::new();
    let mut flagged: BTreeSet<String> = BTreeSet::new();
    // Track (bucket, record) pairs so a record with 2 categories counts once.
    let mut bkt_flagged: Vec<BTreeSet<&str>> = vec![BTreeSet::new(); n_buckets];
    for f in &safety {
        if f.ts < start {
            continue;
        }
        *by_cat.entry(f.category.clone()).or_insert(0) += 1;
        flagged.insert(f.record_id.clone());
        bkt_flagged[bidx(f.ts)].insert(f.record_id.as_str());
    }
    let by_category = named_counts_sorted(by_cat);
    let total_flagged = flagged.len() as u64;

    // Eval scores in the window → per-metric good/weak + per-bucket good/weak.
    let evals = state
        .store
        .eval_scores(Some(start))
        .await
        .map_err(internal)?;
    let mut judged: BTreeSet<String> = BTreeSet::new();
    let mut metric_bands: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut bkt_good = vec![0u64; n_buckets];
    let mut bkt_weak = vec![0u64; n_buckets];
    for e in &evals {
        if e.ts < start {
            continue;
        }
        judged.insert(e.record_id.clone());
        let entry = metric_bands.entry(e.metric.clone()).or_insert((0, 0));
        let i = bidx(e.ts);
        if e.band == "good" {
            entry.0 += 1;
            bkt_good[i] += 1;
        } else {
            entry.1 += 1;
            bkt_weak[i] += 1;
        }
    }
    let total_judged = judged.len() as u64;
    let judged_in_window = total_judged;
    let eval_by_metric: Vec<dto::MetricBands> = metric_bands
        .into_iter()
        .map(|(metric, (good, weak))| dto::MetricBands { metric, good, weak })
        .collect();

    let series: Vec<dto::QualityBucket> = (0..n_buckets)
        .map(|i| dto::QualityBucket {
            ts: start + (i as i64) * bucket_ms,
            flagged: bkt_flagged[i].len() as u64,
            good: bkt_good[i],
            weak: bkt_weak[i],
        })
        .collect();

    // Exact in-window request count (so coverage never exceeds 100%) and the
    // most recent safety-flagged exchanges (even if >500 clean calls followed).
    let (req_count_res, flagged_rows_res) = tokio::join!(
        state.store.request_count_since(start),
        state.store.recent_safety_flagged(50),
    );
    let requests_in_window = req_count_res.map_err(internal)?;
    let flagged_rows = flagged_rows_res.map_err(internal)?;
    let flagged_ids: Vec<String> = flagged_rows.iter().map(|r| r.request.id.clone()).collect();
    let kinds = state
        .store
        .pii_kinds_for_ids(&flagged_ids)
        .await
        .unwrap_or_default();
    let recent_flagged: Vec<dto::HistoryItem> = flagged_rows
        .iter()
        .map(|r| {
            history_item(
                r,
                kinds
                    .get(r.request.id.as_str())
                    .cloned()
                    .unwrap_or_default(),
            )
        })
        .collect();

    let m = &state.eval_metrics;
    Ok(Json(dto::QualityReport {
        range_ms,
        generated_ts: now,
        bucket_ms,
        series,
        requests_in_window,
        judged_in_window,
        eval_enabled: cfg.eval.enabled,
        safety_enabled: cfg.eval.safety,
        quality_enabled: cfg.eval.quality,
        sample_rate: cfg.eval.sample_rate,
        total_flagged,
        by_category,
        total_judged,
        eval_by_metric,
        judge_inflight: m.inflight.load(Relaxed),
        judge_completed: m.completed.load(Relaxed),
        judge_dropped: m.dropped.load(Relaxed),
        recent_flagged,
    }))
}

/// Query params for endpoints that take only a time window.
#[derive(serde::Deserialize)]
pub struct RangeParams {
    /// Window length in millis. Omitted or 0 means "everything".
    #[serde(rename = "rangeMs")]
    range_ms: Option<i64>,
}

/// Query params for `GET /api/analytics`.
#[derive(serde::Deserialize)]
pub struct AnalyticsParams {
    /// Window length in millis (defaults to 24h; clamped to [1h, 92d]).
    #[serde(rename = "rangeMs")]
    range_ms: Option<i64>,
    /// Client timezone offset from `Date.getTimezoneOffset()` (minutes). Used to
    /// bucket the day×hour heatmap in the user's local time. Defaults to UTC.
    #[serde(rename = "tzOffsetMin")]
    tz_offset_min: Option<i64>,
}

const ANALYTICS_DEFAULT_RANGE_MS: i64 = 24 * 60 * 60 * 1000;
const ANALYTICS_MIN_RANGE_MS: i64 = 60 * 60 * 1000;
const ANALYTICS_MAX_RANGE_MS: i64 = 92 * 24 * 60 * 60 * 1000;
// The cloud price assumptions behind the "cost saved" estimate now live in
// `config.pricing`, so a published price change can be corrected without waiting
// for a release. They remain an estimate, and the report keeps saying so.

/// `GET /api/analytics` — comprehensive on-device analytics for a time window.
pub async fn analytics(
    State(state): State<StudioState>,
    Query(params): Query<AnalyticsParams>,
) -> Result<Json<dto::AnalyticsReport>, ApiErr> {
    use std::collections::BTreeMap;

    let now = now_millis();
    let range_ms = params
        .range_ms
        .unwrap_or(ANALYTICS_DEFAULT_RANGE_MS)
        .clamp(ANALYTICS_MIN_RANGE_MS, ANALYTICS_MAX_RANGE_MS);
    let tz_off = params.tz_offset_min.unwrap_or(0);
    let start = now - range_ms;
    let prev_start = start - range_ms;

    // Fetch all rows back to prev_start in one query without per-row correlated
    // PII/safety subqueries (analytics joins `privacy_summary` once below).
    let all = state
        .store
        .analytics_rows(prev_start, 200_000)
        .await
        .map_err(internal)?;

    // The report only joins findings against rows in `prev_start..now`.
    let findings = state
        .store
        .privacy_summary(Some(prev_start))
        .await
        .unwrap_or_default();

    // Latency: request value or response total_ms (mirrors the table/p50).
    let lat = |r: &HistoryRow| -> Option<u32> {
        r.request
            .latency_ms
            .or_else(|| r.response.as_ref().and_then(|x| x.total_ms))
    };

    let cur: Vec<&HistoryRow> = all
        .iter()
        .filter(|r| r.request.ts >= start && r.request.ts <= now)
        .collect();
    let prev: Vec<&HistoryRow> = all
        .iter()
        .filter(|r| r.request.ts >= prev_start && r.request.ts < start)
        .collect();

    // ---- headline ----
    let total_requests = cur.len() as u64;
    let total_input_tokens: u64 = cur
        .iter()
        .filter_map(|r| r.request.input_tokens)
        .map(|v| v as u64)
        .sum();
    let total_output_tokens: u64 = cur
        .iter()
        .filter_map(|r| r.response.as_ref().and_then(|x| x.output_tokens))
        .map(|v| v as u64)
        .sum();

    // Provenance of those totals. Per-row views already mark an estimated count
    // with a tilde, but the headline numbers silently blended engine-reported
    // counts with ones we estimated from a bundled tokenizer — and the headline
    // is the number people quote. Carry the split so the UI can qualify it.
    let estimated_input_tokens: u64 = cur
        .iter()
        .filter(|r| r.request.input_tokens_src == crate::store::TokenSource::Estimated)
        .filter_map(|r| r.request.input_tokens)
        .map(|v| v as u64)
        .sum();
    let estimated_output_tokens: u64 = cur
        .iter()
        .filter_map(|r| r.response.as_ref())
        .filter(|x| x.output_tokens_src == crate::store::TokenSource::Estimated)
        .filter_map(|x| x.output_tokens)
        .map(|v| v as u64)
        .sum();
    let mut lats: Vec<u32> = cur.iter().filter_map(|r| lat(r)).collect();
    lats.sort_unstable();
    let p_sorted = |xs: &[u32], p: u32| -> Option<u32> {
        if xs.is_empty() {
            return None;
        }
        let idx = ((xs.len() - 1) * (p as usize)).div_ceil(100).min(xs.len() - 1);
        Some(xs[idx])
    };
    let p50_latency_ms = p_sorted(&lats, 50);
    let p90_latency_ms = p_sorted(&lats, 90);
    let p99_latency_ms = p_sorted(&lats, 99);
    let ttfts: Vec<u32> = cur
        .iter()
        .filter_map(|r| r.response.as_ref().and_then(|x| x.ttft_ms))
        .collect();
    let avg_ttft_ms = mean_u32(&ttfts);

    let pricing = &state.config.load().pricing;
    let est_cost_saved_usd = (total_input_tokens as f64 / 1_000_000.0) * pricing.cloud_input_per_m
        + (total_output_tokens as f64 / 1_000_000.0) * pricing.cloud_output_per_m;
    let cloud_basis = format!("vs {}", pricing.cloud_label);

    // in-range row lookup + finding attribution
    let mut row_by_id: BTreeMap<&str, &HistoryRow> = BTreeMap::new();
    for r in &cur {
        row_by_id.insert(r.request.id.as_str(), r);
    }
    let in_findings: Vec<&PiiFindingRecord> = findings
        .iter()
        .filter(|f| row_by_id.contains_key(f.record_id.as_str()))
        .collect();
    let pii_findings = in_findings.len() as u64;

    // Failed exchanges in-window: transport error (error_kind set) or HTTP >= 400.
    let failed_requests = cur
        .iter()
        .filter(|r| {
            r.response.as_ref().is_some_and(|resp| {
                resp.error_kind.is_some() || resp.status.is_some_and(|s| s >= 400)
            })
        })
        .count() as u64;

    // ---- deltas (previous window) ----
    let prev_total_requests = prev.len() as u64;
    let prev_total_tokens: u64 = prev
        .iter()
        .map(|r| {
            r.request.input_tokens.unwrap_or(0) as u64
                + r.response
                    .as_ref()
                    .and_then(|x| x.output_tokens)
                    .unwrap_or(0) as u64
        })
        .sum();
    let mut prev_lats: Vec<u32> = prev.iter().filter_map(|r| lat(r)).collect();
    let prev_p50_latency_ms = percentile(&mut prev_lats, 50);
    let prev_ids: BTreeMap<&str, ()> = prev.iter().map(|r| (r.request.id.as_str(), ())).collect();
    let prev_pii_findings = findings
        .iter()
        .filter(|f| prev_ids.contains_key(f.record_id.as_str()))
        .count() as u64;
    let prev_failed_requests = prev
        .iter()
        .filter(|r| {
            r.response.as_ref().is_some_and(|resp| {
                resp.error_kind.is_some() || resp.status.is_some_and(|s| s >= 400)
            })
        })
        .count() as u64;

    // ---- time series ----
    let bucket_ms = analytics_bucket_ms(range_ms);
    let n_buckets = ((range_ms + bucket_ms - 1) / bucket_ms).max(1) as usize;
    let mut bkt_req = vec![0u64; n_buckets];
    let mut bkt_in = vec![0u64; n_buckets];
    let mut bkt_out = vec![0u64; n_buckets];
    let mut bkt_pii = vec![0u64; n_buckets];
    let mut bkt_failed = vec![0u64; n_buckets];
    let mut bkt_lat: Vec<Vec<u32>> = vec![Vec::new(); n_buckets];
    let bidx =
        |ts: i64| -> usize { (((ts - start) / bucket_ms).max(0) as usize).min(n_buckets - 1) };
    for r in &cur {
        let i = bidx(r.request.ts);
        bkt_req[i] += 1;
        bkt_in[i] += r.request.input_tokens.unwrap_or(0) as u64;
        bkt_out[i] += r
            .response
            .as_ref()
            .and_then(|x| x.output_tokens)
            .unwrap_or(0) as u64;
        if r.response
            .as_ref()
            .is_some_and(|resp| resp.error_kind.is_some() || resp.status.is_some_and(|s| s >= 400))
        {
            bkt_failed[i] += 1;
        }
        if let Some(l) = lat(r) {
            bkt_lat[i].push(l);
        }
    }
    for f in &in_findings {
        if let Some(r) = row_by_id.get(f.record_id.as_str()) {
            bkt_pii[bidx(r.request.ts)] += 1;
        }
    }
    let series: Vec<dto::AnalyticsBucket> = (0..n_buckets)
        .map(|i| dto::AnalyticsBucket {
            ts: start + (i as i64) * bucket_ms,
            requests: bkt_req[i],
            input_tokens: bkt_in[i],
            output_tokens: bkt_out[i],
            p50_latency_ms: percentile(&mut bkt_lat[i], 50),
            pii: bkt_pii[i],
            failed: bkt_failed[i],
        })
        .collect();

    // ---- breakdowns: by app / endpoint ----
    #[derive(Default)]
    struct Acc {
        requests: u64,
        in_tok: u64,
        out_tok: u64,
        lat: Vec<u32>,
        pii: u64,
    }
    let mut apps: BTreeMap<String, Acc> = BTreeMap::new();
    let mut endpoints: BTreeMap<String, Acc> = BTreeMap::new();
    // models need ttft + tps
    #[derive(Default)]
    struct MAcc {
        requests: u64,
        in_tok: u64,
        out_tok: u64,
        lat: Vec<u32>,
        ttft: Vec<u32>,
        tps: Vec<f64>,
    }
    let mut models: BTreeMap<String, MAcc> = BTreeMap::new();

    for r in &cur {
        let app = r
            .request
            .source_app
            .clone()
            .unwrap_or_else(|| "Unknown".into());
        let a = apps.entry(app).or_default();
        a.requests += 1;
        a.in_tok += r.request.input_tokens.unwrap_or(0) as u64;
        a.out_tok += r
            .response
            .as_ref()
            .and_then(|x| x.output_tokens)
            .unwrap_or(0) as u64;
        if let Some(l) = lat(r) {
            a.lat.push(l);
        }

        let ep = r.request.endpoint.clone();
        let e = endpoints.entry(ep).or_default();
        e.requests += 1;
        e.in_tok += r.request.input_tokens.unwrap_or(0) as u64;
        e.out_tok += r
            .response
            .as_ref()
            .and_then(|x| x.output_tokens)
            .unwrap_or(0) as u64;
        if let Some(l) = lat(r) {
            e.lat.push(l);
        }

        let model = match r.request.model.as_deref() {
            Some(s) if !s.trim().is_empty() => s.to_string(),
            _ => "unknown".into(),
        };
        let m = models.entry(model).or_default();
        m.requests += 1;
        m.in_tok += r.request.input_tokens.unwrap_or(0) as u64;
        let out = r
            .response
            .as_ref()
            .and_then(|x| x.output_tokens)
            .unwrap_or(0);
        m.out_tok += out as u64;
        if let Some(l) = lat(r) {
            m.lat.push(l);
        }
        if let Some(resp) = r.response.as_ref() {
            if let Some(t) = resp.ttft_ms {
                m.ttft.push(t);
            }
            // decode throughput: output tokens / (total - ttft) seconds. Require a
            // ≥50ms decode window so a near-zero denominator can't fabricate a
            // wildly inflated tok/s.
            if let (Some(total), Some(t), o) = (resp.total_ms, resp.ttft_ms, out) {
                if o > 1 && total >= t + 50 {
                    let secs = (total - t) as f64 / 1000.0;
                    m.tps.push(o as f64 / secs);
                }
            }
        }
    }
    // attribute pii to app/endpoint
    for f in &in_findings {
        if let Some(r) = row_by_id.get(f.record_id.as_str()) {
            if let Some(a) = apps.get_mut(r.request.source_app.as_deref().unwrap_or("Unknown")) {
                a.pii += 1;
            }
            if let Some(e) = endpoints.get_mut(r.request.endpoint.as_str()) {
                e.pii += 1;
            }
        }
    }
    let mut by_app: Vec<dto::GroupStat> = apps
        .into_iter()
        .map(|(name, mut a)| dto::GroupStat {
            name,
            requests: a.requests,
            input_tokens: a.in_tok,
            output_tokens: a.out_tok,
            avg_latency_ms: percentile(&mut a.lat, 50),
            pii: a.pii,
        })
        .collect();
    by_app.sort_by_key(|x| std::cmp::Reverse(x.requests));
    let active_apps = by_app.len() as u64;
    by_app.truncate(12);

    let mut by_endpoint: Vec<dto::GroupStat> = endpoints
        .into_iter()
        .map(|(name, mut e)| dto::GroupStat {
            name,
            requests: e.requests,
            input_tokens: e.in_tok,
            output_tokens: e.out_tok,
            avg_latency_ms: percentile(&mut e.lat, 50),
            pii: e.pii,
        })
        .collect();
    by_endpoint.sort_by_key(|x| std::cmp::Reverse(x.requests));
    by_endpoint.truncate(12);

    let mut by_model: Vec<dto::ModelStat> = models
        .into_iter()
        .map(|(name, mut m)| dto::ModelStat {
            name,
            requests: m.requests,
            input_tokens: m.in_tok,
            output_tokens: m.out_tok,
            p50_latency_ms: percentile(&mut m.lat, 50),
            avg_ttft_ms: mean_u32(&m.ttft),
            tokens_per_sec: median_f64(&m.tps).map(|v| (v * 10.0).round() / 10.0),
        })
        .collect();
    by_model.sort_by_key(|x| std::cmp::Reverse(x.requests));
    let active_models = by_model.len() as u64;
    by_model.truncate(12);

    // ---- performance distributions ----
    let ttft_histogram = histogram(&ttfts, &[0, 100, 250, 500, 1000, 2000, 5000, 10000]);
    let in_tokens_vec: Vec<u32> = cur.iter().filter_map(|r| r.request.input_tokens).collect();
    let input_token_histogram =
        histogram(&in_tokens_vec, &[0, 50, 100, 250, 500, 1000, 2000, 4000]);

    // scatter: output tokens vs latency (sampled to keep payload light)
    let mut scatter_src: Vec<(u32, u32)> = cur
        .iter()
        .filter_map(|r| {
            let o = r.response.as_ref().and_then(|x| x.output_tokens)?;
            let l = lat(r)?;
            Some((o, l))
        })
        .collect();
    let latency_vs_output = sample_xy(&mut scatter_src, 400);

    // finish reasons
    let mut fr: BTreeMap<String, u64> = BTreeMap::new();
    for r in &cur {
        let reason = r
            .response
            .as_ref()
            .and_then(|x| x.finish_reason.clone())
            .unwrap_or_else(|| "unknown".into());
        *fr.entry(reason).or_insert(0) += 1;
    }
    let mut finish_reasons: Vec<dto::NamedCount> = fr
        .into_iter()
        .map(|(name, count)| dto::NamedCount { name, count })
        .collect();
    finish_reasons.sort_by_key(|a| std::cmp::Reverse(a.count));

    // slowest exchanges (O(N) partial selection instead of full O(N log N) sort)
    let mut slow_rows: Vec<&HistoryRow> = cur.clone();
    let slow_cmp = |a: &&HistoryRow, b: &&HistoryRow| lat(b).unwrap_or(0).cmp(&lat(a).unwrap_or(0));
    if slow_rows.len() > 8 {
        slow_rows.select_nth_unstable_by(8, slow_cmp);
        slow_rows.truncate(8);
    }
    slow_rows.sort_by(slow_cmp);
    let slowest: Vec<dto::HistoryItem> = slow_rows
        .iter()
        .map(|r| history_item(r, Vec::new()))
        .collect();

    // ---- heatmap (local day×hour) ----
    let mut heat: BTreeMap<(u8, u8), u64> = BTreeMap::new();
    for r in &cur {
        let (dow, hour) = local_dow_hour(r.request.ts, tz_off);
        *heat.entry((dow, hour)).or_insert(0) += 1;
    }
    let heatmap: Vec<dto::HeatCell> = heat
        .into_iter()
        .map(|((dow, hour), count)| dto::HeatCell { dow, hour, count })
        .collect();

    // ---- privacy ----
    let mut kind_map: BTreeMap<String, dto::PiiKindStat> = BTreeMap::new();
    let mut action_map: BTreeMap<String, u64> = BTreeMap::new();
    let mut pii_app_map: BTreeMap<String, u64> = BTreeMap::new();
    let (mut pii_req, mut pii_resp) = (0u64, 0u64);
    for f in &in_findings {
        let entry = kind_map
            .entry(format!("{:?}", f.kind))
            .or_insert_with(|| dto::PiiKindStat {
                kind: f.kind,
                request_count: 0,
                response_count: 0,
            });
        match f.side {
            Side::Request => {
                entry.request_count += 1;
                pii_req += 1;
            }
            Side::Response => {
                entry.response_count += 1;
                pii_resp += 1;
            }
        }
        // Use the wire (snake_case) name so the frontend has one canonical form
        // for a finding's action everywhere (drawer + analytics).
        let action_name = match f.action {
            crate::store::PiiAction::Observed => "observed",
            crate::store::PiiAction::WouldMask => "would_mask",
            crate::store::PiiAction::Masked => "masked",
            crate::store::PiiAction::WouldBlock => "would_block",
            crate::store::PiiAction::Blocked => "blocked",
        };
        *action_map.entry(action_name.to_string()).or_insert(0) += 1;
        if let Some(r) = row_by_id.get(f.record_id.as_str()) {
            if let Some(app) = r.request.source_app.as_ref() {
                *pii_app_map.entry(app.clone()).or_insert(0) += 1;
            }
        }
    }
    let pii_by_kind: Vec<dto::PiiKindStat> = {
        let mut v: Vec<_> = kind_map.into_values().collect();
        v.sort_by(|a, b| {
            (b.request_count + b.response_count).cmp(&(a.request_count + a.response_count))
        });
        v
    };
    let pii_by_action = named_counts_sorted(action_map);
    let pii_by_app = named_counts_sorted(pii_app_map);

    // ---- insights ----
    let insights = build_insights(
        total_requests,
        total_output_tokens,
        est_cost_saved_usd,
        p50_latency_ms,
        prev_p50_latency_ms,
        &by_model,
        &pii_by_app,
        pii_req,
        &finish_reasons,
        &cloud_basis,
    );

    Ok(Json(dto::AnalyticsReport {
        range_ms,
        generated_ts: now,
        bucket_ms,
        total_requests,
        total_input_tokens,
        estimated_input_tokens,
        estimated_output_tokens,
        total_output_tokens,
        p50_latency_ms,
        p90_latency_ms,
        p99_latency_ms,
        avg_ttft_ms,
        pii_findings,
        failed_requests,
        active_apps,
        active_models,
        est_cost_saved_usd: (est_cost_saved_usd * 100.0).round() / 100.0,
        cost_basis: cloud_basis.clone(),
        prev_total_requests,
        prev_total_tokens,
        prev_p50_latency_ms,
        prev_pii_findings,
        prev_failed_requests,
        series,
        by_app,
        by_model,
        by_endpoint,
        ttft_histogram,
        input_token_histogram,
        latency_vs_output,
        finish_reasons,
        slowest,
        heatmap,
        pii_by_kind,
        pii_by_action,
        pii_by_app,
        pii_request_side: pii_req,
        pii_response_side: pii_resp,
        insights,
    }))
}

/// Pick a time-series bucket width that yields a readable number of buckets.
fn analytics_bucket_ms(range_ms: i64) -> i64 {
    const MIN: i64 = 60 * 1000;
    const HOUR: i64 = 60 * MIN;
    const DAY: i64 = 24 * HOUR;
    if range_ms <= 2 * HOUR {
        5 * MIN
    } else if range_ms <= 24 * HOUR {
        HOUR
    } else if range_ms <= 2 * DAY {
        2 * HOUR
    } else if range_ms <= 7 * DAY {
        6 * HOUR
    } else {
        DAY
    }
}

/// Local (day-of-week 0=Sun, hour 0..23) from a unix-millis + tz offset (minutes
/// as `Date.getTimezoneOffset()` reports — local = utc - offset*60_000).
fn local_dow_hour(utc_ms: i64, tz_offset_min: i64) -> (u8, u8) {
    let local = utc_ms - tz_offset_min * 60_000;
    let day_ms = 86_400_000i64;
    let days = local.div_euclid(day_ms);
    let rem = local.rem_euclid(day_ms);
    let hour = (rem / 3_600_000) as u8;
    // 1970-01-01 was a Thursday (=4); 0=Sunday.
    let dow = (((days % 7) + 4 + 7) % 7) as u8;
    (dow, hour.min(23))
}

/// Bucket `values` into bins defined by ascending `edges`; the last bin is open.
fn histogram(values: &[u32], edges: &[u32]) -> Vec<dto::HistBin> {
    let mut bins: Vec<dto::HistBin> = Vec::new();
    for i in 0..edges.len() {
        let lo = edges[i];
        let hi = edges.get(i + 1).copied().unwrap_or(u32::MAX);
        bins.push(dto::HistBin { lo, hi, count: 0 });
    }
    for &v in values {
        let idx = edges
            .iter()
            .rposition(|&e| v >= e)
            .unwrap_or(0)
            .min(bins.len() - 1);
        bins[idx].count += 1;
    }
    bins
}

/// Down-sample (x,y) pairs to at most `max` points (stride sampling).
fn sample_xy(pairs: &mut [(u32, u32)], max: usize) -> Vec<dto::XYPoint> {
    if pairs.is_empty() {
        return Vec::new();
    }
    let step = pairs.len().div_ceil(max);
    pairs
        .iter()
        .step_by(step.max(1))
        .map(|&(x, y)| dto::XYPoint {
            x: x as f64,
            y: y as f64,
        })
        .collect()
}

/// Derive a handful of plain-english, actionable insights from the aggregates.
#[allow(clippy::too_many_arguments)]
fn build_insights(
    total_requests: u64,
    total_output_tokens: u64,
    cost_saved: f64,
    p50: Option<u32>,
    prev_p50: Option<u32>,
    by_model: &[dto::ModelStat],
    pii_by_app: &[dto::NamedCount],
    pii_request_side: u64,
    finish_reasons: &[dto::NamedCount],
    cloud_basis: &str,
) -> Vec<dto::Insight> {
    let mut out: Vec<dto::Insight> = Vec::new();
    if total_requests == 0 {
        out.push(dto::Insight {
            severity: "info".into(),
            title: "No traffic yet in this window".into(),
            detail:
                "Point an app at the proxy (see About & integrate) and activity will show up here."
                    .into(),
        });
        return out;
    }
    if cost_saved >= 0.01 {
        out.push(dto::Insight {
            severity: "good".into(),
            title: format!("≈ ${:.2} kept off the cloud", cost_saved),
            detail: format!(
                "{} requests · {} output tokens ran on-device {}.",
                total_requests, total_output_tokens, cloud_basis
            ),
        });
    }
    // fastest vs slowest model by throughput
    let mut tps: Vec<(&str, f64)> = by_model
        .iter()
        .filter_map(|m| m.tokens_per_sec.map(|t| (m.name.as_str(), t)))
        .collect();
    if tps.len() >= 2 {
        tps.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let (fast, ft) = tps[0];
        let (slow, st) = *tps.last().unwrap();
        if st > 0.0 && ft / st >= 1.5 {
            out.push(dto::Insight {
                severity: "info".into(),
                title: format!("{} is your fastest model", fast),
                detail: format!(
                    "{} decodes at ~{:.0} tok/s vs ~{:.0} tok/s for {}. Prefer it for latency-sensitive work.",
                    fast, ft, st, slow
                ),
            });
        }
    }
    // latency trend
    if let (Some(p), Some(pp)) = (p50, prev_p50) {
        if pp > 0 && p as f64 / pp as f64 >= 1.3 {
            out.push(dto::Insight {
                severity: "warn".into(),
                title: "Latency is trending up".into(),
                detail: format!(
                    "Median latency rose from {}ms to {}ms vs the previous period.",
                    pp, p
                ),
            });
        }
    }
    // PII leak source
    if pii_request_side > 0 {
        if let Some(top) = pii_by_app.first() {
            out.push(dto::Insight {
                severity: "warn".into(),
                title: format!("{} sends the most PII to the model", top.name),
                detail: format!(
                    "{} findings on request bodies from {}. Consider enabling PII masking for it (Settings → Privacy & data).",
                    top.count, top.name
                ),
            });
        }
    }
    // length-capped responses
    let total_fr: u64 = finish_reasons.iter().map(|f| f.count).sum();
    if let Some(len) = finish_reasons.iter().find(|f| f.name == "length") {
        if total_fr > 0 && (len.count as f64 / total_fr as f64) >= 0.2 {
            out.push(dto::Insight {
                severity: "warn".into(),
                title: "Many responses hit the length limit".into(),
                detail: format!(
                    "{}% of responses stopped at the token cap. Consider raising num_predict / max_tokens.",
                    (len.count * 100 / total_fr)
                ),
            });
        }
    }
    out
}

/// `GET /api/engines`
pub async fn engines(State(state): State<StudioState>) -> Result<Json<dto::EnginesView>, ApiErr> {
    let cfg = state.config.load();
    let records = state.store.engines().await.map_err(internal)?;

    // The port the proxy actually forwards to right now: the shadow port in
    // Gateway mode, else the configured upstream. The engine on this port is the
    // "active" one; other running engines are shown but marked inactive.
    let active_port = match cfg.mode {
        crate::config::Mode::Gateway => cfg.ports.shadow,
        crate::config::Mode::Cooperative => cfg.ports.upstream,
    };

    // Health is best-effort: probe each engine's effective port (shadow if
    // adopted, else public). Down on any probe failure — never fail the call.
    let mut views = Vec::with_capacity(records.len() + 2);
    let mut covered_ports: Vec<u16> = Vec::new();
    for rec in &records {
        let port = rec.shadow_port.unwrap_or(rec.public_port);
        let health = if probe_loopback(port).await {
            "healthy"
        } else {
            "down"
        };
        let is_active = port == active_port || rec.public_port == active_port;
        views.push(engine_view(rec, health, is_active));
        covered_ports.push(rec.public_port);
        if let Some(sp) = rec.shadow_port {
            covered_ports.push(sp);
        }
    }

    // Surface EVERY running local engine (Ollama on :11434, LM Studio on :1234,
    // …), not just the configured upstream — so a second engine shows its own
    // card. Skip ports already covered by a store record. The one on `active_port`
    // is badged active; the rest are "detected · not proxied". Fail-soft: a silent
    // port simply adds nothing.
    if let Ok(detected) = crate::engine::detect::detect_all().await {
        for info in &detected {
            if covered_ports.contains(&info.port) {
                continue;
            }
            let health = if probe_loopback(info.port).await {
                "healthy"
            } else {
                "down"
            };
            views.push(detected_engine_view(info, health, info.port == active_port));
            covered_ports.push(info.port);
        }
    }

    // Exposure doctor verdict against the active engine port (shadow in Gateway
    // mode, upstream in Cooperative mode). Fail-soft to a benign "not exposed /
    // unknown" report so the Engines page still renders.
    let exposure = crate::exposure::check(active_port)
        .await
        .unwrap_or_else(|_| crate::exposure::ExposureReport {
            exposed: false,
            bound_to: None,
            token_protected: false,
            detail: "exposure check unavailable".to_string(),
        });

    Ok(Json(dto::EnginesView {
        engines: views,
        mode: cfg.mode,
        exposure,
    }))
}

/// Canonical lowercase engine name for request matching + messages. Mirrors the
/// `engines` table convention (`ollama` / `lmstudio`).
fn engine_kind_name(kind: crate::engine::EngineKind) -> &'static str {
    match kind {
        crate::engine::EngineKind::Ollama => "ollama",
        crate::engine::EngineKind::LmStudio => "lmstudio",
        crate::engine::EngineKind::LlamaCpp => "llamacpp",
        crate::engine::EngineKind::Unknown => "unknown",
    }
}

/// `POST /api/engines/adopt`
///
/// Actually drives the engine controller (the same path as `saffev adopt`):
/// - `cooperative: true` records the engine as cooperatively managed — no
///   system changes, ever (the CooperativeController's adopt is a documented
///   no-op that yields an empty journal).
/// - `cooperative: false` (Gateway) is gated **before** touching anything:
///   LM Studio has no systemd unit to rebind, Gateway requires `mode =
///   "gateway"` (restart-required, set in Settings), and only the Linux
///   systemd controller can adopt. Each gate returns a 409 explaining exactly
///   what to do instead — never a silent no-op or a silent downgrade.
///
/// Failures from the controller surface as errors; fail-open governs model
/// TRAFFIC, not control-plane honesty (same stance as the CLI's non-zero
/// exits).
pub async fn engines_adopt(
    State(state): State<StudioState>,
    Json(body): Json<dto::AdoptRequest>,
) -> Result<Json<dto::EngineView>, ApiErr> {
    let requested = body.engine.trim().to_ascii_lowercase();
    if requested.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "validation",
            "engine name is required",
        ));
    }

    let cfg = state.config.load();

    // Gate the Gateway path up front, before any detection or system work, so
    // the user gets the *real* blocker as the error — not a downgrade.
    if !body.cooperative {
        if requested == "lmstudio" || requested == "llamacpp" {
            let label = if requested == "lmstudio" {
                "LM Studio"
            } else {
                "llama.cpp"
            };
            return Err(api_err(
                StatusCode::CONFLICT,
                "gateway_unsupported",
                &format!(
                    "Gateway adoption isn't supported for {label} (no systemd unit \
                     to rebind). Use Cooperative mode: point the app at the proxy \
                     or wrap it with `saffev run`."
                ),
            ));
        }
        if cfg.mode != crate::config::Mode::Gateway {
            return Err(api_err(
                StatusCode::CONFLICT,
                "gateway_requires_mode",
                "Gateway adoption requires mode = \"gateway\". Set the mode in \
                 Settings, restart Saffev, then adopt.",
            ));
        }
        if !crate::engine::default_controller(&cfg).can_adopt() {
            return Err(api_err(
                StatusCode::CONFLICT,
                "gateway_unavailable",
                "Gateway adoption is Linux/systemd-only. On this host Saffev \
                 runs cooperatively: point apps at the proxy or use `saffev run`.",
            ));
        }
    }

    // Find the running engine we were asked to adopt.
    let detected = crate::engine::detect::detect_all()
        .await
        .map_err(internal)?;
    let info = detected
        .into_iter()
        .find(|i| engine_kind_name(i.engine) == requested)
        .ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                "not_found",
                &format!("no running {requested} engine detected — start it and try again"),
            )
        })?;

    // Cooperative requests must use the cooperative controller even on a
    // Linux/Gateway host — clicking "Cooperative" must never touch systemd.
    let controller: Box<dyn crate::engine::EngineController> = if body.cooperative {
        Box::new(crate::engine::cooperative::CooperativeController)
    } else {
        crate::engine::default_controller(&cfg)
    };

    crate::engine::adopt::run_adoption(controller.as_ref(), &info, &state.store)
        .await
        .map_err(|e| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "adopt_failed",
                &format!("adoption failed — the host was not changed: {e}"),
            )
        })?;

    // The journal is recorded via the async write queue; flush so the view we
    // return (and the UI's immediate refresh) reflects the new state.
    let _ = state.store.flush().await;
    current_engine_view(&state, &requested).await.map(Json)
}

/// `POST /api/engines/revert`
///
/// Replays the stored adoption journal in reverse (same path as `saffev
/// revert`) and records the engine as reverted. A Gateway journal can only be
/// undone by the systemd controller — if the current mode/host can't provide
/// one, this refuses loudly rather than recording "reverted" while the machine
/// is still adopted.
pub async fn engines_revert(
    State(state): State<StudioState>,
    Json(body): Json<dto::RevertRequest>,
) -> Result<Json<dto::EngineView>, ApiErr> {
    let requested = body.engine.trim().to_ascii_lowercase();
    if requested.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "validation",
            "engine name is required",
        ));
    }

    let records = state.store.engines().await.map_err(internal)?;
    let rec = records
        .into_iter()
        .find(|r| r.engine.eq_ignore_ascii_case(&requested))
        .ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                "not_found",
                &format!("no adoption record for {requested} — nothing to revert"),
            )
        })?;

    let journal: Vec<crate::engine::JournalEntry> =
        serde_json::from_str(&rec.journal_json).unwrap_or_default();

    let cfg = state.config.load();
    let controller: Box<dyn crate::engine::EngineController> = if journal.is_empty() {
        // Cooperative record: nothing was changed on the system; reverting just
        // clears the managed state.
        Box::new(crate::engine::cooperative::CooperativeController)
    } else {
        let c = crate::engine::default_controller(&cfg);
        if !c.can_adopt() {
            return Err(api_err(
                StatusCode::CONFLICT,
                "gateway_required_for_revert",
                "this engine was adopted in Gateway mode — set mode = \"gateway\" \
                 (Linux) and restart, or run `saffev revert` on this host, so the \
                 system changes can actually be undone",
            ));
        }
        c
    };

    let kind = match rec.engine.as_str() {
        "ollama" => crate::engine::EngineKind::Ollama,
        "lmstudio" => crate::engine::EngineKind::LmStudio,
        "llamacpp" => crate::engine::EngineKind::LlamaCpp,
        _ => crate::engine::EngineKind::Unknown,
    };
    let info = crate::engine::EngineInfo {
        engine: kind,
        version: rec.version.clone(),
        port: rec.public_port,
        how_it_starts: crate::engine::StartMode::Unknown,
        adoption_state: rec.adoption_state,
    };

    crate::engine::adopt::run_revert(controller.as_ref(), &info, &journal, &state.store)
        .await
        .map_err(|e| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "revert_failed",
                &format!("revert failed — the host may still be adopted: {e}"),
            )
        })?;

    let _ = state.store.flush().await;
    current_engine_view(&state, &requested).await.map(Json)
}

/// `GET /api/update`
///
/// Reports the current vs latest released version + whether an update is
/// available. **Fail-soft**: any network error degrades to `updateAvailable =
/// false` with a null `latestVersion` (the SPA then just shows no banner). Safe
/// to call on every Studio load: the answer is cached (see
/// [`crate::update::check_cached`]).
///
/// PRIVACY: this is the ONE outbound call the Studio makes besides the local
/// engine, and it contacts **GitHub release metadata only** — it sends no user
/// or content data. Consistent with the on-device / no-telemetry invariant. The
/// `_state` is unused (the check needs no store/config) but kept for a uniform
/// handler signature + future auth context.
pub async fn update_get(State(_state): State<StudioState>) -> Json<dto::UpdateStatus> {
    let status = crate::update::check_cached().await;
    // Report up front whether POST /api/update can self-apply here, so the SPA
    // offers the right affordance: the one-click button, or honest guidance +
    // a release link (DMG .app installs, dev builds).
    let (apply_supported, apply_note, release_url) = match crate::update::apply_capability() {
        Ok(()) => (true, None, None),
        Err(e) => (
            false,
            Some(e.to_string()),
            Some(crate::update::RELEASES_URL.to_string()),
        ),
    };
    Json(dto::UpdateStatus {
        current_version: status.current_version,
        latest_version: status.latest_version,
        update_available: status.available,
        apply_supported,
        apply_note,
        release_url,
    })
}

/// `POST /api/update`
///
/// Applies an available update via the shipped installer and reports the result.
/// The no-receipt case (a dev / `cargo install` binary) is **not** a 500 — it is
/// a 200 with `updated = false` and a clear guidance message, so the SPA can tell
/// the user how to enable updates without treating it as an error. A genuine
/// apply failure (download/installer) maps to a 500 envelope.
///
/// PRIVACY: contacts GitHub release metadata + the installer asset only.
pub async fn update_post(
    State(_state): State<StudioState>,
) -> Result<Json<dto::UpdateResult>, ApiErr> {
    match crate::update::apply().await {
        Ok(outcome) => {
            let message = if outcome.updated {
                format!(
                    "v{} installed. Restart Saffev to run the new version",
                    outcome.new_version
                )
            } else {
                format!("already on the latest version (v{})", outcome.new_version)
            };
            Ok(Json(dto::UpdateResult {
                updated: outcome.updated,
                new_version: outcome.new_version,
                message,
            }))
        }
        // No install receipt (dev build) or a DMG .app install: a 200 with
        // guidance, NOT an error — the UI shows how this install updates
        // rather than a failure toast.
        Err(crate::update::UpdateError::NoReceipt(msg))
        | Err(crate::update::UpdateError::UnsupportedInstall(msg)) => Ok(Json(dto::UpdateResult {
            updated: false,
            new_version: crate::update::CURRENT_VERSION.to_string(),
            message: msg,
        })),
        // A real apply failure — surface it as a 500 envelope.
        Err(crate::update::UpdateError::Failed(msg)) => Err(api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "update_failed",
            &msg,
        )),
    }
}

/// `POST /api/restart` — relaunch the daemon with the current on-disk binary.
///
/// Spawns a detached helper that stops this process (freeing the ports) and
/// starts a fresh one. Used right after a successful in-app update so the new
/// version takes effect without the user opening a terminal. The SPA polls
/// `/api/health` afterwards and reloads once the new daemon answers.
pub async fn restart(
    State(state): State<StudioState>,
) -> Result<Json<dto::RestartResult>, ApiErr> {
    let cfg = state.config.load();
    crate::cli::daemon::spawn_restart_helper_with(
        cfg.source_path.as_deref(),
        Some(cfg.data_dir.as_path()),
    )
    .map_err(internal)?;
    Ok(Json(dto::RestartResult { restarting: true }))
}

/// `POST /api/demo` — the one-click "send a test prompt" affordance.
///
/// Fires a real chat request **through the proxy** to the local engine, with
/// synthetic PII in the prompt (a test email, a Luhn-valid test card, an IP), so
/// a captured exchange appears live in the Studio — with the privacy lens lit up
/// — without the user opening a terminal or re-routing an app. This is the
/// zero-friction "aha": it converts the empty first-run dashboard into a working
/// demonstration in one click.
///
/// Only ever contacts loopback (the proxy + the engine), consistent with the
/// on-device invariant. Fail-soft: any error resolves to a `DemoResult` note,
/// never a 500 — the worst case is a helpful message.
pub async fn demo(State(state): State<StudioState>) -> Json<dto::DemoResult> {
    let cfg = state.config.load();
    let proxy = format!("http://127.0.0.1:{}", cfg.ports.proxy);
    let engine_port = match cfg.mode {
        crate::config::Mode::Gateway => cfg.ports.shadow,
        crate::config::Mode::Cooperative => cfg.ports.upstream,
    };
    let engine = format!("http://127.0.0.1:{engine_port}");

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let model = detect_demo_model(&client, &engine).await;

    // Synthetic, obviously-fake PII so the privacy lens lights up on the request
    // side regardless of whether the engine has a model installed. 4111… is the
    // standard Visa test number (Luhn-valid).
    let prompt = "Reply with just OK to confirm: email jane.doe@example.com, \
                  card 4111 1111 1111 1111 was charged $12.00, from 192.168.1.42.";
    let use_model = model.clone().unwrap_or_else(|| "llama3.2".to_string());
    let body = serde_json::json!({
        "model": use_model,
        "messages": [{ "role": "user", "content": prompt }],
        "stream": false,
        "think": false,
        "options": { "num_predict": 24 },
    });

    let sent = client
        .post(format!("{proxy}/api/chat"))
        .json(&body)
        .timeout(std::time::Duration::from_secs(30))
        .send()
        .await;

    match sent {
        Ok(_) => Json(dto::DemoResult {
            captured: true,
            model: model.clone(),
            note: if model.is_some() {
                "Sent a test prompt through Saffev. It appears above, with the email, card, and IP flagged by the privacy lens.".into()
            } else {
                "Sent a test prompt through Saffev. It appears above with PII flagged. No model is installed, so the engine call failed — pull one (e.g. `ollama pull llama3.2`) to see a full response.".into()
            },
        }),
        Err(e) if e.is_connect() => Json(dto::DemoResult {
            captured: false,
            model,
            note: "Could not reach Saffev's proxy. Is the daemon running?".into(),
        }),
        // A timeout still means the request reached the proxy and was captured
        // (RequestStarted is teed before the engine is contacted).
        Err(_) => Json(dto::DemoResult {
            captured: true,
            model,
            note: "Sent — the request reached Saffev and was captured. The engine was slow or errored, but the exchange is above.".into(),
        }),
    }
}

/// Best-effort: pick an installed **generative** model on the engine (Ollama
/// `/api/tags`, then OpenAI/LM-Studio `/v1/models`). Prefers a chat model —
/// embedding models (which can't answer a chat request) are only used as a last
/// resort. `None` if nothing is installed or the engine is unreachable.
async fn detect_demo_model(client: &reqwest::Client, engine: &str) -> Option<String> {
    let t = std::time::Duration::from_secs(3);
    // `first non-embedding, else first` over a list of name strings.
    let pick = |names: Vec<String>| -> Option<String> {
        names
            .iter()
            .find(|n| !is_embedding_model(n))
            .or_else(|| names.first())
            .cloned()
    };
    if let Ok(v) = client
        .get(format!("{engine}/api/tags"))
        .timeout(t)
        .send()
        .await
    {
        if let Ok(j) = v.json::<serde_json::Value>().await {
            let names: Vec<String> = j["models"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|m| m["name"].as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(n) = pick(names) {
                return Some(n);
            }
        }
    }
    if let Ok(v) = client
        .get(format!("{engine}/v1/models"))
        .timeout(t)
        .send()
        .await
    {
        if let Ok(j) = v.json::<serde_json::Value>().await {
            let names: Vec<String> = j["data"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|m| m["id"].as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(n) = pick(names) {
                return Some(n);
            }
        }
    }
    None
}

/// Heuristic: does this model name look like an embedding model (which can't
/// answer a chat request)? Used so the demo prefers a generative model.
fn is_embedding_model(name: &str) -> bool {
    let n = name.to_lowercase();
    n.contains("embed") || n.contains("minilm") || n.contains("nomic")
}

// ===== Agents (coding-tool session history, on-device) ==========================

/// Default detector for scanning coding-agent transcripts for PII ("what did I
/// paste into my agent"). Built once; default patterns only.
static AGENT_DETECTOR: once_cell::sync::Lazy<Option<crate::brain::pii::Detector>> =
    once_cell::sync::Lazy::new(|| crate::brain::pii::Detector::new(&[]).ok());

/// Query for `GET /api/agents/sessions`.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSessionsParams {
    /// Free-text filter over title/project/model.
    pub q: Option<String>,
    /// Restrict to one tool key.
    pub tool: Option<String>,
    /// Cap the number returned.
    pub limit: Option<usize>,
    /// When true, only sessions preserved in the archive.
    pub preserved: Option<bool>,
}

/// Ceiling on how many sessions one content search resolves. Generous relative
/// to any realistic page of results, bounded so a one-letter query cannot pull
/// the whole archive into memory.
const CONTENT_SEARCH_SESSION_CAP: usize = 300;

fn agent_session_view(s: &crate::agents::AgentSession, pii_count: u32) -> dto::AgentSessionView {
    dto::AgentSessionView {
        id: s.id.clone(),
        tool: s.tool.key().to_string(),
        label: s.tool.label().to_string(),
        title: s.title.clone(),
        project: s.project.clone(),
        git_branch: s.git_branch.clone(),
        model: s.model.clone(),
        started_ts: s.started_ts,
        updated_ts: s.updated_ts,
        message_count: s.message_count,
        tool_call_count: s.tool_call_count,
        input_tokens: s.input_tokens,
        output_tokens: s.output_tokens,
        cache_tokens: s.cache_tokens,
        cost_usd: crate::agents::cost_usd_split(
            s.model.as_deref(),
            s.input_tokens,
            s.output_tokens,
            s.cache_tokens,
            s.cache_write_tokens,
        ),
        pii_count,
        source_path: s.source_path.clone(),
        preserved: false,
        source_deleted: false,
        snippets: Vec::new(),
        match_count: 0,
    }
}

/// Build a session view from an archived (preserved) session — used for sessions
/// the source app has deleted (resurrected from the archive).
fn archived_session_view(a: &crate::store::ArchivedSession) -> dto::AgentSessionView {
    let tool = crate::agents::split_id(&a.id)
        .map(|(t, _)| t)
        .unwrap_or(crate::agents::AgentTool::ClaudeCode);
    dto::AgentSessionView {
        id: a.id.clone(),
        tool: a.tool.clone(),
        label: tool.label().to_string(),
        title: a.title.clone(),
        project: a.project.clone(),
        git_branch: a.git_branch.clone(),
        model: a.model.clone(),
        started_ts: a.started_ts,
        updated_ts: a.updated_ts,
        message_count: a.message_count,
        tool_call_count: a.tool_call_count,
        input_tokens: a.input_tokens,
        output_tokens: a.output_tokens,
        cache_tokens: a.cache_tokens,
        // The archive predates the read/write split: the whole cache sum is
        // priced at the read rate (a documented under-estimate for archived
        // Anthropic sessions).
        cost_usd: crate::agents::cost_usd(
            a.model.as_deref(),
            a.input_tokens,
            a.output_tokens,
            a.cache_tokens,
        ),
        pii_count: 0,
        source_path: a.source_path.clone().unwrap_or_default(),
        preserved: true,
        source_deleted: a.source_deleted,
        snippets: Vec::new(),
        match_count: 0,
    }
}

fn tool_stat_view(t: &crate::agents::ToolStat) -> dto::AgentToolStat {
    dto::AgentToolStat {
        tool: t.tool.key().to_string(),
        label: t.tool.label().to_string(),
        present: t.present,
        sessions: t.sessions,
        tokens: t.tokens,
        cost_usd: t.cost_usd,
        last_active: t.last_active,
    }
}

fn agent_msg_view(m: &crate::agents::AgentMessage) -> dto::AgentMessageView {
    use crate::agents::{MessageKind, Role};
    dto::AgentMessageView {
        role: match m.role {
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
            Role::System => "system",
        }
        .into(),
        kind: match m.kind {
            MessageKind::Text => "text",
            MessageKind::Thinking => "thinking",
            MessageKind::ToolUse => "tool_use",
            MessageKind::ToolResult => "tool_result",
        }
        .into(),
        content: m.content.clone(),
        ts: m.ts,
        tool_name: m.tool_name.clone(),
    }
}

fn agent_finding_view(f: &crate::brain::Finding) -> dto::PiiFindingView {
    dto::PiiFindingView {
        kind: f.kind,
        label: f.label.clone(),
        side: f.side,
        start: f.start,
        end: f.end,
        confidence: f.confidence,
        action: crate::store::PiiAction::Observed,
    }
}

fn at_risk_view(r: &crate::agents::retention::AtRisk) -> dto::AtRiskView {
    use crate::agents::retention::RetentionKind;
    dto::AtRiskView {
        tool: r.tool.key().to_string(),
        label: r.tool.label().to_string(),
        kind: match r.policy.kind {
            RetentionKind::AgeDays => "age_days",
            RetentionKind::Churn => "churn",
            RetentionKind::KeepsAll => "keeps_all",
            RetentionKind::Unknown => "unknown",
        }
        .to_string(),
        days: r.policy.days,
        note: r.policy.note.clone(),
        total: r.total,
        expiring_soon: r.expiring_soon,
        overdue: r.overdue,
        soonest_expiry_ts: r.soonest_expiry_ts,
    }
}

/// `GET /api/agents` — which coding tools are present + rollups + at-risk + archive.
pub async fn agents(State(state): State<StudioState>) -> Json<dto::AgentsOverview> {
    let archived_ids = state.store.archived_ids().await.unwrap_or_default();
    let archived = state.store.archive_stats().await.unwrap_or_default();
    let cfg = state.config.load();
    let bk = crate::backup::destination_state(&state.store, &cfg).await;
    let last_backup_ts = bk.last_ts;
    let last_backup_dir = bk.last_dir;
    let last_check_ts = bk.last_check_ts;
    let last_backup_error = bk.last_error;
    let changed_since_backup = changed_since_backup_with_cursor(
        &state.store,
        bk.last_cursor,
        archived.latest_ts,
        last_backup_ts,
    )
    .await;

    let backup_base = cfg.backup_base();
    let backup_dir_effective = backup_base.display().to_string();
    let cfg_for_bg = cfg.clone();
    let last_backup_dir_bg = last_backup_dir.clone();
    let backup_base_bg = backup_base.clone();
    // Run all synchronous filesystem/process work off the async executor in a
    // single blocking task: session listing, tool stats, at-risk calculation,
    // backup manifest read, iCloud path check, Codex availability probe, and DB stat.
    let (tools, at_risk, last_manifest, codex_available, db_bytes, backup_is_icloud) =
        tokio::task::spawn_blocking(move || {
            let sessions = crate::agents::all_sessions();
            let tools = crate::agents::tool_stats_with(&sessions, &cfg_for_bg.pricing);
            // At-risk = past (or within a week of) the tool's deletion line AND not
            // yet in the archive. A preserved session is safe by definition; counting
            // it here kept the "overdue" flag up after the user clicked Preserve.
            let unpreserved: Vec<crate::agents::AgentSession> = sessions
                .into_iter()
                .filter(|s| !archived_ids.contains(&s.id))
                .collect();
            let at_risk = crate::agents::at_risk_report(&unpreserved);
            let last_manifest = last_backup_dir_bg
                .as_deref()
                .and_then(|d| crate::backup::read_manifest(std::path::Path::new(d)));
            let codex_available = crate::agents::codex_server::is_available();
            let db_bytes = db_size_bytes(&cfg_for_bg);
            let backup_is_icloud = cfg_for_bg.backup.destination
                == crate::config::BackupDestination::Icloud
                || crate::backup::is_icloud_path(&backup_base_bg);
            (
                tools,
                at_risk,
                last_manifest,
                codex_available,
                db_bytes,
                backup_is_icloud,
            )
        })
        .await
        .unwrap_or_else(|_| {
            (
                Vec::new(),
                Vec::new(),
                None,
                false,
                0,
                cfg.backup.destination == crate::config::BackupDestination::Icloud,
            )
        });

    let total_sessions = tools.iter().map(|t| t.sessions).sum();
    let total_tokens = tools.iter().map(|t| t.tokens).sum();
    let total_cost_usd = tools.iter().map(|t| t.cost_usd).sum();
    Json(dto::AgentsOverview {
        tools: tools.iter().map(tool_stat_view).collect(),
        total_sessions,
        total_tokens,
        total_cost_usd,
        analysis: dto::AnalysisStatus {
            available: codex_available,
            enabled: cfg.analysis.enabled,
            model: cfg.analysis.model.clone(),
        },
        at_risk: at_risk.iter().map(at_risk_view).collect(),
        archive: dto::ArchiveStatusView {
            latest_ts: archived.latest_ts,
            last_backup_ts,
            last_backup_dir,
            changed_since_backup,
            last_backup_error,
            backup_auto: cfg.backup.auto,
            backup_running: crate::backup::is_running(),
            last_backup_kind: last_manifest.as_ref().map(|m| match m.kind {
                crate::backup::Kind::Full => "full".to_string(),
                crate::backup::Kind::Incremental => "incremental".to_string(),
            }),
            backup_depth: last_manifest.as_ref().map(|m| m.depth),
            backup_full_every: cfg.backup.full_every,
            backup_interval_hours: cfg.backup.interval_hours,
            next_backup_ts: cfg.backup.auto.then(|| {
                let period = i64::from(cfg.backup.interval_hours.max(1)) * 3_600_000;
                last_backup_ts
                    .max(last_check_ts)
                    .map(|t| t + period)
                    .unwrap_or_else(|| time::OffsetDateTime::now_utc().unix_timestamp() * 1000)
            }),
            backup_destination: cfg.backup.destination.as_str().to_string(),
            backup_dir_effective,
            backup_is_icloud,
            enabled: cfg.archive.enabled,
            auto: cfg.archive.auto,
            count: archived.count,
            messages: archived.messages,
            bytes: archived.bytes,
            db_bytes,
        },
    })
}

/// Has anything been recorded since the last backup? A backup copies proxy
/// history too, so this compares the store's cursor with the one the last
/// backup reached — not just the archive. Backups from before cursors were
/// recorded fall back to the archive timestamp.
async fn changed_since_backup(
    store: &crate::store::Store,
    archive_latest_ts: Option<i64>,
    last_backup_ts: Option<i64>,
) -> bool {
    let last_cursor: Option<crate::store::BackupCursor> = store
        .get_setting(crate::backup::KEY_LAST_CURSOR)
        .await
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str(&v).ok());
    changed_since_backup_with_cursor(store, last_cursor, archive_latest_ts, last_backup_ts).await
}

async fn changed_since_backup_with_cursor(
    store: &crate::store::Store,
    last_cursor: Option<crate::store::BackupCursor>,
    archive_latest_ts: Option<i64>,
    last_backup_ts: Option<i64>,
) -> bool {
    match (last_cursor, store.backup_cursor().await.ok()) {
        (Some(last), Some(now)) => now != last,
        (None, Some(now)) if last_backup_ts.is_none() => {
            archive_latest_ts.is_some() || now != crate::store::BackupCursor::default()
        }
        _ => match (archive_latest_ts, last_backup_ts) {
            (Some(latest), Some(backup)) => latest > backup,
            (Some(_), None) => true,
            (None, _) => false,
        },
    }
}

/// On-disk footprint of the store: the database file plus its WAL (checkpoint
/// state that can itself grow large). Best-effort — a vanished file is 0, not
/// an error; this is a display number, never a decision input.
fn db_size_bytes(cfg: &crate::config::Config) -> u64 {
    let db = cfg.db_path();
    let mut total = 0u64;
    for path in [db.clone(), db.with_extension("db-wal")] {
        total += std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    }
    total
}

/// Build a compact, cost-bounded transcript for the summarizer: `role: text`
/// lines, capped to `max_chars` by keeping the head and tail (the middle is where
/// long sessions are most repetitive).
fn compact_transcript(d: &crate::agents::AgentSessionDetail, max_chars: usize) -> String {
    use crate::agents::Role;
    let mut lines: Vec<String> = Vec::new();
    for m in &d.messages {
        let who = match m.role {
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
            Role::System => "system",
        };
        let body = m.content.trim();
        if body.is_empty() {
            continue;
        }
        // Tool/thinking blocks: keep only a short marker so they don't dominate.
        let snippet = match m.kind {
            crate::agents::MessageKind::ToolUse | crate::agents::MessageKind::ToolResult => {
                format!(
                    "[{} {}]",
                    m.tool_name.as_deref().unwrap_or("tool"),
                    crate::agents::claude_code::truncate(body, 160)
                )
            }
            _ => crate::agents::claude_code::truncate(body, 1200),
        };
        lines.push(format!("{who}: {snippet}"));
    }
    let full = lines.join("\n");
    if full.len() <= max_chars {
        return full;
    }
    // Keep head + tail around a marker.
    let half = max_chars / 2;
    let head: String = full.chars().take(half).collect();
    let tail: String = full
        .chars()
        .rev()
        .take(half)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}\n\n[... transcript truncated ...]\n\n{tail}")
}

/// `POST /api/agents/sessions/:id/summarize` — AI summary via the user's Codex.
///
/// Gated on `analysis.enabled` (opt-in). Fail-open: any backend error returns a
/// clean 4xx/5xx envelope, never a panic.
pub async fn agents_summarize(
    State(state): State<StudioState>,
    Path(id): Path<String>,
) -> Result<Json<dto::SummaryResult>, ApiErr> {
    let cfg = state.config.load();
    if !cfg.analysis.enabled {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "analysis_disabled",
            "AI analysis is off. Enable it in Settings (uses your Codex subscription).",
        ));
    }
    let id_for_bg = id.clone();
    let (codex_available, live_detail) = tokio::task::spawn_blocking(move || {
        let avail = crate::agents::codex_server::is_available();
        let detail = if avail {
            crate::agents::detail(&id_for_bg)
        } else {
            None
        };
        (avail, detail)
    })
    .await
    .map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "join_error",
            "analysis task failed",
        )
    })?;
    if !codex_available {
        return Err(api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "codex_unavailable",
            "Codex is not installed or not signed in on this machine.",
        ));
    }
    let detail = match live_detail {
        Some(d) => d,
        None => state
            .store
            .archived_detail(&id)
            .await
            .ok()
            .flatten()
            .map(archived_to_detail)
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "not_found", "unknown session id"))?,
    };

    let transcript = compact_transcript(&detail, 24_000);
    if transcript.is_empty() {
        return Err(api_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "empty_session",
            "This session has no readable content to summarize.",
        ));
    }
    let prompt = format!(
        "You are analyzing a transcript from an AI coding-agent session, for the developer who ran it. \
Write a concise, skimmable summary. Cover, with short headings or bullets:\n\
- Goal: what they were trying to do\n\
- Outcome: what was actually accomplished\n\
- Key changes/decisions: notable edits, files, or technical choices\n\
- Loose ends: anything unresolved or worth following up\n\
Be specific and grounded in the transcript. Do not use any tools; reply with the summary only.\n\n\
TRANSCRIPT (source: {}):\n{}",
        detail.session.tool.label(),
        transcript
    );

    let model = cfg.analysis.model.clone();
    let timeout = std::time::Duration::from_millis(cfg.analysis.timeout_ms);
    let out = tokio::task::spawn_blocking(move || {
        crate::agents::codex_server::run_prompt(&prompt, model.as_deref(), timeout)
    })
    .await
    .map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "join_error",
            "analysis task failed",
        )
    })?;

    match out {
        Ok(c) => Ok(Json(dto::SummaryResult {
            summary: c.text,
            model: c.model,
            elapsed_ms: c.elapsed_ms,
        })),
        Err(e) => Err(api_err(StatusCode::BAD_GATEWAY, "codex_error", &e)),
    }
}

/// `GET /api/agents/sessions` — source-tagged session list (newest first).
///
/// Unified view: live sessions (flagged `preserved` when a copy is in the archive)
/// **plus** sessions the source app deleted that Saffev has kept ("resurrected"
/// from the archive, flagged `sourceDeleted`).
pub async fn agents_sessions(
    State(state): State<StudioState>,
    Query(p): Query<AgentSessionsParams>,
) -> Json<Vec<dto::AgentSessionView>> {
    let q = p.q.unwrap_or_default().to_lowercase();
    let live = tokio::task::spawn_blocking(crate::agents::all_sessions)
        .await
        .unwrap_or_default();
    let archived = state.store.archived_sessions().await.unwrap_or_default();

    let live_ids: std::collections::HashSet<&str> = live.iter().map(|s| s.id.as_str()).collect();
    let archived_ids: std::collections::HashSet<&str> =
        archived.iter().map(|a| a.id.as_str()).collect();

    let mut out: Vec<dto::AgentSessionView> = Vec::with_capacity(live.len() + archived.len());
    for s in &live {
        let mut v = agent_session_view(s, 0);
        v.preserved = archived_ids.contains(s.id.as_str());
        out.push(v);
    }
    // Archived-only sessions: include any archived session absent from the
    // live list (whether its source file was deleted, a DB-backed tool pruned
    // it without leaving a file path, or it aged past the live list cap).
    for a in &archived {
        if !live_ids.contains(a.id.as_str()) {
            out.push(archived_session_view(a));
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.updated_ts));

    if let Some(tool) = p.tool.as_deref() {
        out.retain(|v| v.tool == tool);
    }
    if !q.is_empty() {
        // Search is two things at once, and users should not have to know which.
        //
        // 1. Metadata (title / project / model / tool) — works for every session,
        //    archived or not, because it comes from the cheap list parse.
        // 2. Content (what was actually said) — served by the archive's full-text
        //    index, so it covers PRESERVED sessions. Scanning every live
        //    transcript per keystroke would mean re-parsing hundreds of megabytes,
        //    which is exactly the cost the archive exists to pay once.
        //
        // A session matching either way is kept; content matches also carry the
        // excerpts that explain the hit. When content search finds nothing because
        // nothing is preserved yet, this degrades to the old metadata-only
        // behavior rather than failing.
        let content: std::collections::HashMap<String, crate::store::ArchiveSearchHit> = state
            .store
            .search_archive(&q, CONTENT_SEARCH_SESSION_CAP)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|h| (h.session_id.clone(), h))
            .collect();

        out.retain(|v| {
            content.contains_key(&v.id)
                || format!(
                    "{} {} {} {}",
                    v.title.as_deref().unwrap_or(""),
                    v.project.as_deref().unwrap_or(""),
                    v.model.as_deref().unwrap_or(""),
                    v.label
                )
                .to_lowercase()
                .contains(&q)
        });
        for v in out.iter_mut() {
            if let Some(hit) = content.get(&v.id) {
                v.snippets = hit.snippets.clone();
                v.match_count = hit.match_count;
            }
        }
    }
    if p.preserved == Some(true) {
        out.retain(|v| v.preserved);
    }
    if let Some(lim) = p.limit {
        out.truncate(lim);
    }
    Json(out)
}

/// Rebuild an [`crate::agents::AgentSessionDetail`] from an archived session so
/// the detail handler is uniform across live and resurrected sessions.
fn archived_to_detail(a: crate::store::ArchivedSession) -> crate::agents::AgentSessionDetail {
    use crate::agents::{AgentMessage, AgentSession, AgentSessionDetail, MessageKind, Role};
    let tool = crate::agents::split_id(&a.id)
        .map(|(t, _)| t)
        .unwrap_or(crate::agents::AgentTool::ClaudeCode);
    let parse_role = |s: &str| match s {
        "assistant" => Role::Assistant,
        "tool" => Role::Tool,
        "system" => Role::System,
        _ => Role::User,
    };
    let parse_kind = |s: &str| match s {
        "thinking" => MessageKind::Thinking,
        "tool_use" => MessageKind::ToolUse,
        "tool_result" => MessageKind::ToolResult,
        _ => MessageKind::Text,
    };
    let session = AgentSession {
        id: a.id,
        tool,
        title: a.title,
        project: a.project,
        git_branch: a.git_branch,
        model: a.model,
        started_ts: a.started_ts,
        updated_ts: a.updated_ts,
        message_count: a.message_count,
        tool_call_count: a.tool_call_count,
        input_tokens: a.input_tokens,
        output_tokens: a.output_tokens,
        cache_tokens: a.cache_tokens,
        // The archive predates the read/write split; a resurrected session's
        // whole cache sum is priced at the read rate (documented estimate).
        cache_write_tokens: 0,
        source_path: a.source_path.unwrap_or_default(),
    };
    let messages = a
        .messages
        .into_iter()
        .map(|m| AgentMessage {
            role: parse_role(&m.role),
            kind: parse_kind(&m.kind),
            content: m.content,
            ts: m.ts,
            tool_name: m.tool_name,
        })
        .collect();
    AgentSessionDetail { session, messages }
}

/// `GET /api/agents/sessions/:id` — full transcript + on-device PII lens.
///
/// Reads the live source first; if the source app has deleted it, falls back to
/// the archive (resurrected). Flags `preserved` / `sourceDeleted` accordingly.
pub async fn agents_detail(
    State(state): State<StudioState>,
    Path(id): Path<String>,
) -> Result<Json<dto::AgentSessionDetailView>, ApiErr> {
    let id2 = id.clone();
    let live = tokio::task::spawn_blocking(move || crate::agents::detail(&id2))
        .await
        .ok()
        .flatten();
    let (d, preserved, source_deleted) = match live {
        Some(d) => {
            let is_pres = state.store.is_archived(&id).await.unwrap_or(false);
            (d, is_pres, false)
        }
        None => {
            let a = state
                .store
                .archived_detail(&id)
                .await
                .ok()
                .flatten()
                .ok_or_else(|| {
                    api_err(StatusCode::NOT_FOUND, "not_found", "unknown session id")
                })?;
            let sd = a.source_deleted;
            (archived_to_detail(a), true, sd)
        }
    };
    // Scan the transcript for PII (what was pasted into the agent). Dedupe by
    // (kind, value-hash) so a repeated secret counts once, and cap the total.
    let mut pii = Vec::new();
    if let Some(det) = AGENT_DETECTOR.as_ref() {
        let mut seen: std::collections::HashSet<(crate::brain::PiiKind, String)> =
            std::collections::HashSet::new();
        'outer: for m in &d.messages {
            let side = match m.role {
                crate::agents::Role::Assistant => crate::brain::Side::Response,
                _ => crate::brain::Side::Request,
            };
            for f in det.scan(side, &m.content) {
                if seen.insert((f.kind, f.value_hash.clone())) {
                    pii.push(agent_finding_view(&f));
                    if pii.len() >= 200 {
                        break 'outer;
                    }
                }
            }
        }
    }
    // Session ↔ commit linkage (G5 rubric d): for a preserved session with a
    // known project, list the commits made there during the session window.
    // Computed on-demand — one local `git log`, off the async runtime because
    // it execs a process — and fail-soft: no repo / no git = just no list.
    let linked_commits = match (&d.session.project, preserved) {
        (Some(project), true) if !project.is_empty() => {
            let project = std::path::PathBuf::from(project);
            let branch = d.session.git_branch.clone();
            let (started, updated) = (d.session.started_ts, d.session.updated_ts);
            tokio::task::spawn_blocking(move || {
                crate::agents::gitlink::commits_for(
                    &project,
                    branch.as_deref(),
                    started,
                    updated,
                    crate::agents::gitlink::DEFAULT_PAD_MS,
                )
            })
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|c| dto::CommitLinkView {
                hash: c.hash,
                summary: c.summary,
                ts: c.ts,
            })
            .collect()
        }
        _ => Vec::new(),
    };
    let mut session = agent_session_view(&d.session, pii.len() as u32);
    session.preserved = preserved;
    session.source_deleted = source_deleted;
    let messages = d.messages.iter().map(agent_msg_view).collect();
    Ok(Json(dto::AgentSessionDetailView {
        session,
        messages,
        pii,
        linked_commits,
    }))
}

/// `POST /api/archive/run` — trigger a snapshot into the archive (gated on enabled).
pub async fn archive_run(
    State(state): State<StudioState>,
) -> Result<Json<crate::agents::archive::SnapshotSummary>, ApiErr> {
    let cfg = state.config.load();
    if !cfg.archive.enabled {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "archive_disabled",
            "Preservation is off. Enable it in Settings to archive your history.",
        ));
    }
    // If the user asked for redaction and the detector will not build, refuse
    // rather than archive raw secrets under a setting that says otherwise.
    let redaction = crate::agents::archive::Redaction::from_config(&cfg).map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            "redaction_unavailable",
            &format!(
                "Redaction is on but a PII pattern failed to compile, so nothing was archived \
                 (archiving would have stored unredacted text): {e}"
            ),
        )
    })?;
    let summary =
        crate::agents::archive::run_snapshot(&state.store, redaction, cfg.archive.mirror_repos)
            .await
            .map_err(internal)?;
    Ok(Json(summary))
}

/// `POST /api/backup` — back up the store to the export destination, in this
/// process (no second store open, no child process). Incremental when a usable
/// chain exists; `{"full": true}` starts a new one. `409` while another backup
/// runs; `503` when the destination is missing (e.g. an unplugged drive).
pub async fn backup_run(
    State(state): State<StudioState>,
    body: Option<Json<dto::BackupRequest>>,
) -> Result<Json<dto::BackupResultView>, ApiErr> {
    if crate::backup::is_running() {
        return Err(api_err(
            StatusCode::CONFLICT,
            "backup_running",
            "A backup is already running.",
        ));
    }
    let full = body.map(|b| b.0.full).unwrap_or(false);
    let cfg = state.config.load_full();
    let req = if full {
        crate::backup::Request::Full
    } else {
        crate::backup::Request::Auto
    };
    let outcome = crate::backup::run(&state.store, &cfg, None, req)
        .await
        .map_err(|e| {
            let msg = e.to_string();
            let status = if msg.contains("not available") {
                StatusCode::SERVICE_UNAVAILABLE
            } else if msg.contains("denied access") {
                StatusCode::FORBIDDEN
            } else if msg.contains("already running") {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            api_err(status, "backup_failed", &msg)
        })?;
    Ok(Json(match outcome {
        crate::backup::Outcome::Unchanged { dir } => dto::BackupResultView {
            kind: "unchanged".into(),
            dir: dir.display().to_string(),
            bytes: 0,
            pruned: 0,
        },
        crate::backup::Outcome::Written {
            dir,
            manifest,
            pruned,
        } => dto::BackupResultView {
            kind: match manifest.kind {
                crate::backup::Kind::Full => "full".into(),
                crate::backup::Kind::Incremental => "incremental".into(),
            },
            dir: dir.display().to_string(),
            bytes: manifest.db_bytes,
            pruned: pruned.len() as u32,
        },
    }))
}

/// Query params for `GET /api/timeline`.
#[derive(serde::Deserialize)]
pub struct TimelineParams {
    /// Free-text query. Matches proxy metadata, session metadata, and (for
    /// preserved sessions) what was actually said.
    pub q: Option<String>,
    /// Window length in millis; omitted or 0 means everything.
    #[serde(rename = "rangeMs")]
    pub range_ms: Option<i64>,
    /// Restrict to one side: `proxy` or `agent`.
    pub kind: Option<String>,
    pub limit: Option<usize>,
}

/// `GET /api/timeline` — everything AI touched on this machine, in order.
///
/// Merges the two halves of what Saffev knows: model calls that went through the
/// proxy, and coding-agent sessions read from disk. A user should not have to
/// know which of those a memory lives in to go looking for it.
pub async fn timeline(
    State(state): State<StudioState>,
    Query(p): Query<TimelineParams>,
) -> Result<Json<dto::TimelineView>, ApiErr> {
    let q = p.q.unwrap_or_default().trim().to_lowercase();
    let limit = p.limit.unwrap_or(200).clamp(1, 1_000);
    let range_ms = p.range_ms.unwrap_or(0).max(0);
    let since = if range_ms > 0 {
        crate::agents::now_ms() - range_ms
    } else {
        0
    };
    let want_proxy = p.kind.as_deref() != Some("agent");
    let want_agent = p.kind.as_deref() != Some("proxy");

    let mut entries: Vec<dto::TimelineEntry> = Vec::new();
    let mut proxy_count = 0u32;
    let mut agent_count = 0u32;

    // --- proxied exchanges ---
    if want_proxy {
        let rows = state
            .store
            .history_since(
                crate::store::HistoryQuery {
                    q: if q.is_empty() { None } else { Some(q.clone()) },
                    limit: Some(limit as u32),
                    ..Default::default()
                },
                (since > 0).then_some(since),
            )
            .await
            .map_err(internal)?;
        for r in rows {
            proxy_count += 1;
            let resp = r.response.as_ref();
            let failed = resp
                .map(|x| x.error_kind.is_some() || x.status.map(|s| s >= 400).unwrap_or(false))
                .unwrap_or(false);
            entries.push(dto::TimelineEntry {
                kind: dto::TimelineKind::Proxy,
                ts: r.request.ts,
                source: r
                    .request
                    .source_app
                    .clone()
                    .unwrap_or_else(|| "Unknown".into()),
                label: r
                    .request
                    .source_app
                    .clone()
                    .unwrap_or_else(|| "Unknown app".into()),
                title: r.request.endpoint.clone(),
                model: r.request.model.clone(),
                project: None,
                input_tokens: r.request.input_tokens.unwrap_or(0) as u64,
                output_tokens: resp.and_then(|x| x.output_tokens).unwrap_or(0) as u64,
                pii_count: r.pii_count,
                failed,
                safety_flagged: r.safety_count > 0,
                preserved: false,
                snippets: Vec::new(),
                id: r.request.id,
            });
        }
    }

    // --- coding-agent sessions (live + archived-only) ---
    let mut has_archive_rows = false;
    if want_agent {
        let sessions = tokio::task::spawn_blocking(crate::agents::all_sessions)
            .await
            .unwrap_or_default();
        let archived = state.store.archived_sessions().await.unwrap_or_default();
        has_archive_rows = !archived.is_empty();
        let live_ids: std::collections::HashSet<&str> =
            sessions.iter().map(|s| s.id.as_str()).collect();
        let archived_ids: std::collections::HashSet<&str> =
            archived.iter().map(|a| a.id.as_str()).collect();

        // Content search reaches preserved sessions (same reasoning as the
        // Agents page: scanning every live transcript per query is the cost the
        // archive exists to pay once).
        let content: std::collections::HashMap<String, crate::store::ArchiveSearchHit> =
            if q.is_empty() {
                Default::default()
            } else {
                state
                    .store
                    .search_archive(&q, CONTENT_SEARCH_SESSION_CAP)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|h| (h.session_id.clone(), h))
                    .collect()
            };

        for s in &sessions {
            if s.updated_ts < since {
                continue;
            }
            let matches = q.is_empty()
                || content.contains_key(&s.id)
                || format!(
                    "{} {} {}",
                    s.title.as_deref().unwrap_or(""),
                    s.project.as_deref().unwrap_or(""),
                    s.model.as_deref().unwrap_or("")
                )
                .to_lowercase()
                .contains(&q);
            if !matches {
                continue;
            }
            agent_count += 1;
            let hit = content.get(&s.id);
            entries.push(dto::TimelineEntry {
                kind: dto::TimelineKind::Agent,
                ts: s.updated_ts,
                source: s.tool.key().to_string(),
                label: s.tool.label().to_string(),
                title: s
                    .title
                    .clone()
                    .unwrap_or_else(|| "Untitled session".to_string()),
                model: s.model.clone(),
                project: s.project.clone(),
                input_tokens: s.input_tokens,
                output_tokens: s.output_tokens,
                pii_count: 0,
                failed: false,
                safety_flagged: false,
                preserved: archived_ids.contains(s.id.as_str()),
                snippets: hit.map(|h| h.snippets.clone()).unwrap_or_default(),
                id: s.id.clone(),
            });
        }

        // Archived-only sessions (deleted from source or aged past live list cap)
        // must also appear in Timeline and carry their FTS content matches.
        for a in &archived {
            if live_ids.contains(a.id.as_str()) || a.updated_ts < since {
                continue;
            }
            let matches = q.is_empty()
                || content.contains_key(&a.id)
                || format!(
                    "{} {} {}",
                    a.title.as_deref().unwrap_or(""),
                    a.project.as_deref().unwrap_or(""),
                    a.model.as_deref().unwrap_or("")
                )
                .to_lowercase()
                .contains(&q);
            if !matches {
                continue;
            }
            agent_count += 1;
            let hit = content.get(&a.id);
            let tool_label = crate::agents::split_id(&a.id)
                .map(|(t, _)| t.label().to_string())
                .unwrap_or_else(|| a.tool.clone());
            entries.push(dto::TimelineEntry {
                kind: dto::TimelineKind::Agent,
                ts: a.updated_ts,
                source: a.tool.clone(),
                label: tool_label,
                title: a
                    .title
                    .clone()
                    .unwrap_or_else(|| "Untitled session".to_string()),
                model: a.model.clone(),
                project: a.project.clone(),
                input_tokens: a.input_tokens,
                output_tokens: a.output_tokens,
                pii_count: 0,
                failed: false,
                safety_flagged: false,
                preserved: true,
                snippets: hit.map(|h| h.snippets.clone()).unwrap_or_default(),
                id: a.id.clone(),
            });
        }
    }

    entries.sort_by_key(|a| std::cmp::Reverse(a.ts));
    let content_search = if want_agent {
        has_archive_rows
    } else {
        state.store.has_archived_sessions().await.unwrap_or(false)
    };
    entries.truncate(limit);

    Ok(Json(dto::TimelineView {
        entries,
        proxy_count,
        agent_count,
        content_search,
    }))
}

/// Query params for `GET /api/archive/verify`.
#[derive(serde::Deserialize, Default)]
pub struct VerifyParams {
    /// `1`/`true` forces a full re-verification now.
    pub fresh: Option<String>,
}

/// How long a polling view may reuse an integrity verdict while the archive
/// is unchanged. Any archival moves the chain head and re-verifies at once.
const VERIFY_REUSE: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// `GET /api/archive/verify` — walk the integrity chain and report the result.
///
/// The walk re-hashes every archived message, so a verdict is reused while
/// the archive is unchanged (up to [`VERIFY_REUSE`]); `?fresh=1` (the
/// Studio's explicit Verify) always recomputes.
pub async fn archive_verify(
    State(state): State<StudioState>,
    Query(params): Query<VerifyParams>,
) -> Result<Json<dto::ArchiveIntegrityView>, ApiErr> {
    let fresh = matches!(params.fresh.as_deref(), Some("1" | "true"));
    let v = if fresh {
        state.store.verify_archive().await
    } else {
        state.store.verify_archive_cached(VERIFY_REUSE).await
    }
    .map_err(internal)?;
    Ok(Json(dto::ArchiveIntegrityView {
        proof_statement: proof_statement(&v),
        entries: v.entries,
        sessions: v.sessions,
        intact: v.intact,
        broken_at: v.broken_at,
        altered_sessions: v.altered_sessions,
        head_digest: v.head_digest,
        head_ts: v.head_ts,
    }))
}

/// The integrity verdict as one sentence a person can read out loud.
///
/// A bare `intact: true` is a green tick with no argument behind it. This
/// states what was recomputed, what value anchors it and when, and — on
/// failure — exactly where the chain broke and which sessions were altered, so
/// the user never has to translate digests into meaning themselves.
fn proof_statement(v: &crate::store::ArchiveIntegrity) -> String {
    if v.entries == 0 {
        return "The integrity chain has no entries yet. The next snapshot writes the first \
                entries; sessions preserved by an older version predate the chain."
            .to_string();
    }
    if v.intact {
        let head = v.head_digest.as_deref().unwrap_or_default();
        let head_short: String = head.chars().take(16).collect();
        return format!(
            "Every one of the {} chain entries across {} sessions recomputed correctly. \
             The head digest is {}… committed at {}. Any edit to archived content after \
             capture would break this chain.",
            v.entries,
            v.sessions,
            head_short,
            fmt_utc(v.head_ts.unwrap_or_default()),
        );
    }
    let altered = if v.altered_sessions.is_empty() {
        String::new()
    } else {
        format!(" Altered since capture: {}.", v.altered_sessions.join(", "))
    };
    format!(
        "Integrity verification FAILED: {}.{altered} The archived content no longer matches \
         what was recorded when it was preserved.",
        v.broken_at
            .as_deref()
            .unwrap_or("the chain does not recompute"),
    )
}

/// Unix millis as a compact UTC stamp (`2026-07-28 14:03 UTC`). UTC on purpose:
/// a proof statement may be quoted to someone in another timezone, and a local
/// wall-clock time would make two people read two different moments.
fn fmt_utc(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ms / 1000)
        .map(|t| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02} UTC",
                t.year(),
                u8::from(t.month()),
                t.day(),
                t.hour(),
                t.minute()
            )
        })
        .unwrap_or_else(|_| format!("unix {ms} ms"))
}

/// `POST /api/archive/audit` — write an audit bundle to a folder on disk.
///
/// The point is to be handed to someone else. A reviewer who has never run
/// Saffev should be able to open the folder and check the claims themselves:
/// the transcripts, the integrity chain, what each digest covers, and how to
/// recompute them. So the bundle carries a README explaining the method,
/// including its limits.
pub async fn archive_audit(
    State(state): State<StudioState>,
) -> Result<Json<dto::AuditExportResult>, ApiErr> {
    if !state.config.load().archive.enabled {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "archive_disabled",
            "Preservation is off, so there is nothing to audit.",
        ));
    }

    let stamp = crate::agents::now_ms();
    let base = state.config.load().export_base();
    // Honor the same unplugged-mount safety invariant as `backup::run` and
    // `archive_export`: never create a missing mount point on the internal disk.
    let base_ok = {
        let b = base.clone();
        tokio::task::spawn_blocking(move || b.is_dir())
            .await
            .unwrap_or(false)
    };
    if !base_ok {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "bad_dest",
            "the configured export destination does not exist or is not mounted",
        ));
    }

    let integrity = state.store.verify_archive().await.map_err(internal)?;
    let log = state.store.archive_log().await.map_err(internal)?;
    let sessions = state.store.archived_sessions().await.map_err(internal)?;

    // Fetch all session details before writing to disk, then perform every
    // filesystem operation inside one `spawn_blocking` worker task.
    let mut transcripts_to_write: Vec<(String, String)> = Vec::with_capacity(sessions.len());
    let mut fetch_errors = 0u32;
    for s in &sessions {
        match state.store.archived_detail(&s.id).await {
            Ok(Some(full)) => {
                let detail = archived_to_detail(full);
                let name = safe_audit_transcript_name(&s.id);
                let md = crate::agents::export::to_markdown(&detail);
                transcripts_to_write.push((name, md));
            }
            _ => fetch_errors += 1,
        }
    }

    let dir = base.join(format!("Saffev-Audit-{stamp}"));

    // The chain, verbatim, so it can be recomputed independently.
    let chain: Vec<serde_json::Value> = log
        .iter()
        .map(|e| {
            serde_json::json!({
                "seq": e.seq,
                "ts": e.ts,
                "sessionId": e.session_id,
                "contentDigest": e.content_digest,
                "prevDigest": e.prev_digest,
                "entryDigest": e.entry_digest,
            })
        })
        .collect();

    let manifest = serde_json::json!({
        "tool": crate::brand::APP_NAME,
        "version": crate::VERSION,
        "generatedTs": stamp,
        "integrity": {
            "intact": integrity.intact,
            "entries": integrity.entries,
            "sessions": integrity.sessions,
            "brokenAt": integrity.broken_at,
            "alteredSessions": integrity.altered_sessions,
            "headDigest": integrity.head_digest,
            "headTs": integrity.head_ts,
        },
        "chain": chain,
    })
    .to_string();
    let readme = audit_readme(&integrity);
    let dir_bg = dir.clone();
    let write_res = tokio::task::spawn_blocking(move || -> std::result::Result<(u32, u32), String> {
        let transcripts = dir_bg.join("transcripts");
        std::fs::create_dir_all(&transcripts)
            .map_err(|e| format!("could not create {}: {e}", dir_bg.display()))?;
        std::fs::write(dir_bg.join("manifest.json"), manifest)
            .map_err(|e| format!("could not write manifest.json: {e}"))?;
        std::fs::write(dir_bg.join("README.md"), readme)
            .map_err(|e| format!("could not write README.md: {e}"))?;
        let mut written = 0u32;
        let mut write_errors = 0u32;
        for (name, md) in transcripts_to_write {
            if std::fs::write(transcripts.join(name), md).is_ok() {
                written += 1;
            } else {
                write_errors += 1;
            }
        }
        Ok((written, write_errors))
    })
    .await
    .map_err(|_| api_err(StatusCode::INTERNAL_SERVER_ERROR, "export_failed", "audit task failed"))?;

    let (written, write_errors) = write_res.map_err(|msg| {
        api_err(StatusCode::INTERNAL_SERVER_ERROR, "export_failed", &msg)
    })?;

    Ok(Json(dto::AuditExportResult {
        dir: dir.to_string_lossy().to_string(),
        sessions: written,
        errors: fetch_errors + write_errors,
        intact: integrity.intact,
        head_digest: integrity.head_digest,
    }))
}

/// Sanitize a session id into a single safe `.md` filename component (never
/// allowing `/`, `\`, `..`, or control chars to escape `transcripts/`).
fn safe_audit_transcript_name(id: &str) -> String {
    let sanitized: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('_');
    let base = if trimmed.is_empty() { "session" } else { trimmed };
    if sanitized == id.replace(':', "_") && !base.is_empty() {
        format!("{base}.md")
    } else {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(id.as_bytes());
        let suffix: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
        format!("{base}_{suffix}.md")
    }
}

fn write_export(path: &std::path::Path, body: &str) -> Result<(), ApiErr> {
    std::fs::write(path, body).map_err(|e| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "export_failed",
            &format!("could not write {}: {e}", path.display()),
        )
    })
}

/// The explanation that ships inside the audit bundle. Written for someone who
/// has never seen this tool, and honest about what the evidence does not prove.
fn audit_readme(v: &crate::store::ArchiveIntegrity) -> String {
    let verdict = if v.intact {
        "INTACT — every entry recomputed correctly and every archived session still \
         matches what was recorded when it was preserved."
    } else {
        "NOT INTACT — see `brokenAt` in manifest.json."
    };
    format!(
        "# {app} audit bundle\n\n\
         ## What this is\n\n\
         A copy of the AI coding sessions preserved on this machine, plus the integrity \
         chain that shows they have not been altered since they were preserved.\n\n\
         - `transcripts/` — one Markdown file per session.\n\
         - `manifest.json` — the full integrity chain and the verification result.\n\n\
         ## Verification result\n\n\
         {verdict}\n\n\
         - Entries in the chain: {entries}\n\
         - Sessions covered: {sessions}\n\
         - Head digest: `{head}`\n\n\
         ## How the chain works\n\n\
         Every time a session is preserved, one entry is appended to a log. Each entry \
         contains a SHA-256 digest of that session's stored content, and a SHA-256 digest \
         of itself that also covers the previous entry's digest. Changing, inserting, or \
         removing any entry therefore breaks every entry after it.\n\n\
         To check it yourself, walk `chain` in order and confirm that:\n\n\
         1. each entry's `prevDigest` equals the previous entry's `entryDigest` (empty for \
         the first), and\n\
         2. `entryDigest` = SHA-256 of `seq`, `ts`, `sessionId`, `contentDigest` and \
         `prevDigest`, each followed by a zero byte.\n\n\
         ## What this does not prove\n\n\
         This shows the archive is internally consistent and has not been edited by \
         anything that did not also rewrite the whole chain. It is **not** proof against \
         someone who controls this machine and recomputes every digest deliberately. \
         Proving that would need the head digest to be recorded somewhere outside this \
         machine at the time of preservation. If you need that, record the head digest \
         above with a third party and compare it later.\n",
        app = crate::brand::APP_NAME,
        verdict = verdict,
        entries = v.entries,
        sessions = v.sessions,
        head = v.head_digest.as_deref().unwrap_or("(nothing archived)"),
    )
}

/// Query for the export endpoint.
#[derive(Debug, serde::Deserialize)]
pub struct ExportParams {
    /// `md` | `json` (default `md`).
    pub format: Option<String>,
}

/// `GET /api/agents/sessions/:id/export?format=md|json` — download one session.
pub async fn agents_export(
    State(state): State<StudioState>,
    Path(id): Path<String>,
    Query(p): Query<ExportParams>,
) -> Result<Response, ApiErr> {
    let format = crate::agents::export::Format::parse(p.format.as_deref().unwrap_or("md"))
        .ok_or_else(|| {
            api_err(
                StatusCode::BAD_REQUEST,
                "bad_format",
                "format must be md or json",
            )
        })?;

    // Live first, else archive.
    let id2 = id.clone();
    let live = tokio::task::spawn_blocking(move || crate::agents::detail(&id2))
        .await
        .ok()
        .flatten();
    let detail = match live {
        Some(d) => d,
        None => {
            let a = state
                .store
                .archived_detail(&id)
                .await
                .ok()
                .flatten()
                .ok_or_else(|| {
                    api_err(StatusCode::NOT_FOUND, "not_found", "unknown session id")
                })?;
            archived_to_detail(a)
        }
    };
    let body = crate::agents::export::render(&detail, format);
    let filename = format!(
        "{}.{}",
        crate::agents::export::safe_filename(&detail),
        format.ext()
    );
    Ok((
        [
            (
                axum::http::header::CONTENT_TYPE,
                format.content_type().to_string(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        body,
    )
        .into_response())
}

/// Body for `POST /api/archive/export`.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportAllBody {
    /// `md` | `json` (default `md`).
    pub format: Option<String>,
    /// Restrict to one tool key.
    pub tool: Option<String>,
    /// Destination directory. Default: `Saffev-Export` inside the configured
    /// export destination ([`crate::config::Config::export_base`]).
    pub dest: Option<String>,
}

fn write_session_export(
    dir: &std::path::Path,
    d: &crate::agents::AgentSessionDetail,
    format: crate::agents::export::Format,
) -> std::io::Result<()> {
    let sub = dir.join(d.session.tool.key());
    std::fs::create_dir_all(&sub)?;
    let path = sub.join(format!(
        "{}.{}",
        crate::agents::export::safe_filename(d),
        format.ext()
    ));
    std::fs::write(path, crate::agents::export::render(d, format))
}

/// `POST /api/archive/export` — export every session to a folder on disk (one
/// file per session, foldered by tool). Exports from the archive when populated
/// (fast, and includes sessions the source has deleted); otherwise reads live
/// sources. It's the user's data, in open formats, theirs to keep.
pub async fn archive_export(
    State(state): State<StudioState>,
    Json(body): Json<ExportAllBody>,
) -> Result<Json<dto::ExportSummary>, ApiErr> {
    let format = crate::agents::export::Format::parse(body.format.as_deref().unwrap_or("md"))
        .ok_or_else(|| {
            api_err(
                StatusCode::BAD_REQUEST,
                "bad_format",
                "format must be md or json",
            )
        })?;
    let base = state.config.load().export_base();
    let dir = match body.dest.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        None => base.join("Saffev-Export"),
        Some(raw) => {
            let candidate = std::path::PathBuf::from(raw);
            if candidate
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "bad_dest",
                    "export destination must not contain `..` components",
                ));
            }
            let resolved = if candidate.is_absolute() {
                candidate
            } else {
                base.join(candidate)
            };
            if !base.is_dir() {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "bad_dest",
                    "the configured export destination does not exist or is not mounted",
                ));
            }
            let canon_base = base.canonicalize().map_err(internal)?;
            // Walk up to the deepest existing ancestor and canonicalize it,
            // catching symlink escapes through nested non-existent dirs AND
            // handling macOS `/tmp` -> `/private/tmp` symlinks accurately.
            let mut tail_parts: Vec<std::ffi::OsString> = Vec::new();
            let mut cur = resolved.as_path();
            let canon_ancestor = loop {
                if cur.exists() {
                    break cur.canonicalize().map_err(|_| {
                        api_err(
                            StatusCode::BAD_REQUEST,
                            "bad_dest",
                            "export destination could not be resolved",
                        )
                    })?;
                }
                match (cur.file_name(), cur.parent()) {
                    (Some(name), Some(parent)) => {
                        tail_parts.push(name.to_os_string());
                        cur = parent;
                    }
                    _ => {
                        return Err(api_err(
                            StatusCode::BAD_REQUEST,
                            "bad_dest",
                            "export destination must stay within the configured export_dir",
                        ));
                    }
                }
            };
            if !canon_ancestor.starts_with(&canon_base) {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "bad_dest",
                    "export destination must stay within the configured export_dir",
                ));
            }
            let mut safe = canon_ancestor;
            for part in tail_parts.into_iter().rev() {
                safe.push(part);
            }
            safe
        }
    };
    if !base.is_dir() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "bad_dest",
            "the configured export destination does not exist or is not mounted",
        ));
    }
    {
        let dir_mk = dir.clone();
        tokio::task::spawn_blocking(move || std::fs::create_dir_all(&dir_mk))
            .await
            .map_err(|_| internal("export dir task failed"))?
            .map_err(internal)?;
    }
    let tool = body.tool.filter(|t| !t.is_empty());

    let has_archive = state.store.has_archived_sessions().await.unwrap_or(false);
    let (count, errors) = if has_archive {
        let mut details = Vec::new();
        let mut fetch_errors = 0u32;
        for a in state.store.archived_sessions().await.map_err(internal)? {
            if tool.as_deref().map(|t| a.tool != t).unwrap_or(false) {
                continue;
            }
            match state.store.archived_detail(&a.id).await {
                Ok(Some(full)) => details.push(archived_to_detail(full)),
                _ => fetch_errors += 1,
            }
        }
        let dir2 = dir.clone();
        let (written, write_errors) = tokio::task::spawn_blocking(move || {
            let mut count = 0u32;
            let mut errors = 0u32;
            for detail in &details {
                if write_session_export(&dir2, detail, format).is_ok() {
                    count += 1;
                } else {
                    errors += 1;
                }
            }
            (count, errors)
        })
        .await
        .map_err(|_| internal("export task failed"))?;
        (written, fetch_errors + write_errors)
    } else {
        let dir2 = dir.clone();
        tokio::task::spawn_blocking(move || {
            let mut count = 0u32;
            let mut errors = 0u32;
            for s in crate::agents::all_sessions() {
                if tool.as_deref().map(|t| s.tool.key() != t).unwrap_or(false) {
                    continue;
                }
                match crate::agents::detail(&s.id) {
                    Some(d) => {
                        if write_session_export(&dir2, &d, format).is_ok() {
                            count += 1;
                        } else {
                            errors += 1;
                        }
                    }
                    None => errors += 1,
                }
            }
            (count, errors)
        })
        .await
        .map_err(|_| internal(crate::Error::Store("export task failed".into())))?
    };

    Ok(Json(dto::ExportSummary {
        count,
        errors,
        dir: dir.display().to_string(),
    }))
}

/// `GET /api/agents/analytics` — cross-session rollups (by tool, by model).
/// `GET /api/agents/privacy?rangeMs=…`
///
/// The cross-history privacy report: what kinds of secrets appear in your
/// preserved coding-agent transcripts, in which tools and projects, and which
/// sessions to look at. `rangeMs` bounds the window; omit it for everything.
///
/// Scans the archive rather than the live files (see `agents::privacy`), and
/// reports its own coverage so the numbers are never mistaken for a full sweep.
pub async fn agents_privacy(
    State(state): State<StudioState>,
    Query(p): Query<RangeParams>,
) -> Json<dto::AgentPrivacyReport> {
    let cfg = state.config.load();
    let range_ms = p.range_ms.unwrap_or(0).max(0);
    let r = crate::agents::privacy::report(&state.store, &cfg, range_ms).await;

    let group = |g: &crate::agents::privacy::NamedCount| dto::AgentPiiGroup {
        name: g.name.clone(),
        count: g.count,
    };

    Json(dto::AgentPrivacyReport {
        generated_ts: r.generated_ts,
        range_ms: r.range_ms,
        sessions_with_findings: r.sessions_with_findings,
        total_findings: r.total_findings,
        user_side_findings: r.user_side_findings,
        high_signal_findings: r.high_signal_findings,
        high_signal_user_side: r.high_signal_user_side,
        by_kind: r
            .by_kind
            .iter()
            .map(|k| dto::AgentPiiKind {
                name: k.name.clone(),
                count: k.count,
                noisy: k.noisy,
            })
            .collect(),
        by_tool: r
            .by_tool
            .iter()
            .map(|g| dto::AgentPiiGroup {
                // Tools are stored by key; show the human label.
                name: crate::agents::split_id(&format!("{}:x", g.name))
                    .map(|(t, _)| t.label().to_string())
                    .unwrap_or_else(|| g.name.clone()),
                count: g.count,
            })
            .collect(),
        by_project: r.by_project.iter().map(group).collect(),
        top_sessions: r
            .top_sessions
            .iter()
            .map(|s| dto::AgentPiiSession {
                session_id: s.session_id.clone(),
                tool: s.tool.clone(),
                label: crate::agents::split_id(&s.session_id)
                    .map(|(t, _)| t.label().to_string())
                    .unwrap_or_else(|| s.tool.clone()),
                title: s.title.clone(),
                project: s.project.clone(),
                updated_ts: s.updated_ts,
                findings: s.findings,
                user_side: s.user_side,
                kinds: s.kinds.clone(),
            })
            .collect(),
        coverage: dto::AgentPiiCoverage {
            preserved: r.coverage.preserved,
            total: r.coverage.total,
            archive_enabled: cfg.archive.enabled,
        },
    })
}

pub async fn agents_analytics(State(state): State<StudioState>) -> Json<dto::AgentAnalytics> {
    let pricing = state.config.load().pricing.clone();
    // Run all synchronous filesystem scanning, JSONL usage parsing, and rollup
    // computation in one blocking worker pass (and derive `by_tool` from the
    // already-listed `sessions` instead of calling `detected()`, which scanned
    // everything a second time).
    let report = tokio::task::spawn_blocking(move || {
        let sessions = crate::agents::all_sessions();
        let by_tool = crate::agents::tool_stats_with(&sessions, &pricing);
        let total_sessions = sessions.len() as u32;
        let total_tokens: u64 = sessions
            .iter()
            .map(|s| s.input_tokens + s.output_tokens)
            .sum();
        let total_tool_calls: u64 = sessions.iter().map(|s| s.tool_call_count as u64).sum();
        let total_cost_usd: f64 = by_tool.iter().map(|t| t.cost_usd).sum();

        let mut models: BTreeMap<String, (u32, u64, f64)> = BTreeMap::new();
        for s in &sessions {
            let name = s.model.clone().unwrap_or_else(|| "unknown".into());
            let e = models.entry(name).or_insert((0, 0, 0.0));
            e.0 += 1;
            e.1 += s.input_tokens + s.output_tokens;
            e.2 += crate::agents::cost_usd_split_with(
                &pricing,
                s.model.as_deref(),
                s.input_tokens,
                s.output_tokens,
                s.cache_tokens,
                s.cache_write_tokens,
            );
        }
        let mut by_model: Vec<dto::AgentModelStat> = models
            .into_iter()
            .map(
                |(model, (sessions, tokens, cost_usd))| dto::AgentModelStat {
                    model,
                    sessions,
                    tokens,
                    cost_usd,
                },
            )
            .collect();
        by_model.sort_by_key(|a| std::cmp::Reverse(a.tokens));

        // G3 usage report: per-request events (Claude Code JSONL) -> daily rows,
        // 5-hour billing blocks with live burn, plan progress. Pure local reads.
        let now = crate::agents::now_ms();
        let usage = {
            let events = crate::agents::usage::claude_code_events(
                &crate::agents::usage::default_claude_projects_dir(),
            );
            if events.is_empty() {
                None
            } else {
                let mut daily = crate::agents::usage::daily(&events, &pricing);
                if daily.len() > 30 {
                    daily.drain(..daily.len() - 30);
                }
                let mut blocks = crate::agents::usage::blocks(&events, &pricing, now);
                let plan = blocks.iter().find(|b| b.is_active).map(|active| {
                    // Allowance: the user's configured estimate, else the
                    // highest OBSERVED block (needs no invented number).
                    // Baseline = the max of COMPLETED blocks — including the
                    // active one made the bar read exactly 100% whenever the
                    // current block was the all-time max (G3 closing critic).
                    // With no completed history the active block is all there
                    // is, and 100% is the honest answer.
                    let completed_max = blocks
                        .iter()
                        .filter(|b| !b.is_gap && !b.is_active)
                        .map(|b| b.totals.cost_usd)
                        .fold(0.0f64, f64::max);
                    let observed_max = if completed_max > 0.0 {
                        completed_max
                    } else {
                        active.totals.cost_usd
                    };
                    let allowance = if pricing.plan_block_allowance_usd > 0.0 {
                        pricing.plan_block_allowance_usd
                    } else {
                        observed_max
                    };
                    dto::PlanProgress {
                        plan: if pricing.plan.is_empty() {
                            "observed-max".to_string()
                        } else {
                            pricing.plan.clone()
                        },
                        block_cost_allowance_usd: allowance,
                        spent_usd: active.totals.cost_usd,
                        used_fraction: if allowance > 0.0 {
                            active.totals.cost_usd / allowance
                        } else {
                            0.0
                        },
                        resets_in_ms: (active.end_ts - now).max(0),
                    }
                });
                if blocks.len() > 20 {
                    blocks.drain(..blocks.len() - 20);
                }
                Some(dto::UsageReport {
                    pricing_as_of: pricing.as_of.clone(),
                    monthly: crate::agents::usage::monthly(&events, &pricing),
                    daily,
                    blocks,
                    totals: crate::agents::usage::totals(&events, &pricing),
                    plan,
                })
            }
        };

        // Daily spend by tool: sessions dated by last activity for every tool,
        // then Claude Code's day rows replaced by the usage engine's exact ones.
        let daily_by_tool = {
            let mut rows = crate::agents::daily_by_tool(&sessions, &pricing, now, 30);
            if let Some(u) = usage.as_ref() {
                let cc = crate::agents::AgentTool::ClaudeCode.key();
                let exact: BTreeMap<&str, &crate::agents::usage::DailyRow> =
                    u.daily.iter().map(|d| (d.date.as_str(), d)).collect();
                for row in rows.iter_mut() {
                    row.cost_by_tool.remove(cc);
                    row.tokens_by_tool.remove(cc);
                    if let Some(d) = exact.get(row.date.as_str()) {
                        let t = &d.totals;
                        if t.cost_usd > 0.0 || t.input + t.output > 0 {
                            row.cost_by_tool.insert(cc.to_string(), t.cost_usd);
                            row.tokens_by_tool.insert(
                                cc.to_string(),
                                t.input + t.output + t.cache_read + t.cache_write,
                            );
                        }
                    }
                }
            }
            rows
        };
        let tool_labels: BTreeMap<String, String> = by_tool
            .iter()
            .map(|t| (t.tool.key().to_string(), t.tool.label().to_string()))
            .collect();

        dto::AgentAnalytics {
            total_sessions,
            total_tokens,
            total_cost_usd,
            total_tool_calls,
            by_tool: by_tool.iter().map(tool_stat_view).collect(),
            by_model,
            usage,
            daily_by_tool,
            tool_labels,
        }
    })
    .await
    .unwrap_or_else(|_| dto::AgentAnalytics {
        total_sessions: 0,
        total_tokens: 0,
        total_cost_usd: 0.0,
        total_tool_calls: 0,
        by_tool: Vec::new(),
        by_model: Vec::new(),
        usage: None,
        daily_by_tool: Vec::new(),
        tool_labels: BTreeMap::new(),
    });

    Json(report)
}

/// `GET /api/settings`
///
/// Reads the **live** config snapshot (`state.config.load()`), so it reflects any
/// hot-reloadable change a prior `PUT /api/settings` swapped in — without a
/// restart.
pub async fn settings_get(
    State(state): State<StudioState>,
) -> Result<Json<dto::SettingsView>, ApiErr> {
    let cfg = state.config.load_full();
    Ok(Json(settings_view_async(cfg).await))
}

/// Process-wide mutex serializing `PUT /api/settings` read-modify-save-swap so
/// concurrent saves cannot clobber each other or leave TOML diverged from memory.
fn settings_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// `PUT /api/settings`
///
/// Builds the updated config from the **current live snapshot** plus the PUT
/// fields, persists it to TOML (write-through), and — for the hot-reloadable
/// fields — swaps it into the shared [`ConfigHandle`](crate::config::ConfigHandle)
/// so the running proxy *and* Studio see the change immediately, no restart.
///
/// SCOPE / SAFETY (honest by design):
/// - **Hot-reloadable** (apply live): `payload_storage`, `retention`, masking
///   (`enabled`/`dry_run`), and `handover` (the supervisor only reads it on stop).
/// - **NOT runtime-changeable**: `mode` (and ports) rebind the proxy/Studio
///   listeners and re-adopt the engine. We persist `mode` to TOML so the next
///   `saffev start` picks it up, but we do **not** swap it into the live config;
///   it is reported in `restart_required` so the operator knows a restart is
///   needed. The returned view reflects the *still-running* mode.
pub async fn settings_put(
    State(state): State<StudioState>,
    Json(body): Json<dto::SettingsUpdate>,
) -> Result<Json<dto::SettingsView>, ApiErr> {
    use std::sync::Arc;

    let _guard = settings_lock().lock().await;

    // A shared team policy outranks the Studio. Refuse BEFORE mutating or
    // recording audit rows rather than silently accepting or half-applying.
    for (field, requested) in [
        ("masking.enabled", body.masking_enabled.is_some()),
        ("masking.dry_run", body.masking_dry_run.is_some()),
        ("masking.block_kinds", body.masking_block_kinds.is_some()),
    ] {
        if requested && crate::policy::governs(field) {
            return Err(api_err(
                StatusCode::CONFLICT,
                "governed_by_policy",
                &format!(
                    "`{field}` is set by your team policy and cannot be changed here. \
                     Edit the policy file instead."
                ),
            ));
        }
    }

    // Validate bounded inputs before touching config or audit state.
    if let Some(h) = body.backup_interval_hours {
        if !(1..=720).contains(&h) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "bad_backup_interval",
                "Backup interval must be between 1 and 720 hours.",
            ));
        }
    }

    // Base everything on the CURRENT live snapshot, not a startup capture.
    let current = state.config.load_full();

    // `persisted`: the full config written to TOML (includes mode for next start).
    // `live`: the config we will swap into the handle (hot-reloadable fields only;
    //          mode is intentionally left at the running value).
    let mut persisted = (*current).clone();
    let mut live = (*current).clone();
    let mut restart_required: Vec<String> = Vec::new();
    let mut audit_ops: Vec<crate::store::WriteOp> = Vec::new();

    // Preserve any previously persisted (restart-required) `mode` change when
    // this request updates unrelated fields before the daemon restarts.
    if body.mode.is_none() {
        let active_path = current.active_config_path();
        if let Ok(text) = std::fs::read_to_string(&active_path) {
            if let Ok(disk_cfg) = toml::from_str::<crate::config::Config>(&text) {
                if disk_cfg.mode != current.mode {
                    persisted.mode = disk_cfg.mode;
                }
            }
        }
    }

    // mode — NOT runtime-changeable: persist only, flag restart-required.
    if let Some(mode) = body.mode {
        if mode != current.mode {
            persisted.mode = mode;
            restart_required.push("mode".to_string());
            audit_ops.push(crate::store::WriteOp::Setting {
                key: "mode".to_string(),
                value: format!("{:?}", mode).to_lowercase(),
            });
        } else {
            persisted.mode = mode;
        }
    }

    // payload_storage — HOT-RELOADABLE.
    if let Some(payload_storage) = body.payload_storage {
        persisted.payload_storage = payload_storage;
        live.payload_storage = payload_storage;
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "payload_storage".to_string(),
            value: payload_storage.to_string(),
        });
    }

    // retention — HOT-RELOADABLE.
    if let Some(retention) = body.retention {
        persisted.retention = retention;
        live.retention = retention;
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "retention".to_string(),
            value: serde_json::to_string(&retention).unwrap_or_default(),
        });
    }

    // handover — HOT-RELOADABLE (read by the supervisor at stop time).
    if let Some(handover) = body.handover {
        persisted.handover = handover;
        live.handover = handover;
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "handover".to_string(),
            value: format!("{:?}", handover).to_lowercase(),
        });
    }

    // masking.enabled — HOT-RELOADABLE.
    if let Some(masking_enabled) = body.masking_enabled {
        persisted.masking.enabled = masking_enabled;
        live.masking.enabled = masking_enabled;
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "masking_enabled".to_string(),
            value: masking_enabled.to_string(),
        });
    }

    // masking.dry_run — HOT-RELOADABLE.
    if let Some(masking_dry_run) = body.masking_dry_run {
        persisted.masking.dry_run = masking_dry_run;
        live.masking.dry_run = masking_dry_run;
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "masking_dry_run".to_string(),
            value: masking_dry_run.to_string(),
        });
    }

    // masking.block_kinds — HOT-RELOADABLE. The one setting that can stop a
    // user's request, so it is logged explicitly like the other protective ones.
    if let Some(kinds) = body.masking_block_kinds.clone() {
        persisted.masking.block_kinds = kinds.clone();
        live.masking.block_kinds = kinds.clone();
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "masking_block_kinds".to_string(),
            value: serde_json::to_string(&kinds).unwrap_or_default(),
        });
    }

    // Eval pipeline toggles — all hot-reloadable (the worker reads config live).
    if let Some(v) = body.eval_enabled {
        persisted.eval.enabled = v;
        live.eval.enabled = v;
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "eval_enabled".to_string(),
            value: v.to_string(),
        });
    }
    if let Some(v) = body.eval_safety {
        persisted.eval.safety = v;
        live.eval.safety = v;
    }
    if let Some(v) = body.eval_quality {
        persisted.eval.quality = v;
        live.eval.quality = v;
    }
    if let Some(v) = body.eval_sample_rate {
        let v = v.clamp(0.0, 1.0);
        persisted.eval.sample_rate = v;
        live.eval.sample_rate = v;
    }
    if let Some(v) = body.eval_judge_model {
        // Empty string clears the model (judge goes inert).
        let m = v.trim();
        let val = (!m.is_empty()).then(|| m.to_string());
        persisted.eval.judge_model = val.clone();
        live.eval.judge_model = val;
    }

    // AI-analysis backend — hot-reloadable. Enabling permits sending session text
    // to OpenAI via the user's Codex, so log it as an explicit action.
    if let Some(v) = body.analysis_enabled {
        persisted.analysis.enabled = v;
        live.analysis.enabled = v;
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "analysis_enabled".to_string(),
            value: v.to_string(),
        });
    }

    // Preservation archive — hot-reloadable, opt-in, local-only.
    if let Some(v) = body.archive_enabled {
        persisted.archive.enabled = v;
        live.archive.enabled = v;
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "archive_enabled".to_string(),
            value: v.to_string(),
        });
    }
    // archive.redact — HOT-RELOADABLE. Changing it also rewrites what is already
    // stored on the next snapshot (the archive change key includes this setting),
    // so a user who turns it on does not keep a pile of raw transcripts they now
    // believe are safe.
    if let Some(v) = body.archive_redact {
        persisted.archive.redact = v;
        live.archive.redact = v;
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "archive_redact".to_string(),
            value: v.to_string(),
        });
    }
    if let Some(v) = body.archive_auto {
        persisted.archive.auto = v;
        live.archive.auto = v;
    }
    // archive.mirror_repos — HOT-RELOADABLE. Writing into the user's repos is
    // opt-in; the next snapshot backfills mirrors for already-archived
    // sessions whose file is missing.
    if let Some(v) = body.archive_mirror_repos {
        persisted.archive.mirror_repos = v;
        live.archive.mirror_repos = v;
    }

    // backup.* — HOT-RELOADABLE: the backup schedule reads the live config on
    // every check, so all apply without a restart.
    if let Some(v) = body.backup_auto {
        persisted.backup.auto = v;
        live.backup.auto = v;
    }
    if let Some(h) = body.backup_interval_hours {
        persisted.backup.interval_hours = h;
        live.backup.interval_hours = h;
    }
    if let Some(dest) = body.backup_destination {
        if dest == crate::config::BackupDestination::Icloud {
            let probe_res = tokio::task::spawn_blocking(move || -> Result<(), (String, String)> {
                let dir = crate::backup::ensure_icloud_backup_dir()
                    .map_err(|e| ("bad_backup_destination".into(), e.to_string()))?;
                // Use a `.nosync` probe so iCloud `bird` ignores the temp file.
                let probe = dir.join(format!(
                    ".saffev-write-check-{}.nosync",
                    uuid::Uuid::new_v4()
                ));
                if let Err(e) = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&probe)
                {
                    let translated = crate::backup::translate_permission_err(e, &dir);
                    return Err(("bad_backup_destination".into(), translated.to_string()));
                }
                let _ = std::fs::remove_file(&probe);
                Ok(())
            })
            .await
            .map_err(internal)?;
            if let Err((code, msg)) = probe_res {
                return Err(api_err(StatusCode::BAD_REQUEST, &code, &msg));
            }
        }
        persisted.backup.destination = dest;
        live.backup.destination = dest;
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "backup_destination".to_string(),
            value: dest.as_str().to_string(),
        });
    }

    // export_dir — HOT-RELOADABLE. Validated here rather than at export time:
    // a user pointing exports at an SD card wants to find out about a typo (or
    // an unmounted card) when they hit Save, not when tonight's export silently
    // lands somewhere else. Empty string clears back to the home-folder default.
    if let Some(v) = body.export_dir {
        let trimmed = v.trim();
        let val = if trimmed.is_empty() {
            None
        } else {
            let path = if trimmed == "~" {
                crate::agents::home()
            } else if let Some(rest) = trimmed.strip_prefix("~/") {
                crate::agents::home().join(rest)
            } else {
                std::path::PathBuf::from(trimmed)
            };
            if !path.is_absolute() {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "bad_export_dir",
                    "export destination must be an absolute path (or start with ~/)",
                ));
            }
            // Offload filesystem check + unique writability probe so sleeping
            // external/network mounts never stall a Tokio worker thread.
            let check_path = path.clone();
            let probe_res = tokio::task::spawn_blocking(move || -> Result<(), (String, String)> {
                if !check_path.is_dir() {
                    return Err((
                        "bad_export_dir".into(),
                        format!(
                            "{} does not exist or is not a directory — if it is a \
                             removable drive, check it is mounted",
                            check_path.display()
                        ),
                    ));
                }
                let probe = check_path.join(format!(
                    ".saffev-write-check-{}",
                    uuid::Uuid::new_v4()
                ));
                if let Err(e) = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&probe)
                {
                    return Err((
                        "bad_export_dir".into(),
                        format!("{} is not writable: {e}", check_path.display()),
                    ));
                }
                let _ = std::fs::remove_file(&probe);
                Ok(())
            })
            .await
            .map_err(internal)?;
            if let Err((code, msg)) = probe_res {
                return Err(api_err(StatusCode::BAD_REQUEST, &code, &msg));
            }
            Some(std::path::PathBuf::from(trimmed))
        };
        persisted.export_dir = val.clone();
        live.export_dir = val.clone();
        audit_ops.push(crate::store::WriteOp::Setting {
            key: "export_dir".to_string(),
            value: val
                .as_deref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        });
    }

    // Validate the resulting persisted config when mode changed (e.g., catch
    // port collisions introduced by toggling between Cooperative and Gateway).
    if body.mode.is_some() {
        if let Err(e) = persisted.validate() {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "invalid_config",
                &e.to_string(),
            ));
        }
    }

    // Persist the full config atomically off the async worker thread.
    let to_save = persisted.clone();
    tokio::task::spawn_blocking(move || to_save.save())
        .await
        .map_err(internal)?
        .map_err(internal)?;

    // Swap the hot-reloadable config into the shared handle so BOTH running
    // servers observe it immediately. `mode` stays at the running value in `live`,
    // so this never changes mode mid-process even though `persisted` recorded it.
    state.config.store(Arc::new(live));

    // Only record audit rows once validation and persistence succeeded.
    for op in audit_ops {
        state.store.enqueue(op);
    }

    // The returned view reflects the now-live config; restart_required surfaces any
    // persisted-but-not-applied field (currently only mode).
    let live_cfg = state.config.load_full();
    let mut view = settings_view_async(live_cfg).await;
    if !restart_required.is_empty() {
        view.restart_note = Some(format!(
            "{} saved to config but require a `saffev start` to apply \
             (they rebind ports / re-adopt the engine).",
            restart_required.join(", ")
        ));
        view.restart_required = restart_required;
    }
    Ok(Json(view))
}

/// `GET /api/stream` — Server-Sent Events of [`dto::StreamEvent`].
///
/// Subscribes to the live broadcast channel in [`StudioState`] and serializes
/// each [`dto::StreamEvent`] as a JSON SSE `data:` frame. A keep-alive comment
/// is emitted on idle so proxies/browsers hold the connection. Lagged events
/// (a slow client) are silently skipped — the live feed is best-effort, the
/// store remains the source of truth.
pub async fn stream(
    State(state): State<StudioState>,
    shutdown: Option<axum::Extension<tokio::sync::watch::Receiver<bool>>>,
) -> Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>> {
    let rx = state.events.subscribe();
    let shutdown_rx = shutdown.map(|axum::Extension(r)| r);

    // Drive the broadcast receiver as a stream without pulling in `tokio-stream`.
    // `unfold` yields one SSE frame per received event; lagged events (slow
    // subscriber) are skipped, and channel close OR server shutdown ends the
    // stream cleanly so `saffev stop` / tray Restart never stalls draining SSE.
    let s = futures::stream::unfold((rx, shutdown_rx), |(mut rx, mut shut)| async move {
        loop {
            if let Some(ref srx) = shut {
                if *srx.borrow() {
                    return None;
                }
            }
            let recv_res = match shut.as_mut() {
                Some(srx) => {
                    tokio::select! {
                        r = rx.recv() => r,
                        changed = srx.changed() => {
                            if changed.is_err() || *srx.borrow() {
                                return None;
                            }
                            continue;
                        }
                    }
                }
                None => rx.recv().await,
            };
            match recv_res {
                Ok(evt) => {
                    if let Ok(json) = serde_json::to_string(&evt) {
                        return Some((Ok(Event::default().data(json)), (rx, shut)));
                    }
                    // Unserializable event (should not happen) — skip, keep going.
                }
                Err(RecvError::Lagged(_)) => {
                    // Slow subscriber fell behind: drop and continue. The store
                    // remains the source of truth; the UI can re-fetch.
                }
                Err(RecvError::Closed) => return None,
            }
        }
    });

    Sse::new(s).keep_alive(KeepAlive::default())
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Build a [`dto::SettingsView`] from a config (token intentionally excluded).
///
/// The `restart_required` / `restart_note` fields are empty here; `settings_put`
/// fills them in when a persisted-but-not-hot-applied field (mode/ports) changed.
/// Build [`dto::SettingsView`] off the async runtime (offloading `PATH` probe
/// and `db_size_bytes` filesystem stats).
async fn settings_view_async(cfg: std::sync::Arc<crate::config::Config>) -> dto::SettingsView {
    let fallback = cfg.clone();
    tokio::task::spawn_blocking(move || settings_view(&cfg))
        .await
        .unwrap_or_else(|_| settings_view(&fallback))
}

fn settings_view(cfg: &crate::config::Config) -> dto::SettingsView {
    let icloud = crate::backup::icloud_status();
    dto::SettingsView {
        mode: cfg.mode,
        payload_storage: cfg.payload_storage,
        retention: cfg.retention,
        handover: cfg.handover,
        data_dir: cfg.data_dir.display().to_string(),
        custom_patterns: cfg.custom_patterns.iter().map(|p| p.name.clone()).collect(),
        proxy_port: cfg.ports.proxy,
        studio_port: cfg.ports.studio,
        masking_enabled: cfg.masking.enabled,
        masking_dry_run: cfg.masking.dry_run,
        masking_block_kinds: cfg.masking.block_kinds.clone(),
        policy: crate::policy::current(),
        eval_enabled: cfg.eval.enabled,
        eval_safety: cfg.eval.safety,
        eval_quality: cfg.eval.quality,
        eval_sample_rate: cfg.eval.sample_rate,
        eval_judge_model: cfg.eval.judge_model.clone(),
        analysis_enabled: cfg.analysis.enabled,
        analysis_available: crate::agents::codex_server::is_available(),
        archive_enabled: cfg.archive.enabled,
        archive_auto: cfg.archive.auto,
        archive_redact: cfg.archive.redact,
        archive_mirror_repos: cfg.archive.mirror_repos,
        backup_auto: cfg.backup.auto,
        backup_interval_hours: cfg.backup.interval_hours,
        backup_destination: cfg.backup.destination,
        backup_dir_effective: cfg.backup_base().display().to_string(),
        icloud_available: icloud.available,
        icloud_path: icloud.backup_dir.map(|p| p.display().to_string()),
        icloud_reason: icloud.reason,
        db_bytes: db_size_bytes(cfg),
        export_dir: cfg.export_dir.as_deref().map(|p| p.display().to_string()),
        export_dir_effective: cfg.export_base().display().to_string(),
        restart_required: Vec::new(),
        restart_note: None,
    }
}

/// Read the current store view of a named engine, 404 if not yet detected.
async fn current_engine_view(
    state: &StudioState,
    engine: &str,
) -> Result<dto::EngineView, ApiErr> {
    let records = state.store.engines().await.map_err(internal)?;
    let rec = records
        .into_iter()
        .find(|r| r.engine.eq_ignore_ascii_case(engine))
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "not_found", "unknown engine"))?;
    let port = rec.shadow_port.unwrap_or(rec.public_port);
    let health = if probe_loopback(port).await {
        "healthy"
    } else {
        "down"
    };
    let cfg = state.config.load();
    let active_port = match cfg.mode {
        crate::config::Mode::Gateway => cfg.ports.shadow,
        crate::config::Mode::Cooperative => cfg.ports.upstream,
    };
    let is_active = port == active_port || rec.public_port == active_port;
    Ok(engine_view(&rec, health, is_active))
}

/// Distinct PII kinds present on a given record id, for the history badge.
fn distinct_kinds(findings: &[PiiFindingRecord], record_id: &str) -> Vec<PiiKind> {
    let mut seen: Vec<PiiKind> = Vec::new();
    for f in findings.iter().filter(|f| f.record_id == record_id) {
        if !seen.contains(&f.kind) {
            seen.push(f.kind);
        }
    }
    seen
}

/// One pass over all findings → `record_id` → distinct PII kinds. Lets the
/// Live/History feeds show PII badges on every row (not only live SSE rows).
fn kinds_by_record(
    findings: &[PiiFindingRecord],
) -> std::collections::BTreeMap<String, Vec<PiiKind>> {
    let mut map: std::collections::BTreeMap<String, Vec<PiiKind>> =
        std::collections::BTreeMap::new();
    for f in findings {
        let v = map.entry(f.record_id.clone()).or_default();
        if !v.contains(&f.kind) {
            v.push(f.kind);
        }
    }
    map
}

/// Sort a `name -> count` map into descending [`dto::NamedCount`] list.
fn named_counts_sorted(map: BTreeMap<String, u64>) -> Vec<dto::NamedCount> {
    let mut v: Vec<dto::NamedCount> = map
        .into_iter()
        .map(|(name, count)| dto::NamedCount { name, count })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    v
}

/// Median of a latency sample (mutates: sorts in place). `None` if empty.
fn median(samples: &mut [u32]) -> Option<u32> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_unstable();
    Some(samples[samples.len() / 2])
}

/// p-th percentile (0..100) of a sample (mutates: sorts in place). `None` if empty.
fn percentile(samples: &mut [u32], p: u8) -> Option<u32> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_unstable();
    let n = samples.len();
    let idx = ((p as usize) * (n - 1) + 50) / 100; // nearest-rank, rounded
    Some(samples[idx.min(n - 1)])
}

/// Integer mean of a sample. `None` if empty.
fn mean_u32(samples: &[u32]) -> Option<u32> {
    if samples.is_empty() {
        return None;
    }
    let sum: u64 = samples.iter().map(|&v| v as u64).sum();
    Some((sum / samples.len() as u64) as u32)
}

/// Median of an f64 sample (clones+sorts). `None` if empty.
fn median_f64(samples: &[f64]) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut v = samples.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    Some(v[v.len() / 2])
}

/// Current wall-clock time in unix millis.
fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Best-effort TCP connect probe to `127.0.0.1:port`. Used for liveness/health.
/// Never errors out — returns `false` on any failure (fail-soft on the UI path).
async fn probe_loopback(port: u16) -> bool {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            tokio::net::TcpStream::connect(addr),
        )
        .await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brain::Confidence;
    use crate::store::{PiiAction, SourceConfidence, TokenSource};

    fn sample_request(id: &str, ts: i64) -> RequestMeta {
        RequestMeta {
            id: id.to_string(),
            ts,
            source_app: Some("zed".to_string()),
            source_confidence: SourceConfidence::Pid,
            engine: "ollama".to_string(),
            model: Some("llama3".to_string()),
            endpoint: "/api/chat".to_string(),
            stream: true,
            input_tokens: Some(12),
            input_tokens_src: TokenSource::Exact,
            latency_ms: Some(40),
            request_hash: "deadbeef".to_string(),
            req_bytes: Some(256),
            user_agent: Some("zed/1.0".to_string()),
            content_type: Some("application/json".to_string()),
            temperature: Some(0.7),
            top_p: Some(0.9),
            max_tokens: Some(1024),
            msg_count: Some(2),
            has_system: Some(true),
            tool_count: Some(1),
        }
    }

    fn sample_response(id: &str) -> ResponseMeta {
        ResponseMeta {
            request_id: id.to_string(),
            finish_reason: Some("stop".to_string()),
            output_tokens: Some(99),
            output_tokens_src: TokenSource::Estimated,
            ttft_ms: Some(15),
            total_ms: Some(120),
            status: Some(200),
            error_kind: None,
            resp_bytes: Some(4096),
        }
    }

    #[test]
    fn history_item_maps_fields() {
        let row = HistoryRow {
            request: sample_request("r1", 1000),
            response: Some(sample_response("r1")),
            pii_count: 2,
            safety_count: 0,
        };
        let item = history_item(&row, vec![PiiKind::Email]);
        assert_eq!(item.id, "r1");
        assert_eq!(item.ts, 1000);
        assert_eq!(item.source_app.as_deref(), Some("zed"));
        assert_eq!(item.model.as_deref(), Some("llama3"));
        assert_eq!(item.input_tokens, Some(12));
        assert_eq!(item.output_tokens, Some(99));
        assert_eq!(item.output_tokens_src, TokenSource::Estimated);
        assert_eq!(item.ttft_ms, Some(15));
        assert_eq!(item.pii_count, 2);
        assert_eq!(item.pii_kinds, vec![PiiKind::Email]);
        assert!(item.stream);
        // G4 widened attributes.
        assert_eq!(item.req_bytes, Some(256));
        assert_eq!(item.user_agent.as_deref(), Some("zed/1.0"));
        assert_eq!(item.content_type.as_deref(), Some("application/json"));
        assert_eq!(item.temperature, Some(0.7));
        assert_eq!(item.top_p, Some(0.9));
        assert_eq!(item.max_tokens, Some(1024));
        assert_eq!(item.msg_count, Some(2));
        assert_eq!(item.has_system, Some(true));
        assert_eq!(item.tool_count, Some(1));
        assert_eq!(item.resp_bytes, Some(4096));
        assert_eq!(item.total_ms, Some(120));
        assert_eq!(item.finish_reason.as_deref(), Some("stop"));
        // 99 tokens / 0.120 s = 825.0 tok/s, one decimal.
        assert_eq!(item.tokens_per_sec, Some(825.0));
        // Engine version is a detail-only enrichment: null from the projection.
        assert_eq!(item.engine_version, None);
    }

    #[test]
    fn tokens_per_sec_absent_without_inputs() {
        // No response at all -> no rate.
        let item = item_from_parts(&sample_request("r3", 1), None, 0, Vec::new());
        assert_eq!(item.tokens_per_sec, None);
        // total_ms == 0 -> no rate (never divide by zero).
        let mut resp = sample_response("r4");
        resp.total_ms = Some(0);
        let item = item_from_parts(&sample_request("r4", 1), Some(&resp), 0, Vec::new());
        assert_eq!(item.tokens_per_sec, None);
        // Unknown output tokens -> no rate.
        let mut resp = sample_response("r5");
        resp.output_tokens = None;
        let item = item_from_parts(&sample_request("r5", 1), Some(&resp), 0, Vec::new());
        assert_eq!(item.tokens_per_sec, None);
    }

    #[test]
    fn history_item_without_response() {
        let row = HistoryRow {
            request: sample_request("r2", 2000),
            response: None,
            pii_count: 0,
            safety_count: 0,
        };
        let item = history_item(&row, Vec::new());
        assert_eq!(item.output_tokens, None);
        assert_eq!(item.ttft_ms, None);
        // src falls back to input src when no response yet.
        assert_eq!(item.output_tokens_src, TokenSource::Exact);
    }

    #[test]
    fn distinct_kinds_dedups_and_filters() {
        let findings = vec![
            PiiFindingRecord {
                id: 1,
                record_id: "a".to_string(),
                side: Side::Request,
                kind: PiiKind::Email,
                label: None,
                start_off: 0,
                end_off: 5,
                confidence: Confidence::High,
                action: PiiAction::Observed,
                value_hash: "h1".to_string(),
            },
            PiiFindingRecord {
                id: 2,
                record_id: "a".to_string(),
                side: Side::Response,
                kind: PiiKind::Email,
                label: None,
                start_off: 0,
                end_off: 5,
                confidence: Confidence::High,
                action: PiiAction::Observed,
                value_hash: "h2".to_string(),
            },
            PiiFindingRecord {
                id: 3,
                record_id: "a".to_string(),
                side: Side::Request,
                kind: PiiKind::ApiKey,
                label: None,
                start_off: 0,
                end_off: 5,
                confidence: Confidence::High,
                action: PiiAction::Observed,
                value_hash: "h3".to_string(),
            },
            PiiFindingRecord {
                id: 4,
                record_id: "b".to_string(),
                side: Side::Request,
                kind: PiiKind::Phone,
                label: None,
                start_off: 0,
                end_off: 5,
                confidence: Confidence::High,
                action: PiiAction::Observed,
                value_hash: "h4".to_string(),
            },
        ];
        let kinds = distinct_kinds(&findings, "a");
        assert_eq!(kinds, vec![PiiKind::Email, PiiKind::ApiKey]);
    }

    #[test]
    fn median_picks_middle() {
        assert_eq!(median(&mut []), None);
        assert_eq!(median(&mut [5]), Some(5));
        assert_eq!(median(&mut [30, 10, 20]), Some(20));
        assert_eq!(median(&mut [40, 10, 30, 20]), Some(30));
    }

    #[test]
    fn named_counts_sorted_desc() {
        let mut m = BTreeMap::new();
        m.insert("a".to_string(), 1u64);
        m.insert("b".to_string(), 5u64);
        m.insert("c".to_string(), 3u64);
        let out = named_counts_sorted(m);
        assert_eq!(out[0].name, "b");
        assert_eq!(out[1].name, "c");
        assert_eq!(out[2].name, "a");
    }

    #[test]
    fn api_error_serializes_envelope() {
        let resp = api_error(StatusCode::NOT_FOUND, "not_found", "nope");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn detected_engine_view_surfaces_upstream_cooperative() {
        // The Cooperative upstream the proxy forwards to must show up in the
        // Engines panel with its real port and a cooperative adoption state.
        use crate::engine::{EngineInfo, EngineKind, StartMode};
        use crate::store::AdoptionState;

        let info = EngineInfo {
            engine: EngineKind::Ollama,
            version: Some("0.5.0".to_string()),
            port: 11434,
            how_it_starts: StartMode::Launchd,
            adoption_state: AdoptionState::Cooperative,
        };
        let view = detected_engine_view(&info, "healthy", true);
        assert_eq!(view.engine, "ollama");
        assert_eq!(view.public_port, 11434, "must surface the upstream port");
        assert_eq!(view.shadow_port, None);
        assert_eq!(view.adoption_state, AdoptionState::Cooperative);
        assert_eq!(view.version.as_deref(), Some("0.5.0"));
        assert_eq!(view.health, "healthy");
        assert!(view.is_active, "the upstream engine is the active one");
    }

    #[test]
    fn settings_view_excludes_token() {
        let cfg = crate::config::Config::default();
        let view = settings_view(&cfg);
        assert_eq!(view.proxy_port, crate::config::DEFAULT_PROXY_PORT);
        assert_eq!(view.studio_port, crate::config::DEFAULT_STUDIO_PORT);
        assert!(!view.payload_storage); // privacy default
                                        // The SettingsView struct has no token field — contract guarantees it.
    }

    #[test]
    fn settings_view_surfaces_masking_defaults() {
        // Observe-only default: masking off, and dry-run on so the very first
        // act of enabling it never mutates traffic.
        let cfg = crate::config::Config::default();
        let view = settings_view(&cfg);
        assert!(!view.masking_enabled, "masking off by default");
        assert!(view.masking_dry_run, "dry-run on by default");
    }

    #[test]
    fn settings_view_reflects_enabled_live_masking() {
        let mut cfg = crate::config::Config::default();
        cfg.masking.enabled = true;
        cfg.masking.dry_run = false;
        let view = settings_view(&cfg);
        assert!(view.masking_enabled);
        assert!(!view.masking_dry_run);
    }

    #[test]
    fn settings_view_has_no_restart_required_by_default() {
        let view = settings_view(&crate::config::Config::default());
        assert!(view.restart_required.is_empty());
        assert!(view.restart_note.is_none());
    }

    // --- live-reload integration (ArcSwap<Config>) --------------------------

    /// Pin a process-wide test DB key so `Store::open` never touches the keyring
    /// (the default build links SQLCipher). Mirrors `store::tests::ensure_test_db_key`.
    fn ensure_test_db_key() {
        use std::sync::Once;
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            if std::env::var(crate::store::keys::DB_KEY_ENV)
                .map(|v| v.is_empty())
                .unwrap_or(true)
            {
                std::env::set_var(
                    crate::store::keys::DB_KEY_ENV,
                    "test-db-key-0123456789abcdef",
                );
            }
        });
    }

    /// Build a real [`StudioState`] over a throwaway on-disk store + a fresh
    /// `ConfigHandle`. Returns the state and the shared handle so a test can
    /// observe swaps without rebuilding state.
    async fn test_state(
        mut cfg: crate::config::Config,
    ) -> (StudioState, crate::config::ConfigHandle) {
        ensure_test_db_key();
        // Anchor data_dir at a throwaway temp dir so `settings_put`'s TOML
        // write-through never touches the real per-OS config.
        let dir = std::env::temp_dir().join(format!("saffev-studio-api-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp data dir");
        cfg.data_dir = dir.clone();
        let path = dir.join("test.db");
        let store = crate::store::Store::open(&path).await.expect("open store");
        let (events, _rx) = tokio::sync::broadcast::channel(crate::studio::STREAM_CHANNEL_CAPACITY);
        let config = crate::config::config_handle(cfg);
        let state = StudioState {
            config: config.clone(),
            store,
            token: "test-token".into(),
            events,
            eval_metrics: std::sync::Arc::new(crate::proxy::EvalMetrics::default()),
        };
        (state, config)
    }

    /// The core contract: a `PUT /api/settings` masking change is observable
    /// **without rebuilding state** — both `handle.load()` and a subsequent
    /// `GET /api/settings` (over the SAME state) reflect it. Proves the ArcSwap
    /// swap is live.
    #[tokio::test]
    async fn settings_put_masking_change_is_observable_live() {
        // Start from the observe-only default: masking off, dry-run on.
        let (state, handle) = test_state(crate::config::Config::default()).await;
        assert!(!handle.load().masking.enabled, "precondition: masking off");
        assert!(handle.load().masking.dry_run, "precondition: dry-run on");

        // Flip masking ON and leave dry-run (turn on real redaction).
        let update = dto::SettingsUpdate {
            masking_enabled: Some(true),
            masking_dry_run: Some(false),
            ..Default::default()
        };
        let resp = settings_put(State(state.clone()), Json(update))
            .await
            .expect("settings_put ok");

        // The PUT response reflects the change.
        assert!(resp.0.masking_enabled);
        assert!(!resp.0.masking_dry_run);
        // Masking is hot-reloadable: no restart required.
        assert!(
            resp.0.restart_required.is_empty(),
            "masking applies live, no restart needed"
        );

        // The SHARED handle the proxy reads from now reflects it — no rebuild.
        let live = handle.load();
        assert!(live.masking.enabled, "swap must be visible on the handle");
        assert!(!live.masking.dry_run);

        // And GET over the same, unchanged state reads fresh (not a stale snapshot).
        let got = settings_get(State(state)).await.expect("settings_get ok");
        assert!(got.0.masking_enabled, "GET reflects the live swap");
        assert!(!got.0.masking_dry_run);
    }

    /// payload_storage and retention also apply live and surface no restart flag.
    #[tokio::test]
    async fn settings_put_payload_and_retention_apply_live() {
        let (state, handle) = test_state(crate::config::Config::default()).await;
        assert!(!handle.load().payload_storage);

        let update = dto::SettingsUpdate {
            payload_storage: Some(true),
            retention: Some(crate::config::Retention::Age { days: 7 }),
            ..Default::default()
        };
        let resp = settings_put(State(state), Json(update))
            .await
            .expect("settings_put ok");
        assert!(resp.0.restart_required.is_empty());

        let live = handle.load();
        assert!(live.payload_storage, "payload_storage applies live");
        assert_eq!(live.retention, crate::config::Retention::Age { days: 7 });
    }

    /// The two preservation switches exposed by the menu-bar quick settings
    /// must survive a full process restart, not merely the current ArcSwap.
    #[tokio::test]
    async fn settings_put_archive_switches_persist_to_disk() {
        let (state, handle) = test_state(crate::config::Config::default()).await;
        let config_path = handle.load().config_path();

        let update = dto::SettingsUpdate {
            archive_enabled: Some(true),
            archive_auto: Some(true),
            ..Default::default()
        };
        let resp = settings_put(State(state), Json(update))
            .await
            .expect("settings_put ok");
        assert!(resp.0.archive_enabled);
        assert!(resp.0.archive_auto);
        assert!(handle.load().archive.enabled, "archive applies live");
        assert!(handle.load().archive.auto, "auto-preserve applies live");

        let saved = std::fs::read_to_string(config_path).expect("saved config exists");
        let reloaded: crate::config::Config =
            toml::from_str(&saved).expect("saved config parses after restart");
        assert!(reloaded.archive.enabled, "archive setting persisted");
        assert!(reloaded.archive.auto, "auto-preserve setting persisted");
    }

    /// export_dir applies live: a valid, writable directory is accepted, swapped
    /// into the shared handle, and reflected by both the PUT response and the
    /// effective-path view. An empty string clears it back to the home default.
    #[tokio::test]
    async fn settings_put_export_dir_applies_live_and_clears() {
        let (state, handle) = test_state(crate::config::Config::default()).await;
        assert!(handle.load().export_dir.is_none(), "precondition: unset");

        // A real, writable directory (the test's own temp data dir qualifies).
        let dest = handle.load().data_dir.clone();
        let update = dto::SettingsUpdate {
            export_dir: Some(dest.display().to_string()),
            ..Default::default()
        };
        let resp = settings_put(State(state.clone()), Json(update))
            .await
            .expect("valid export_dir accepted");
        assert_eq!(
            resp.0.export_dir.as_deref(),
            Some(&*dest.display().to_string())
        );
        assert_eq!(resp.0.export_dir_effective, dest.display().to_string());
        assert!(resp.0.restart_required.is_empty(), "applies live");
        assert_eq!(handle.load().export_dir.as_deref(), Some(&*dest));
        assert_eq!(handle.load().export_base(), dest);

        // Empty string clears back to the home-folder default.
        let clear = dto::SettingsUpdate {
            export_dir: Some(String::new()),
            ..Default::default()
        };
        let resp = settings_put(State(state), Json(clear))
            .await
            .expect("clearing export_dir ok");
        assert!(resp.0.export_dir.is_none());
        assert!(handle.load().export_dir.is_none());
        assert_eq!(handle.load().export_base(), crate::agents::home());
    }

    /// `POST /api/backup` writes in-process to the export destination, then
    /// reports "unchanged" until something new lands — and the Agents view's
    /// `changedSinceBackup` follows the same cursor, proxy history included.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // takes turns with the backup tests
    async fn backup_endpoint_is_incremental_and_drives_changed_since_backup() {
        let _serial = crate::backup::TEST_SERIAL
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (state, handle) = test_state(crate::config::Config::default()).await;
        let dest = handle.load().data_dir.join("backups");
        std::fs::create_dir_all(&dest).unwrap();
        let mut cfg = (*handle.load_full()).clone();
        cfg.export_dir = Some(dest.clone());
        handle.store(std::sync::Arc::new(cfg));

        let first = backup_run(State(state.clone()), None)
            .await
            .expect("backup ok")
            .0;
        assert_eq!(first.kind, "full");
        assert!(std::path::Path::new(&first.dir).starts_with(&dest));
        let second = backup_run(State(state.clone()), None)
            .await
            .expect("backup ok")
            .0;
        assert_eq!(second.kind, "unchanged");
        assert_eq!(second.dir, first.dir);
        // (Not via `agents()`: that lists the real machine's coding-tool history.)
        assert!(!changed_since_backup(&state.store, None, None).await);

        state.store.enqueue(crate::store::WriteOp::Setting {
            key: "unrelated".into(),
            value: "settings alone are not new history".into(),
        });
        state
            .store
            .enqueue(crate::store::WriteOp::Request(crate::store::RequestMeta {
                id: "r-new".into(),
                ts: 5,
                source_app: None,
                source_confidence: crate::store::SourceConfidence::Pid,
                engine: "ollama".into(),
                model: None,
                endpoint: "/api/chat".into(),
                stream: false,
                input_tokens: None,
                input_tokens_src: crate::store::TokenSource::Estimated,
                latency_ms: None,
                request_hash: String::new(),
                req_bytes: None,
                user_agent: None,
                content_type: None,
                temperature: None,
                top_p: None,
                max_tokens: None,
                msg_count: None,
                has_system: None,
                tool_count: None,
            }));
        state.store.flush().await.unwrap();
        assert!(
            changed_since_backup(&state.store, None, None).await,
            "new proxy history counts as a change"
        );
        let third = backup_run(State(state.clone()), None)
            .await
            .expect("backup ok")
            .0;
        assert_eq!(third.kind, "incremental");
    }

    #[tokio::test]
    async fn settings_put_backup_schedule_applies_live_and_validates() {
        let (state, handle) = test_state(crate::config::Config::default()).await;
        let bad = dto::SettingsUpdate {
            backup_interval_hours: Some(0),
            ..Default::default()
        };
        assert!(settings_put(State(state.clone()), Json(bad)).await.is_err());
        let ok = dto::SettingsUpdate {
            backup_auto: Some(true),
            backup_interval_hours: Some(6),
            ..Default::default()
        };
        let resp = settings_put(State(state), Json(ok)).await.expect("valid").0;
        assert!(resp.backup_auto);
        assert_eq!(resp.backup_interval_hours, 6);
        assert!(handle.load().backup.auto);
        assert_eq!(handle.load().backup.interval_hours, 6);
    }

    /// A destination that does not exist (an unmounted card, a typo) or is not
    /// absolute is rejected at Save time — and the live config stays untouched.
    #[tokio::test]
    async fn settings_put_export_dir_rejects_missing_and_relative_paths() {
        let (state, handle) = test_state(crate::config::Config::default()).await;

        for bad in ["/definitely/not/mounted/anywhere", "relative/path"] {
            let update = dto::SettingsUpdate {
                export_dir: Some(bad.to_string()),
                ..Default::default()
            };
            let err = settings_put(State(state.clone()), Json(update)).await;
            assert!(err.is_err(), "{bad:?} must be rejected");
            assert!(
                handle.load().export_dir.is_none(),
                "a rejected path must not leak into the live config"
            );
        }
    }

    /// mode is NOT runtime-changeable: it is persisted but NOT swapped into the
    /// live handle, and the response flags `restart_required`.
    #[tokio::test]
    async fn settings_put_mode_change_is_restart_required_not_live() {
        // Start in Cooperative; request Gateway.
        let cfg = crate::config::Config {
            mode: crate::config::Mode::Cooperative,
            ..Default::default()
        };
        let (state, handle) = test_state(cfg).await;

        let update = dto::SettingsUpdate {
            mode: Some(crate::config::Mode::Gateway),
            ..Default::default()
        };
        let resp = settings_put(State(state), Json(update))
            .await
            .expect("settings_put ok");

        // Restart-required is reported with a note.
        assert!(
            resp.0.restart_required.iter().any(|f| f == "mode"),
            "mode must be flagged restart-required"
        );
        assert!(resp.0.restart_note.is_some());

        // The LIVE config still runs in the original mode (not swapped).
        assert_eq!(
            handle.load().mode,
            crate::config::Mode::Cooperative,
            "mode must NOT change at runtime"
        );
        // The returned view reflects the still-running mode, honestly.
        assert_eq!(resp.0.mode, crate::config::Mode::Cooperative);
    }

    #[tokio::test]
    async fn settings_put_preserves_pending_mode_and_does_not_audit_rejected_updates() {
        let cfg = crate::config::Config {
            mode: crate::config::Mode::Cooperative,
            ..Default::default()
        };
        let (state, handle) = test_state(cfg).await;

        // 1. Switch mode to Gateway (persisted, restart-required).
        let _ = settings_put(
            State(state.clone()),
            Json(dto::SettingsUpdate {
                mode: Some(crate::config::Mode::Gateway),
                ..Default::default()
            }),
        )
        .await
        .expect("mode change saved");

        // 2. Save an unrelated setting before restarting — pending Gateway mode
        //    must NOT be clobbered back to Cooperative on disk.
        let _ = settings_put(
            State(state.clone()),
            Json(dto::SettingsUpdate {
                payload_storage: Some(true),
                ..Default::default()
            }),
        )
        .await
        .expect("unrelated save ok");

        let on_disk_text =
            std::fs::read_to_string(handle.load().active_config_path()).expect("read config");
        let on_disk: crate::config::Config = toml::from_str(&on_disk_text).expect("parse config");
        assert_eq!(
            on_disk.mode,
            crate::config::Mode::Gateway,
            "pending mode change must survive subsequent saves"
        );
        assert!(on_disk.payload_storage);

        // 3. A rejected update (bad backup interval + masking change) must NOT
        //    write dirty audit rows to the settings table.
        let err = settings_put(
            State(state.clone()),
            Json(dto::SettingsUpdate {
                masking_enabled: Some(true),
                backup_interval_hours: Some(0),
                ..Default::default()
            }),
        )
        .await;
        assert!(err.is_err());
        state.store.flush().await.unwrap();
        assert_eq!(
            state.store.get_setting("masking_enabled").await.unwrap(),
            None,
            "rejected settings_put must not enqueue audit rows"
        );
    }

    #[tokio::test]
    async fn archive_export_rejects_traversal_and_outside_dest() {
        let mut cfg = crate::config::Config::default();
        let tmp = std::env::temp_dir().join(format!("saffev-exp-{}", uuid::Uuid::new_v4()));
        let allowed = tmp.join("allowed");
        let outside = tmp.join("outside");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        cfg.export_dir = Some(allowed.clone());
        let (state, _) = test_state(cfg).await;

        let bad_parent = archive_export(
            State(state.clone()),
            Json(ExportAllBody {
                format: Some("md".into()),
                dest: Some("../outside".into()),
                tool: None,
            }),
        )
        .await;
        assert!(bad_parent.is_err());

        let bad_outside = archive_export(
            State(state),
            Json(ExportAllBody {
                format: Some("md".into()),
                dest: Some(outside.to_string_lossy().to_string()),
                tool: None,
            }),
        )
        .await;
        assert!(bad_outside.is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn safe_audit_transcript_name_blocks_path_traversal() {
        let name = safe_audit_transcript_name("cline:../../etc/passwd");
        assert!(!name.contains('/') && !name.contains(".."));
        assert!(name.ends_with(".md"));
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn settings_put_backup_destination_icloud_validates_hot_reloads_and_keeps_export_dir() {
        let _serial = crate::backup::TEST_SERIAL
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (state, handle) = test_state(crate::config::Config::default()).await;
        let data_dir = handle.load().data_dir.clone();
        let custom_export = data_dir.join("local-exports");
        std::fs::create_dir_all(&custom_export).unwrap();

        // Set custom export_dir first.
        let _ = settings_put(
            State(state.clone()),
            Json(dto::SettingsUpdate {
                export_dir: Some(custom_export.display().to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("export_dir set");

        // Point iCloud override at a non-existent root: must be rejected without fabricating it.
        let missing_icloud = data_dir.join("MissingCloudDocs");
        let _env = crate::backup::IcloudEnvGuard::set(&missing_icloud);
        let rejected = settings_put(
            State(state.clone()),
            Json(dto::SettingsUpdate {
                backup_destination: Some(crate::config::BackupDestination::Icloud),
                ..Default::default()
            }),
        )
        .await;
        assert!(rejected.is_err(), "missing iCloud root must be rejected");
        assert!(!missing_icloud.exists(), "must not fabricate missing root");
        assert_eq!(
            handle.load().backup.destination,
            crate::config::BackupDestination::ExportDir
        );

        // Create the simulated iCloud root: switching to icloud now succeeds,
        // creates `Saffev`, hot-reloads live config, and preserves `export_dir`.
        std::fs::create_dir_all(&missing_icloud).unwrap();
        let resp = settings_put(
            State(state.clone()),
            Json(dto::SettingsUpdate {
                backup_destination: Some(crate::config::BackupDestination::Icloud),
                ..Default::default()
            }),
        )
        .await
        .expect("valid iCloud root accepted")
        .0;
        let expected_icloud_dir = missing_icloud.join(crate::backup::ICLOUD_SUBFOLDER);
        assert!(expected_icloud_dir.is_dir());
        assert_eq!(
            resp.backup_destination,
            crate::config::BackupDestination::Icloud
        );
        assert_eq!(
            resp.backup_dir_effective,
            expected_icloud_dir.display().to_string()
        );
        assert!(resp.icloud_available);
        assert_eq!(
            resp.icloud_path.as_deref(),
            Some(expected_icloud_dir.display().to_string().as_str())
        );
        assert!(resp.icloud_reason.is_none());
        assert_eq!(
            resp.export_dir.as_deref(),
            Some(custom_export.display().to_string().as_str()),
            "switching to iCloud must not overwrite export_dir"
        );
        assert!(resp.restart_required.is_empty(), "hot-reloadable");

        // Verify exact camelCase JSON wire contract.
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["backupDestination"], "icloud");
        assert_eq!(
            json["backupDirEffective"],
            expected_icloud_dir.display().to_string()
        );
        assert_eq!(json["icloudAvailable"], true);
        assert_eq!(
            json["icloudPath"],
            expected_icloud_dir.display().to_string()
        );
        assert!(json["icloudReason"].is_null());

        // Add data, verify changed_since_backup_with_cursor for fresh iCloud destination is true,
        // then run POST /api/backup and verify it writes into `<iCloud>/Saffev/`.
        state
            .store
            .enqueue(crate::store::WriteOp::Request(crate::store::RequestMeta {
                id: "ic-req-1".into(),
                ts: 10,
                source_app: None,
                source_confidence: crate::store::SourceConfidence::Pid,
                engine: "ollama".into(),
                model: None,
                endpoint: "/api/chat".into(),
                stream: false,
                input_tokens: None,
                input_tokens_src: crate::store::TokenSource::Estimated,
                latency_ms: None,
                request_hash: String::new(),
                req_bytes: None,
                user_agent: None,
                content_type: None,
                temperature: None,
                top_p: None,
                max_tokens: None,
                msg_count: None,
                has_system: None,
                tool_count: None,
            }));
        state.store.flush().await.unwrap();

        let bk_before = crate::backup::destination_state(&state.store, &handle.load()).await;
        assert!(
            changed_since_backup_with_cursor(
                &state.store,
                bk_before.last_cursor,
                None,
                bk_before.last_ts
            )
            .await,
            "fresh iCloud destination with store data should show changed_since_backup=true"
        );

        let backed = backup_run(State(state.clone()), None)
            .await
            .expect("iCloud backup ok")
            .0;
        assert_eq!(backed.kind, "full");
        assert!(std::path::Path::new(&backed.dir).starts_with(&expected_icloud_dir));

        let bk_after = crate::backup::destination_state(&state.store, &handle.load()).await;
        assert!(
            !changed_since_backup_with_cursor(
                &state.store,
                bk_after.last_cursor,
                None,
                bk_after.last_ts
            )
            .await
        );
    }
}
