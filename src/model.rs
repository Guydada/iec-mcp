//! Pure IEC meter decoding, billing forecast math, standardized PII-free interval export, and
//! Israeli private-supplier tariff comparison engine.
//!
//! INVARIANT: Only the selected meter `(contract, serial, code)` contributes to interval series;
//! any corrupt, partial, duplicate, or cross-contract interval invalidates the series (ADR-047).
//! INVARIANT: Exported JSON/CSV and Keel `Observe`/`Series` payloads NEVER include personal IDs,
//! BP numbers, contract numbers, meter serials, or street addresses.

use chrono::{DateTime, Datelike, NaiveDate, Timelike, Utc, Weekday};
use chrono_tz::Asia::Jerusalem;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const INTERVAL_EXPORT_FORMAT_VERSION: &str = "iec-energy-intervals/v1";
const MAX_DECODED_INTERVALS: usize = 4096;

/// One validated consumption (and optional solar backstream) interval sample in UTC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnergyInterval {
    pub at: DateTime<Utc>,
    pub consumption_kwh: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backstream_kwh: Option<f64>,
}

/// Forecast metadata embedded inside IEC's `RemoteReadingRange` `futureConsumptionInfo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FutureConsumptionSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub future_consumption_kwh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_import_kwh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_import_date: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub future_backstream_kwh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_export_kwh: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DecodedRemoteReading {
    pub intervals: Vec<EnergyInterval>,
    pub future: Option<FutureConsumptionSummary>,
    pub has_backstream: bool,
    pub total_consumption_for_period: Option<f64>,
    pub total_backstream_for_period: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TariffSchedule {
    /// Regulated domestic kWh tariff in ILS/kWh including VAT.
    pub kwh_tariff_ils: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vat_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kva_tariff_ils: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution_tariff_ils: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_tariff_ils: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_size_kva: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvoiceSummary {
    pub amount_origin_ils: f64,
    pub amount_to_pay_ils: f64,
    pub amount_paid_ils: f64,
    pub consumption_kwh: f64,
    pub days_period: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_date: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_date: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_date: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_date: Option<NaiveDate>,
    pub is_paid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reading_kwh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reading_date: Option<NaiveDate>,
}

impl InvoiceSummary {
    /// Day AFTER the end of the last billed period (`max(full_date, to_date, last_reading_date) + 1d`).
    ///
    /// WHY: IEC's `Consumption/RemoteReadingRange` SAP endpoint returns HTTP 500 when
    /// `lastInvoiceDate` falls on or inside an already-billed period (upstream issue #590).
    pub fn remote_reading_last_invoice_date(&self) -> Option<NaiveDate> {
        [self.full_date, self.to_date, self.last_reading_date]
            .into_iter()
            .flatten()
            .max()
            .and_then(|d| d.succ_opt())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EstimatedBillBreakdown {
    pub total_estimated_bill_ils: f64,
    pub consumption_cost_ils: f64,
    pub fixed_cost_ils: f64,
    pub delivery_cost_ils: f64,
    pub distribution_cost_ils: f64,
    pub kva_cost_ils: f64,
    pub estimated_kwh: f64,
    pub billing_days: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IecTelemetrySnapshot {
    pub polled_at_utc: DateTime<Utc>,
    pub is_smart_meter: bool,
    pub has_backstream: bool,
    pub tariff: TariffSchedule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_bill: Option<EstimatedBillBreakdown>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_meter_reading_kwh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_meter_reading_date: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_invoice: Option<InvoiceSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub today_kwh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yesterday_kwh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_kwh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_consumption_kwh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_backstream_kwh: Option<f64>,
    #[serde(default)]
    pub intervals: Vec<EnergyInterval>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_resolution_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_interval_date: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iec_publish_lag_days: Option<i64>,
    #[serde(default)]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_reason: Option<String>,
}

fn finite_nonneg(value: &Value) -> Option<f64> {
    value.as_f64().filter(|n| n.is_finite() && *n >= 0.0)
}

fn parse_naive_date(raw: Option<&str>) -> Option<NaiveDate> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return (d.year() >= 2000).then_some(d);
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%d/%m/%Y") {
        return (d.year() >= 2000).then_some(d);
    }
    if let Some(prefix) = s.get(..10)
        && let Ok(d) = NaiveDate::parse_from_str(prefix, "%Y-%m-%d")
    {
        return (d.year() >= 2000).then_some(d);
    }
    None
}

fn normalize_id_str(raw: &str) -> &str {
    let trimmed = raw.trim();
    let stripped = trimmed.trim_start_matches('0');
    if stripped.is_empty() && !trimmed.is_empty() {
        "0"
    } else {
        stripped
    }
}

/// Strictly decode one IEC `RemoteReadingRange` response for the selected meter `(contract, serial, code)`.
///
/// INVARIANT (ADR-047): Any malformed, failed, duplicate, or cross-meter row fails closed (`None`)
/// so a partial range never masquerades as a complete total, and zero contract/serial identifiers
/// appear in the returned struct.
pub fn decode_remote_reading(
    response: &Value,
    contract: &str,
    serial: &str,
    code: &str,
) -> Option<DecodedRemoteReading> {
    if [contract, serial, code]
        .iter()
        .any(|id| id.trim().is_empty())
    {
        return None;
    }
    let resp_contract = response.get("contractNumber")?.as_str()?;
    if normalize_id_str(resp_contract) != normalize_id_str(contract)
        || response.get("reportStatus")?.as_u64() != Some(0)
    {
        return None;
    }

    let mut matches = response.get("meterList")?.as_array()?.iter().filter(|m| {
        m.get("meterSerial")
            .and_then(Value::as_str)
            .is_some_and(|s| normalize_id_str(s) == normalize_id_str(serial))
            && m.get("meterCode")
                .and_then(Value::as_str)
                .is_some_and(|c| c.trim() == code.trim())
    });
    let meter = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    let meter_kind = meter.get("meterKind").and_then(Value::as_u64);
    if !matches!(meter_kind, Some(1 | 2)) {
        return None;
    }
    if ["reportResultStatus", "statusForPeriod"]
        .iter()
        .any(|k| meter.get(k).is_some_and(|v| !v.is_null() && v.as_u64() != Some(0)))
    {
        return None;
    }

    let empty_rows: Vec<Value> = Vec::new();
    let rows = match meter.get("periodConsumptions") {
        None | Some(Value::Null) => &empty_rows,
        Some(v) => v.as_array()?,
    };
    if rows.len() > MAX_DECODED_INTERVALS {
        return None;
    }
    let mut series = Vec::with_capacity(rows.len());
    // WHY: IEC occasionally flips response `meterKind` between 1 and 2 on non-solar smart meters;
    // only mark `has_backstream = true` when positive export/backstream energy is actually observed.
    let mut seen_backstream = false;
    for row in rows {
        if row.get("status").and_then(Value::as_u64) != Some(0) {
            return None;
        }
        let at_str = row.get("interval")?.as_str()?;
        let at = DateTime::parse_from_rfc3339(at_str)
            .ok()?
            .with_timezone(&Utc);
        let consumption_kwh = finite_nonneg(row.get("consumption")?)?;
        let backstream_kwh = match row.get("backStream") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let n = finite_nonneg(v)?;
                if n > 0.0 {
                    seen_backstream = true;
                    Some(n)
                } else {
                    None
                }
            }
        };
        series.push(EnergyInterval {
            at,
            consumption_kwh,
            backstream_kwh,
        });
    }
    series.sort_unstable_by_key(|r| r.at);
    if series.windows(2).any(|w| w[0].at == w[1].at) {
        return None;
    }

    let future = meter
        .get("futureConsumptionInfo")
        .filter(|v| v.is_object())
        .map(|fi| FutureConsumptionSummary {
            future_consumption_kwh: fi.get("futureConsumption").and_then(finite_nonneg),
            total_import_kwh: fi.get("totalImport").and_then(finite_nonneg),
            total_import_date: parse_naive_date(fi.get("totalImportDate").and_then(Value::as_str)),
            future_backstream_kwh: fi.get("futureBackStream").and_then(finite_nonneg),
            total_export_kwh: fi.get("totalExport").and_then(finite_nonneg),
        });
    if future
        .as_ref()
        .is_some_and(|f| f.total_export_kwh.is_some_and(|e| e > 0.0))
    {
        seen_backstream = true;
    }

    Some(DecodedRemoteReading {
        intervals: series,
        future,
        has_backstream: seen_backstream,
        total_consumption_for_period: meter
            .get("totalConsumptionForPeriod")
            .and_then(finite_nonneg),
        total_backstream_for_period: meter
            .get("totalBackStreamForPeriod")
            .and_then(finite_nonneg),
    })
}

/// Infer interval resolution in seconds from the minimum adjacent timestamp gap.
pub fn infer_resolution_seconds(intervals: &[EnergyInterval]) -> Option<u32> {
    intervals
        .windows(2)
        .filter_map(|w| {
            let secs = (w[1].at - w[0].at).num_seconds();
            (secs > 0 && secs <= 86_400 * 31).then_some(secs as u32)
        })
        .min()
}

/// Aggregate sub-hourly (e.g. 15-min) intervals into clean UTC hourly buckets (`HH:00:00Z`).
pub fn aggregate_hourly(intervals: &[EnergyInterval]) -> Vec<EnergyInterval> {
    let mut by_hour: BTreeMap<DateTime<Utc>, (f64, Option<f64>)> = BTreeMap::new();
    for item in intervals {
        let hour = item
            .at
            .date_naive()
            .and_hms_opt(item.at.hour(), 0, 0)
            .expect("valid hour")
            .and_utc();
        let entry = by_hour.entry(hour).or_insert((0.0, None));
        entry.0 += item.consumption_kwh;
        if let Some(bs) = item.backstream_kwh {
            entry.1 = Some(entry.1.unwrap_or(0.0) + bs);
        }
    }
    by_hour
        .into_iter()
        .map(|(at, (cons, bs))| EnergyInterval {
            at,
            consumption_kwh: round_dp(cons, 4),
            backstream_kwh: bs.map(|v| round_dp(v, 4)),
        })
        .collect()
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let (ny, nm) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let start = NaiveDate::from_ymd_opt(year, month, 1).expect("valid month start");
    let end = NaiveDate::from_ymd_opt(ny, nm, 1).expect("valid next month");
    (end - start).num_days() as u32
}

fn round_dp(v: f64, dp: i32) -> f64 {
    let factor = 10f64.powi(dp);
    let out = (v * factor).round() / factor;
    if out == 0.0 { 0.0 } else { out }
}

/// Calculate current billing-cycle forecast matching `iec-custom-component/bill.py` semantics.
pub fn calculate_estimated_bill(
    now_utc: DateTime<Utc>,
    tariff: &TariffSchedule,
    future: Option<&FutureConsumptionSummary>,
    last_invoice: Option<&InvoiceSummary>,
) -> Option<EstimatedBillBreakdown> {
    let today_il = now_utc.with_timezone(&Jerusalem).date_naive();
    let last_read = last_invoice.and_then(|inv| inv.last_reading_kwh);
    let last_read_date = last_invoice
        .and_then(|inv| inv.last_reading_date.or(inv.to_date));

    let estimated_kwh = match (future, last_read) {
        (Some(f), Some(lr)) if f.total_import_kwh.is_some_and(|ti| ti >= lr) => {
            f.total_import_kwh.unwrap() - lr
        }
        (Some(f), _) if f.future_consumption_kwh.is_some() => {
            f.future_consumption_kwh.unwrap()
        }
        _ => return None,
    };

    let kva_daily = tariff.power_size_kva.unwrap_or(0.0) * tariff.kva_tariff_ils.unwrap_or(0.0) / 365.0;
    let dist_monthly = tariff.distribution_tariff_ils.unwrap_or(0.0);
    let deliv_monthly = tariff.delivery_tariff_ils.unwrap_or(0.0);

    let mut total_kva = 0.0;
    let mut total_dist = 0.0;
    let mut total_deliv = 0.0;
    let mut billing_days: u32 = 0;

    if let Some(start_anchor) = last_read_date
        && let Some(mut cur) = start_anchor.succ_opt()
        && cur <= today_il
    {
        let mut counts: BTreeMap<(i32, u32), u32> = BTreeMap::new();
        while cur <= today_il && billing_days < 366 {
            *counts.entry((cur.year(), cur.month())).or_insert(0) += 1;
            billing_days += 1;
            let Some(next) = cur.succ_opt() else { break };
            cur = next;
        }
        for ((y, m), days) in counts {
            let dim = f64::from(days_in_month(y, m));
            let d = f64::from(days);
            total_kva += kva_daily * d;
            total_dist += (dist_monthly / dim) * d;
            total_deliv += (deliv_monthly / dim) * d;
        }
    } else {
        billing_days = today_il.day();
        let dim = f64::from(days_in_month(today_il.year(), today_il.month()));
        let d = f64::from(billing_days);
        total_kva = kva_daily * d;
        total_dist = (dist_monthly / dim) * d;
        total_deliv = (deliv_monthly / dim) * d;
    }

    let consumption_cost = round_dp(estimated_kwh * tariff.kwh_tariff_ils, 2);
    let fixed_cost = round_dp(total_kva + total_dist + total_deliv, 2);
    let total_estimated_bill = round_dp(consumption_cost + fixed_cost, 2);

    Some(EstimatedBillBreakdown {
        total_estimated_bill_ils: total_estimated_bill,
        consumption_cost_ils: consumption_cost,
        fixed_cost_ils: fixed_cost,
        delivery_cost_ils: round_dp(total_deliv, 2),
        distribution_cost_ils: round_dp(total_dist, 2),
        kva_cost_ils: round_dp(total_kva, 2),
        estimated_kwh: round_dp(estimated_kwh, 3),
        billing_days,
    })
}

/// Standardized PII-free JSON/CSV interval export container for agent energy workflows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StandardizedIntervalExport {
    pub format_version: String,
    pub provider: String,
    pub timezone: String,
    pub unit: String,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regulated_kwh_tariff_ils: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_seconds: Option<u32>,
    pub exported_at_utc: DateTime<Utc>,
    pub total_consumption_kwh: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_backstream_kwh: Option<f64>,
    pub intervals: Vec<EnergyInterval>,
}

impl StandardizedIntervalExport {
    pub fn from_intervals(
        intervals: Vec<EnergyInterval>,
        regulated_kwh_tariff_ils: Option<f64>,
        exported_at_utc: DateTime<Utc>,
    ) -> Self {
        let total_consumption_kwh = round_dp(
            intervals.iter().map(|i| i.consumption_kwh).sum::<f64>(),
            4,
        );
        let has_backstream = intervals.iter().any(|i| i.backstream_kwh.is_some());
        let total_backstream_kwh = has_backstream.then(|| {
            round_dp(
                intervals
                    .iter()
                    .filter_map(|i| i.backstream_kwh)
                    .sum::<f64>(),
                4,
            )
        });
        let resolution_seconds = infer_resolution_seconds(&intervals);
        Self {
            format_version: INTERVAL_EXPORT_FORMAT_VERSION.to_string(),
            provider: "iec".to_string(),
            timezone: "Asia/Jerusalem".to_string(),
            unit: "kWh".to_string(),
            currency: "ILS".to_string(),
            regulated_kwh_tariff_ils,
            resolution_seconds,
            exported_at_utc,
            total_consumption_kwh,
            total_backstream_kwh,
            intervals,
        }
    }

    /// Render standardized RFC 4180 CSV with UTC + `Asia/Jerusalem` civil timestamp columns.
    pub fn to_csv(&self) -> String {
        let mut out = String::from("at_utc,at_local_il,consumption_kwh,backstream_kwh\n");
        for pt in &self.intervals {
            let local_il = pt.at.with_timezone(&Jerusalem).to_rfc3339();
            let bs = pt
                .backstream_kwh
                .map(|v| format!("{v:.4}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "{},{},{:.4},{}\n",
                pt.at.to_rfc3339(),
                local_il,
                pt.consumption_kwh,
                bs
            ));
        }
        out
    }

    /// Parse standardized CSV (`at_utc,at_local_il,consumption_kwh,backstream_kwh` or
    /// Keel `entity_series` CSV `at_utc,consumption_kwh[,backstream_kwh]`).
    pub fn parse_csv(raw: &str) -> Result<Vec<EnergyInterval>, String> {
        let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
        let header = lines
            .next()
            .ok_or_else(|| "empty CSV interval input".to_string())?;
        let cols: Vec<&str> = header.split(',').map(str::trim).collect();
        let ts_idx = cols
            .iter()
            .position(|c| *c == "at_utc" || *c == "at")
            .ok_or_else(|| "CSV missing 'at_utc' column".to_string())?;
        let cons_idx = cols
            .iter()
            .position(|c| *c == "consumption_kwh" || *c == "value")
            .ok_or_else(|| "CSV missing 'consumption_kwh' or 'value' column".to_string())?;
        let bs_idx = cols
            .iter()
            .position(|c| *c == "backstream_kwh" || *c == "export_kwh");

        let mut out = Vec::new();
        for (line_no, line) in lines.enumerate() {
            let fields: Vec<&str> = line.split(',').map(str::trim).collect();
            let at_raw = fields
                .get(ts_idx)
                .ok_or_else(|| format!("CSV line {}: missing timestamp", line_no + 2))?;
            let at = DateTime::parse_from_rfc3339(at_raw)
                .map_err(|e| format!("CSV line {}: invalid RFC 3339 timestamp: {e}", line_no + 2))?
                .with_timezone(&Utc);
            let cons: f64 = fields
                .get(cons_idx)
                .ok_or_else(|| format!("CSV line {}: missing consumption", line_no + 2))?
                .parse()
                .map_err(|e| format!("CSV line {}: invalid consumption: {e}", line_no + 2))?;
            if !cons.is_finite() || cons < 0.0 {
                return Err(format!("CSV line {}: negative/non-finite consumption", line_no + 2));
            }
            let bs = if let Some(idx) = bs_idx {
                match fields.get(idx).copied().unwrap_or("") {
                    "" => None,
                    raw_bs => {
                        let v: f64 = raw_bs.parse().map_err(|e| {
                            format!("CSV line {}: invalid backstream: {e}", line_no + 2)
                        })?;
                        if !v.is_finite() || v < 0.0 {
                            return Err(format!(
                                "CSV line {}: negative/non-finite backstream",
                                line_no + 2
                            ));
                        }
                        Some(v)
                    }
                }
            } else {
                None
            };
            out.push(EnergyInterval {
                at,
                consumption_kwh: cons,
                backstream_kwh: bs,
            });
        }
        out.sort_unstable_by_key(|i| i.at);
        Ok(out)
    }
}

/// Time-of-use discount window evaluated in `Asia/Jerusalem` civil time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimeWindowDiscount {
    /// Local Israeli weekdays (`"sun"`, `"mon"`, `"tue"`, `"wed"`, `"thu"`, `"fri"`, `"sat"`).
    /// Empty means every day of the week.
    #[serde(default)]
    pub weekdays: Vec<String>,
    /// Inclusive local start hour `0..=23`.
    pub start_hour: u32,
    /// Exclusive local end hour `0..=24`. When `start_hour > end_hour`, wraps past midnight
    /// (e.g. `23..7` matches 23:00–23:59 and 00:00–06:59).
    pub end_hour: u32,
    /// Percentage discount off regulated IEC kWh tariff (`0.0..=100.0`).
    pub discount_pct: f64,
}

impl TimeWindowDiscount {
    fn matches(&self, local_day: Weekday, local_hour: u32) -> bool {
        let day_ok = self.weekdays.is_empty()
            || self
                .weekdays
                .iter()
                .any(|d| parse_weekday(d) == Some(local_day));
        if !day_ok {
            return false;
        }
        if self.start_hour < self.end_hour {
            local_hour >= self.start_hour && local_hour < self.end_hour
        } else if self.start_hour > self.end_hour {
            local_hour >= self.start_hour || local_hour < self.end_hour
        } else {
            true
        }
    }
}

fn parse_weekday(raw: &str) -> Option<Weekday> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sun" | "sunday" => Some(Weekday::Sun),
        "mon" | "monday" => Some(Weekday::Mon),
        "tue" | "tuesday" => Some(Weekday::Tue),
        "wed" | "wednesday" => Some(Weekday::Wed),
        "thu" | "thursday" => Some(Weekday::Thu),
        "fri" | "friday" => Some(Weekday::Fri),
        "sat" | "saturday" => Some(Weekday::Sat),
        _ => None,
    }
}

/// Declarative Israeli electricity supplier tariff plan evaluated against real interval kWh data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SupplierTariffPlan {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub reference_template: bool,
    /// Fallback flat percentage discount off the regulated IEC kWh tariff (`0.0..=100.0`).
    #[serde(default)]
    pub flat_discount_pct: f64,
    /// Optional TOU discount windows in `Asia/Jerusalem` civil time (highest matching discount wins).
    #[serde(default)]
    pub windows: Vec<TimeWindowDiscount>,
    /// Optional monthly fixed fee difference relative to IEC in ILS (usually `0.0`).
    #[serde(default)]
    pub monthly_fixed_delta_ils: f64,
}

impl SupplierTariffPlan {
    pub fn discount_pct_at(&self, at_utc: DateTime<Utc>) -> f64 {
        let local = at_utc.with_timezone(&Jerusalem);
        let day = local.weekday();
        let hour = local.hour();
        let mut best = self.flat_discount_pct.clamp(0.0, 100.0);
        for w in &self.windows {
            if w.matches(day, hour) {
                best = best.max(w.discount_pct.clamp(0.0, 100.0));
            }
        }
        best
    }
}

/// Built-in reference templates matching common Israeli electricity market reform plan archetypes.
/// Users/agents can pass live supplier rate cards via `--plans <file.json>` or entity `config.compare_plans`.
pub fn default_israeli_reference_plans() -> Vec<SupplierTariffPlan> {
    let sun_thu = || {
        vec![
            "sun".into(),
            "mon".into(),
            "tue".into(),
            "wed".into(),
            "thu".into(),
        ]
    };
    vec![
        SupplierTariffPlan {
            id: "iec_regulated".into(),
            name: "IEC Regulated Baseline (0%)".into(),
            reference_template: true,
            flat_discount_pct: 0.0,
            windows: Vec::new(),
            monthly_fixed_delta_ils: 0.0,
        },
        SupplierTariffPlan {
            id: "flat_5pct".into(),
            name: "Flat 5% Discount (Template)".into(),
            reference_template: true,
            flat_discount_pct: 5.0,
            windows: Vec::new(),
            monthly_fixed_delta_ils: 0.0,
        },
        SupplierTariffPlan {
            id: "flat_7pct".into(),
            name: "Flat 7% Discount (Template)".into(),
            reference_template: true,
            flat_discount_pct: 7.0,
            windows: Vec::new(),
            monthly_fixed_delta_ils: 0.0,
        },
        SupplierTariffPlan {
            id: "daytime_wfh_15pct".into(),
            name: "Daytime WFH 15% Sun-Thu 07:00-17:00 (Template)".into(),
            reference_template: true,
            flat_discount_pct: 0.0,
            windows: vec![TimeWindowDiscount {
                weekdays: sun_thu(),
                start_hour: 7,
                end_hour: 17,
                discount_pct: 15.0,
            }],
            monthly_fixed_delta_ils: 0.0,
        },
        SupplierTariffPlan {
            id: "night_ev_20pct".into(),
            name: "Night/EV 20% Sun-Thu 23:00-07:00 (Template)".into(),
            reference_template: true,
            flat_discount_pct: 0.0,
            windows: vec![TimeWindowDiscount {
                weekdays: sun_thu(),
                start_hour: 23,
                end_hour: 7,
                discount_pct: 20.0,
            }],
            monthly_fixed_delta_ils: 0.0,
        },
        SupplierTariffPlan {
            id: "weekend_10pct".into(),
            name: "Weekend 10% Fri-Sat (Template)".into(),
            reference_template: true,
            flat_discount_pct: 0.0,
            windows: vec![TimeWindowDiscount {
                weekdays: vec!["fri".into(), "sat".into()],
                start_hour: 0,
                end_hour: 24,
                discount_pct: 10.0,
            }],
            monthly_fixed_delta_ils: 0.0,
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanEvaluation {
    pub id: String,
    pub name: String,
    pub reference_template: bool,
    pub estimated_cost_ils: f64,
    pub savings_ils: f64,
    pub effective_discount_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annualized_savings_ils: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SupplierComparisonReport {
    pub timezone: String,
    pub currency: String,
    pub regulated_kwh_tariff_ils: f64,
    pub interval_count: usize,
    pub covered_hours: f64,
    pub total_consumption_kwh: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_backstream_kwh: Option<f64>,
    pub regulated_cost_ils: f64,
    pub best_plan_id: String,
    pub best_plan_name: String,
    pub best_savings_ils: f64,
    pub best_effective_discount_pct: f64,
    pub plans: Vec<PlanEvaluation>,
}

/// Evaluate supplier tariff plans against real consumption intervals in `Asia/Jerusalem` civil time.
pub fn compare_supplier_plans(
    intervals: &[EnergyInterval],
    regulated_kwh_tariff_ils: f64,
    plans: &[SupplierTariffPlan],
) -> Result<SupplierComparisonReport, String> {
    if intervals.is_empty() {
        return Err("cannot compare supplier plans on an empty interval set".into());
    }
    if !regulated_kwh_tariff_ils.is_finite() || regulated_kwh_tariff_ils <= 0.0 {
        return Err("regulated_kwh_tariff_ils must be finite and positive".into());
    }
    if plans.is_empty() {
        return Err("at least one supplier plan is required".into());
    }

    let total_kwh: f64 = intervals.iter().map(|i| i.consumption_kwh).sum();
    let has_bs = intervals.iter().any(|i| i.backstream_kwh.is_some());
    let total_bs = has_bs.then(|| {
        round_dp(
            intervals
                .iter()
                .filter_map(|i| i.backstream_kwh)
                .sum::<f64>(),
            4,
        )
    });
    let res_secs = f64::from(infer_resolution_seconds(intervals).unwrap_or(3600));
    let covered_hours = round_dp((intervals.len() as f64) * (res_secs / 3600.0), 2);
    let regulated_cost = total_kwh * regulated_kwh_tariff_ils;

    let mut evals = Vec::with_capacity(plans.len());
    for plan in plans {
        let mut energy_cost = 0.0;
        for pt in intervals {
            let disc = plan.discount_pct_at(pt.at);
            let effective_rate = regulated_kwh_tariff_ils * (1.0 - disc / 100.0);
            energy_cost += pt.consumption_kwh * effective_rate;
        }
        let fixed_delta = plan.monthly_fixed_delta_ils * (covered_hours / (24.0 * 30.4375));
        let cost = (energy_cost + fixed_delta).max(0.0);
        let savings = regulated_cost - cost;
        let eff_disc = if regulated_cost > 0.0 {
            (savings / regulated_cost) * 100.0
        } else {
            0.0
        };
        let annualized = (covered_hours >= 24.0)
            .then(|| round_dp(savings * (8760.0 / covered_hours), 2));
        evals.push(PlanEvaluation {
            id: plan.id.clone(),
            name: plan.name.clone(),
            reference_template: plan.reference_template,
            estimated_cost_ils: round_dp(cost, 2),
            savings_ils: round_dp(savings, 2),
            effective_discount_pct: round_dp(eff_disc, 2),
            annualized_savings_ils: annualized,
        });
    }

    evals.sort_by(|a, b| {
        a.estimated_cost_ils
            .total_cmp(&b.estimated_cost_ils)
            .then_with(|| a.id.cmp(&b.id))
    });
    let best = &evals[0];
    Ok(SupplierComparisonReport {
        timezone: "Asia/Jerusalem".into(),
        currency: "ILS".into(),
        regulated_kwh_tariff_ils: round_dp(regulated_kwh_tariff_ils, 4),
        interval_count: intervals.len(),
        covered_hours,
        total_consumption_kwh: round_dp(total_kwh, 4),
        total_backstream_kwh: total_bs,
        regulated_cost_ils: round_dp(regulated_cost, 2),
        best_plan_id: best.id.clone(),
        best_plan_name: best.name.clone(),
        best_savings_ils: best.savings_ils,
        best_effective_discount_pct: best.effective_discount_pct,
        plans: evals,
    })
}

impl IecTelemetrySnapshot {
    /// Build a compact, strictly PII-free JSON `Observe` patch for Keel's `energy_meter` entity.
    pub fn to_summary_json(&self, comparison: Option<&SupplierComparisonReport>) -> Value {
        let mut obj = Map::new();
        let primary_kwh = self
            .estimated_bill
            .as_ref()
            .map(|b| b.estimated_kwh)
            .or(self.period_consumption_kwh)
            .or(self.monthly_kwh)
            .or(self.today_kwh)
            .unwrap_or(0.0);
        obj.insert("consumption_kwh".into(), json!(round_dp(primary_kwh, 3)));
        obj.insert("currency".into(), json!("ILS"));
        obj.insert(
            "tariff_rate".into(),
            json!(round_dp(self.tariff.kwh_tariff_ils, 4)),
        );
        obj.insert("tariff_unit".into(), json!("ILS/kWh"));
        obj.insert("is_smart_meter".into(), json!(self.is_smart_meter));
        obj.insert("has_backstream".into(), json!(self.has_backstream));
        obj.insert("polled_at_utc".into(), json!(self.polled_at_utc.to_rfc3339()));
        obj.insert("stale".into(), json!(self.stale));
        if let Some(ref reason) = self.stale_reason {
            obj.insert("stale_reason".into(), json!(reason));
        }
        if let Some(d) = self.latest_interval_date {
            obj.insert("latest_interval_date".into(), json!(d.to_string()));
        }
        if let Some(lag) = self.iec_publish_lag_days {
            obj.insert("iec_publish_lag_days".into(), json!(lag));
        }

        if let Some(v) = self.today_kwh {
            obj.insert("daily_kwh".into(), json!(round_dp(v, 3)));
        }
        if let Some(v) = self.yesterday_kwh {
            obj.insert("yesterday_kwh".into(), json!(round_dp(v, 3)));
        }
        if let Some(v) = self.monthly_kwh {
            obj.insert("monthly_kwh".into(), json!(round_dp(v, 3)));
        }
        if let Some(v) = self.period_backstream_kwh {
            obj.insert("backstream_kwh".into(), json!(round_dp(v, 3)));
        }
        if let Some(v) = self.latest_meter_reading_kwh {
            obj.insert("latest_meter_reading_kwh".into(), json!(round_dp(v, 3)));
        }
        if let Some(d) = self.latest_meter_reading_date {
            obj.insert("latest_meter_reading_date".into(), json!(d.to_string()));
        }
        if let Some(vat) = self.tariff.vat_pct {
            obj.insert("vat_pct".into(), json!(round_dp(vat, 2)));
        }
        if let Some(bill) = &self.estimated_bill {
            obj.insert("estimated_bill".into(), json!(bill.total_estimated_bill_ils));
            obj.insert("consumption_cost".into(), json!(bill.consumption_cost_ils));
            obj.insert("fixed_cost".into(), json!(bill.fixed_cost_ils));
            obj.insert("estimated_bill_days".into(), json!(bill.billing_days));
            obj.insert(
                "fixed_fee_breakdown".into(),
                json!({
                    "delivery_cost_ils": bill.delivery_cost_ils,
                    "distribution_cost_ils": bill.distribution_cost_ils,
                    "kva_cost_ils": bill.kva_cost_ils,
                    "kva_tariff_ils": self.tariff.kva_tariff_ils,
                    "distribution_tariff_ils": self.tariff.distribution_tariff_ils,
                    "delivery_tariff_ils": self.tariff.delivery_tariff_ils,
                    "power_size_kva": self.tariff.power_size_kva,
                }),
            );
        }
        if let Some(inv) = &self.last_invoice {
            obj.insert("last_invoice_amount".into(), json!(round_dp(inv.amount_origin_ils, 2)));
            obj.insert("last_invoice_to_pay".into(), json!(round_dp(inv.amount_to_pay_ils, 2)));
            obj.insert("last_invoice_paid".into(), json!(round_dp(inv.amount_paid_ils, 2)));
            obj.insert(
                "last_invoice_consumption_kwh".into(),
                json!(round_dp(inv.consumption_kwh, 3)),
            );
            obj.insert("last_invoice_days".into(), json!(inv.days_period));
            obj.insert("is_last_invoice_paid".into(), json!(inv.is_paid));
            if let Some(d) = inv.due_date {
                obj.insert("last_invoice_due_date".into(), json!(d.to_string()));
            }
            if let Some(d) = inv.from_date {
                obj.insert("last_invoice_from_date".into(), json!(d.to_string()));
            }
            if let Some(d) = inv.to_date {
                obj.insert("last_invoice_to_date".into(), json!(d.to_string()));
            }
        }

        // Compact 24h hourly preview inside state; full history flows via `PluginMessage::Series`.
        let hourly = aggregate_hourly(&self.intervals);
        if !hourly.is_empty() {
            let tail_start = hourly.len().saturating_sub(24);
            let preview: Vec<Value> = hourly[tail_start..]
                .iter()
                .map(|pt| {
                    let mut m = Map::new();
                    m.insert("at".into(), json!(pt.at.to_rfc3339()));
                    m.insert("kwh".into(), json!(pt.consumption_kwh));
                    if let Some(bs) = pt.backstream_kwh {
                        m.insert("backstream_kwh".into(), json!(bs));
                    }
                    Value::Object(m)
                })
                .collect();
            obj.insert("last_24h_hourly".into(), Value::Array(preview));
            obj.insert("interval_count".into(), json!(self.intervals.len()));
            if let Some(res) = self.interval_resolution_seconds {
                obj.insert("interval_resolution_seconds".into(), json!(res));
            }
        }

        if let Some(cmp) = comparison {
            obj.insert(
                "supplier_comparison".into(),
                json!({
                    "regulated_cost_ils": cmp.regulated_cost_ils,
                    "best_plan_id": cmp.best_plan_id,
                    "best_plan_name": cmp.best_plan_name,
                    "best_savings_ils": cmp.best_savings_ils,
                    "best_effective_discount_pct": cmp.best_effective_discount_pct,
                    "covered_hours": cmp.covered_hours,
                    "plans_evaluated": cmp.plans.len(),
                }),
            );
        }

        Value::Object(obj)
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_remote_response() -> Value {
        json!({
            "reportStatus": 0,
            "contractNumber": "000123456",
            "meterList": [
                { "meterSerial": "999999", "meterCode": "1", "meterKind": 1 },
                {
                    "meterSerial": "00555111",
                    "meterCode": "1",
                    "meterKind": 1,
                    "reportResultStatus": 0,
                    "statusForPeriod": 0,
                    "futureConsumptionInfo": {
                        "futureConsumption": 142.5,
                        "totalImport": 10542.5,
                        "totalImportDate": "2026-01-15"
                    },
                    "periodConsumptions": [
                        { "interval": "2026-01-15T10:00:00+02:00", "consumption": 1.25, "backStream": 0.25, "status": 0 },
                        { "interval": "2026-01-15T09:00:00+02:00", "consumption": 0.75, "status": 0 }
                    ]
                }
            ]
        })
    }

    #[test]
    fn decode_remote_reading_isolates_meter_normalizes_utc_and_rejects_corrupt_rows() {
        let decoded = decode_remote_reading(&sample_remote_response(), "123456", "555111", "1").unwrap();
        assert_eq!(decoded.intervals.len(), 2);
        assert_eq!(decoded.intervals[0].at.to_rfc3339(), "2026-01-15T07:00:00+00:00");
        assert_eq!(decoded.intervals[0].consumption_kwh, 0.75);
        assert_eq!(decoded.intervals[0].backstream_kwh, None);
        assert_eq!(decoded.intervals[1].backstream_kwh, Some(0.25));
        assert!(decoded.has_backstream);
        assert_eq!(decoded.future.as_ref().unwrap().future_consumption_kwh, Some(142.5));

        // Corrupt rows fail closed.
        for (ptr, bad_val) in [
            ("/reportStatus", json!(1)),
            ("/contractNumber", json!("999999")),
            ("/meterList/1/meterKind", json!(9)),
            ("/meterList/1/periodConsumptions/0/status", json!(2)),
            ("/meterList/1/periodConsumptions/0/consumption", json!(-0.5)),
            ("/meterList/1/periodConsumptions/0/interval", json!("2026-01-15T09:00:00+02:00")),
        ] {
            let mut mutated = sample_remote_response();
            *mutated.pointer_mut(ptr).unwrap() = bad_val;
            assert!(
                decode_remote_reading(&mutated, "123456", "555111", "1").is_none(),
                "expected failure for {ptr}"
            );
        }
    }

    #[test]
    fn supplier_comparison_evaluates_israel_civil_time_windows_and_csv_roundtrips() {
        // 2026-01-15 is a Thursday in Israel Standard Time (UTC+2):
        // - 08:00 UTC = 10:00 IL (Sun-Thu daytime WFH window -> 15% discount)
        // - 22:00 UTC = 00:00 IL Fri (weekend window -> 10% discount)
        let intervals = vec![
            EnergyInterval {
                at: DateTime::parse_from_rfc3339("2026-01-15T08:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
                consumption_kwh: 10.0,
                backstream_kwh: None,
            },
            EnergyInterval {
                at: DateTime::parse_from_rfc3339("2026-01-15T09:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
                consumption_kwh: 10.0,
                backstream_kwh: None,
            },
            EnergyInterval {
                at: DateTime::parse_from_rfc3339("2026-01-15T22:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
                consumption_kwh: 2.0,
                backstream_kwh: Some(0.5),
            },
        ];
        let export = StandardizedIntervalExport::from_intervals(
            intervals.clone(),
            Some(0.64),
            Utc::now(),
        );
        let csv = export.to_csv();
        let reparsed = StandardizedIntervalExport::parse_csv(&csv).unwrap();
        assert_eq!(reparsed, intervals);

        let cmp = compare_supplier_plans(&intervals, 0.64, &default_israeli_reference_plans()).unwrap();
        assert_eq!(cmp.best_plan_id, "daytime_wfh_15pct");
        assert!(cmp.best_savings_ils > 1.8);
        assert_eq!(cmp.total_consumption_kwh, 22.0);
        assert_eq!(cmp.total_backstream_kwh, Some(0.5));
    }
}
