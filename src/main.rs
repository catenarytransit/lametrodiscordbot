mod models;

use chrono::{DateTime, TimeZone, Utc};
use chrono_tz::America::Los_Angeles;
use dotenv::dotenv;
use models::{AlertsResponse, AspenisedAlert};
use regex::Regex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration as StdDuration;
use tokio::time;

const STATE_FILE: &str = "alert_store.json";
const CHECK_INTERVAL_SECONDS: u64 = 10;
const CLEANUP_AGE_HOURS: i64 = 24;

#[derive(Serialize, Deserialize, Debug, Clone)]
struct AlertState {
    hash: String,
    last_seen: DateTime<Utc>,
}

type StateStore = HashMap<String, AlertState>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenv().ok();

    let webhook_url = env::var("DISCORD_WEBHOOK_URL").expect("DISCORD_WEBHOOK_URL must be set");
    let bus_webhook_url =
        env::var("DISCORD_BUS_WEBHOOK_URL").expect("DISCORD_BUS_WEBHOOK_URL must be set");
    let accessibility_webhook_url = env::var("DISCORD_ACCESSIBILITY_WEBHOOK_URL")
        .expect("DISCORD_ACCESSIBILITY_WEBHOOK_URL must be set");
    let mainline_webhook_url =
        env::var("DISCORD_MAINLINE_WEBHOOK_URL").expect("DISCORD_MAINLINE_WEBHOOK_URL must be set");
    let track_webhook_url =
        env::var("DISCORD_TRACK_WEBHOOK_URL").expect("DISCORD_TRACK_WEBHOOK_URL must be set");

    let urls = vec![
        "https://birch.catenarymaps.org/fetchalertsofchateau/?chateau=metrolinktrains",
        "https://birch.catenarymaps.org/fetchalertsofchateau/?chateau=metro~losangeles",
        "https://birch.catenarymaps.org/fetchalertsofchateau/?chateau=amtrak",
    ];

    let client = Client::new();
    let mut state = load_state().unwrap_or_default();

    println!(
        "Bot started. Checking for alerts every {} seconds...",
        CHECK_INTERVAL_SECONDS
    );

    loop {
        println!("Checking for alerts...");
        for url in &urls {
            let (current_webhook_url, current_bus_webhook_url) =
                if url.contains("metrolink") || url.contains("amtrak") {
                    (&mainline_webhook_url, &mainline_webhook_url)
                } else {
                    (&webhook_url, &bus_webhook_url)
                };

            match fetch_alerts(&client, url).await {
                Ok(mut response) => {
                    filter_alerts(url, &mut response);
                    process_alerts(
                        &client,
                        current_webhook_url,
                        current_bus_webhook_url,
                        &accessibility_webhook_url,
                        &track_webhook_url,
                        &mut state,
                        response,
                    )
                    .await;
                }
                Err(e) => eprintln!("Error fetching from {}: {}", url, e),
            }
        }

        cleanup_state(&mut state);
        if let Err(e) = save_state(&state) {
            eprintln!("Failed to save state: {}", e);
        }

        time::sleep(StdDuration::from_secs(CHECK_INTERVAL_SECONDS)).await;
    }
}

async fn fetch_alerts(client: &Client, url: &str) -> Result<AlertsResponse, reqwest::Error> {
    let resp = client.get(url).send().await?;
    resp.json::<AlertsResponse>().await
}

fn is_spanish_language(language: Option<&str>) -> bool {
    language
        .map(|language| {
            let language = language.trim().to_ascii_lowercase();
            language == "es" || language.starts_with("es-") || language.starts_with("es_")
        })
        .unwrap_or(false)
}

fn retain_non_spanish_translations(text: &mut Option<models::AspenTranslatedString>) {
    if let Some(text) = text {
        text.translation
            .retain(|translation| !is_spanish_language(translation.language.as_deref()));
    }
}

fn strip_spanish_translations(alert: &mut AspenisedAlert) {
    retain_non_spanish_translations(&mut alert.url);
    retain_non_spanish_translations(&mut alert.header_text);
    retain_non_spanish_translations(&mut alert.description_text);
    retain_non_spanish_translations(&mut alert.tts_header_text);
    retain_non_spanish_translations(&mut alert.tts_description_text);
    retain_non_spanish_translations(&mut alert.image_alternative_text);
    retain_non_spanish_translations(&mut alert.cause_detail);
    retain_non_spanish_translations(&mut alert.effect_detail);

    if let Some(image) = alert.image.as_mut() {
        image
            .localised_image
            .retain(|image| !is_spanish_language(image.language.as_deref()));
    }
}

fn filter_alerts(url: &str, data: &mut AlertsResponse) {
    // Strip Spanish translations before hashing or building Discord messages. This means
    // a Spanish-only translation change will not generate an English "updated" alert.
    for alert in data.alerts.values_mut() {
        strip_spanish_translations(alert);
    }

    data.alerts.retain(|_, alert| {
        let header = alert
            .header_text
            .as_ref()
            .and_then(|t| t.translation.first())
            .map(|t| t.text.as_str())
            .unwrap_or("");
        let desc = alert
            .description_text
            .as_ref()
            .and_then(|t| t.translation.first())
            .map(|t| t.text.as_str())
            .unwrap_or("");
        let alert_url = alert
            .url
            .as_ref()
            .and_then(|t| t.translation.first())
            .map(|t| t.text.as_str())
            .unwrap_or("");

        let full_text_lower = format!("{} {} {}", header, desc, alert_url).to_lowercase();
        let full_text_exact = format!("{} {} {}", header, desc, alert_url);
        let has_non_spanish_message = !header.trim().is_empty() || !desc.trim().is_empty();

        has_non_spanish_message
            && !full_text_lower.contains("uber voucher")
            && !full_text_lower.contains("r.uber.com")
            && !full_text_exact.contains("IS EXPERIENCING A SIGNIFICANT DELAY")
    });

    if url.contains("amtrak") {
        data.alerts.retain(|_, alert| {
            // Check if any informed entity points to a "Pacific Surfliner" route
            alert.informed_entity.iter().any(|entity| {
                if let Some(route_id) = &entity.route_id {
                    if let Some(route) = data.routes.get(route_id) {
                        if let Some(long_name) = &route.long_name {
                            return long_name == "Pacific Surfliner";
                        }
                    }
                }
                false
            })
        });
    }
}

fn get_track_usage_regex() -> Regex {
    Regex::new(r"(?i)(?:Train|METROLINK)\s+\d+\s+to\s+.*?\s+will\s+use\s+track\s+\w+(?:\s+(?:at|in|for)\s+.*)?").unwrap()
}

async fn process_alerts(
    client: &Client,
    webhook_url: &str,
    bus_webhook_url: &str,
    accessibility_webhook_url: &str,
    track_webhook_url: &str,
    state: &mut StateStore,
    data: AlertsResponse,
) {
    // Examples:
    // Train 410 to Riverside – Downtown will use track 2 at Montebello / Commerce.
    // Train 215 to Lancaster will use track 1 at Vincent Grade/ Acton.
    // Train 340 to San Bernardino – Downtown will use track 10A in Los Angeles. ( 16:40 Departure)
    // Train 622 to Laguna Niguel / Mission Viejo will use track 13B in Los Angeles. (15:40 Departure)
    // Train 320 to San Bernardino-Downtown will use track 3B at L.A. Union Station for today. (11:40 departure)
    let track_usage_regex = get_track_usage_regex();

    // Keywords that indicate the alert is important and should NOT be filtered even if it matches the regex
    // We use \b to match word boundaries (start of word) to avoid matching "Train" with "rain" or "Service" with "ice"
    let important_regex = Regex::new(r"(?i)\b(?:delay|cancel|police|medical|emergency|bustitution|shuttle|rain|weather|snow|ice|mechanical|issues|train congestion|alternative|incident|service disruption|collision|derailment)").unwrap();

    for (alert_id, alert) in &data.alerts {
        // Create a canonical representation for hashing
        // We use serde_json::to_string to get a consistent string representation of the alert content
        let content_string = serde_json::to_string(&alert).unwrap_or_default();

        let mut hasher = Sha256::new();
        hasher.update(content_string.as_bytes());
        let hash = hex::encode(hasher.finalize());

        let now = Utc::now();

        // Determine if it's a bus alert
        let mut is_bus = false;
        let mut is_rail = false;

        for entity in &alert.informed_entity {
            if let Some(route_type) = entity.route_type {
                if route_type == 3 {
                    is_bus = true;
                } else {
                    is_rail = true;
                }
            } else if let Some(route_id) = &entity.route_id {
                if let Some(route) = data.routes.get(route_id) {
                    if route.route_type == 3 {
                        is_bus = true;
                    } else {
                        is_rail = true;
                    }
                }
            }
        }

        // Default to rail if unknown, or if it affects both (send to both? User said separate, usually implies exclusive or both if mixed. Let's send to relevant hooks.)
        // If no specific type found, default to rail (main webhook).
        if !is_bus && !is_rail {
            is_rail = true;
        }

        // Check for accessibility keywords
        let header_text = alert
            .header_text
            .as_ref()
            .and_then(|t| t.translation.first())
            .map(|t| t.text.to_lowercase())
            .unwrap_or_default();

        let description_text = alert
            .description_text
            .as_ref()
            .and_then(|t| t.translation.first())
            .map(|t| t.text.to_lowercase())
            .unwrap_or_default();

        // Check if we should filter this alert
        let full_text = format!("{} {}", header_text, description_text);

        // Use the longer of the two texts for sentence analysis to avoid issues with concatenation
        let text_to_analyze = if description_text.len() >= header_text.len() {
            &description_text
        } else {
            &header_text
        };

        // If it matches the track usage pattern AND does not contain any important keywords
        // Check if this is a track usage alert that should go to the track webhook
        let is_track_usage_only = if track_usage_regex.is_match(&header_text)
            || track_usage_regex.is_match(&description_text)
        {
            let is_important = important_regex.is_match(&full_text);
            // It's a track-only alert if it matches the pattern, has no important keywords,
            // and is just a single sentence
            !is_important && !is_multi_sentence(text_to_analyze)
        } else {
            false
        };

        let is_accessibility = header_text.contains("elevator")
            || header_text.contains("escalator")
            || description_text.contains("elevator")
            || description_text.contains("escalator");

        let target_webhooks = if is_track_usage_only {
            // Track usage alerts go to the track webhook only
            println!("Sending track usage alert to track webhook: {}", alert_id);
            vec![track_webhook_url]
        } else if is_accessibility {
            vec![accessibility_webhook_url]
        } else if is_bus && is_rail {
            vec![webhook_url, bus_webhook_url]
        } else if is_bus {
            vec![bus_webhook_url]
        } else {
            vec![webhook_url]
        };

        // Check if we've seen this alert ID before
        if let Some(existing_state) = state.get_mut(alert_id) {
            if existing_state.hash == hash {
                // Same content, just update last_seen
                existing_state.last_seen = now;
                continue;
            }
            // Content changed, update hash and last_seen, and send notification
            println!("Alert {} changed. Sending notification.", alert_id);
            existing_state.hash = hash;
            existing_state.last_seen = now;
            for hook in &target_webhooks {
                send_discord_webhook(
                    client,
                    hook,
                    alert_id,
                    alert,
                    &data.routes,
                    &data.stops,
                    true,
                )
                .await;
            }
        } else {
            // New alert
            println!("New alert {} detected. Sending notification.", alert_id);
            state.insert(
                alert_id.clone(),
                AlertState {
                    hash,
                    last_seen: now,
                },
            );
            for hook in &target_webhooks {
                send_discord_webhook(
                    client,
                    hook,
                    alert_id,
                    alert,
                    &data.routes,
                    &data.stops,
                    false,
                )
                .await;
            }
        }
    }
}

fn cleanup_state(state: &mut StateStore) {
    let now = Utc::now();
    let before_count = state.len();
    state.retain(|_, s| {
        let age = now.signed_duration_since(s.last_seen);
        age.num_hours() < CLEANUP_AGE_HOURS
    });
    let removed = before_count - state.len();
    if removed > 0 {
        println!("Cleaned up {} old alerts.", removed);
    }
}

fn load_state() -> std::io::Result<StateStore> {
    if !Path::new(STATE_FILE).exists() {
        return Ok(HashMap::new());
    }
    let mut file = File::open(STATE_FILE)?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)?;
    let state: StateStore = serde_json::from_str(&contents)?;
    Ok(state)
}

fn save_state(state: &StateStore) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(state)?;
    let mut file = File::create(STATE_FILE)?;
    file.write_all(json.as_bytes())?;
    Ok(())
}

fn alert_label(periods: &[models::AspenTimeRange], now: u64) -> &'static str {
    let first_start = periods.iter().map(|period| period.start.unwrap_or(0)).min();
    if first_start.is_some_and(|start| start > now + 3600) {
        "Upcoming Alert"
    } else {
        "Alert"
    }
}

async fn send_discord_webhook(
    client: &Client,
    webhook_url: &str,
    alert_id: &str,
    alert: &AspenisedAlert,
    routes: &HashMap<String, models::Route>,
    stops: &HashMap<String, models::SerializableStop>,
    is_update: bool,
) {
    let mut agency_name = None;
    let mut route_short_name = None;
    let mut stop_name = None;
    let mut route_color = None;

    for entity in &alert.informed_entity {
        if let Some(rid) = &entity.route_id {
            if let Some(route) = routes.get(rid) {
                if agency_name.is_none() {
                    agency_name = route.agency_id.clone();
                }
                if route_short_name.is_none() {
                    route_short_name = route.short_name.clone();
                }
                if route_color.is_none() {
                    route_color = route.color.clone();
                }
            }
        }
        if let Some(sid) = &entity.stop_id {
            if let Some(stop) = stops.get(sid) {
                if stop_name.is_none() {
                    stop_name = stop.name.clone();
                }
            }
        }
        if let Some(aid) = &entity.agency_id {
            if agency_name.is_none() {
                agency_name = Some(aid.clone());
            }
        }
    }

    let mut info_parts = Vec::new();
    if let Some(agency) = agency_name {
        info_parts.push(agency);
    }
    if let Some(route) = route_short_name {
        info_parts.push(route);
    }
    if let Some(stop) = stop_name {
        info_parts.push(stop);
    }

    let info_text = info_parts.join(" / ");

    let now = Utc::now();
    let label = alert_label(&alert.active_period, now.timestamp() as u64);
    let title_text = if info_text.is_empty() {
        label.to_string()
    } else {
        format!("{label} {info_text}")
    };

    let title = if is_update {
        format!("🔄 Updated: {}", title_text)
    } else {
        title_text
    };

    let header = alert
        .header_text
        .as_ref()
        .and_then(|t| t.translation.first())
        .map(|t| t.text.clone())
        .unwrap_or_else(|| "No Header".to_string());

    let mut description = alert
        .description_text
        .as_ref()
        .and_then(|t| t.translation.first())
        .map(|t| t.text.clone())
        .unwrap_or_else(|| "No Description".to_string());

    if !alert.active_period.is_empty() {
        description.push_str("\n\n**Active Periods:**");
        for period in &alert.active_period {
            let start_str = period
                .start
                .and_then(|s| Utc.timestamp_opt(s as i64, 0).single())
                .map(|dt| {
                    let la_time = dt.with_timezone(&Los_Angeles);
                    format!(
                        "{} (<t:{}:R>)",
                        la_time.format("%Y-%m-%d %H:%M"),
                        dt.timestamp()
                    )
                })
                .unwrap_or_else(|| "Start".to_string());

            description.push_str(&format!("\n• {start_str}"));
            if let Some(end) = period
                .end
                .and_then(|s| Utc.timestamp_opt(s as i64, 0).single())
            {
                let la_time = end.with_timezone(&Los_Angeles);
                description.push_str(&format!(
                    " - {} (<t:{}:R>)",
                    la_time.format("%Y-%m-%d %H:%M"),
                    end.timestamp()
                ));
            }
        }
    }

    let url = alert
        .url
        .as_ref()
        .and_then(|t| t.translation.first())
        .map(|t| t.text.clone());

    let color_int = if let Some(hex_color) = route_color {
        let clean_hex = hex_color.trim_start_matches('#');
        u32::from_str_radix(clean_hex, 16).unwrap_or(if is_update { 0xFFA500 } else { 0xFF0000 })
    } else {
        if is_update { 0xFFA500 } else { 0xFF0000 }
    };

    let mut embed = json!({
        "title": title,
        "description": header, // Using header as main description for visibility
        "fields": [
            {
                "name": "Details",
                "value": description,
                "inline": false
            }
        ],
        "color": color_int,
        "footer": {
            "text": format!("Catenary Maps • Alert ID: {}", alert_id)
        },
        "timestamp": now.to_rfc3339()
    });

    if let Some(u) = url {
        embed["url"] = json!(u);
    }

    let payload = json!({
        "embeds": [embed]
    });

    if let Err(e) = client.post(webhook_url).json(&payload).send().await {
        eprintln!("Failed to send webhook for {}: {}", alert_id, e);
    } else {
        println!("Sent webhook for {}", alert_id);
    }
}

fn is_multi_sentence(text: &str) -> bool {
    // 1. Remove departure time parentheticals: ( 16:40 Departure) or (10:40 departure)
    let departure_regex = Regex::new(r"\(\s*\d{1,2}:\d{2}\s+(?i)departure\s*\)").unwrap();
    let cleaned_text = departure_regex.replace_all(text, "");

    // Handle (Departs: 19:40) or (Departs 22:30)
    let departs_regex = Regex::new(r"\(\s*(?i)departs?:?\s*\d{1,2}:\d{2}\s*\)").unwrap();
    let cleaned_text = departs_regex.replace_all(&cleaned_text, "");

    // 2. Handle common abbreviations that end in dot, to prevent false splitting
    // L.A. -> LA
    let la_regex = Regex::new(r"(?i)l\.a\.").unwrap();
    let no_abbr_text = la_regex.replace_all(&cleaned_text, "LA");

    // 3. Split by sentence delimiters (. ! ?)
    // We look for a delimiter followed by whitespace or end of string
    let sentence_split_regex = Regex::new(r"[.!?]+(\s+|$)").unwrap();

    let mut sentence_count = 0;
    for segment in sentence_split_regex.split(&no_abbr_text) {
        if segment.trim().len() > 0 {
            sentence_count += 1;
        }
    }

    sentence_count > 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_track_moves() {
        let regex = get_track_usage_regex();
        let examples = vec![
            "Train 740 to South Perris will use track 10B at Union Station today (Departs: 17:33).",
            "Train 225 to Lancaster will use track 4B at Union Station today (Departs: 6:39 PM).",
            "Train 352 to San Bernardino Downtown will use track 5B at Union Station today (Departs: 19:40).",
            "Train 356 to San Bernardino Downtown will use track 11B at Union Station today (Departs: 20:40).",
            "Train 628 to Irvine will use track 14B at L.A. Union Station. (18:40 Departure)",
            "Train 215 to Lancaster will use track 1 at Vincent Grade/ Acton.",
            "Train 340 to San Bernardino – Downtown will use track 10A in Los Angeles. ( 16:40 Departure)",
            "Train 622 to Laguna Niguel / Mission Viejo will use track 13B in Los Angeles. (15:40 Departure)",
            "Train 320 to San Bernardino-Downtown will use track 3B at L.A. Union Station for today. (11:40 departure)",
            "Train 352 to San Bernardino Downtown will use track 5B at Union Station today (Departs: 19:40).",
            "Train 628 to Irvine will use track 1 at Santa Ana today.",
            "Train 139 to Moorpark will use track 5B at Union Station today (Departs 22:30).",
            "Update: Train 139 to Moorpark will use track 3B at Union Station today (Departs 22:30).",
            "METROLINK 231 TO LANCASTER WILL USE TRACK 1 FOR TODAY",
        ];

        let important_regex = Regex::new(r"(?i)\b(?:delay|cancel|police|medical|emergency|bustitution|shuttle|rain|weather|snow|ice|mechanical|issues|train congestion|alternative|incident|service disruption|collision|derailment)").unwrap();

        for ex in examples {
            let is_match = regex.is_match(ex);
            let is_multi = is_multi_sentence(ex);
            let is_important = important_regex.is_match(ex);

            assert!(is_match, "Failed to match: {}", ex);
            assert!(!is_multi, "Detected as multi-sentence: {}", ex);
            assert!(!is_important, "Detected as important: {}", ex);
        }
    }
}

#[cfg(test)]
mod alert_label_tests {
    use super::{alert_label, models::AspenTimeRange};

    #[test]
    fn upcoming_requires_every_start_to_be_more_than_an_hour_away() {
        let period = |start| AspenTimeRange { start, end: None };
        let label = |periods: &[AspenTimeRange]| alert_label(periods, 1000);
        assert_eq!(label(&[]), "Alert");
        assert_eq!(label(&[period(Some(4600))]), "Alert");
        assert_eq!(label(&[period(Some(4601))]), "Upcoming Alert");
        assert_eq!(label(&[period(Some(5000)), period(Some(900))]), "Alert");
        assert_eq!(label(&[period(Some(5000)), period(None)]), "Alert");
    }
}
