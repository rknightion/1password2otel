"""Generate Grafana Schema V2 dashboard and folder resources for 1password2otel.

Uses only the Python standard library so generation and drift checks run
deterministically without external packages.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "dashboards"

FOLDER_UID = "1password2otel-dashboards"
DASHBOARD_UID = "1password2otel"
PLUGIN_VERSION = "12.1.0"

# Every exporter reports the shared collector metrics, so queries join them to a
# metric only this exporter has.
OWN = "and on (job, instance) onepassword2otel_process_start_time_seconds"
COLLECTOR = "io_m7kni_exporter_collector_name"
LAST_SUCCESS = "io_m7kni_exporter_collector_last_success_timestamp_seconds"
DURATION = "io_m7kni_exporter_collector_duration_seconds_bucket"
ERRORS = "io_m7kni_exporter_collector_errors_total"
POLL_SELECTOR = f'{{{COLLECTOR}="audit_events",region=~"$region"}}'


def prom_query(expr: str, ref_id: str, legend: str = "", instant: bool = False) -> dict[str, Any]:
    return {
        "kind": "PanelQuery",
        "spec": {
            "hidden": False,
            "query": {
                "datasource": {"name": "${ds_prometheus}"},
                "group": "prometheus",
                "kind": "DataQuery",
                "spec": {
                    "editorMode": "code",
                    "expr": expr,
                    "format": "time_series",
                    "instant": instant,
                    "legendFormat": legend,
                    "range": not instant,
                },
                "version": "v0",
            },
            "refId": ref_id,
        },
    }


def loki_query(expr: str, ref_id: str = "A", max_lines: int = 200) -> dict[str, Any]:
    return {
        "kind": "PanelQuery",
        "spec": {
            "hidden": False,
            "query": {
                "datasource": {"name": "${ds_loki}"},
                "group": "loki",
                "kind": "DataQuery",
                "spec": {
                    "expr": expr,
                    "legendFormat": "",
                    "maxLines": max_lines,
                    "queryType": "range",
                },
                "version": "v0",
            },
            "refId": ref_id,
        },
    }


def loki_metric_query(expr: str, ref_id: str = "A", legend: str = "") -> dict[str, Any]:
    return {
        "kind": "PanelQuery",
        "spec": {
            "hidden": False,
            "query": {
                "datasource": {"name": "${ds_loki}"},
                "group": "loki",
                "kind": "DataQuery",
                "spec": {
                    "expr": expr,
                    "legendFormat": legend,
                    "queryType": "range",
                },
                "version": "v0",
            },
            "refId": ref_id,
        },
    }


def stat_panel(
    panel_id: int,
    title: str,
    description: str,
    expr: str,
    unit: str,
    thresholds: list[dict[str, Any]] | None = None,
    mappings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "noValue": "No data in the selected time range.",
        "unit": unit,
    }
    if thresholds:
        defaults["thresholds"] = {"mode": "absolute", "steps": thresholds}
    if mappings:
        defaults["mappings"] = mappings
    return {
        "kind": "Panel",
        "spec": {
            "data": {
                "kind": "QueryGroup",
                "spec": {
                    "queries": [prom_query(expr, "A", instant=True)],
                    "queryOptions": {},
                    "transformations": [],
                },
            },
            "description": description,
            "id": panel_id,
            "links": [],
            "title": title,
            "vizConfig": {
                "group": "stat",
                "kind": "VizConfig",
                "spec": {
                    "fieldConfig": {"defaults": defaults, "overrides": []},
                    "options": {
                        "colorMode": "background",
                        "graphMode": "area",
                        "justifyMode": "auto",
                        "reduceOptions": {
                            "calcs": ["lastNotNull"],
                            "fields": "",
                            "values": False,
                        },
                        "textMode": "auto",
                    },
                },
                "version": PLUGIN_VERSION,
            },
        },
    }


def timeseries_panel(
    panel_id: int,
    title: str,
    description: str,
    queries: list[dict[str, Any]],
    unit: str,
) -> dict[str, Any]:
    return {
        "kind": "Panel",
        "spec": {
            "data": {
                "kind": "QueryGroup",
                "spec": {
                    "queries": queries,
                    "queryOptions": {},
                    "transformations": [],
                },
            },
            "description": description,
            "id": panel_id,
            "links": [],
            "title": title,
            "vizConfig": {
                "group": "timeseries",
                "kind": "VizConfig",
                "spec": {
                    "fieldConfig": {
                        "defaults": {
                            "custom": {
                                "drawStyle": "line",
                                "fillOpacity": 15,
                                "gradientMode": "none",
                                "lineInterpolation": "linear",
                                "lineWidth": 2,
                                "showPoints": "never",
                                "spanNulls": True,
                            },
                            "noValue": "No data in the selected time range.",
                            "unit": unit,
                        },
                        "overrides": [],
                    },
                    "options": {
                        "legend": {
                            "calcs": ["lastNotNull", "max"],
                            "displayMode": "table",
                            "placement": "bottom",
                            "showLegend": True,
                        },
                        "tooltip": {"mode": "multi", "sort": "desc"},
                    },
                },
                "version": PLUGIN_VERSION,
            },
        },
    }


def logs_panel(
    panel_id: int,
    title: str,
    description: str,
    expr: str,
) -> dict[str, Any]:
    return {
        "kind": "Panel",
        "spec": {
            "data": {
                "kind": "QueryGroup",
                "spec": {
                    "queries": [loki_query(expr)],
                    "queryOptions": {},
                    "transformations": [],
                },
            },
            "description": description,
            "id": panel_id,
            "links": [],
            "title": title,
            "vizConfig": {
                "group": "logs",
                "kind": "VizConfig",
                "spec": {
                    "fieldConfig": {
                        "defaults": {
                            "noValue": "No matching 1Password audit events in the selected time range."
                        },
                        "overrides": [],
                    },
                    "options": {
                        "enableLogDetails": True,
                        "prettifyLogMessage": False,
                        "showCommonLabels": False,
                        "showLabels": False,
                        "showTime": True,
                        "sortOrder": "Descending",
                        "wrapLogMessage": True,
                    },
                },
                "version": PLUGIN_VERSION,
            },
        },
    }


def grid_item(name: str, x: int, y: int, w: int, h: int) -> dict[str, Any]:
    return {
        "kind": "GridLayoutItem",
        "spec": {
            "element": {"kind": "ElementReference", "name": name},
            "height": h,
            "width": w,
            "x": x,
            "y": y,
        },
    }


def make_row(title: str, items: list[dict[str, Any]], collapse: bool = False) -> dict[str, Any]:
    return {
        "kind": "RowsLayoutRow",
        "spec": {
            "collapse": collapse,
            "layout": {"kind": "GridLayout", "spec": {"items": items}},
            "title": title,
        },
    }


def make_tab(title: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "kind": "TabsLayoutTab",
        "spec": {
            "layout": {"kind": "RowsLayout", "spec": {"rows": rows}},
            "title": title,
        },
    }


def build_folder() -> dict[str, Any]:
    return {
        "apiVersion": "folder.grafana.app/v1",
        "kind": "Folder",
        "metadata": {"name": FOLDER_UID},
        "spec": {"title": "1password2otel Dashboards"},
    }


def build_dashboard() -> dict[str, Any]:
    vault_fmt = "{{if .onepassword_vault_alias}}{{.onepassword_vault_alias}}{{else if .onepassword_vault_name}}{{.onepassword_vault_name}}{{else}}{{.onepassword_vault_type_description}}{{end}}"
    actor_fmt = "{{if .onepassword_actor_name}}{{.onepassword_actor_name}}{{else}}{{.onepassword_actor_id}}{{end}}"
    item_fmt = "{{if .onepassword_item_title}}{{.onepassword_item_title}} ({{.onepassword_item_id}}){{else}}{{.onepassword_item_id}}{{end}}"
    target_fmt = "{{if .onepassword_target_name}}{{.onepassword_target_name}}{{else}}{{.onepassword_target_id}}{{end}}"

    elements: dict[str, Any] = {
        # --- Tab 1: Pipeline Health & Completeness ---
        "panel-1": stat_panel(
            1,
            "Poll freshness age",
            "Seconds since the last completed HTTP 200 poll cycle (updates on quiet 0-event polls).",
            f"time() - max without (service_version) ({LAST_SUCCESS}{POLL_SELECTOR} {OWN})",
            "s",
            thresholds=[
                {"color": "green", "value": None},
                {"color": "yellow", "value": 180},
                {"color": "red", "value": 600},
            ],
        ),
        "panel-2": stat_panel(
            2,
            "Feed caught up",
            "1 when the latest poll completed cleanly with next_page_token empty and all batches acknowledged.",
            'min without (service_version) (onepassword2otel_stream_caught_up{region=~"$region"})',
            "short",
            thresholds=[
                {"color": "red", "value": None},
                {"color": "green", "value": 1},
            ],
            mappings=[
                {
                    "type": "value",
                    "options": {
                        "0": {"text": "Lagging / blocked", "color": "red"},
                        "1": {"text": "Caught up", "color": "green"},
                    },
                }
            ],
        ),
        "panel-3": stat_panel(
            3,
            "Rate-limit remaining",
            "Last observed RateLimit-Remaining header from the 1Password Events API v3 (600 req/min limit).",
            'min without (service_version) (onepassword2otel_ratelimit_remaining{endpoint="audit_events"})',
            "short",
            thresholds=[
                {"color": "red", "value": None},
                {"color": "yellow", "value": 100},
                {"color": "green", "value": 300},
            ],
        ),
        "panel-4": stat_panel(
            4,
            "Exported records dropped",
            "Records permanently dropped due to OTLP PartialSuccess or HTTP 400/413 poison isolation in range.",
            f"sum(increase(onepassword2otel_export_dropped_total[$__range])) or on() (0 * count({LAST_SUCCESS}{POLL_SELECTOR} {OWN}))",
            "short",
            thresholds=[
                {"color": "green", "value": None},
                {"color": "red", "value": 1},
            ],
        ),
        "panel-5": stat_panel(
            5,
            "Activity recency age",
            "Seconds since last_event_insert_time. High values on a quiet account are normal when poll freshness is healthy.",
            'time() - max without (service_version) (onepassword2otel_checkpoint_timestamp_seconds{region=~"$region"})',
            "s",
            thresholds=[{"color": "blue", "value": None}],
        ),
        "panel-6": stat_panel(
            6,
            "Events emitted in range",
            "Total 1Password audit events acknowledged by the OTLP logs backend over the selected range.",
            "sum(increase(onepassword2otel_events_emitted_total[$__range]))",
            "short",
            thresholds=[{"color": "blue", "value": None}],
        ),
        "panel-7": timeseries_panel(
            7,
            "Ingestion lag p95 vs client sync lag p95",
            "Poller ingestion lag (observed - insert_time) compared against upstream client sync delay (insert_time - create_time).",
            [
                prom_query(
                    "histogram_quantile(0.95, sum by (le) (rate(onepassword2otel_event_ingest_lag_seconds_bucket[$__rate_interval])))",
                    "A",
                    "Ingest lag p95",
                ),
                prom_query(
                    "histogram_quantile(0.95, sum by (le) (rate(onepassword2otel_event_client_sync_lag_seconds_bucket[$__rate_interval])))",
                    "B",
                    "Client sync lag p95",
                ),
            ],
            "s",
        ),
        "panel-8": timeseries_panel(
            8,
            "Upstream 1Password API requests",
            "Upstream HTTP request rate by logical endpoint and status class (expired_token_retry is isolated from 401/403).",
            [
                prom_query(
                    "sum by (endpoint, status_class) (rate(onepassword2otel_poll_requests_total[$__rate_interval]))",
                    "A",
                    "{{endpoint}} {{status_class}}",
                )
            ],
            "reqps",
        ),
        "panel-9": timeseries_panel(
            9,
            "OTLP export outcomes",
            "Synchronous OTLP/HTTP log and periodic metric export request rate by signal and result.",
            [
                prom_query(
                    "sum by (signal, result) (rate(onepassword2otel_export_requests_total[$__rate_interval]))",
                    "A",
                    "{{signal}} {{result}}",
                )
            ],
            "reqps",
        ),
        "panel-10": timeseries_panel(
            10,
            "Fetched vs emitted vs excluded events",
            "Transparency across raw deduplicated upstream volume, acknowledged emissions, and scope/noise exclusions.",
            [
                prom_query(
                    "sum(increase(onepassword2otel_events_fetched_total[$__rate_interval]))",
                    "A",
                    "fetched",
                ),
                prom_query(
                    "sum(increase(onepassword2otel_events_emitted_total[$__rate_interval]))",
                    "B",
                    "emitted",
                ),
                prom_query(
                    "sum by (reason) (increase(onepassword2otel_events_excluded_total[$__rate_interval]))",
                    "C",
                    "excluded: {{reason}}",
                ),
            ],
            "short",
        ),
        "panel-19": timeseries_panel(
            19,
            "OAuth token refreshes, pagination resets, and retention gaps",
            "Routine 15-minute OAuth token exchanges alongside mid-slice pagination resets and 120-day retention gaps.",
            [
                prom_query(
                    "sum by (result) (increase(onepassword2otel_oauth_token_refresh_total[$__rate_interval]))",
                    "A",
                    "oauth refresh: {{result}}",
                ),
                prom_query(
                    "sum by (reason) (increase(onepassword2otel_pagination_resets_total[$__rate_interval]))",
                    "B",
                    "pagination reset: {{reason}}",
                ),
                prom_query(
                    "sum(increase(onepassword2otel_retention_gaps_total[$__rate_interval]))",
                    "C",
                    "retention gaps",
                ),
            ],
            "short",
        ),
        "panel-20": timeseries_panel(
            20,
            "Collection duration p50 / p95",
            "Wall-clock time per collection. audit_events is one poll cycle: upstream fetches, OTLP exports and checkpoint commits.",
            [
                prom_query(
                    f"histogram_quantile(0.50, sum by (le, {COLLECTOR}) (rate({DURATION}[$__rate_interval]) {OWN}))",
                    "A",
                    f"{{{{{COLLECTOR}}}}} p50",
                ),
                prom_query(
                    f"histogram_quantile(0.95, sum by (le, {COLLECTOR}) (rate({DURATION}[$__rate_interval]) {OWN}))",
                    "B",
                    f"{{{{{COLLECTOR}}}}} p95",
                ),
            ],
            "s",
        ),
        "panel-26": timeseries_panel(
            26,
            "Collector errors",
            "Errors by collector and error.type, including skipped malformed records.",
            [
                prom_query(
                    f"sum by ({COLLECTOR}, error_type) (increase({ERRORS}[$__rate_interval]) {OWN})",
                    "A",
                    f"{{{{{COLLECTOR}}}}} {{{{error_type}}}}",
                ),
            ],
            "short",
        ),
        # --- Tab 2: Credentials & Security ---
        "panel-11": stat_panel(
            11,
            "Service-account reads (1h proxy)",
            "Lower-bound hourly read count vs 10,000 reads/hour per Service Account token.",
            'sum(increase(onepassword2otel_automation_usage_total{vault_alias=~"$vault_alias",principal_alias=~"$principal_alias",action_group="item_read"}[1h]))',
            "short",
            thresholds=[
                {"color": "green", "value": None},
                {"color": "yellow", "value": 7000},
                {"color": "red", "value": 9000},
            ],
        ),
        "panel-12": stat_panel(
            12,
            "Service-account writes (1h proxy)",
            "Lower-bound hourly write count vs 1,000 writes/hour per Service Account token.",
            'sum(increase(onepassword2otel_automation_usage_total{vault_alias=~"$vault_alias",principal_alias=~"$principal_alias",action_group="item_write"}[1h]))',
            "short",
            thresholds=[
                {"color": "green", "value": None},
                {"color": "yellow", "value": 700},
                {"color": "red", "value": 900},
            ],
        ),
        "panel-13": stat_panel(
            13,
            "Automation operations (24h proxy)",
            "Lower-bound 24-hour automation read+write total vs 50,000 req/24h account Service Account ceiling.",
            'sum(increase(onepassword2otel_automation_usage_total{vault_alias=~"$vault_alias",principal_alias=~"$principal_alias"}[24h]))',
            "short",
            thresholds=[
                {"color": "green", "value": None},
                {"color": "yellow", "value": 35000},
                {"color": "red", "value": 45000},
            ],
        ),
        "panel-14": timeseries_panel(
            14,
            "Automation item usage by principal and action",
            "Item read and write activity grouped by configured principal_alias, vault_alias, and action_group.",
            [
                prom_query(
                    'sum by (principal_alias, vault_alias, action_group) (increase(onepassword2otel_automation_usage_total{vault_alias=~"$vault_alias",principal_alias=~"$principal_alias"}[$__rate_interval]))',
                    "A",
                    "{{principal_alias}} / {{vault_alias}} ({{action_group}})",
                )
            ],
            "short",
        ),
        "panel-15": timeseries_panel(
            15,
            "Emitted audit events by category and outcome",
            "Breakdown of all admitted 1Password audit events by Events API v3 category and outcome.",
            [
                prom_query(
                    'sum by (category, outcome) (increase(onepassword2otel_events_emitted_total{actor_type=~"$actor_type"}[$__rate_interval]))',
                    "A",
                    "{{category}} ({{outcome}})",
                )
            ],
            "short",
        ),
        "panel-16": logs_panel(
            16,
            "Recent credential accesses (vault-item-usage)",
            "Formatted vault item fetches, reveals, copies, fills, and edits with optional item title/category enrichment and host context. Expand any row for full structured metadata.",
            f'{{service_name="1password2otel"}} | event_name="onepassword.audit.event" | onepassword_category="vault-item-usage" | onepassword_actor_type=~"^($actor_type)$" | line_format "{{{{.onepassword_action}}}} outcome={{{{.onepassword_outcome_result}}}} actor={actor_fmt} ({{{{.onepassword_actor_type}}}}) vault={vault_fmt} item={item_fmt}{{{{if .onepassword_item_category}}}} [{{{{.onepassword_item_category}}}}]{{{{end}}}}{{{{if .onepassword_item_version}}}} v{{{{.onepassword_item_version}}}}{{{{end}}}}{{{{if .onepassword_device_name}}}} host={{{{.onepassword_device_name}}}}{{{{end}}}} client={{{{.onepassword_client_name}}}} ip={{{{.onepassword_location_ip_address}}}}" | drop severity_number, severity_text, scope_name, scope_version, observed_timestamp',
        ),
        "panel-17": logs_panel(
            17,
            "Vault permissions, service accounts, OAuth, and policy changes",
            "Control-plane mutations affecting vault ACLs, Service Accounts, OAuth apps, and security policies with target identity and diff type.",
            f'{{service_name="1password2otel"}} | event_name="onepassword.audit.event" | onepassword_category=~"^(vault|vault-item|service-account|oauth-app|policy|group|user)$" | onepassword_action=~".*\\\\.(create|delete|update|grant|revoke|export|purge|rename)$" | onepassword_actor_type=~"^($actor_type)$" | line_format "{{{{.onepassword_action}}}} outcome={{{{.onepassword_outcome_result}}}} actor={actor_fmt} ({{{{.onepassword_actor_type}}}}) target={target_fmt} ({{{{.onepassword_target_type}}}}){{{{if .onepassword_diff_type}}}} diff={{{{.onepassword_diff_type}}}}{{{{end}}}} vault={vault_fmt}{{{{if .onepassword_device_name}}}} host={{{{.onepassword_device_name}}}}{{{{end}}}} ip={{{{.onepassword_location_ip_address}}}}" | drop severity_number, severity_text, scope_name, scope_version, observed_timestamp',
        ),
        "panel-18": logs_panel(
            18,
            "Failed or timed-out actions and sign-ins",
            "All 1Password audit events with failure or timeout outcomes.",
            f'{{service_name="1password2otel"}} | event_name="onepassword.audit.event" | onepassword_outcome_result=~"^(failure|timeout)$" | onepassword_actor_type=~"^($actor_type)$" | line_format "{{{{.onepassword_action}}}} outcome={{{{.onepassword_outcome_result}}}} reason={{{{.onepassword_outcome_reason}}}} actor={actor_fmt} ({{{{.onepassword_actor_type}}}}){{{{if .onepassword_item_id}}}} item={item_fmt}{{{{else if .onepassword_target_id}}}} target={target_fmt}{{{{end}}}}{{{{if .onepassword_device_name}}}} host={{{{.onepassword_device_name}}}}{{{{end}}}} ip={{{{.onepassword_location_ip_address}}}} city={{{{.onepassword_location_city}}}}" | drop severity_number, severity_text, scope_name, scope_version, observed_timestamp',
        ),
        # --- Tab 3: SIEM & Activity Breakdown ---
        "panel-21": timeseries_panel(
            21,
            "Top 10 actors by audit volume",
            "Most active human users and Service Accounts across all 1Password audit events.",
            [
                loki_metric_query(
                    'topk(10, sum by (onepassword_actor_name, onepassword_actor_type) (count_over_time({service_name="1password2otel"} | event_name="onepassword.audit.event" | onepassword_actor_name!="" | onepassword_actor_type=~"^($actor_type)$" [$__auto])))',
                    "A",
                    "{{onepassword_actor_name}} ({{onepassword_actor_type}})",
                )
            ],
            "short",
        ),
        "panel-22": timeseries_panel(
            22,
            "Top 10 clients and operating systems",
            "Breakdown of 1Password client apps and operating systems generating audit events.",
            [
                loki_metric_query(
                    'topk(10, sum by (onepassword_client_name, onepassword_os_name) (count_over_time({service_name="1password2otel"} | event_name="onepassword.audit.event" | onepassword_client_name!="" | onepassword_actor_type=~"^($actor_type)$" [$__auto])))',
                    "A",
                    "{{onepassword_client_name}} / {{onepassword_os_name}}",
                )
            ],
            "short",
        ),
        "panel-23": timeseries_panel(
            23,
            "Top 10 source locations and IPs",
            "Source cities and IP addresses observed on 1Password audit activity.",
            [
                loki_metric_query(
                    'topk(10, sum by (onepassword_location_city, onepassword_location_ip_address) (count_over_time({service_name="1password2otel"} | event_name="onepassword.audit.event" | onepassword_location_ip_address!="" | onepassword_actor_type=~"^($actor_type)$" [$__auto])))',
                    "A",
                    "{{onepassword_location_city}} ({{onepassword_location_ip_address}})",
                )
            ],
            "short",
        ),
        "panel-24": timeseries_panel(
            24,
            "Top 10 vault item operations",
            "Most frequent vault-item-usage actions broken down by vault alias and vault type (bounded cardinality).",
            [
                loki_metric_query(
                    'topk(10, sum by (onepassword_vault_alias, onepassword_vault_type_description, onepassword_action) (count_over_time({service_name="1password2otel"} | event_name="onepassword.audit.event" | onepassword_category="vault-item-usage" | onepassword_actor_type=~"^($actor_type)$" [$__auto])))',
                    "A",
                    "{{onepassword_vault_alias}} ({{onepassword_vault_type_description}}) - {{onepassword_action}}",
                )
            ],
            "short",
        ),
        "panel-25": logs_panel(
            25,
            "Sign-in and delegated session activity",
            "Sign-in evaluations and delegated session creations with host, client, OS, location, and outcome.",
            f'{{service_name="1password2otel"}} | event_name="onepassword.audit.event" | onepassword_category=~"^(sign-in|user)$" | onepassword_action=~"^(sign-in\\\\..*|user\\\\.delegated-session\\\\..*)$" | onepassword_actor_type=~"^($actor_type)$" | line_format "{{{{.onepassword_action}}}} outcome={{{{.onepassword_outcome_result}}}} stage={{{{.onepassword_sign_in_stage}}}} actor={actor_fmt} ({{{{.onepassword_actor_type}}}}){{{{if .onepassword_device_name}}}} host={{{{.onepassword_device_name}}}}{{{{end}}}} client={{{{.onepassword_client_name}}}} os={{{{.onepassword_os_name}}}} city={{{{.onepassword_location_city}}}} ip={{{{.onepassword_location_ip_address}}}}" | drop severity_number, severity_text, scope_name, scope_version, observed_timestamp',
        ),
    }

    layout = {
        "kind": "TabsLayout",
        "spec": {
            "tabs": [
                make_tab(
                    "Pipeline Health",
                    [
                        make_row(
                            "Liveness and completeness",
                            [
                                grid_item("panel-1", 0, 0, 4, 4),
                                grid_item("panel-2", 4, 0, 4, 4),
                                grid_item("panel-3", 8, 0, 4, 4),
                                grid_item("panel-4", 12, 0, 4, 4),
                                grid_item("panel-5", 16, 0, 4, 4),
                                grid_item("panel-6", 20, 0, 4, 4),
                            ],
                        ),
                        make_row(
                            "Lag, upstream API, and OTLP pipeline",
                            [
                                grid_item("panel-7", 0, 0, 12, 8),
                                grid_item("panel-8", 12, 0, 12, 8),
                                grid_item("panel-9", 0, 8, 12, 8),
                                grid_item("panel-10", 12, 8, 12, 8),
                                grid_item("panel-19", 0, 16, 12, 8),
                                grid_item("panel-20", 12, 16, 12, 8),
                                grid_item("panel-26", 0, 24, 24, 8),
                            ],
                        ),
                    ],
                ),
                make_tab(
                    "Credentials & Security",
                    [
                        make_row(
                            "Service-account usage proxy",
                            [
                                grid_item("panel-11", 0, 0, 8, 4),
                                grid_item("panel-12", 8, 0, 8, 4),
                                grid_item("panel-13", 16, 0, 8, 4),
                                grid_item("panel-14", 0, 4, 12, 8),
                                grid_item("panel-15", 12, 4, 12, 8),
                            ],
                        ),
                        make_row(
                            "Audit log explorer",
                            [
                                grid_item("panel-16", 0, 0, 24, 10),
                                grid_item("panel-17", 0, 10, 12, 10),
                                grid_item("panel-18", 12, 10, 12, 10),
                            ],
                        ),
                    ],
                ),
                make_tab(
                    "SIEM & Activity",
                    [
                        make_row(
                            "Actors, clients, locations, and vault operations",
                            [
                                grid_item("panel-21", 0, 0, 12, 8),
                                grid_item("panel-22", 12, 0, 12, 8),
                                grid_item("panel-23", 0, 8, 12, 8),
                                grid_item("panel-24", 12, 8, 12, 8),
                            ],
                        ),
                        make_row(
                            "Sign-ins and sessions",
                            [
                                grid_item("panel-25", 0, 0, 24, 10),
                            ],
                        ),
                    ],
                ),
            ]
        },
    }

    variables = [
        {
            "kind": "DatasourceVariable",
            "spec": {
                "allowCustomValue": True,
                "current": {"text": "grafanacloud-prom", "value": "grafanacloud-prom"},
                "hide": "dontHide",
                "includeAll": False,
                "label": "Prometheus",
                "multi": False,
                "name": "ds_prometheus",
                "options": [],
                "pluginId": "prometheus",
                "refresh": "onDashboardLoad",
                "regex": "",
                "skipUrlSync": False,
            },
        },
        {
            "kind": "DatasourceVariable",
            "spec": {
                "allowCustomValue": True,
                "current": {"text": "grafanacloud-logs", "value": "grafanacloud-logs"},
                "hide": "dontHide",
                "includeAll": False,
                "label": "Loki",
                "multi": False,
                "name": "ds_loki",
                "options": [],
                "pluginId": "loki",
                "refresh": "onDashboardLoad",
                "regex": "",
                "skipUrlSync": False,
            },
        },
        {
            "kind": "QueryVariable",
            "spec": {
                "allValue": ".*",
                "allowCustomValue": True,
                "current": {"text": "All", "value": "$__all"},
                "hide": "dontHide",
                "includeAll": True,
                "label": "Region",
                "multi": True,
                "name": "region",
                "options": [],
                "query": {
                    "datasource": {"name": "${ds_prometheus}"},
                    "group": "prometheus",
                    "kind": "DataQuery",
                    "spec": {
                        "query": "label_values(onepassword2otel_stream_caught_up, region)",
                        "refId": "region",
                    },
                    "version": "v0",
                },
                "refresh": "onTimeRangeChanged",
                "regex": "",
                "skipUrlSync": False,
                "sort": "alphabeticalAsc",
            },
        },
        {
            "kind": "QueryVariable",
            "spec": {
                "allValue": ".*",
                "allowCustomValue": True,
                "current": {"text": "All", "value": "$__all"},
                "hide": "dontHide",
                "includeAll": True,
                "label": "Actor Type",
                "multi": True,
                "name": "actor_type",
                "options": [],
                "query": {
                    "datasource": {"name": "${ds_prometheus}"},
                    "group": "prometheus",
                    "kind": "DataQuery",
                    "spec": {
                        "query": "label_values(onepassword2otel_events_emitted_total, actor_type)",
                        "refId": "actor_type",
                    },
                    "version": "v0",
                },
                "refresh": "onTimeRangeChanged",
                "regex": "",
                "skipUrlSync": False,
                "sort": "alphabeticalAsc",
            },
        },
        {
            "kind": "QueryVariable",
            "spec": {
                "allValue": ".*",
                "allowCustomValue": True,
                "current": {"text": "All", "value": "$__all"},
                "hide": "dontHide",
                "includeAll": True,
                "label": "Vault Alias",
                "multi": True,
                "name": "vault_alias",
                "options": [],
                "query": {
                    "datasource": {"name": "${ds_prometheus}"},
                    "group": "prometheus",
                    "kind": "DataQuery",
                    "spec": {
                        "query": "label_values(onepassword2otel_automation_usage_total, vault_alias)",
                        "refId": "vault_alias",
                    },
                    "version": "v0",
                },
                "refresh": "onTimeRangeChanged",
                "regex": "",
                "skipUrlSync": False,
                "sort": "alphabeticalAsc",
            },
        },
        {
            "kind": "QueryVariable",
            "spec": {
                "allValue": ".*",
                "allowCustomValue": True,
                "current": {"text": "All", "value": "$__all"},
                "hide": "dontHide",
                "includeAll": True,
                "label": "Principal Alias",
                "multi": True,
                "name": "principal_alias",
                "options": [],
                "query": {
                    "datasource": {"name": "${ds_prometheus}"},
                    "group": "prometheus",
                    "kind": "DataQuery",
                    "spec": {
                        "query": "label_values(onepassword2otel_automation_usage_total, principal_alias)",
                        "refId": "principal_alias",
                    },
                    "version": "v0",
                },
                "refresh": "onTimeRangeChanged",
                "regex": "",
                "skipUrlSync": False,
                "sort": "alphabeticalAsc",
            },
        },
    ]

    return {
        "apiVersion": "dashboard.grafana.app/v2",
        "kind": "Dashboard",
        "metadata": {
            "annotations": {"grafana.app/folder": FOLDER_UID},
            "name": DASHBOARD_UID,
        },
        "spec": {
            "annotations": [],
            "cursorSync": "Crosshair",
            "description": "1Password Events API v3 audit telemetry, service-account usage proxies, SIEM activity breakdowns, and poller completeness. Generated by grafana/build_dashboard.py.",
            "editable": True,
            "elements": elements,
            "layout": layout,
            "links": [],
            "liveNow": False,
            "preload": False,
            "tags": ["1password", "1password2otel", "audit", "security", "otel"],
            "timeSettings": {
                "autoRefresh": "1m",
                "autoRefreshIntervals": ["30s", "1m", "5m", "15m", "30m"],
                "fiscalYearStartMonth": 0,
                "from": "now-24h",
                "hideTimepicker": False,
                "timezone": "browser",
                "to": "now",
            },
            "title": "1Password Events API v3 (1password2otel)",
            "variables": variables,
        },
    }


def render(obj: dict[str, Any]) -> str:
    return json.dumps(obj, indent=2) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify 1password2otel Grafana Schema V2 resources."
    )
    parser.add_argument(
        "--check", action="store_true", help="Exit non-zero if committed dashboards drifted."
    )
    parser.add_argument(
        "--out", type=Path, default=OUT_DIR, help="Output directory (default: dashboards/)."
    )
    args = parser.parse_args()

    targets = {
        args.out / "_folder.json": render(build_folder()),
        args.out / f"{DASHBOARD_UID}.json": render(build_dashboard()),
    }

    if args.check:
        drifted = []
        for path, expected in targets.items():
            if not path.exists() or path.read_text(encoding="utf-8") != expected:
                drifted.append(str(path))
        if drifted:
            print("grafana dashboard drift detected:", ", ".join(drifted), file=sys.stderr)
            return 1
        print("grafana dashboards are current")
        return 0

    args.out.mkdir(parents=True, exist_ok=True)
    for path, content in targets.items():
        path.write_text(content, encoding="utf-8")
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
