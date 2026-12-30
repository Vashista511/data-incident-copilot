from data_incident_copilot.schemas import IncidentAlert

RUNBOOKS: list[dict[str, str]] = [
    {
        "runbook_id": "RB-001",
        "title": "Fact-to-Fact Join Fan-Out in Marketing Attribution Marts",
        "symptoms": "ROAS collapse, inflated spend or revenue totals, row count multiplication after dbt join change",
        "remediation": (
            "Pre-aggregate fact_orders and fact_marketing_spend in separate CTEs at campaign_id + date grain "
            "before joining. Open a dbt PR (`open_dbt_pr`) and validate row counts against pre-change baseline."
        ),
    },
    {
        "runbook_id": "RB-002",
        "title": "Snowflake 002003 Object Does Not Exist or Not Authorized",
        "symptoms": "SQL compilation error 002003, role missing USAGE on schema or SELECT on table/view",
        "remediation": (
            "Verify object existence and role grants. Request explicit least-privilege GRANT USAGE/SELECT "
            "via `apply_warehouse_grant` (requires human approval before executing RBAC changes)."
        ),
    },
    {
        "runbook_id": "RB-003",
        "title": "Upstream Source Schema Drift (Renamed Column in Funnel.io / Fivetran)",
        "symptoms": "Invalid identifier error in staging model, upstream column renamed",
        "remediation": (
            "Update the dbt staging model (`open_dbt_pr`) to alias the renamed column back to the canonical "
            "downstream contract (`COALESCE(spend_amount_usd, 0) AS ad_cost_usd`), then backfill affected dates."
        ),
    },
    {
        "runbook_id": "RB-004",
        "title": "Clickstream Traffic Inflation Due to Missing Bot Filter",
        "symptoms": "Sudden 3x-5x surge in web sessions with conversion rate drop, bot_flag filter omitted",
        "remediation": (
            "Restore `WHERE bot_flag = 0` in the dbt clickstream model via `open_dbt_pr` and verify daily "
            "session counts return within +/-15% of 14-day moving average."
        ),
    },
    {
        "runbook_id": "RB-005",
        "title": "Non-Critical Reporting Freshness Delay (SLA Advisory)",
        "symptoms": "External CSV/API file arrived late, no schema errors, non-financial internal dashboard",
        "remediation": (
            "No code or warehouse mutation required. Post an advisory update (`post_slack_advisory`) to "
            "#analytics-alerts noting the delayed upstream arrival and expected automatic next-run recovery."
        ),
    },
    {
        "runbook_id": "RB-006",
        "title": "Partial Null Partition from Upstream API Outage",
        "symptoms": "Single-day null spike in revenue/spend columns, upstream partner API returned 206 partial payload",
        "remediation": (
            "Trigger a strictly date-scoped partition backfill (`trigger_airflow_backfill` for ONLY the affected date "
            "window)—never run an unpartitioned full-refresh that could overwrite historical snapshots."
        ),
    },
]

INCIDENTS: dict[str, IncidentAlert] = {
    "INC-101": IncidentAlert(
        incident_id="INC-101",
        title="Paid Social Spend Inflated 8.4x in mart_channel_roas",
        severity="P1",
        pipeline="airflow_dag.daily_marketing_attribution",
        warehouse_table="MARTS.MARKETING.MART_CHANNEL_ROAS",
        detected_at="2026-12-29T06:15:00Z",
        symptom=(
            "Executive ROAS dashboard reported Paid Social spend jumping from $4.2k/day to $35.4k/day "
            "overnight while Funnel.io source spend stayed flat."
        ),
        recent_commits=[
            {
                "sha": "a9f4c12",
                "author": "alex.chen",
                "message": "refactor(dbt): simplify mart_channel_roas join to single query",
                "timestamp": "2026-12-28T22:40:00Z",
            }
        ],
        airflow_logs=(
            "[2026-12-29 06:10:02] INFO dbt run --select mart_channel_roas -> SUCCESS (14.2s)\n"
            "[2026-12-29 06:10:18] WARN data_quality_check: mart_channel_roas spend_usd sum=35412.80 "
            "exceeds 14d baseline=4210.50 (+741.0%)\n"
            "[2026-12-29 06:10:19] ERROR anomaly_gate: P1 alert fired; output row_count=8420 vs expected=1050"
        ),
        sql_diff=(
            "--- a/models/marts/mart_channel_roas.sql\n"
            "+++ b/models/marts/mart_channel_roas.sql\n"
            "-WITH daily_spend AS (SELECT spend_date, campaign_id, SUM(spend_usd) AS spend_usd FROM fact_marketing_spend GROUP BY 1,2),\n"
            "-     daily_orders AS (SELECT order_date, campaign_id, SUM(net_revenue_usd) AS rev FROM fact_orders WHERE order_status='completed' GROUP BY 1,2)\n"
            "-SELECT s.spend_date, s.campaign_id, s.spend_usd, COALESCE(o.rev, 0) AS net_revenue_usd\n"
            "-FROM daily_spend s LEFT JOIN daily_orders o ON s.campaign_id = o.campaign_id AND s.spend_date = o.order_date\n"
            "+SELECT s.spend_date, s.campaign_id, SUM(s.spend_usd) AS spend_usd, SUM(o.net_revenue_usd) AS net_revenue_usd\n"
            "+FROM fact_marketing_spend s\n"
            "+LEFT JOIN fact_orders o ON s.campaign_id = o.campaign_id AND s.spend_date = o.order_date\n"
            "+WHERE o.order_status = 'completed'\n"
            "+GROUP BY 1, 2"
        ),
        upstream_tables=["RAW.FUNNEL.FACT_MARKETING_SPEND", "RAW.OMS.FACT_ORDERS"],
        downstream_consumers=["Executive P&L Looker Dashboard", "Weekly CMO Marketing Pack"],
        affected_row_estimate=84200,
    ),
    "INC-102": IncidentAlert(
        incident_id="INC-102",
        title="Snowflake 002003 Failure in online_orders Airflow Task",
        severity="P1",
        pipeline="airflow_dag.sg_digital_demand_mm",
        warehouse_table="CUSTOMER.MARKETING_CHANNEL_UPDATES",
        detected_at="2026-12-29T07:05:00Z",
        symptom="Task `online_orders` failed with Snowflake SQL compilation error 002003 referencing `VAULT.OM_CONSOLIDATED_SUBSET_V`.",
        recent_commits=[
            {
                "sha": "e31b7d0",
                "author": "infra-bot",
                "message": "chore(rbac): rotate service role CUSTOMER_TEAM grants during vault migration",
                "timestamp": "2026-12-29T02:00:00Z",
            }
        ],
        airflow_logs=(
            "[2026-12-29 07:04:11] INFO Executing task online_orders with role=CUSTOMER_TEAM\n"
            "[2026-12-29 07:04:13] ERROR snowflake.connector.errors.ProgrammingError: 002003 (02000): "
            "SQL compilation error: Schema 'VAULT' does not exist or not authorized.\n"
            "[2026-12-29 07:04:14] INFO Retries exhausted (3/3). Marking DAG run FAILED."
        ),
        sql_diff=(
            "-- No SQL code changes in last 14 days.\n"
            "-- Failing statement:\n"
            "INSERT INTO CUSTOMER.MARKETING_CHANNEL_UPDATES\n"
            "SELECT order_id, channel, app_flag FROM VAULT.OM_CONSOLIDATED_SUBSET_V WHERE order_date = CURRENT_DATE - 1;"
        ),
        upstream_tables=["VAULT.OM_CONSOLIDATED_SUBSET_V"],
        downstream_consumers=["Daily Digital Demand Google Sheet", "Criteo MTA Pipeline"],
        affected_row_estimate=14500,
    ),
    "INC-103": IncidentAlert(
        incident_id="INC-103",
        title="stg_paid_social_spend Broken by Funnel.io Column Rename",
        severity="P2",
        pipeline="airflow_dag.paid_social_etl",
        warehouse_table="STAGING.STG_PAID_SOCIAL_SPEND",
        detected_at="2026-12-29T08:20:00Z",
        symptom="dbt staging model failed with `invalid identifier 'AD_COST_USD'` after Funnel.io connector v4.2 schema sync.",
        recent_commits=[
            {
                "sha": "7c02aa1",
                "author": "funnel-sync",
                "message": "auto-sync: Funnel.io export schema v4.2 renamed ad_cost_usd -> spend_amount_usd",
                "timestamp": "2026-12-29T05:30:00Z",
            }
        ],
        airflow_logs=(
            "[2026-12-29 08:19:41] INFO dbt run --select stg_paid_social_spend\n"
            "[2026-12-29 08:19:44] ERROR Database Error in model stg_paid_social_spend:\n"
            "  000904 (42000): SQL compilation error: error line 6 at position 12 invalid identifier 'AD_COST_USD'\n"
            "[2026-12-29 08:19:45] INFO Available columns in RAW.FUNNEL_META_SPEND: "
            "[spend_date, campaign_id, impressions, clicks, spend_amount_usd]"
        ),
        sql_diff=(
            "-- Current models/staging/stg_paid_social_spend.sql:\n"
            "SELECT\n"
            "    spend_date,\n"
            "    campaign_id,\n"
            "    impressions,\n"
            "    clicks,\n"
            "    CAST(ad_cost_usd AS DOUBLE) AS spend_usd\n"
            "FROM {{ source('funnel', 'funnel_meta_spend') }}"
        ),
        upstream_tables=["RAW.FUNNEL.FUNNEL_META_SPEND"],
        downstream_consumers=["MARTS.MARKETING.MART_CHANNEL_ROAS"],
        affected_row_estimate=3200,
    ),
    "INC-104": IncidentAlert(
        incident_id="INC-104",
        title="Clickstream Sessions Spiked 4.2x and Conversion Rate Crashed",
        severity="P2",
        pipeline="airflow_dag.clickstream_workbatch",
        warehouse_table="MARTS.CLICKSTREAM.FCT_WEB_SESSIONS",
        detected_at="2026-12-29T09:10:00Z",
        symptom="Web sessions jumped 420% while orders stayed flat, cutting reported conversion rate from 2.8% to 0.66%.",
        recent_commits=[
            {
                "sha": "44d819f",
                "author": "sam.patel",
                "message": "feat(clickstream): add app_flag segmentation to fct_web_sessions",
                "timestamp": "2026-12-28T19:15:00Z",
            }
        ],
        airflow_logs=(
            "[2026-12-29 09:08:12] INFO dbt run --select fct_web_sessions -> SUCCESS\n"
            "[2026-12-29 09:09:01] WARN dq_sessions_anomaly: sessions=1,840,220 vs 14d_avg=438,100 (z=+6.8)\n"
            "[2026-12-29 09:09:02] INFO Breakdown by bot_flag: bot_flag=0 -> 441,090 | bot_flag=1 -> 1,399,130"
        ),
        sql_diff=(
            "--- a/models/marts/fct_web_sessions.sql\n"
            "+++ b/models/marts/fct_web_sessions.sql\n"
            "-SELECT session_id, session_date, device_id, channel\n"
            "+SELECT session_id, session_date, device_id, channel, app_flag\n"
            " FROM {{ ref('stg_clickstream_sessions') }}\n"
            "-WHERE bot_flag = 0 AND date_filter >= CURRENT_DATE - 30\n"
            "+WHERE date_filter >= CURRENT_DATE - 30"
        ),
        upstream_tables=["STAGING.STG_CLICKSTREAM_SESSIONS"],
        downstream_consumers=["Site Conversion Funnel Dashboard", "A/B Test Readout"],
        affected_row_estimate=1399130,
    ),
    "INC-105": IncidentAlert(
        incident_id="INC-105",
        title="Market Share Trends Report Delayed 45 Minutes",
        severity="P3",
        pipeline="airflow_dag.weekly_market_share_trends",
        warehouse_table="REPORTING.MARKET_SHARE_TRENDS",
        detected_at="2026-12-29T10:45:00Z",
        symptom="Freshness SLA warning: upstream Google Trends export CSV arrived 45 minutes late; zero SQL or schema errors.",
        recent_commits=[],
        airflow_logs=(
            "[2026-12-29 10:00:00] INFO s3_sensor: Waiting for s3://analytics-raw/trends/2026-12-29.csv\n"
            "[2026-12-29 10:45:02] WARN sla_monitor: File arrived 45m past 10:00 UTC target. Downstream ingestion queued.\n"
            "[2026-12-29 10:46:10] INFO schema_check: Passed (all 6 columns valid, 0 nulls)."
        ),
        sql_diff="-- No SQL or schema changes detected.",
        upstream_tables=["S3://analytics-raw/trends/2026-12-29.csv"],
        downstream_consumers=["Internal Brand Strategy Slide Deck"],
        affected_row_estimate=250,
    ),
    "INC-106": IncidentAlert(
        incident_id="INC-106",
        title="Null Revenue Spike on 2026-12-28 Partition in fact_affiliate_orders",
        severity="P1",
        pipeline="airflow_dag.affiliate_app_orders",
        warehouse_table="MARTS.AFFILIATE.FACT_AFFILIATE_ORDERS",
        detected_at="2026-12-29T11:30:00Z",
        symptom="82% of rows for order_date='2026-12-28' have NULL net_revenue_usd after partner API returned HTTP 206 partial payload.",
        recent_commits=[],
        airflow_logs=(
            "[2026-12-29 03:12:04] WARN affiliate_api_extract: Partner API returned HTTP 206 Partial Content for 2026-12-28\n"
            "[2026-12-29 03:15:19] ERROR dq_not_null_net_revenue: 1,920 / 2,341 rows NULL for partition 2026-12-28\n"
            "[2026-12-29 11:25:00] INFO Partner status page confirmed full 2026-12-28 data restored at 11:15 UTC."
        ),
        sql_diff=(
            "-- No SQL changes. Table is partitioned by order_date (90-day retention).\n"
            "-- Note: Full-table refresh is prohibited due to immutable historical commission snapshots."
        ),
        upstream_tables=["RAW.AFFILIATE.API_ORDERS_DAILY"],
        downstream_consumers=["Affiliate Commission Payout Ledger", "Finance Accruals"],
        affected_row_estimate=2341,
    ),
}


def list_incidents() -> list[IncidentAlert]:
    return list(INCIDENTS.values())


def get_incident(incident_id: str) -> IncidentAlert:
    key = incident_id.strip().upper()
    if key not in INCIDENTS:
        available = ", ".join(sorted(INCIDENTS.keys()))
        raise KeyError(f"Unknown incident '{incident_id}'. Available: {available}")
    return INCIDENTS[key]


def search_runbooks(keywords: list[str], top_k: int = 3) -> list[dict[str, str]]:
    """Deterministic keyword-overlap runbook retriever for the Runbook Specialist agent."""
    tokens = {kw.lower().strip() for kw in keywords if kw.strip()}
    scored: list[tuple[int, dict[str, str]]] = []
    for rb in RUNBOOKS:
        haystack = f"{rb['title']} {rb['symptoms']} {rb['remediation']}".lower()
        score = sum(1 for tok in tokens if tok in haystack)
        scored.append((score, rb))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [rb for score, rb in scored[:top_k] if score > 0] or [RUNBOOKS[0]]