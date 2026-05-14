"""
ELWARDANI — Plotly Dash Analytics Dashboard  (dashboard.py)
Real-time monitoring, visual reports, and alerts powered by the Flask API.

Run alongside app.py:
    # Terminal 1
    python app.py

    # Terminal 2
    python dashboard.py
    # Open http://localhost:8050
"""

import time
from datetime import datetime

import requests
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd

import dash
from dash import dcc, html, dash_table, Input, Output, State, callback_context
import dash_bootstrap_components as dbc

# ══════════════════════════════════════════════════════════════
# CONFIGURATION
# ══════════════════════════════════════════════════════════════
FLASK_API = "http://127.0.0.1:5000"
POLL_MS = 3000  # refresh every 3 seconds
MAX_ROWS = 200  # max rows in the live table
DARK_BG = "#05070d"
CARD_BG = "#0b0f1a"
BORDER = "#1e2540"
TEAL = "#38d6c4"
RED = "#ff4d5f"
GOLD = "#d6b36a"
INDIGO = "#6d8dff"
AMBER = "#ffbe55"
TEXT_LO = "#5a638c"
TEXT_HI = "#c8ceea"

ATTACK_COLORS = {
    "SQL Injection": RED,
    "XSS": AMBER,
    "Directory Traversal": INDIGO,
    "Command Injection": "#c084fc",
    "CSRF": "#f97316",
    "Behavioral Anomaly": "#e879f9",
    "Safe": TEAL,
}


# ══════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════
def _fetch(path: str, timeout: float = 3.0):
    try:
        r = requests.get(f"{FLASK_API}{path}", timeout=timeout)
        r.raise_for_status()
        return r.json()
    except Exception:
        return None


def _plotly_layout(title="", height=280):
    return dict(
        title=dict(text=title, font=dict(color=GOLD, size=12, family="IBM Plex Mono")),
        paper_bgcolor=CARD_BG,
        plot_bgcolor=CARD_BG,
        font=dict(color=TEXT_HI, size=11, family="IBM Plex Mono"),
        margin=dict(l=40, r=20, t=36, b=36),
        height=height,
        xaxis=dict(gridcolor=BORDER, showgrid=True),
        yaxis=dict(gridcolor=BORDER, showgrid=True),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            font=dict(color=TEXT_LO, size=10),
        ),
    )


# ══════════════════════════════════════════════════════════════
# APP LAYOUT
# ══════════════════════════════════════════════════════════════
app = dash.Dash(
    __name__,
    external_stylesheets=[dbc.themes.CYBORG],
    title="ELWARDANI — Analytics",
    update_title=None,
    suppress_callback_exceptions=True,
)

# ── Shared style tokens ───────────────────────────────────────
_card = {
    "backgroundColor": CARD_BG,
    "border": f"1px solid {BORDER}",
    "borderRadius": "6px",
    "padding": "16px",
    "marginBottom": "12px",
}

_stat_label = {
    "fontFamily": "IBM Plex Mono, monospace",
    "fontSize": "10px",
    "color": TEXT_LO,
    "letterSpacing": "0.12em",
    "textTransform": "uppercase",
    "marginBottom": "4px",
}

_stat_value = {
    "fontFamily": "Rajdhani, IBM Plex Mono, monospace",
    "fontSize": "28px",
    "fontWeight": "700",
    "color": TEAL,
    "lineHeight": "1",
}


def _kpi(label, element_id, color=TEAL):
    return html.Div([
        html.Div(label, style=_stat_label),
        html.Div("—", id=element_id, style={**_stat_value, "color": color}),
    ], style={**_card, "minWidth": "120px", "flex": "1"})


app.layout = html.Div(
    style={"backgroundColor": DARK_BG, "minHeight": "100vh",
           "fontFamily": "IBM Plex Mono, monospace", "padding": "0"},
    children=[

        # ── Top bar ──────────────────────────────────────────
        html.Div(
            style={
                "background": f"linear-gradient(90deg, {CARD_BG}, #0d1425)",
                "borderBottom": f"1px solid {BORDER}",
                "padding": "12px 24px",
                "display": "flex",
                "alignItems": "center",
                "justifyContent": "space-between",
            },
            children=[
                html.Div([
                    html.Span("ELWARDANI", style={
                        "fontSize": "18px", "fontWeight": "700",
                        "color": GOLD, "letterSpacing": "0.15em",
                        "fontFamily": "Rajdhani, sans-serif",
                    }),
                    html.Span(" · ANALYTICS DASHBOARD", style={
                        "fontSize": "11px", "color": TEXT_LO,
                        "marginLeft": "10px", "letterSpacing": "0.1em",
                    }),
                ]),
                html.Div([
                    html.Span("MODEL: ", style={"color": TEXT_LO, "fontSize": "10px"}),
                    html.Span("SVM + RF / TF-IDF N-GRAM", style={
                        "color": TEAL, "fontSize": "10px", "fontWeight": "700",
                    }),
                    html.Span("  |  ", style={"color": BORDER}),
                    html.Span(id="top-bar-status", style={"fontSize": "10px"}),
                    html.Span("  |  ", style={"color": BORDER}),
                    html.Span(id="live-clock", style={
                        "fontSize": "11px", "fontWeight": "700",
                        "color": GOLD, "fontFamily": "IBM Plex Mono, monospace",
                        "letterSpacing": "0.08em",
                    }),
                ]),
            ]
        ),

        # ── Main content ──────────────────────────────────────
        html.Div(style={"padding": "20px 24px"}, children=[

            # ── KPI row ──────────────────────────────────────
            html.Div(
                style={"display": "flex", "gap": "12px", "flexWrap": "wrap", "marginBottom": "12px"},
                children=[
                    _kpi("Total Requests", "kpi-total", TEAL),
                    _kpi("Anomalies", "kpi-anomalies", RED),
                    _kpi("Normal", "kpi-normal", TEAL),
                    _kpi("Detection Rate", "kpi-rate", AMBER),
                    _kpi("RF Accuracy", "kpi-rf-acc", INDIGO),
                    _kpi("SVM Accuracy", "kpi-svm-acc", "#c084fc"),
                    _kpi("Uptime", "kpi-uptime", TEXT_HI),
                ],
            ),

            # ── Alert banner (hidden by default) ─────────────
            dbc.Alert(
                id="alert-banner",
                is_open=False,
                dismissable=True,
                color="danger",
                style={"fontFamily": "IBM Plex Mono", "fontSize": "12px",
                       "borderRadius": "4px", "marginBottom": "12px"},
            ),

            # ── Row 1: Traffic timeline + Attack distribution ─
            dbc.Row([
                dbc.Col(
                    html.Div([
                        dcc.Graph(id="chart-traffic", config={"displayModeBar": False}),
                    ], style=_card),
                    md=8,
                ),
                dbc.Col(
                    html.Div([
                        # --- Dash native toggle buttons ---
                        html.Div(
                            dbc.RadioItems(
                                id="pie-ring-toggle",
                                className="btn-group",
                                inputClassName="btn-check",
                                labelClassName="btn btn-sm btn-outline-secondary",
                                labelCheckedClassName="active",
                                options=[
                                    {"label": "RING", "value": "ring"},
                                    {"label": "PIE", "value": "pie"},
                                ],
                                value="ring",
                                style={"fontFamily": "IBM Plex Mono", "fontSize": "10px"}
                            ),
                            style={"position": "absolute", "top": "12px", "right": "20px", "zIndex": "10"}
                        ),
                        dcc.Graph(id="chart-attack-dist", config={"displayModeBar": False}),
                    ], style={**_card, "position": "relative"}),
                    md=4,
                ),
            ], className="g-2 mb-2"),

            # ── Row 2: RF vs SVM agreement + Confidence histogram ─
            dbc.Row([
                dbc.Col(
                    html.Div([
                        dcc.Graph(id="chart-model-compare", config={"displayModeBar": False}),
                    ], style=_card),
                    md=6,
                ),
                dbc.Col(
                    html.Div([
                        dcc.Graph(id="chart-confidence", config={"displayModeBar": False}),
                    ], style=_card),
                    md=6,
                ),
            ], className="g-2 mb-2"),

            # ── Row 3: Live request log ───────────────────────
            html.Div([
                html.Div(
                    style={"display": "flex", "justifyContent": "space-between",
                           "alignItems": "center", "marginBottom": "10px"},
                    children=[
                        html.Span("LIVE REQUEST LOG", style={
                            "color": GOLD, "fontSize": "11px",
                            "letterSpacing": "0.12em", "fontWeight": "700",
                        }),
                        html.Span(id="log-count", style={"color": TEXT_LO, "fontSize": "10px"}),
                    ]
                ),
                dash_table.DataTable(
                    id="live-log-table",
                    columns=[
                        {"name": "Time", "id": "time_short"},
                        {"name": "Method", "id": "method"},
                        {"name": "URL", "id": "url_short"},
                        {"name": "Status", "id": "status_label"},
                        {"name": "Attack Type", "id": "attack_type"},
                        {"name": "Conf %", "id": "conf_pct"},
                        {"name": "RF Conf%", "id": "rf_confidence"},
                        {"name": "SVM Conf%", "id": "svm_confidence"},
                        {"name": "Latency ms", "id": "latency_ms"},
                    ],
                    data=[],
                    style_table={"overflowX": "auto", "maxHeight": "360px", "overflowY": "auto"},
                    style_header={
                        "backgroundColor": DARK_BG,
                        "color": TEXT_LO,
                        "fontFamily": "IBM Plex Mono, monospace",
                        "fontSize": "10px",
                        "fontWeight": "700",
                        "letterSpacing": "0.08em",
                        "border": f"1px solid {BORDER}",
                        "textTransform": "uppercase",
                    },
                    style_cell={
                        "backgroundColor": CARD_BG,
                        "color": TEXT_HI,
                        "fontFamily": "IBM Plex Mono, monospace",
                        "fontSize": "11px",
                        "border": f"1px solid {BORDER}",
                        "padding": "6px 10px",
                        "whiteSpace": "normal",
                        "maxWidth": "260px",
                        "overflow": "hidden",
                        "textOverflow": "ellipsis",
                    },
                    style_data_conditional=[
                        {
                            "if": {"filter_query": '{status_label} = "⚠ ANOMALY"'},
                            "color": RED,
                            "fontWeight": "700",
                        },
                        {
                            "if": {"filter_query": '{status_label} = "✓ CLEAN"'},
                            "color": TEAL,
                        },
                    ],
                    page_size=50,
                    sort_action="native",
                    filter_action="native",
                ),
            ], style=_card),

        ]),

        # ── Polling interval ─────────────────────────────────
        dcc.Interval(id="poll-interval", interval=POLL_MS, n_intervals=0),

        # ── Clock interval (1 second) ─────────────────────────
        dcc.Interval(id="clock-interval", interval=1000, n_intervals=0),

        # ── Hidden state store ────────────────────────────────
        dcc.Store(id="prev-anomaly-count", data=0),

        # ══════════════════════════════════════════════════════
        # ADDON WIDGETS — Isolation Forest + WAF + Strike data
        # ══════════════════════════════════════════════════════
        html.Hr(style={"borderColor": BORDER, "margin": "4px 24px"}),

        html.Div(style={"padding": "0 24px 8px"}, children=[
            html.Span("ADDON ANALYTICS", style={
                "fontFamily": "IBM Plex Mono", "fontSize": "10px",
                "color": TEXT_LO, "letterSpacing": "0.14em",
            }),
        ]),

        # ── Addon KPI row ─────────────────────────────────────
        html.Div(
            style={"display": "flex", "gap": "12px", "flexWrap": "wrap",
                   "padding": "0 24px 12px"},
            children=[
                _kpi("WAF Rules Active", "kpi-waf-blocks",   AMBER),
                _kpi("IF Zero-Day Hits",  "kpi-if-anomalies", "var(--indigo, #6d8dff)"),
                _kpi("Banned IPs",        "kpi-banned-ips",   RED),
            ],
        ),

        # ── IF score + WAF hits charts ────────────────────────
        dbc.Row([
            dbc.Col(
                html.Div([
                    dcc.Graph(id="chart-if-scores", config={"displayModeBar": False}),
                ], style=_card),
                md=6,
            ),
            dbc.Col(
                html.Div([
                    dcc.Graph(id="chart-waf-hits", config={"displayModeBar": False}),
                ], style=_card),
                md=6,
            ),
        ], className="g-2 mb-2", style={"padding": "0 24px 20px"}),
    ]
)


# ══════════════════════════════════════════════════════════════
# CALLBACKS
# ══════════════════════════════════════════════════════════════
@app.callback(
    # KPIs
    Output("kpi-total", "children"),
    Output("kpi-anomalies", "children"),
    Output("kpi-normal", "children"),
    Output("kpi-rate", "children"),
    Output("kpi-rf-acc", "children"),
    Output("kpi-svm-acc", "children"),
    Output("kpi-uptime", "children"),
    # Top bar
    Output("top-bar-status", "children"),
    # Alert
    Output("alert-banner", "children"),
    Output("alert-banner", "is_open"),
    # Charts
    Output("chart-traffic", "figure"),
    Output("chart-attack-dist", "figure"),
    Output("chart-model-compare", "figure"),
    Output("chart-confidence", "figure"),
    # Table
    Output("live-log-table", "data"),
    Output("log-count", "children"),
    # State
    Output("prev-anomaly-count", "data"),
    # Inputs
    Input("poll-interval", "n_intervals"),
    Input("pie-ring-toggle", "value"),  # <--- TOGGLE INPUT
    State("prev-anomaly-count", "data"),
)
def refresh(n_intervals, chart_type, prev_anomaly_count):
    stats = _fetch("/api/v1/stats")
    log = _fetch(f"/api/v1/log?limit={MAX_ROWS}")

    # ── KPIs ─────────────────────────────────────────────────
    if stats:
        total = stats.get("total_requests", 0)
        anomalies = stats.get("anomalies_detected", 0)
        normal = stats.get("normal_requests", 0)
        rate = f"{stats.get('detection_rate', 0):.1f}%"
        rf_acc = f"{stats.get('rf_accuracy', 0) * 100:.1f}%"
        svm_acc = f"{stats.get('svm_accuracy', 0) * 100:.1f}%"
        uptime_s = int(stats.get("uptime_seconds", 0))
        h, m, s = uptime_s // 3600, (uptime_s % 3600) // 60, uptime_s % 60
        uptime = f"{h:02d}:{m:02d}:{s:02d}"
        status_txt = html.Span([
            html.Span("● ", style={"color": TEAL}),
            html.Span("API LIVE", style={"color": TEAL}),
        ])
    else:
        total = anomalies = normal = 0
        rate = rf_acc = svm_acc = uptime = "—"
        status_txt = html.Span([
            html.Span("● ", style={"color": RED}),
            html.Span("API OFFLINE", style={"color": RED}),
        ])

    # ── Alert banner when a new anomaly appears ───────────────
    new_anomaly = anomalies > prev_anomaly_count
    alert_open = new_anomaly
    alert_msg = (
        f"⚠ NEW ANOMALY DETECTED  |  Total threats: {anomalies}"
        if new_anomaly else ""
    )

    # ── Build DataFrame from log ──────────────────────────────
    records = (log or {}).get("log", [])
    df = pd.DataFrame(records) if records else pd.DataFrame()

    # ── Traffic timeline ──────────────────────────────────────
    fig_traffic = go.Figure(layout=_plotly_layout("TRAFFIC TIMELINE — Normal vs Anomaly"))
    if not df.empty and "timestamp" in df.columns:
        df["ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df = df.sort_values("ts")
        df["minute"] = df["ts"].dt.floor("1min")
        grouped = df.groupby(["minute", "prediction_code"]).size().reset_index(name="count")
        for code, label, color in [(0, "Normal", TEAL), (1, "Anomaly", RED)]:
            sub = grouped[grouped["prediction_code"] == code]
            fig_traffic.add_trace(go.Scatter(
                x=sub["minute"], y=sub["count"],
                name=label, mode="lines+markers",
                line=dict(color=color, width=1.8),
                fill="tozeroy",
                fillcolor=f"rgba({int(color[1:3], 16)},{int(color[3:5], 16)},{int(color[5:7], 16)},0.07)",
                marker=dict(size=4),
            ))
    fig_traffic.update_layout(**_plotly_layout("TRAFFIC TIMELINE — Normal vs Anomaly"))

    # ── Attack distribution donut/pie ─────────────────────────────
    fig_attack = go.Figure(layout=_plotly_layout("ATTACK DISTRIBUTION", height=280))
    hole_size = 0.55 if chart_type == "ring" else 0

    if not df.empty:
        _benign_names = {"safe", "normal", "clean", ""}

        # Determine base attack dataframe
        if "is_anomaly" in df.columns:
            attack_df = df[df["is_anomaly"].astype(int) == 1].copy()
        elif "prediction_code" in df.columns:
            attack_df = df[df["prediction_code"].astype(int) == 1].copy()
        elif "attack_type" in df.columns:
            attack_df = df[~df["attack_type"].str.strip().str.lower().isin(_benign_names)].copy()
        else:
            attack_df = pd.DataFrame()

        # Clean up attack types if applicable
        if not attack_df.empty and "attack_type" in attack_df.columns:
            attack_df = attack_df[~attack_df["attack_type"].str.strip().str.lower().isin(_benign_names)]

        # Generate chart traces
        if not attack_df.empty and "attack_type" in attack_df.columns:
            vc = attack_df["attack_type"].value_counts()
            total_attacks = vc.sum()
            custom_labels = [
                f"{t}<br>{int(c)} hits ({100 * c / total_attacks:.1f}%)"
                for t, c in zip(vc.index, vc.values)
            ]

            fig_attack.add_trace(go.Pie(
                labels=custom_labels,
                values=vc.values.tolist(),
                hole=hole_size,
                marker=dict(
                    colors=[ATTACK_COLORS.get(t, GOLD) for t in vc.index],
                    line=dict(color=DARK_BG, width=2),
                ),
                textfont=dict(size=10, family="IBM Plex Mono"),
                insidetextorientation="horizontal",
                textinfo="label",
                hovertemplate="<b>%{label}</b><extra></extra>",
            ))

            # Only show center text if it is a RING chart
            if chart_type == "ring":
                fig_attack.add_annotation(
                    text=f"<b>{total_attacks}</b><br><span style='font-size:9px'>THREATS</span>",
                    x=0.5, y=0.5, showarrow=False,
                    font=dict(size=14, color=RED, family="IBM Plex Mono"),
                    xanchor="center", yanchor="middle",
                )
        else:
            fig_attack.add_trace(go.Pie(
                labels=["No Threats Detected"],
                values=[1],
                hole=hole_size,
                marker=dict(colors=[TEAL]),
                textfont=dict(size=10, family="IBM Plex Mono"),
            ))

            if chart_type == "ring":
                fig_attack.add_annotation(
                    text="<b>0</b><br><span style='font-size:9px'>THREATS</span>",
                    x=0.5, y=0.5, showarrow=False,
                    font=dict(size=14, color=TEAL, family="IBM Plex Mono"),
                    xanchor="center", yanchor="middle",
                )

    fig_attack.update_layout(**_plotly_layout("ATTACK DISTRIBUTION", height=280))

    # ── RF vs SVM agreement grouped bar ──────────────────────
    fig_compare = go.Figure()
    if not df.empty and "rf_prediction" in df.columns and "svm_prediction" in df.columns:
        agree_safe = int(((df["rf_prediction"] == 0) & (df["svm_prediction"] == 0)).sum())
        agree_attack = int(((df["rf_prediction"] == 1) & (df["svm_prediction"] == 1)).sum())
        rf_only = int(((df["rf_prediction"] == 1) & (df["svm_prediction"] == 0)).sum())
        svm_only = int(((df["rf_prediction"] == 0) & (df["svm_prediction"] == 1)).sum())
        cats = ["Both: Safe", "Both: Attack", "RF only", "SVM only"]
        values = [agree_safe, agree_attack, rf_only, svm_only]
        colors = [TEAL, RED, INDIGO, AMBER]
        fig_compare.add_trace(go.Bar(
            x=cats, y=values,
            marker_color=colors,
            text=values,
            textposition="outside",
            textfont=dict(size=10, color=TEXT_HI),
        ))
    fig_compare.update_layout(**_plotly_layout("RF vs SVM MODEL AGREEMENT"))

    # ── Confidence histogram ───────────────────────────────────
    fig_conf = go.Figure()
    if not df.empty and "confidence" in df.columns:
        normal_conf = df[df["prediction_code"] == 0]["confidence"]
        anomaly_conf = df[df["prediction_code"] == 1]["confidence"]
        for conf_series, label, color in [
            (normal_conf, "Normal", TEAL),
            (anomaly_conf, "Anomaly", RED),
        ]:
            if not conf_series.empty:
                fig_conf.add_trace(go.Histogram(
                    x=conf_series,
                    name=label,
                    marker_color=color,
                    opacity=0.75,
                    nbinsx=20,
                ))
    fig_conf.update_layout(barmode="overlay", **_plotly_layout("CONFIDENCE SCORE DISTRIBUTION"))

    # ── Live log table ────────────────────────────────────────
    table_rows = []
    if not df.empty:
        display_df = df.copy()
        display_df["time_short"] = pd.to_datetime(
            display_df.get("timestamp", ""), errors="coerce"
        ).dt.strftime("%H:%M:%S").fillna("—")
        display_df["url_short"] = display_df.get("url", "").str[:60]
        display_df["status_label"] = display_df.get("prediction_code", 0).map(
            {0: "✓ CLEAN", 1: "⚠ ANOMALY"}
        ).fillna("—")
        if "confidence" in display_df.columns and "prediction_code" in display_df.columns:
            def _fmt_conf(row):
                try:
                    v = float(row["confidence"])
                    if int(row.get("prediction_code", 0)) == 1 and v > 0:
                        return f"{v:.1f}%"
                    return "—"
                except (TypeError, ValueError):
                    return "—"

            display_df["conf_pct"] = display_df.apply(_fmt_conf, axis=1)
        else:
            display_df["conf_pct"] = "—"
        keep = ["time_short", "method", "url_short", "status_label",
                "attack_type", "conf_pct", "rf_confidence", "svm_confidence", "latency_ms"]
        for col in keep:
            if col not in display_df.columns:
                display_df[col] = "—"
        table_rows = display_df[keep].tail(MAX_ROWS).iloc[::-1].to_dict("records")

    log_count_txt = f"{len(table_rows)} entries shown  |  {anomalies} threats total"

    return (
        str(total), str(anomalies), str(normal), rate,
        rf_acc, svm_acc, uptime,
        status_txt,
        alert_msg, alert_open,
        fig_traffic, fig_attack, fig_compare, fig_conf,
        table_rows, log_count_txt,
        anomalies,
    )


# ══════════════════════════════════════════════════════════════
# CLOCK CALLBACK — updates every second independently of API poll
# ══════════════════════════════════════════════════════════════
@app.callback(
    Output("live-clock", "children"),
    Input("clock-interval", "n_intervals"),
)
def update_clock(_):
    return datetime.now().strftime("%Y-%m-%d  %H:%M:%S")


# ══════════════════════════════════════════════════════════════
# ADDON CALLBACK — Isolation Forest score + WAF + Strike data
# ══════════════════════════════════════════════════════════════
@app.callback(
    Output("chart-if-scores",  "figure"),
    Output("chart-waf-hits",   "figure"),
    Output("kpi-waf-blocks",   "children"),
    Output("kpi-if-anomalies", "children"),
    Output("kpi-banned-ips",   "children"),
    Input("poll-interval", "n_intervals"),
)
def refresh_addons(n_intervals):
    log   = _fetch(f"/api/v1/log?limit={MAX_ROWS}")
    ext   = _fetch("/api/v1/security/extended")
    stk   = _fetch("/api/v1/strikes")

    records = (log or {}).get("log", [])
    df = pd.DataFrame(records) if records else pd.DataFrame()

    # ── IF score distribution ────────────────────────────────
    fig_if = go.Figure(layout=_plotly_layout("ISOLATION FOREST SCORE DISTRIBUTION", height=220))
    if not df.empty and "if_score" in df.columns:
        normal_if  = df[df.get("prediction_code", pd.Series()) == 0]["if_score"].dropna()
        anomaly_if = df[df.get("prediction_code", pd.Series()) == 1]["if_score"].dropna()
        for series, label, color in [
            (normal_if,  "Normal",  TEAL),
            (anomaly_if, "Anomaly", RED),
        ]:
            if not series.empty:
                fig_if.add_trace(go.Histogram(
                    x=series, name=label,
                    marker_color=color, opacity=0.75, nbinsx=20,
                ))
        fig_if.update_layout(barmode="overlay")
    fig_if.update_layout(**_plotly_layout("IF ZERO-DAY SCORE DISTRIBUTION", height=220))

    # ── WAF rule hits bar chart ──────────────────────────────
    fig_waf = go.Figure(layout=_plotly_layout("WAF RULE HITS", height=220))
    if not df.empty and "waf_rule" in df.columns:
        waf_hits = df[df["waf_rule"].astype(str).str.len() > 0]["waf_rule"].value_counts()
        if not waf_hits.empty:
            fig_waf.add_trace(go.Bar(
                x=waf_hits.index.tolist(),
                y=waf_hits.values.tolist(),
                marker_color=[RED if "SQL" in r or "CMD" in r or "XSS" in r
                              else AMBER for r in waf_hits.index],
                text=waf_hits.values.tolist(),
                textposition="outside",
                textfont=dict(size=10, color=TEXT_HI),
            ))
    fig_waf.update_layout(**_plotly_layout("WAF RULE HITS", height=220))

    # ── KPI values ───────────────────────────────────────────
    waf_blocks   = str((ext or {}).get("waf_rules", "—"))
    if_anomalies = str(len(df[df.get("if_anomaly", pd.Series(dtype=bool)) == True]) if not df.empty else 0)
    banned_ips   = str(len((stk or {}).get("banned", [])))

    return fig_if, fig_waf, waf_blocks, if_anomalies, banned_ips


# ══════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════
if __name__ == "__main__":
    print("=" * 60)
    print("ELWARDANI  —  Dash Analytics Dashboard")
    print("Requires app.py running on http://127.0.0.1:5000")
    print("Open  →  http://localhost:8050")
    print("=" * 60)
    app.run(
        host="0.0.0.0",
        port=8050,
        debug=False,
    )