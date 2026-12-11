import os
import re
import subprocess
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# ---------------------------------------------------------------------------
# Page Configuration & Harlequin / Dolphie Obsidian Theme
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="DDoS Firewall Telemetry | IP-Aware Dynamic Penalty Leaky Bucket",
    layout="wide",
    initial_sidebar_state="expanded",
)

OBSIDIAN_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&display=swap');

    /* Global Void Canvas & Monospace Typography */
    html, body, [class*="css"], .stApp {
        background-color: #0C0E14 !important;
        color: #E2E8F0 !important;
        font-family: 'JetBrains Mono', 'Fira Code', 'IBM Plex Mono', monospace !important;
    }

    .block-container {
        padding-top: 1.25rem;
        padding-bottom: 2.5rem;
        max-width: 1460px;
    }

    /* Sidebar Surface */
    section[data-testid="stSidebar"] {
        background-color: #111319 !important;
        border-right: 1px solid #2A2F3F !important;
    }
    section[data-testid="stSidebar"] * {
        font-family: 'JetBrains Mono', monospace !important;
    }

    /* Title & Section Headers */
    h1 {
        font-size: 1.45rem !important;
        font-weight: 700 !important;
        color: #F2E58F !important;
        letter-spacing: 0.03em;
        margin-bottom: 0.15rem !important;
    }
    h2, h3 {
        font-size: 0.98rem !important;
        font-weight: 600 !important;
        color: #F2E58F !important;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        margin-top: 0.75rem !important;
        margin-bottom: 0.5rem !important;
    }

    /* Dolphie-Style Inline Telemetry Ribbon */
    .telemetry-ribbon {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        background-color: #111319;
        border: 1px solid #2A2F3F;
        border-left: 3px solid #3EF5B8;
        padding: 10px 18px;
        margin: 0.5rem 0 1rem 0;
        font-size: 0.82rem;
    }
    .telemetry-item {
        margin-right: 22px;
    }
    .telemetry-key {
        color: #8A93A6;
        margin-right: 6px;
    }
    .telemetry-val-mint {
        color: #3EF5B8;
        font-weight: 700;
    }
    .telemetry-val-gold {
        color: #F2E58F;
        font-weight: 700;
    }
    .telemetry-val-cyan {
        color: #5CE1E6;
        font-weight: 700;
    }

    /* Hairline TUI KPI Metric Cards */
    div[data-testid="stMetric"] {
        background-color: #111319;
        border: 1px solid #2A2F3F;
        border-radius: 2px;
        padding: 14px 16px;
        transition: border-color 0.15s ease, background-color 0.15s ease;
    }
    div[data-testid="stMetric"]:hover {
        border-color: #3EF5B8;
        background-color: #151821;
    }
    div[data-testid="stMetricLabel"] > div {
        font-size: 0.76rem !important;
        font-weight: 600 !important;
        color: #8A93A6 !important;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    div[data-testid="stMetricValue"] > div {
        font-size: 1.55rem !important;
        font-weight: 700 !important;
        color: #3EF5B8 !important;
    }
    div[data-testid="stMetricDelta"] > div {
        font-size: 0.75rem !important;
        color: #94A3B8 !important;
    }

    /* Harlequin-Style Tabs */
    div[data-baseweb="tab-list"] {
        gap: 4px;
        border-bottom: 1px solid #2A2F3F;
        background-color: transparent;
    }
    button[data-baseweb="tab"] {
        background-color: #111319 !important;
        border: 1px solid #2A2F3F !important;
        border-bottom: none !important;
        border-radius: 2px 2px 0 0 !important;
        padding: 8px 18px !important;
        color: #8A93A6 !important;
        font-size: 0.82rem !important;
        font-weight: 600 !important;
        letter-spacing: 0.03em;
    }
    button[data-baseweb="tab"][aria-selected="true"] {
        background-color: #181C26 !important;
        border-color: #F2E58F !important;
        color: #F2E58F !important;
    }

    /* Harlequin Signature Gold Action Button */
    div.stFormSubmitButton > button, div.stButton > button {
        background-color: #F2E58F !important;
        color: #0C0E14 !important;
        border: 1px solid #F2E58F !important;
        border-radius: 2px !important;
        font-weight: 700 !important;
        font-size: 0.84rem !important;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        transition: all 0.15s ease;
    }
    div.stFormSubmitButton > button:hover, div.stButton > button:hover {
        background-color: #3EF5B8 !important;
        border-color: #3EF5B8 !important;
        color: #0C0E14 !important;
    }

    /* Form & Input Borders */
    div[data-testid="stForm"] {
        background-color: #111319;
        border: 1px solid #2A2F3F;
        border-radius: 2px;
        padding: 18px;
    }
    input, select, textarea, div[data-baseweb="select"] > div {
        background-color: #0C0E14 !important;
        border-color: #2A2F3F !important;
        border-radius: 2px !important;
        color: #E2E8F0 !important;
    }

    /* DataFrames & Tables */
    div[data-testid="stDataFrame"] {
        border: 1px solid #2A2F3F;
        border-radius: 2px;
    }

    /* Subtle Hairline Dividers */
    hr {
        border-color: #2A2F3F !important;
        margin: 1rem 0 !important;
    }

    /* Info / Alert Boxes */
    div[data-testid="stAlert"] {
        background-color: #111319 !important;
        border: 1px solid #2A2F3F !important;
        border-left: 3px solid #F2E58F !important;
        border-radius: 2px !important;
        color: #CBD5E1 !important;
    }
</style>
"""
st.markdown(OBSIDIAN_CSS, unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Constants & High-Contrast Terminal Color System
# ---------------------------------------------------------------------------
ALGO_ORDER = ["proposed", "baseline", "red", "static", "choke", "drr"]
SCENARIO_ORDER = ["none", "single", "botnet", "spoofed", "pulsing", "flash", "nat", "dataset"]
LIVE_SCENARIOS = ["single", "botnet", "spoofed", "pulsing", "flash", "nat"]

ALGO_COLORS = {
    "proposed": "#3EF5B8",  # Electric Mint (Primary Focus)
    "baseline": "#64748B",  # Muted Slate
    "red": "#F43F5E",       # Crimson Signal
    "static": "#F2E58F",    # Harlequin Gold
    "choke": "#A78BFA",     # Soft Violet
    "drr": "#38BDF8",       # Cyan Telemetry
}

ALGO_LABELS = {
    "proposed": "PROPOSED (IP-Aware Dynamic Penalty)",
    "baseline": "BASELINE (Unfiltered)",
    "red": "RED (Random Early Detection)",
    "static": "STATIC (Fixed Leaky Bucket)",
    "choke": "CHOKE (Queue-Aware)",
    "drr": "DRR (Deficit Round Robin)",
}

SUMMARY_COLS = [
    "label",
    "algorithm",
    "seed",
    "legit_throughput",
    "false_positive",
    "attack_drop",
    "mitigation_first_s",
    "mitigation_mean_s",
    "attackers_caught_pct",
    "jain",
    "memory_bytes",
    "ns_per_packet",
]


# ---------------------------------------------------------------------------
# Data Discovery & Path Resolution Helpers
# ---------------------------------------------------------------------------
def resolve_dir(folder_str: str) -> Path:
    """Resolve relative or user-supplied paths safely regardless of working dir."""
    p = Path(folder_str.strip() or ".").expanduser()
    return p.resolve()


def load_summary_data(folder: Path, uploaded_files) -> pd.DataFrame:
    """Load and concatenate all *_summary.csv files from disk and/or uploader."""
    frames = []

    if folder.exists() and folder.is_dir():
        for csv_path in sorted(folder.glob("*_summary.csv")):
            try:
                df = pd.read_csv(csv_path)
                df["_source_file"] = csv_path.name
                frames.append(df)
            except Exception as exc:
                st.warning(f"Failed to parse `{csv_path.name}`: {exc}")

    if uploaded_files:
        for up in uploaded_files:
            if up.name.endswith("_summary.csv"):
                try:
                    up.seek(0)
                    df = pd.read_csv(up)
                    df["_source_file"] = up.name
                    frames.append(df)
                except Exception as exc:
                    st.warning(f"Failed to parse uploaded `{up.name}`: {exc}")

    if not frames:
        return pd.DataFrame(columns=SUMMARY_COLS)

    combined = pd.concat(frames, ignore_index=True)
    if "label" in combined.columns:
        combined["label"] = combined["label"].astype(str).str.strip().str.lower()
    if "algorithm" in combined.columns:
        combined["algorithm"] = combined["algorithm"].astype(str).str.strip().str.lower()

    dedup_cols = [c for c in SUMMARY_COLS if c in combined.columns]
    return combined.drop_duplicates(subset=dedup_cols)


def discover_timeseries_files(folder: Path, uploaded_files) -> dict[str, dict[str, object]]:
    """
    Discover *_timeseries.csv files matching `<prefix>_<algorithm>_timeseries.csv`.
    Returns: { prefix: { algorithm: Path_or_UploadedFile } }
    """
    pattern = re.compile(
        r"^(.+)_(baseline|proposed|red|static|choke|drr)_timeseries\.csv$",
        re.IGNORECASE,
    )
    registry: dict[str, dict[str, object]] = {}

    if folder.exists() and folder.is_dir():
        for csv_path in sorted(folder.glob("*_timeseries.csv")):
            match = pattern.match(csv_path.name)
            if match:
                prefix, algo = match.group(1), match.group(2).lower()
                registry.setdefault(prefix, {})[algo] = csv_path

    if uploaded_files:
        for up in uploaded_files:
            match = pattern.match(up.name)
            if match:
                prefix, algo = match.group(1), match.group(2).lower()
                registry.setdefault(prefix, {})[algo] = up

    return registry


def read_ts_source(source) -> pd.DataFrame:
    """Read a timeseries CSV from a Path or UploadedFile."""
    if isinstance(source, Path):
        return pd.read_csv(source)
    source.seek(0)
    return pd.read_csv(source)


def find_simulator_binary(selected_folder: Path) -> Path | None:
    """
    Search for sim.exe (Windows) or sim (Linux/macOS) in:
    1. Sidebar-selected folder
    2. Directory containing app.py
    3. Parent directory of app.py (supports nested frontend/ folders in Git)
    4. Current working directory
    """
    exe_names = ["sim.exe", "sim"] if os.name == "nt" else ["sim", "sim.exe"]
    app_dir = Path(__file__).resolve().parent
    search_dirs = [selected_folder, app_dir, app_dir.parent, Path.cwd()]

    seen = set()
    for d in search_dirs:
        if d in seen or not d.exists():
            continue
        seen.add(d)
        for name in exe_names:
            candidate = d / name
            if candidate.is_file():
                return candidate
    return None


# ---------------------------------------------------------------------------
# Plotly Chart Builders (Hairline Obsidian Telemetry Theme)
# ---------------------------------------------------------------------------
def apply_tui_chart_layout(fig: go.Figure, title: str, height: int = 360) -> go.Figure:
    """Apply consistent obsidian panel borders, monospace fonts, and hover styling."""
    fig.update_layout(
        title=dict(
            text=title.upper(),
            font=dict(family="JetBrains Mono, monospace", size=12, color="#F2E58F"),
            x=0.01,
            xanchor="left",
        ),
        font=dict(family="JetBrains Mono, monospace", size=11, color="#CBD5E1"),
        paper_bgcolor="#111319",
        plot_bgcolor="#0C0E14",
        height=height,
        margin=dict(t=48, b=40, l=50, r=20),
        hoverlabel=dict(
            bgcolor="#181C26",
            bordercolor="#3EF5B8",
            font=dict(family="JetBrains Mono, monospace", size=12, color="#F8FAFC"),
        ),
    )
    fig.update_xaxes(
        showline=True,
        linewidth=1,
        linecolor="#2A2F3F",
        mirror=True,
        gridcolor="rgba(42, 47, 63, 0.45)",
        zeroline=False,
    )
    fig.update_yaxes(
        showline=True,
        linewidth=1,
        linecolor="#2A2F3F",
        mirror=True,
        gridcolor="rgba(42, 47, 63, 0.45)",
        zeroline=False,
    )
    return fig


def build_grouped_bar_chart(
    agg_df: pd.DataFrame,
    metric_col: str,
    std_col: str,
    title: str,
    y_label: str,
    has_multi_seeds: bool,
) -> go.Figure:
    """Create a bordered bar chart comparing algorithms with optional seed error bars."""
    plot_df = agg_df.copy()
    plot_df["algo_upper"] = plot_df["algorithm"].str.upper()
    plot_df["display_algo"] = plot_df["algorithm"].map(lambda a: ALGO_LABELS.get(a, a.upper()))

    fig = px.bar(
        plot_df,
        x="algorithm",
        y=metric_col,
        color="algorithm",
        error_y=std_col if has_multi_seeds else None,
        color_discrete_map=ALGO_COLORS,
        category_orders={"algorithm": ALGO_ORDER},
        text=plot_df[metric_col].map(lambda v: f"{v:.2f}"),
        hover_data={
            "display_algo": True,
            "algorithm": False,
            metric_col: ":.3f",
            std_col: ":.3f" if has_multi_seeds else False,
        },
        labels={
            "algorithm": "ALGORITHM",
            metric_col: y_label,
            "display_algo": "METHOD",
            std_col: "STD DEV",
        },
    )

    fig.update_traces(
        textposition="outside",
        textfont=dict(family="JetBrains Mono, monospace", size=10, color="#E2E8F0"),
        cliponaxis=False,
        marker_line_width=0,
        opacity=0.95,
        error_y=dict(color="#94A3B8", thickness=1.2, width=4) if has_multi_seeds else None,
    )

    apply_tui_chart_layout(fig, title=title, height=360)
    fig.update_layout(
        showlegend=False,
        xaxis=dict(title="", ticktext=[a.upper() for a in ALGO_ORDER], tickvals=ALGO_ORDER),
        yaxis=dict(title=y_label, rangemode="tozero"),
    )
    return fig


def build_timeseries_charts(
    ts_sources: dict[str, object],
    selected_algos: list[str],
    shade_attack_window: bool,
) -> tuple[go.Figure | None, go.Figure | None]:
    """
    Build:
    1. Multi-algorithm `legit_throughput` vs `second` interactive line plot.
    2. Secondary traffic arrival subplot (`legit_arrived` vs `attack_arrived`).
    """
    available_algos = [a for a in ALGO_ORDER if a in ts_sources and a in selected_algos]
    if not available_algos:
        available_algos = [a for a in ts_sources.keys() if a in selected_algos]
    if not available_algos:
        return None, None

    fig_tp = go.Figure()
    traffic_ref_df = None

    for algo in available_algos:
        try:
            df = read_ts_source(ts_sources[algo]).sort_values("second")
        except Exception as exc:
            st.warning(f"Failed to read time-series for `{algo}`: {exc}")
            continue

        if traffic_ref_df is None:
            traffic_ref_df = df

        is_proposed = algo == "proposed"
        fig_tp.add_trace(
            go.Scatter(
                x=df["second"],
                y=df["legit_throughput"],
                mode="lines",
                name=algo.upper(),
                line=dict(
                    color=ALGO_COLORS.get(algo, "#38BDF8"),
                    width=2.8 if is_proposed else 1.7,
                ),
                hovertemplate=(
                    f"<b>{algo.upper()}</b> | t=%{{x}}s | throughput=%{{y:.2f}}%<extra></extra>"
                ),
            )
        )

    if shade_attack_window:
        fig_tp.add_vrect(
            x0=5,
            x1=15,
            fillcolor="rgba(244, 63, 94, 0.12)",
            layer="below",
            line_width=1,
            line_dash="dot",
            line_color="#F43F5E",
            annotation_text="ATTACK WINDOW [5s - 15s]",
            annotation_position="top left",
            annotation_font=dict(
                family="JetBrains Mono, monospace",
                color="#F43F5E",
                size=11,
            ),
        )

    apply_tui_chart_layout(
        fig_tp,
        title="LEGITIMATE THROUGHPUT TRAJECTORY & EWMA RECOVERY",
        height=420,
    )
    fig_tp.update_layout(
        hovermode="x unified",
        xaxis=dict(title="SIMULATION TIME (s)"),
        yaxis=dict(title="LEGIT THROUGHPUT (%)", range=[0, 105]),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1,
            bgcolor="rgba(17, 19, 25, 0.85)",
            bordercolor="#2A2F3F",
            borderwidth=1,
        ),
    )

    fig_load = None
    if traffic_ref_df is not None and {"second", "legit_arrived", "attack_arrived"}.issubset(
        traffic_ref_df.columns
    ):
        fig_load = go.Figure()
        fig_load.add_trace(
            go.Scatter(
                x=traffic_ref_df["second"],
                y=traffic_ref_df["legit_arrived"],
                name="LEGIT ARRIVED (pps)",
                mode="lines",
                fill="tozeroy",
                line=dict(color="#38BDF8", width=1.8),
                fillcolor="rgba(56, 189, 248, 0.14)",
            )
        )
        fig_load.add_trace(
            go.Scatter(
                x=traffic_ref_df["second"],
                y=traffic_ref_df["attack_arrived"],
                name="ATTACK ARRIVED (pps)",
                mode="lines",
                fill="tozeroy",
                line=dict(color="#F43F5E", width=1.8),
                fillcolor="rgba(244, 63, 94, 0.18)",
            )
        )

        if shade_attack_window:
            fig_load.add_vrect(
                x0=5,
                x1=15,
                fillcolor="rgba(244, 63, 94, 0.10)",
                layer="below",
                line_width=0,
            )

        apply_tui_chart_layout(
            fig_load,
            title="INGRESS PACKET RATE PROFILE (LEGITIMATE VS. ATTACK)",
            height=290,
        )
        fig_load.update_layout(
            hovermode="x unified",
            xaxis=dict(title="SIMULATION TIME (s)"),
            yaxis=dict(title="PACKETS / SEC"),
            legend=dict(
                orientation="h",
                yanchor="bottom",
                y=1.02,
                xanchor="right",
                x=1,
                bgcolor="rgba(17, 19, 25, 0.85)",
                bordercolor="#2A2F3F",
                borderwidth=1,
            ),
        )

    return fig_tp, fig_load


# ---------------------------------------------------------------------------
# Sidebar Controls
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("### FIREWALL TELEMETRY")
    st.caption("IP-AWARE DYNAMIC PENALTY LEAKY BUCKET")
    st.divider()

    folder_input = st.text_input(
        "RESULTS DIRECTORY",
        value=".",
        help="Path containing *_summary.csv and *_timeseries.csv (e.g., '.' or '../results').",
    )
    results_dir = resolve_dir(folder_input)

    uploaded_csvs = st.file_uploader(
        "UPLOAD CSV FILES (OPTIONAL)",
        type=["csv"],
        accept_multiple_files=True,
        help="Upload *_summary.csv or *_timeseries.csv files directly.",
    )

    summary_df = load_summary_data(results_dir, uploaded_csvs)
    ts_registry = discover_timeseries_files(results_dir, uploaded_csvs)

    st.divider()
    st.markdown("### QUERY FILTERS")

    discovered_labels = (
        sorted(
            summary_df["label"].unique().tolist(),
            key=lambda x: SCENARIO_ORDER.index(x) if x in SCENARIO_ORDER else 99,
        )
        if not summary_df.empty
        else SCENARIO_ORDER
    )

    selected_scenario = st.selectbox(
        "SCENARIO (label)",
        options=discovered_labels,
        index=discovered_labels.index("botnet") if "botnet" in discovered_labels else 0,
    )

    discovered_algos = (
        sorted(
            summary_df["algorithm"].unique().tolist(),
            key=lambda x: ALGO_ORDER.index(x) if x in ALGO_ORDER else 99,
        )
        if not summary_df.empty
        else ALGO_ORDER
    )

    selected_algos = st.multiselect(
        "ALGORITHMS",
        options=discovered_algos,
        default=discovered_algos,
    )

    st.divider()
    st.caption(f"PATH: {results_dir}")


# ---------------------------------------------------------------------------
# Header & 3-Tab Layout
# ---------------------------------------------------------------------------
st.title("IP-AWARE DYNAMIC PENALTY-BASED LEAKY BUCKET")
st.caption("DDoS Mitigation Benchmark, EWMA Recovery Dynamics & Live Kernel Simulation")

tab1, tab2, tab3 = st.tabs(
    [
        "[01] SCENARIO & ALGORITHM COMPARISON",
        "[02] ATTACK & RECOVERY TIME-SERIES",
        "[03] LIVE INTERACTIVE SIMULATOR",
    ]
)

# ===========================================================================
# TAB 1: Scenario & Algorithm Comparison
# ===========================================================================
with tab1:
    if summary_df.empty:
        st.info(
            f"No `*_summary.csv` files found in `{results_dir}`. "
            "Execute `sim.exe` / `./sim` to generate summary logs or upload CSVs via the sidebar."
        )
    elif not selected_algos:
        st.info("Select at least one algorithm in the sidebar to render benchmark comparisons.")
    else:
        scen_df = summary_df[
            (summary_df["label"] == selected_scenario)
            & (summary_df["algorithm"].isin(selected_algos))
        ].copy()

        if scen_df.empty:
            st.info(
                f"No rows found for scenario `{selected_scenario}` with the selected algorithm filter."
            )
        else:
            numeric_metrics = [
                "legit_throughput",
                "false_positive",
                "attack_drop",
                "mitigation_first_s",
                "mitigation_mean_s",
                "attackers_caught_pct",
                "jain",
                "memory_bytes",
                "ns_per_packet",
            ]
            available_metrics = [m for m in numeric_metrics if m in scen_df.columns]

            agg_mean = scen_df.groupby(["label", "algorithm"], as_index=False)[
                available_metrics
            ].mean()
            agg_std = (
                scen_df.groupby(["label", "algorithm"], as_index=False)[available_metrics]
                .std()
                .fillna(0.0)
            )
            seed_counts = (
                scen_df.groupby(["label", "algorithm"], as_index=False)["seed"]
                .nunique()
                .rename(columns={"seed": "num_seeds"})
            )

            merged_agg = agg_mean.merge(
                agg_std, on=["label", "algorithm"], suffixes=("", "_std")
            ).merge(seed_counts, on=["label", "algorithm"])

            has_multi_seeds = bool((merged_agg["num_seeds"] > 1).any())

            prop_row = merged_agg[merged_agg["algorithm"] == "proposed"]
            if prop_row.empty:
                st.info(
                    "The `proposed` algorithm is excluded from the active filter. "
                    "Enable `proposed` in the sidebar to inspect its telemetry KPIs."
                )
            else:
                r = prop_row.iloc[0]
                mem_kb = r["memory_bytes"] / 1024.0 if "memory_bytes" in r else 0.0
                ns_pkt = r["ns_per_packet"] if "ns_per_packet" in r else 0.0
                mit_mean = r["mitigation_mean_s"] if "mitigation_mean_s" in r else 0.0

                # Dolphie-style inline telemetry ribbon
                st.markdown(
                    f"""
                    <div class="telemetry-ribbon">
                        <span class="telemetry-item"><span class="telemetry-key">SCENARIO</span><span class="telemetry-val-gold">{selected_scenario.upper()}</span></span>
                        <span class="telemetry-item"><span class="telemetry-key">TARGET</span><span class="telemetry-val-mint">PROPOSED</span></span>
                        <span class="telemetry-item"><span class="telemetry-key">SEEDS</span><span class="telemetry-val-cyan">{int(r['num_seeds'])}</span></span>
                        <span class="telemetry-item"><span class="telemetry-key">MEAN MITIGATION</span><span class="telemetry-val-gold">{mit_mean:.3f}s</span></span>
                        <span class="telemetry-item"><span class="telemetry-key">FOOTPRINT</span><span class="telemetry-val-cyan">{mem_kb:.2f} KB</span></span>
                        <span class="telemetry-item"><span class="telemetry-key">THROUGHPUT COST</span><span class="telemetry-val-mint">{ns_pkt:.1f} ns/pkt</span></span>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                c1, c2, c3, c4 = st.columns(4)
                c1.metric(
                    label="Legitimate Throughput",
                    value=f"{r['legit_throughput']:.2f}%",
                    delta=f"+/- {r['legit_throughput_std']:.2f}% std" if has_multi_seeds else "SINGLE SEED",
                    delta_color="off",
                )
                c2.metric(
                    label="False-Positive Drop Rate",
                    value=f"{r['false_positive']:.2f}%",
                    delta=f"+/- {r['false_positive_std']:.2f}% std" if has_multi_seeds else "SINGLE SEED",
                    delta_color="off",
                )
                c3.metric(
                    label="Attack Drop Rate",
                    value=f"{r['attack_drop']:.2f}%",
                    delta=f"+/- {r['attack_drop_std']:.2f}% std" if has_multi_seeds else "SINGLE SEED",
                    delta_color="off",
                )
                c4.metric(
                    label="Jain's Fairness Index",
                    value=f"{r['jain']:.4f}",
                    delta=f"+/- {r['jain_std']:.4f} std" if has_multi_seeds else "SINGLE SEED",
                    delta_color="off",
                )

            st.divider()

            # Grouped Comparison Bar Charts
            col_g1, col_g2, col_g3 = st.columns(3)
            with col_g1:
                st.plotly_chart(
                    build_grouped_bar_chart(
                        merged_agg,
                        "legit_throughput",
                        "legit_throughput_std",
                        "Legitimate Throughput (%)",
                        "THROUGHPUT (%)",
                        has_multi_seeds,
                    ),
                    use_container_width=True,
                )

            with col_g2:
                st.plotly_chart(
                    build_grouped_bar_chart(
                        merged_agg,
                        "false_positive",
                        "false_positive_std",
                        "False-Positive Drop Rate (%)",
                        "FALSE POSITIVE (%)",
                        has_multi_seeds,
                    ),
                    use_container_width=True,
                )

            with col_g3:
                st.plotly_chart(
                    build_grouped_bar_chart(
                        merged_agg,
                        "attack_drop",
                        "attack_drop_std",
                        "Attack Drop Rate (%)",
                        "ATTACK DROPPED (%)",
                        has_multi_seeds,
                    ),
                    use_container_width=True,
                )

            # Harlequin-Style Results Table
            st.markdown(f"### EXECUTION TELEMETRY TABLE ({len(merged_agg)} ALGORITHMS)")
            table_df = merged_agg.copy()
            table_df["Algorithm"] = table_df["algorithm"].map(
                lambda a: ALGO_LABELS.get(a, a.upper())
            )
            table_df["Memory (KB)"] = table_df["memory_bytes"] / 1024.0

            display_cols = {
                "Algorithm": "ALGORITHM",
                "num_seeds": "SEEDS",
                "legit_throughput": "LEGIT TP (%)",
                "false_positive": "FALSE POS (%)",
                "attack_drop": "ATTACK DROP (%)",
                "mitigation_first_s": "1ST MITIG (s)",
                "mitigation_mean_s": "MEAN MITIG (s)",
                "attackers_caught_pct": "CAUGHT (%)",
                "jain": "JAIN INDEX",
                "Memory (KB)": "MEMORY (KB)",
                "ns_per_packet": "LATENCY (ns/pkt)",
            }
            valid_display = [c for c in display_cols.keys() if c in table_df.columns]
            formatted_table = table_df[valid_display].rename(columns=display_cols)

            def highlight_proposed(row):
                if str(row["ALGORITHM"]).startswith("PROPOSED"):
                    return ["background-color: rgba(62, 245, 184, 0.14); color: #3EF5B8; font-weight: 700;"] * len(row)
                return [""] * len(row)

            styled_table = (
                formatted_table.style.apply(highlight_proposed, axis=1)
                .format(
                    {
                        "LEGIT TP (%)": "{:.2f}",
                        "FALSE POS (%)": "{:.2f}",
                        "ATTACK DROP (%)": "{:.2f}",
                        "1ST MITIG (s)": "{:.3f}",
                        "MEAN MITIG (s)": "{:.3f}",
                        "CAUGHT (%)": "{:.2f}",
                        "JAIN INDEX": "{:.4f}",
                        "MEMORY (KB)": "{:.2f}",
                        "LATENCY (ns/pkt)": "{:.1f}",
                    }
                )
            )

            st.dataframe(styled_table, use_container_width=True, hide_index=True)


# ===========================================================================
# TAB 2: Attack & Recovery Time-Series
# ===========================================================================
with tab2:
    if not ts_registry:
        st.info(
            f"No `*_timeseries.csv` files matching `<prefix>_<algorithm>_timeseries.csv` found in `{results_dir}`."
        )
    elif not selected_algos:
        st.info("Select at least one algorithm in the sidebar to plot time-series trajectories.")
    else:
        prefixes = sorted(ts_registry.keys())
        default_idx = 0
        for idx, p in enumerate(prefixes):
            if p.lower() == selected_scenario.lower() or p.lower().startswith(
                f"{selected_scenario.lower()}_"
            ):
                default_idx = idx
                break

        ctrl_col1, ctrl_col2 = st.columns([2, 3])
        with ctrl_col1:
            selected_prefix = st.selectbox(
                "TIME-SERIES RUN PREFIX (<prefix>_<algo>_timeseries.csv)",
                options=prefixes,
                index=default_idx,
            )
        with ctrl_col2:
            is_synthetic_default = not (
                selected_scenario == "dataset" or "dataset" in selected_prefix.lower()
            )
            st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
            shade_window = st.checkbox(
                "SHADE SYNTHETIC ATTACK WINDOW [t = 5s TO 15s]",
                value=is_synthetic_default,
                help="Automatically unchecked for long-duration dataset traces (~1,668s).",
            )

        fig_tp, fig_load = build_timeseries_charts(
            ts_registry[selected_prefix],
            selected_algos,
            shade_attack_window=shade_window,
        )

        if fig_tp is None:
            st.info(
                f"None of the selected algorithms have time-series logs under prefix `{selected_prefix}`."
            )
        else:
            st.plotly_chart(fig_tp, use_container_width=True)
            if fig_load is not None:
                st.plotly_chart(fig_load, use_container_width=True)


# ===========================================================================
# TAB 3: Live Interactive Simulator ("What-If" Demo)
# ===========================================================================
with tab3:
    st.markdown("### LIVE KERNEL PARAMETER TUNING")
    st.caption(
        "Configure EWMA penalty decay and token bucket capacity to execute the C++ simulator in real time."
    )

    sim_binary = find_simulator_binary(results_dir)
    if sim_binary:
        st.markdown(
            f"""
            <div class="telemetry-ribbon">
                <span class="telemetry-item"><span class="telemetry-key">BINARY</span><span class="telemetry-val-mint">{sim_binary}</span></span>
                <span class="telemetry-item"><span class="telemetry-key">OUTPUT PREFIX</span><span class="telemetry-val-gold">live_demo</span></span>
                <span class="telemetry-item"><span class="telemetry-key">STATUS</span><span class="telemetry-val-cyan">READY</span></span>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.info(
            "Simulator executable (`sim.exe` on Windows or `./sim` on Linux/macOS) not found in the "
            "results directory or application folder. Compile the C++ binary before running."
        )

    with st.form("live_sim_form"):
        p1, p2, p3 = st.columns(3)
        with p1:
            live_scenario = st.selectbox("ATTACK SCENARIO", options=LIVE_SCENARIOS, index=1)
            live_alpha = st.slider(
                "EWMA SMOOTHING FACTOR (alpha)",
                min_value=0.1,
                max_value=0.9,
                value=0.3,
                step=0.05,
            )
        with p2:
            live_k = st.slider(
                "PENALTY MULTIPLIER (k)",
                min_value=1.0,
                max_value=5.0,
                value=3.0,
                step=0.25,
            )
            live_leak = st.number_input(
                "BASE LEAK RATE (leak, pkts/s)",
                min_value=1.0,
                max_value=100000.0,
                value=200.0,
                step=25.0,
            )
        with p3:
            live_capacity = st.number_input(
                "BUCKET CAPACITY (capacity, pkts)",
                min_value=1,
                max_value=100000,
                value=50,
                step=10,
            )
            st.markdown("<div style='height: 27px;'></div>", unsafe_allow_html=True)
            run_clicked = st.form_submit_button("RUN SIMULATION", use_container_width=True)

    if run_clicked:
        sim_binary = find_simulator_binary(results_dir)
        if sim_binary is None:
            st.error(
                f"Executable `sim.exe` / `./sim` not found in `{results_dir}` or `{Path(__file__).resolve().parent}`."
            )
        else:
            work_dir = sim_binary.parent
            stale_summary = work_dir / "live_demo_summary.csv"
            if stale_summary.exists():
                stale_summary.unlink()
            for stale_ts in work_dir.glob("live_demo_*_timeseries.csv"):
                stale_ts.unlink()

            cmd = [
                str(sim_binary),
                "--scenario",
                str(live_scenario),
                "--alpha",
                f"{live_alpha:.2f}",
                "--k",
                f"{live_k:.2f}",
                "--leak",
                f"{live_leak}",
                "--capacity",
                f"{int(live_capacity)}",
                "--out",
                "live_demo",
            ]

            with st.spinner(f"Executing {' '.join(cmd)} ..."):
                proc = subprocess.run(
                    cmd,
                    cwd=str(work_dir),
                    capture_output=True,
                    text=True,
                    check=False,
                )

            if proc.returncode != 0:
                st.error(f"Simulator exited with non-zero code ({proc.returncode}).")
                if proc.stderr:
                    st.code(proc.stderr, language="bash")
            else:
                st.session_state["live_demo_dir"] = str(work_dir)
                st.session_state["live_demo_params"] = (
                    f"SCENARIO={live_scenario.upper()} | ALPHA={live_alpha:.2f} | "
                    f"K={live_k:.2f} | LEAK={live_leak} | CAPACITY={int(live_capacity)}"
                )

    live_dir_str = st.session_state.get("live_demo_dir")
    if live_dir_str:
        live_dir = Path(live_dir_str)
        live_sum_path = live_dir / "live_demo_summary.csv"
        if live_sum_path.exists():
            live_df = pd.read_csv(live_sum_path)
            live_df["algorithm"] = live_df["algorithm"].astype(str).str.strip().str.lower()

            st.divider()
            st.markdown(
                f"""
                <div class="telemetry-ribbon">
                    <span class="telemetry-item"><span class="telemetry-key">LIVE RUN</span><span class="telemetry-val-mint">COMPLETED</span></span>
                    <span class="telemetry-item"><span class="telemetry-key">PARAMS</span><span class="telemetry-val-gold">{st.session_state.get('live_demo_params', '')}</span></span>
                </div>
                """,
                unsafe_allow_html=True,
            )

            prop_live = live_df[live_df["algorithm"] == "proposed"]
            if not prop_live.empty:
                pr = prop_live.iloc[0]
                lk1, lk2, lk3, lk4 = st.columns(4)
                lk1.metric("Legitimate Throughput", f"{pr['legit_throughput']:.2f}%")
                lk2.metric("False-Positive Drop Rate", f"{pr['false_positive']:.2f}%")
                lk3.metric("Attack Drop Rate", f"{pr['attack_drop']:.2f}%")
                lk4.metric("Jain's Fairness Index", f"{pr['jain']:.4f}")

            live_agg = live_df.copy()
            for col in ["legit_throughput", "false_positive", "attack_drop"]:
                live_agg[f"{col}_std"] = 0.0

            b1, b2, b3 = st.columns(3)
            with b1:
                st.plotly_chart(
                    build_grouped_bar_chart(
                        live_agg,
                        "legit_throughput",
                        "legit_throughput_std",
                        "Live Legitimate Throughput (%)",
                        "THROUGHPUT (%)",
                        False,
                    ),
                    use_container_width=True,
                )
            with b2:
                st.plotly_chart(
                    build_grouped_bar_chart(
                        live_agg,
                        "false_positive",
                        "false_positive_std",
                        "Live False-Positive Rate (%)",
                        "FALSE POSITIVE (%)",
                        False,
                    ),
                    use_container_width=True,
                )
            with b3:
                st.plotly_chart(
                    build_grouped_bar_chart(
                        live_agg,
                        "attack_drop",
                        "attack_drop_std",
                        "Live Attack Drop Rate (%)",
                        "ATTACK DROPPED (%)",
                        False,
                    ),
                    use_container_width=True,
                )

            live_ts_reg = discover_timeseries_files(live_dir, None)
            if "live_demo" in live_ts_reg:
                live_fig_tp, live_fig_load = build_timeseries_charts(
                    live_ts_reg["live_demo"],
                    ALGO_ORDER,
                    shade_attack_window=True,
                )
                if live_fig_tp is not None:
                    st.plotly_chart(live_fig_tp, use_container_width=True)
                if live_fig_load is not None:
                    st.plotly_chart(live_fig_load, use_container_width=True)