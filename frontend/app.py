import glob
import os
import re
import subprocess
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import streamlit as st

# ---------------------------------------------------------------------------
# Page Configuration & Custom Styling
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="IP-Aware Dynamic Penalty Leaky Bucket | Firewall Analytics",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
    /* Smooth typography and clean container spacing */
    .block-container {
        padding-top: 1.5rem;
        padding-bottom: 2.5rem;
        max-width: 1400px;
    }

    /* Styled KPI Metric Cards */
    div[data-testid="stMetric"] {
        background: linear-gradient(145deg, rgba(30, 41, 59, 0.75), rgba(15, 23, 42, 0.9));
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 12px;
        padding: 16px 20px;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.18);
        transition: transform 0.18s ease, border-color 0.18s ease;
    }
    div[data-testid="stMetric"]:hover {
        transform: translateY(-2px);
        border-color: rgba(16, 185, 129, 0.55);
    }
    div[data-testid="stMetricLabel"] > div {
        font-size: 0.88rem;
        font-weight: 600;
        color: #94A3B8;
        letter-spacing: 0.02em;
    }
    div[data-testid="stMetricValue"] > div {
        font-size: 1.75rem;
        font-weight: 700;
        color: #F8FAFC;
    }

    /* Smooth Tabs */
    button[data-baseweb="tab"] {
        border-radius: 8px 8px 0 0 !important;
        padding: 10px 20px !important;
        font-weight: 600 !important;
    }

    /* Clean Divider */
    hr {
        border-color: rgba(148, 163, 184, 0.15);
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Constants & Color System
# ---------------------------------------------------------------------------
ALGO_ORDER = ["proposed", "baseline", "red", "static", "choke", "drr"]
SCENARIO_ORDER = ["none", "single", "botnet", "spoofed", "pulsing", "flash", "nat", "dataset"]
LIVE_SCENARIOS = ["single", "botnet", "spoofed", "pulsing", "flash", "nat"]

ALGO_COLORS = {
    "proposed": "#10B981",  # Emerald Green (Hero algorithm)
    "baseline": "#64748B",  # Slate Gray
    "red": "#F43F5E",       # Rose Red
    "static": "#F59E0B",    # Amber
    "choke": "#8B5CF6",     # Violet
    "drr": "#0EA5E9",       # Sky Blue
}

ALGO_LABELS = {
    "proposed": "Proposed (IP-Aware Dynamic Penalty)",
    "baseline": "Baseline (Unfiltered)",
    "red": "RED (Random Early Detection)",
    "static": "Static Leaky Bucket",
    "choke": "CHOKe",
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

TS_COLS = [
    "second",
    "legit_arrived",
    "legit_accepted",
    "attack_arrived",
    "attack_accepted",
    "legit_throughput",
]


# ---------------------------------------------------------------------------
# Data Discovery & Loading Helpers
# ---------------------------------------------------------------------------
def resolve_dir(folder_str: str) -> Path:
    """Safely resolve user-provided path relative to current working directory."""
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
                st.warning(f"Could not read `{csv_path.name}`: {exc}")

    if uploaded_files:
        for up in uploaded_files:
            if up.name.endswith("_summary.csv"):
                try:
                    up.seek(0)
                    df = pd.read_csv(up)
                    df["_source_file"] = up.name
                    frames.append(df)
                except Exception as exc:
                    st.warning(f"Could not read uploaded `{up.name}`: {exc}")

    if not frames:
        return pd.DataFrame(columns=SUMMARY_COLS)

    combined = pd.concat(frames, ignore_index=True)
    # Normalize string columns
    if "label" in combined.columns:
        combined["label"] = combined["label"].astype(str).str.strip().str.lower()
    if "algorithm" in combined.columns:
        combined["algorithm"] = combined["algorithm"].astype(str).str.strip().str.lower()

    # Deduplicate exact rows if same file was both on disk and uploaded
    dedup_cols = [c for c in SUMMARY_COLS if c in combined.columns]
    combined = combined.drop_duplicates(subset=dedup_cols)
    return combined


def discover_timeseries_files(folder: Path, uploaded_files) -> dict[str, dict[str, object]]:
    """
    Discover *_timeseries.csv files matching `<prefix>_<algorithm>_timeseries.csv`.
    Returns: { prefix: { algorithm: Path_or_UploadedFile } }
    """
    pattern = re.compile(r"^(.+)_(baseline|proposed|red|static|choke|drr)_timeseries\.csv$", re.IGNORECASE)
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
    """Read a timeseries DataFrame from either a Path or Streamlit UploadedFile."""
    if isinstance(source, Path):
        return pd.read_csv(source)
    source.seek(0)
    return pd.read_csv(source)


def find_simulator_binary(selected_folder: Path) -> Path | None:
    """
    Search for sim.exe (Windows) or sim (Linux/macOS) in:
    1. Sidebar-selected folder
    2. Directory containing app.py
    3. Parent directory of app.py (helpful when app.py lives in frontend/)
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
# Reusable Visualization Builders
# ---------------------------------------------------------------------------
def build_grouped_bar_chart(
    agg_df: pd.DataFrame,
    metric_col: str,
    std_col: str,
    title: str,
    y_label: str,
    has_multi_seeds: bool,
) -> go.Figure:
    """Create a polished grouped/colored bar chart with optional error bars."""
    plot_df = agg_df.copy()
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
            "algorithm": "Algorithm",
            metric_col: y_label,
            "display_algo": "Method",
            std_col: "Std Dev (±)",
        },
        title=title,
    )

    fig.update_traces(
        textposition="outside",
        cliponaxis=False,
        marker_line_width=0,
        opacity=0.92,
    )
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15, 23, 42, 0.45)",
        showlegend=False,
        height=370,
        margin=dict(t=55, b=40, l=45, r=20),
        xaxis=dict(title="", tickfont=dict(size=12)),
        yaxis=dict(title=y_label, gridcolor="rgba(148, 163, 184, 0.12)", rangemode="tozero"),
        hoverlabel=dict(bgcolor="#1E293B", font_size=13),
    )
    return fig


def build_timeseries_charts(
    ts_sources: dict[str, object],
    selected_algos: list[str],
    shade_attack_window: bool,
) -> tuple[go.Figure | None, go.Figure | None]:
    """
    Build:
    1. Interactive multi-algorithm `legit_throughput` vs `second` line chart.
    2. Secondary stacked/grouped traffic arrival chart (`legit_arrived` vs `attack_arrived`).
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
            st.warning(f"Error loading time-series for `{algo}`: {exc}")
            continue

        if traffic_ref_df is None:
            traffic_ref_df = df

        is_proposed = algo == "proposed"
        fig_tp.add_trace(
            go.Scatter(
                x=df["second"],
                y=df["legit_throughput"],
                mode="lines",
                name=ALGO_LABELS.get(algo, algo.upper()),
                line=dict(
                    color=ALGO_COLORS.get(algo, "#38BDF8"),
                    width=3.2 if is_proposed else 2.0,
                    dash="solid" if is_proposed else "solid",
                ),
                hovertemplate=(
                    f"<b>{algo.upper()}</b><br>"
                    "Time: %{x}s<br>"
                    "Legit Throughput: %{y:.2f}%<extra></extra>"
                ),
            )
        )

    if shade_attack_window:
        fig_tp.add_vrect(
            x0=5,
            x1=15,
            fillcolor="rgba(244, 63, 94, 0.14)",
            layer="below",
            line_width=1,
            line_dash="dash",
            line_color="rgba(244, 63, 94, 0.55)",
            annotation_text="Attack Window (5s–15s)",
            annotation_position="top left",
            annotation_font=dict(color="#FDA4AF", size=12),
        )

    fig_tp.update_layout(
        title="Legitimate Throughput Over Time (Attack & EWMA Recovery)",
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15, 23, 42, 0.45)",
        height=430,
        hovermode="x unified",
        margin=dict(t=60, b=45, l=50, r=25),
        xaxis=dict(title="Simulation Time (seconds)", gridcolor="rgba(148, 163, 184, 0.12)"),
        yaxis=dict(
            title="Legitimate Throughput (%)",
            range=[0, 105],
            gridcolor="rgba(148, 163, 184, 0.12)",
        ),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1,
            bgcolor="rgba(15, 23, 42, 0.6)",
        ),
    )

    # Secondary Traffic Load Subplot (Legitimate vs Attack Arrived)
    fig_load = None
    if traffic_ref_df is not None and {"second", "legit_arrived", "attack_arrived"}.issubset(traffic_ref_df.columns):
        fig_load = go.Figure()
        fig_load.add_trace(
            go.Scatter(
                x=traffic_ref_df["second"],
                y=traffic_ref_df["legit_arrived"],
                name="Legitimate Arrived (pps)",
                mode="lines",
                fill="tozeroy",
                line=dict(color="#38BDF8", width=2),
                fillcolor="rgba(56, 189, 248, 0.18)",
            )
        )
        fig_load.add_trace(
            go.Scatter(
                x=traffic_ref_df["second"],
                y=traffic_ref_df["attack_arrived"],
                name="Attack Arrived (pps)",
                mode="lines",
                fill="tozeroy",
                line=dict(color="#F43F5E", width=2),
                fillcolor="rgba(244, 63, 94, 0.22)",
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

        fig_load.update_layout(
            title="Incoming Traffic Volume Profile (Legitimate vs. Attack Arrivals)",
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15, 23, 42, 0.45)",
            height=300,
            hovermode="x unified",
            margin=dict(t=55, b=45, l=50, r=25),
            xaxis=dict(title="Simulation Time (seconds)", gridcolor="rgba(148, 163, 184, 0.12)"),
            yaxis=dict(title="Packets / Second", gridcolor="rgba(148, 163, 184, 0.12)"),
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        )

    return fig_tp, fig_load


# ---------------------------------------------------------------------------
# Sidebar Controls
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("## 🛡️ Firewall Simulator")
    st.caption("IP-Aware Dynamic Penalty-Based Leaky Bucket")
    st.divider()

    folder_input = st.text_input(
        "Results Directory Path",
        value=".",
        help="Path containing *_summary.csv and *_timeseries.csv (e.g., '.' or '../results').",
    )
    results_dir = resolve_dir(folder_input)

    uploaded_csvs = st.file_uploader(
        "Upload CSVs (Optional Fallback)",
        type=["csv"],
        accept_multiple_files=True,
        help="Upload *_summary.csv or *_timeseries.csv files directly if running remotely.",
    )

    summary_df = load_summary_data(results_dir, uploaded_csvs)
    ts_registry = discover_timeseries_files(results_dir, uploaded_csvs)

    st.divider()
    st.markdown("### Filters")

    # Discover available scenarios
    discovered_labels = sorted(
        summary_df["label"].unique().tolist(),
        key=lambda x: SCENARIO_ORDER.index(x) if x in SCENARIO_ORDER else 99,
    ) if not summary_df.empty else SCENARIO_ORDER

    selected_scenario = st.selectbox(
        "Attack Scenario (`label`)",
        options=discovered_labels,
        index=discovered_labels.index("botnet") if "botnet" in discovered_labels else 0,
    )

    # Discover available algorithms
    discovered_algos = sorted(
        summary_df["algorithm"].unique().tolist(),
        key=lambda x: ALGO_ORDER.index(x) if x in ALGO_ORDER else 99,
    ) if not summary_df.empty else ALGO_ORDER

    selected_algos = st.multiselect(
        "Algorithms to Compare",
        options=discovered_algos,
        default=discovered_algos,
    )

    st.divider()
    st.caption(f"Resolved Folder: `{results_dir}`")


# ---------------------------------------------------------------------------
# Header & 3-Tab Layout
# ---------------------------------------------------------------------------
st.title("IP-Aware Dynamic Penalty-Based Leaky Bucket")
st.markdown(
    "Performance evaluation, EWMA recovery dynamics, and interactive parameter tuning for DDoS mitigation."
)

tab1, tab2, tab3 = st.tabs(
    [
        "📊 Scenario & Algorithm Comparison",
        "📈 Attack & Recovery Time-Series",
        "⚡ Live Interactive Simulator",
    ]
)

# ===========================================================================
# TAB 1: Scenario & Algorithm Comparison
# ===========================================================================
with tab1:
    if summary_df.empty:
        st.info(
            f"No `*_summary.csv` files found in `{results_dir}`. "
            "Run `sim.exe` to generate summary results or upload CSV files in the sidebar."
        )
    elif not selected_algos:
        st.info("Select at least one algorithm from the sidebar filter to view comparisons.")
    else:
        scen_df = summary_df[
            (summary_df["label"] == selected_scenario)
            & (summary_df["algorithm"].isin(selected_algos))
        ].copy()

        if scen_df.empty:
            st.info(
                f"No records match scenario **`{selected_scenario}`** with the selected algorithms."
            )
        else:
            # Aggregate mean and std across seeds per (label, algorithm)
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

            agg_mean = scen_df.groupby(["label", "algorithm"], as_index=False)[available_metrics].mean()
            agg_std = scen_df.groupby(["label", "algorithm"], as_index=False)[available_metrics].std().fillna(0.0)
            seed_counts = scen_df.groupby(["label", "algorithm"], as_index=False)["seed"].nunique().rename(columns={"seed": "num_seeds"})

            merged_agg = agg_mean.merge(
                agg_std, on=["label", "algorithm"], suffixes=("", "_std")
            ).merge(seed_counts, on=["label", "algorithm"])

            has_multi_seeds = bool((merged_agg["num_seeds"] > 1).any())

            # KPI Cards for Proposed Algorithm
            st.subheader(f"Proposed Algorithm KPIs — Scenario: `{selected_scenario.upper()}`")
            prop_row = merged_agg[merged_agg["algorithm"] == "proposed"]

            if prop_row.empty:
                st.info(
                    "The `proposed` algorithm is not present in the filtered results for this scenario. "
                    "Enable `proposed` in the sidebar to inspect its KPI cards."
                )
            else:
                r = prop_row.iloc[0]
                c1, c2, c3, c4 = st.columns(4)
                c1.metric(
                    label="Legitimate Throughput",
                    value=f"{r['legit_throughput']:.2f}%",
                    delta=f"±{r['legit_throughput_std']:.2f}%" if has_multi_seeds else None,
                    delta_color="off",
                )
                c2.metric(
                    label="False-Positive Drop Rate",
                    value=f"{r['false_positive']:.2f}%",
                    delta=f"±{r['false_positive_std']:.2f}%" if has_multi_seeds else None,
                    delta_color="off",
                )
                c3.metric(
                    label="Attack Drop Rate",
                    value=f"{r['attack_drop']:.2f}%",
                    delta=f"±{r['attack_drop_std']:.2f}%" if has_multi_seeds else None,
                    delta_color="off",
                )
                c4.metric(
                    label="Jain's Fairness Index",
                    value=f"{r['jain']:.4f}",
                    delta=f"±{r['jain_std']:.4f}" if has_multi_seeds else None,
                    delta_color="off",
                )

            st.divider()

            # Grouped Comparison Bar Charts
            st.subheader("Algorithm Benchmark Comparison")
            col_g1, col_g2, col_g3 = st.columns(3)

            with col_g1:
                st.plotly_chart(
                    build_grouped_bar_chart(
                        merged_agg,
                        "legit_throughput",
                        "legit_throughput_std",
                        "Legitimate Throughput (Higher is Better)",
                        "Throughput (%)",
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
                        "False-Positive Drop Rate (Lower is Better)",
                        "False Positive (%)",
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
                        "Attack Drop Rate (Higher is Better)",
                        "Attack Dropped (%)",
                        has_multi_seeds,
                    ),
                    use_container_width=True,
                )

            # Resource & Latency Summary Table
            st.subheader("System Overhead & Mitigation Latency Summary")
            table_df = merged_agg.copy()
            table_df["Algorithm"] = table_df["algorithm"].map(lambda a: ALGO_LABELS.get(a, a.upper()))
            table_df["Memory (KB)"] = table_df["memory_bytes"] / 1024.0

            display_cols = {
                "Algorithm": "Algorithm",
                "num_seeds": "Seeds",
                "legit_throughput": "Legit Throughput (%)",
                "false_positive": "False Positive (%)",
                "attack_drop": "Attack Drop (%)",
                "mitigation_first_s": "1st Mitigation (s)",
                "mitigation_mean_s": "Mean Mitigation (s)",
                "attackers_caught_pct": "Attackers Caught (%)",
                "jain": "Jain's Index",
                "Memory (KB)": "Memory (KB)",
                "ns_per_packet": "Latency (ns/pkt)",
            }
            valid_display = [c for c in display_cols.keys() if c in table_df.columns]
            formatted_table = table_df[valid_display].rename(columns=display_cols)

            st.dataframe(
                formatted_table.style.format(
                    {
                        "Legit Throughput (%)": "{:.2f}",
                        "False Positive (%)": "{:.2f}",
                        "Attack Drop (%)": "{:.2f}",
                        "1st Mitigation (s)": "{:.3f}",
                        "Mean Mitigation (s)": "{:.3f}",
                        "Attackers Caught (%)": "{:.2f}",
                        "Jain's Index": "{:.4f}",
                        "Memory (KB)": "{:.2f}",
                        "Latency (ns/pkt)": "{:.1f}",
                    }
                ),
                use_container_width=True,
                hide_index=True,
            )


# ===========================================================================
# TAB 2: Attack & Recovery Time-Series
# ===========================================================================
with tab2:
    if not ts_registry:
        st.info(
            f"No `*_timeseries.csv` files matching `<prefix>_<algorithm>_timeseries.csv` were found in `{results_dir}`. "
            "Generate time-series logs or upload them in the sidebar."
        )
    elif not selected_algos:
        st.info("Select at least one algorithm from the sidebar filter to plot time-series curves.")
    else:
        prefixes = sorted(ts_registry.keys())
        # Default to prefix matching selected scenario if present
        default_idx = 0
        for idx, p in enumerate(prefixes):
            if p.lower() == selected_scenario.lower() or p.lower().startswith(f"{selected_scenario.lower()}_"):
                default_idx = idx
                break

        ctrl_col1, ctrl_col2 = st.columns([2, 3])
        with ctrl_col1:
            selected_prefix = st.selectbox(
                "Time-Series Run Prefix (`<prefix>_<algo>_timeseries.csv`)",
                options=prefixes,
                index=default_idx,
            )
        with ctrl_col2:
            is_synthetic_default = not (
                selected_scenario == "dataset" or "dataset" in selected_prefix.lower()
            )
            shade_window = st.checkbox(
                "Highlight Synthetic Attack Window (t = 5s to 15s)",
                value=is_synthetic_default,
                help="Automatically disabled for long-duration real dataset traces (~1,668s).",
            )

        fig_tp, fig_load = build_timeseries_charts(
            ts_registry[selected_prefix],
            selected_algos,
            shade_attack_window=shade_window,
        )

        if fig_tp is None:
            st.info(
                f"None of the currently selected algorithms have time-series files under prefix **`{selected_prefix}`**."
            )
        else:
            st.plotly_chart(fig_tp, use_container_width=True)
            if fig_load is not None:
                st.plotly_chart(fig_load, use_container_width=True)


# ===========================================================================
# TAB 3: Live Interactive Simulator ("What-If" Demo)
# ===========================================================================
with tab3:
    st.subheader("Interactive Parameter Tuning & Live Execution")
    st.markdown(
        "Adjust the leaky-bucket and EWMA penalty hyperparameters below to run the C++ simulator live "
        "and inspect immediate throughput and recovery impacts."
    )

    sim_binary = find_simulator_binary(results_dir)
    if sim_binary:
        st.caption(f"Detected Simulator Executable: `{sim_binary}`")
    else:
        st.info(
            "Simulator binary (`sim.exe` or `./sim`) was not auto-detected in the results folder or app directory. "
            "Ensure it is compiled before clicking **Run Simulation**."
        )

    with st.form("live_sim_form"):
        p1, p2, p3 = st.columns(3)
        with p1:
            live_scenario = st.selectbox("Attack Scenario", options=LIVE_SCENARIOS, index=1)
            live_alpha = st.slider(
                "EWMA Smoothing Factor (`alpha`)",
                min_value=0.1,
                max_value=0.9,
                value=0.3,
                step=0.05,
            )
        with p2:
            live_k = st.slider(
                "Penalty Multiplier (`k`)",
                min_value=1.0,
                max_value=5.0,
                value=3.0,
                step=0.25,
            )
            live_leak = st.number_input(
                "Base Leak Rate (`leak`, pkts/s)",
                min_value=1.0,
                max_value=100000.0,
                value=200.0,
                step=25.0,
            )
        with p3:
            live_capacity = st.number_input(
                "Bucket Capacity (`capacity`, pkts)",
                min_value=1,
                max_value=100000,
                value=50,
                step=10,
            )
            st.markdown("<br>", unsafe_allow_html=True)
            run_clicked = st.form_submit_button("🚀 Run Simulation", use_container_width=True)

    if run_clicked:
        sim_binary = find_simulator_binary(results_dir)
        if sim_binary is None:
            st.error(
                "Could not locate `sim.exe` (Windows) or `./sim` (Linux/macOS). "
                f"Searched `{results_dir}` and `{Path(__file__).resolve().parent}`."
            )
        else:
            work_dir = sim_binary.parent
            # Remove stale live_demo outputs so rows never accumulate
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

            with st.spinner(f"Running `{sim_binary.name}` on `{live_scenario}` scenario..."):
                proc = subprocess.run(
                    cmd,
                    cwd=str(work_dir),
                    capture_output=True,
                    text=True,
                    check=False,
                )

            if proc.returncode != 0:
                st.error(f"Simulation exited with code {proc.returncode}.")
                if proc.stderr:
                    st.code(proc.stderr, language="bash")
            else:
                st.success(
                    f"Completed `{live_scenario}` simulation (`alpha={live_alpha}`, `k={live_k}`, "
                    f"`leak={live_leak}`, `capacity={int(live_capacity)}`)."
                )
                st.session_state["live_demo_dir"] = str(work_dir)
                st.session_state["live_demo_scenario"] = live_scenario

    # Render Live Demo Outputs if available
    live_dir_str = st.session_state.get("live_demo_dir")
    if live_dir_str:
        live_dir = Path(live_dir_str)
        live_sum_path = live_dir / "live_demo_summary.csv"
        if live_sum_path.exists():
            live_df = pd.read_csv(live_sum_path)
            live_df["algorithm"] = live_df["algorithm"].astype(str).str.strip().str.lower()

            st.divider()
            st.markdown("### Live Run Results (`live_demo`)")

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
                        "Throughput (%)",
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
                        "False Positive (%)",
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
                        "Attack Drop (%)",
                        False,
                    ),
                    use_container_width=True,
                )

            # Live Time-Series Recovery Chart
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