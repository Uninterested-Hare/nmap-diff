import tempfile
from pathlib import Path
import streamlit as st
from nmap_diff import parse_nmap_xml, build_diff_data, format_markdown

st.set_page_config(page_title="Subnet Scan Diff Tracker", layout="wide")
st.title("Subnet Scan Diff Tracker")
st.caption("Upload a baseline and current Nmap XML scan to detect host, port, and service changes.")

col1, col2 = st.columns(2)
with col1:
    baseline_file = st.file_uploader("Baseline Scan (.xml)", type=["xml"])
with col2:
    current_file = st.file_uploader("Current Scan (.xml)", type=["xml"])

if baseline_file and current_file:
    with tempfile.TemporaryDirectory() as tmpdir:
        b_path = Path(tmpdir) / "baseline.xml"
        c_path = Path(tmpdir) / "current.xml"
        b_path.write_bytes(baseline_file.getvalue())
        c_path.write_bytes(current_file.getvalue())

        diff = build_diff_data(parse_nmap_xml(b_path), parse_nmap_xml(c_path))
        md_report = format_markdown(diff)

    # Top summary metrics
    s = diff["summary"]
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Added Hosts", s["added_hosts"])
    m2.metric("Removed Hosts", s["removed_hosts"])
    m3.metric("Port/Service Changes", s["port_changes"])
    m4.metric("Risk Flags", s["risk_flags"])

    if diff["risk_flags"]:
        st.subheader("Risk & Attention Flags")
        for flag in diff["risk_flags"]:
            st.warning(flag)

    st.subheader("Detailed Changes")
    st.markdown(md_report)

    st.download_button(
        label="Download Markdown Report",
        data=md_report,
        file_name="diff_report.md",
        mime="text/markdown",
    )
