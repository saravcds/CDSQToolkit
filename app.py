"""CDS Quantum Readiness Toolkit - web front end.

Run:  streamlit run app.py
"""
from __future__ import annotations

import hmac
import os
import shutil
import tempfile
import time
import zipfile

import streamlit as st
import streamlit.components.v1 as components

from qready import __version__
from qready.engine import run, write_outputs

LOGO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "cds-logo.png")
MAX_ZIP_MB = 200
MAX_UNZIPPED_MB = 1000

st.set_page_config(page_title="CDS Quantum Readiness", layout="wide")


def _secret(name: str, default=None):
    """Read a Streamlit secret without failing when no secrets file exists (local runs)."""
    try:
        return st.secrets.get(name, default)
    except Exception:  # noqa: BLE001 - no secrets.toml
        return default


APP_PASSWORD = _secret("app_password")
# Streamlit Community Cloud checks the repo out under /mount/src.
ON_STREAMLIT_CLOUD = os.path.abspath(__file__).startswith("/mount/src/")
# On a hosted deployment the "folder path" box would read the server's disk, so hide it.
HOSTED = ON_STREAMLIT_CLOUD or bool(_secret("hosted", bool(APP_PASSWORD)))

if HOSTED and not APP_PASSWORD:
    # Fail closed: a hosted copy without a password must not be usable.
    st.error("This app is locked because no password has been set.")
    st.markdown("Owner: open **Manage app > Settings > Secrets**, add the line below with your own "
                "password, then click **Save**.")
    st.code('app_password = "choose-a-long-password"', language="toml")
    st.stop()


def require_password() -> None:
    """Simple shared-password gate, active only when `app_password` is set in secrets."""
    if not APP_PASSWORD or st.session_state.get("authed"):
        return
    fails = st.session_state.get("fails", 0)
    _, mid, _ = st.columns([1, 1.2, 1])
    with mid:
        if os.path.exists(LOGO):
            st.image(LOGO, width=220)
        st.markdown("#### Quantum Readiness Assessment")
        with st.form("login"):
            pw = st.text_input("Password", type="password")
            ok = st.form_submit_button("Sign in", type="primary")
        if ok:
            if fails >= 3:
                time.sleep(min(2 ** (fails - 2), 30))  # slow down repeated guessing
            if hmac.compare_digest(pw.encode(), str(APP_PASSWORD).encode()):
                st.session_state["authed"] = True
                st.session_state["fails"] = 0
                st.rerun()
            st.session_state["fails"] = fails + 1
            st.error("Incorrect password.")
    st.stop()


require_password()


def safe_extract(zip_bytes: bytes, dest: str) -> int:
    """Extract a zip without path traversal and within a size budget. Returns file count."""
    path = os.path.join(dest, "upload.zip")
    with open(path, "wb") as fh:
        fh.write(zip_bytes)
    total = 0
    n = 0
    root = os.path.realpath(os.path.join(dest, "src"))
    os.makedirs(root, exist_ok=True)
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = os.path.realpath(os.path.join(root, info.filename))
            if not target.startswith(root + os.sep):
                continue  # zip-slip attempt
            total += info.file_size
            if total > MAX_UNZIPPED_MB * 1024 * 1024:
                raise ValueError(f"Archive is larger than {MAX_UNZIPPED_MB} MB when extracted")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            n += 1
    os.remove(path)
    return n


with st.sidebar:
    if os.path.exists(LOGO):
        st.image(LOGO, width=200)
    st.markdown("### Assessment settings")
    client = st.text_input("Client name", "")
    shelf_life = st.slider("Years the data must stay confidential", 1, 30, 10,
                           help="Customer records and financial data are often kept 7-10+ years.")
    migration_years = st.slider("Years the migration will take", 1, 10, 3)
    threat_year = st.slider("Planning year for a quantum threat", 2028, 2040, 2030,
                            help="A planning assumption. 2030 matches the NIST and US federal timelines.")
    include_deps = st.checkbox("Also scan dependency folders (node_modules, vendor, venv)", False)
    make_pdf = st.checkbox("Create a PDF of the report", True)
    st.caption(f"qready {__version__}")
    if APP_PASSWORD and st.button("Sign out"):
        st.session_state.clear()
        st.rerun()

st.markdown("## Quantum Readiness Assessment")
st.caption("Finds where cryptography is used, scores the quantum risk and builds a migration roadmap.")

c1, c2 = st.columns(2)
with c1:
    st.markdown("**1. Code, configuration and certificates**")
    upload = st.file_uploader("Upload a .zip of repositories, config folders or certificate stores",
                              type=["zip"])
    local_path = "" if HOSTED else st.text_input(
        "...or a folder path on this machine", "",
        help="Only works when the app runs on the same machine as the files.")
    if HOSTED:
        st.caption("Uploaded files are deleted as soon as the scan finishes.")
with c2:
    st.markdown("**2. Network endpoints**")
    hosts = st.text_area("One host per line (host or host:port)", "",
                         placeholder="portal.example.com\napi.example.com:8443", height=128)
    authorised = st.checkbox("I confirm the client has authorised us to test these endpoints")

go = st.button("Run assessment", type="primary")

if go:
    targets = [h.strip() for h in hosts.splitlines() if h.strip() and not h.strip().startswith("#")]
    if targets and not authorised:
        st.error("Please confirm authorisation before scanning network endpoints.")
        st.stop()
    if not (upload or local_path or targets):
        st.warning("Add a zip, a folder path or at least one endpoint.")
        st.stop()
    work = tempfile.mkdtemp(prefix="qready-")
    try:
        code_paths = []
        if upload:
            if upload.size > MAX_ZIP_MB * 1024 * 1024:
                st.error(f"Zip is larger than {MAX_ZIP_MB} MB.")
                st.stop()
            n = safe_extract(upload.getvalue(), work)
            st.caption(f"Extracted {n} files")
            code_paths.append(os.path.join(work, "src"))
        if local_path:
            if not os.path.exists(local_path):
                st.error(f"Folder not found: {local_path}")
                st.stop()
            code_paths.append(local_path)
        with st.status("Scanning...", expanded=True) as status:
            result = run(client=client, code_paths=code_paths, targets=targets, include_deps=include_deps,
                         shelf_life=shelf_life, migration_years=migration_years, threat_year=threat_year,
                         progress=lambda m: status.write(m))
            out = os.path.join(work, "out")
            warnings = []
            if make_pdf:
                status.write("Creating PDF")
            paths = write_outputs(result, out, pdf=make_pdf, warn=warnings.append)
            status.update(label="Done", state="complete")

        s = result.stats
        m = st.columns(5)
        m[0].metric("Readiness score", f"{s['readiness']}/100")
        m[0].caption(s["readiness_band"])
        m[1].metric("Cryptographic uses", s["total"])
        m[2].metric("Broken today", s["by_status"]["classically-broken"])
        m[3].metric("Quantum-vulnerable", s["by_status"]["quantum-vulnerable"])
        m[4].metric("Critical + high", s["by_priority"]["Critical"] + s["by_priority"]["High"])

        for w in warnings:
            st.warning(w)
        d = st.columns(len(paths))
        labels = {"pdf": ("Report (PDF)", "application/pdf"),
                  "report": ("Report (HTML)", "text/html"), "cbom": ("CBOM (CycloneDX JSON)", "application/json"),
                  "csv": ("Findings (CSV)", "text/csv"), "json": ("Raw results (JSON)", "application/json")}
        slug = (client or "assessment").lower().replace(" ", "-")
        order = ["pdf", "report", "cbom", "csv", "json"]
        for i, (k, p) in enumerate(sorted(paths.items(), key=lambda kv: order.index(kv[0]))):
            with open(p, "rb") as fh:
                d[i].download_button(labels[k][0], fh.read(), file_name=f"{slug}-{os.path.basename(p)}",
                                     mime=labels[k][1])
        with open(paths["report"], encoding="utf-8") as fh:
            components.html(fh.read(), height=1400, scrolling=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
