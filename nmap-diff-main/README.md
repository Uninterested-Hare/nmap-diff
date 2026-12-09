# Subnet Scan Diff Tracker

Compare two Nmap XML scans to find added or removed hosts, opened or closed ports, service changes, and ports that may need extra attention. Use it from the command line, a desktop window, or a local Streamlit web interface.

## Requirements

- Python 3.10 or newer.
- The command-line comparison uses only Python's standard library.
- The desktop and web interfaces use the packages in `requirements.txt`.
- Nmap is needed only if you want to create new scans; it is not needed to compare existing XML files.

## Install

Create and activate a virtual environment, then install the interface dependencies:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On macOS or Linux, use `python3 -m venv .venv` and `source .venv/bin/activate` instead.

## Try the sample scans

The included `Baseline.xml` and `Current.xml` are synthetic examples using documentation-only IP addresses and `.test` hostnames. They do not describe real devices.

### Command line

From the project directory, create a Markdown report:

```bash
python nmap_diff.py --baseline Baseline.xml --current Current.xml --format md --output diff_report.md
```

To create JSON instead, change `--format md` to `--format json` and use a `.json` output path. Omit `--output` to print the report in the terminal.

### Web interface

Start the local web app:

```bash
python -m streamlit run app.py
```

Open the local address printed by Streamlit, upload the baseline and current XML files, and review the summary and detailed changes. Use **Download Markdown Report** to save the results.

### Desktop interface

Launch the native desktop window:

```bash
python desktop_app.py
```

Browse to select both XML files, choose an optional output path, and click **Compare Scans**. The report can also be saved as Markdown or JSON from the window.

## Use your own scans

Create baseline and current Nmap XML files for a network you are authorized to scan, then pass those files to the command-line tool or select them in either interface. For example, Nmap's `-oX` option writes scan results in the XML format this app reads. Avoid publishing real scan files: they can reveal internal addresses, hostnames, open ports, and software versions.

The bundled `SubnetScanDiff.spec` can be used to package the desktop app with PyInstaller. Install PyInstaller separately with `python -m pip install pyinstaller`, then run `pyinstaller --clean SubnetScanDiff.spec`.
