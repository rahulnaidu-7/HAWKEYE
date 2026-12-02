# Hawkeye: Malware Detection System

Hawkeye is a lightweight, open-source malware detection and neutralization system built with Python. It leverages the YARA engine for pattern matching to detect potential threats and uses system-level operations to neutralize malicious processes and quarantine suspicious files.

Unlike traditional "black box" antivirus solutions, Hawkeye is designed to be transparent and customizable, allowing security researchers and administrators to create and manage their own detection rules.

## 🚀 Key Features

- 🛡️ **Multi-Threaded Scanner:** Scans files, folders, or the entire system without freezing the user interface.
- 📝 **Integrated Rule Editor:** Write, edit, and reload custom YARA rules directly within the application.
- ⚡ **Active Neutralization:** Detects matching threats, terminates associated processes where possible, and restricts file permissions.
- ☣️ **Secure Quarantine:** Moves detected files into a separate quarantine directory and renames them to reduce the risk of execution.
- 📊 **Live Activity Log:** Provides real-time visibility into scanning activities and detected threats.
- 🌗 **Modern UI:** Clean, dark-themed interface built using CustomTkinter.

## 🛠️ Installation

### Prerequisites

Before installing Hawkeye, ensure that the following requirements are met.

| Requirement | Details |
|---|---|
| Operating System | Windows 10/11 or Arch Linux |
| Python | Python 3.13 recommended |
| Package Manager | pip |
| Python Environment | Virtual environment (`venv`) |
| Internet Connection | Required to install dependencies |

**Required Python libraries:**

- `customtkinter` – GUI framework
- `yara-python` – Python bindings for the YARA detection engine
- `psutil` – Process and system monitoring
- `Pillow` – Image handling for the application interface

**Important:** Install `yara-python`, not the unrelated `yara` package. On Windows, Python 3.13 is recommended because compatible precompiled YARA wheels are available for this version. Using a different Python version may require additional build tools.

### 1. Clone the Repository

Clone the repository and navigate to the project directory:

```bash
git clone https://github.com/yourusername/hawkeye.git
cd hawkeye
```

Replace the repository URL with the actual GitHub repository URL.

### 2. Windows Setup

The following instructions use Python 3.13 and PowerShell.

**Step 1: Create a virtual environment**

```powershell
py -3.13 -m venv .venv
```

**Step 2: Activate the virtual environment**

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then activate the environment again.

**Step 3: Upgrade pip**

```powershell
python -m pip install --upgrade pip
```

**Step 4: Install dependencies**

```powershell
python -m pip install customtkinter psutil pillow
```

Install the compatible precompiled YARA package:

```powershell
python -m pip install --only-binary=:all: yara-python==4.5.4
```

**Step 5: Verify the installation**

```powershell
python -c "import customtkinter, yara, psutil; yara.compile(source='rule test { condition: true }'); print('All dependencies installed successfully'); print('YARA engine working')"
```

If the verification completes successfully, the required dependencies are installed.

**Step 6: Run Hawkeye**

```powershell
python Hawkeye.py
```

### 3. Arch Linux Setup

**Step 1: Update the system**

```bash
sudo pacman -Syu
```

**Step 2: Install Python and required system packages**

```bash
sudo pacman -S python python-pip python-tkinter tk base-devel
```

**Step 3: Navigate to the project directory**

```bash
cd /path/to/hawkeye
```

Replace the path with the actual project directory.

**Step 4: Create a virtual environment**

```bash
python -m venv .venv
```

**Step 5: Activate the virtual environment**

```bash
source .venv/bin/activate
```

**Step 6: Upgrade pip**

```bash
python -m pip install --upgrade pip
```

**Step 7: Install dependencies**

```bash
python -m pip install customtkinter yara-python psutil pillow
```

The `base-devel` package provides build tools that may be required if pip needs to compile `yara-python` from source.

**Step 8: Verify the installation**

```bash
python -c "import customtkinter, yara, psutil; yara.compile(source='rule test { condition: true }'); print('All dependencies installed successfully')"
```

**Step 9: Run Hawkeye**

```bash
python Hawkeye.py
```

**Note:** Linux installations may encounter permission errors when scanning protected system directories. Start by scanning directories that your user account is permitted to access.

### 4. Install Dependencies Using requirements.txt (Optional)

A `requirements.txt` file can be created in the project directory with the following contents:

```text
customtkinter
yara-python
psutil
Pillow
```

Install the dependencies using:

```bash
python -m pip install -r requirements.txt
```

For Windows with Python 3.13, if YARA installation fails, install the compatible wheel separately:

```powershell
python -m pip install --only-binary=:all: yara-python==4.5.4
```

## ▶️ Usage Guide

### Running the Application

Activate the virtual environment and execute:

```bash
python Hawkeye.py
```

### Scanning Files and Folders

- Click **Scan File** to scan an individual file.
- Click **Scan Folder** to scan a selected directory.
- Use **⚡ Full System** to initiate a complete system scan.

### Editing YARA Rules

1. Navigate to the **Editor** tab.
2. Add your own YARA rules or modify existing rules.
3. Import or edit `.yar` rule files.
4. Click **Save** to save the rules and reload the detection engine.

### Managing Threats

- Detected threats are moved to the quarantine directory.
- Navigate to the **Quarantine** tab to view quarantined files.
- Use the available options to restore or permanently delete quarantined files.

## 📂 Project Structure

```text
hawkeye/
│
├── Hawkeye.py          # Main application entry point
├── user_rules.yar      # Custom YARA rules
├── logo.png            # Application sidebar logo
├── logo.ico            # Window title bar icon
│
├── quarantine/         # Storage for quarantined files
│   └── malware.vir     # Example quarantined file
│
├── .venv/              # Python virtual environment
│
├── requirements.txt    # Python dependencies
└── README.md           # Project documentation
```

**Note:** The application creates the `quarantine/` directory and `user_rules.yar` file automatically if they do not already exist. Logo files are optional.

## 🧪 Testing

To test the detection functionality safely without using real malware, create a harmless test file.

**Step 1: Create a test file**

Create a new text file named:

```text
test_threat.txt
```

**Step 2: Add the test signature**

Paste the following string into the file:

```text
MALWARE_TEST_SIGNATURE
```

**Step 3: Scan the file**

1. Open Hawkeye.
2. Select **Scan File**.
3. Choose `test_threat.txt`.
4. Check the detection result and activity log.

**Expected Result:**

The file should be detected as a threat if an active YARA rule matches the `MALWARE_TEST_SIGNATURE` string. The application should then apply its configured neutralization and quarantine actions.

**Important:** Ensure that a corresponding YARA rule exists and is loaded before running this test. The test signature alone will not trigger detection.

## 🔧 Troubleshooting

### 1. ModuleNotFoundError: No module named 'customtkinter'

Install CustomTkinter:

```bash
python -m pip install customtkinter
```

### 2. ModuleNotFoundError: No module named 'yara'

Install the correct Python package:

```bash
python -m pip uninstall yara
python -m pip install yara-python
```

### 3. Failed to import libyara.dll on Windows

This may occur when the wrong YARA package or an incompatible Python environment is used.

Recommended solution:

- Use 64-bit Python 3.13.
- Create and activate a fresh virtual environment.
- Install `yara-python` instead of `yara`.
- Install the compatible precompiled wheel:

```powershell
python -m pip install --only-binary=:all: yara-python==4.5.4
```

### 4. Microsoft Visual C++ 14.0 or greater is required

This error may occur when pip attempts to build `yara-python` from source.

Recommended solution:

Use Python 3.13 64-bit and install the precompiled wheel:

```powershell
python -m pip install --only-binary=:all: yara-python==4.5.4
```

### 5. tkinter is not available on Arch Linux

Install the required packages:

```bash
sudo pacman -S python-tkinter tk
```

### 6. Permission Denied During Scanning

Some system directories and files are protected by operating system permissions.

- Start by scanning files and folders accessible to your account.
- Avoid scanning protected system directories during initial testing.
- Do not run the entire application with elevated privileges unless you understand the security implications.

## ⚠️ Security and Testing Considerations

- Test Hawkeye with harmless test files before scanning important directories.
- Do not use real malware for initial testing.
- The application can terminate processes and move detected files into quarantine. A false positive may therefore interrupt legitimate software.
- Review custom YARA rules carefully before enabling them.
- Back up important files before performing scans.
- Verify that quarantined files are safe before restoring them.
- Do not assume that a successful scan guarantees that a system is free from malware.
- Avoid running the application as Administrator or root unless absolutely necessary.

## 💻 Supported Platforms

- Windows 10 / Windows 11
- Arch Linux

**Python Version:** Python 3.13 recommended.

**Detection Engine:** YARA

**GUI Framework:** CustomTkinter
