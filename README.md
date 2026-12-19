# ExFilTrap

## Linux

```bash
git clone https://github.com/Tamil05t/Exfiltrap.git
cd Exfiltrap
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
sudo ./tools/install_linux.sh eth0    # replace eth0 with your network interface
sudo systemctl start exfiltrap@eth0
```

Open http://127.0.0.1:5050

## Windows

Run in PowerShell as Administrator (requires [Npcap](https://npcap.com) for packet capture):

```powershell
git clone https://github.com/Tamil05t/Exfiltrap.git
cd Exfiltrap
py -m venv .venv
.venv\Scripts\pip install -r requirements.txt pywin32
.venv\Scripts\python tools\train_classifier.py
.venv\Scripts\python -m exfiltrap service --iface Ethernet   # or "auto"
```

Open http://127.0.0.1:5050

To build the Windows installer (`dist\ExFilTrap-Setup.exe`):

```bat
packaging\windows\build_windows.bat
```
