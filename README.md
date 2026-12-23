# SecureNet IDS v3 (Real OS Live Monitor + Incident Investigation)

Updated build with:
- **View Details** button + Investigation Modal alongside **Mark Resolved** in Incidents
- All 8 incident detail fields (timestamp, src IP:port, dst IP:port, threat type, severity, ML prediction & confidence, network connection info, editable investigation notes)
- **Date, Time Range, and Scan ID/IP search** bar above the Incidents table
- Fixed `np.clip(...)` in `model/train_model.py` and `debug=False` default in `app.py` for stable PowerShell runs

## Run
```powershell
pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:5000` (login: `admin` / `admin123`).
