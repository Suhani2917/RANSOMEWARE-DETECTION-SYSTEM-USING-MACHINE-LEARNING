# Ransomware Detection in Cloud Platforms using Machine Learning

A production-grade ransomware detection system designed for cloud environments, combining file-based scanning with real-time behavioral analysis using ensemble machine learning models.

## Overview

This system provides **dual-mode ransomware detection**:

1. **File Scanning**: Analyzes uploaded executables (.exe), documents (.docx), and text files (.txt) for ransomware indicators
2. **Cloud Behavior Monitoring**: Real-time detection of ransomware activity patterns in cloud VMs/servers using live telemetry

The system is designed for deployment on cloud platforms (AWS, Azure, GCP) and uses cloud network traffic datasets (CICIDS2017) for training.

## Key Features

### 🔍 Multi-Layer Detection
- **PE Header Analysis**: Random Forest classifier with 15 PE header features for EXE files
- **Keyword Detection**: Ransom note pattern matching for documents
- **Behavioral Analysis**: Ensemble ML model (Random Forest + XGBoost) with 98.5% accuracy

### 🌐 Cloud-Specific Ransomware Detection
The system monitors and detects:
- **Process Anomalies**: Suspicious process patterns (vssadmin, bcdedit, cipher, wevtutil)
- **Encryption Bursts**: Rapid file modification and extension change patterns
- **Security Evasion**: Attempts to kill antivirus/security tools
- **C2 Communication**: Outbound connection bursts indicating command-and-control activity
- **File Entropy Changes**: Encryption-like file activity indicators

### 📊 Advanced Features (17 total)
**Base Features:**
- CPU usage, memory usage
- File modifications, extension changes
- Network packets, flow duration, bytes sent/received
- Process count, thread count, API calls

**Cloud-Specific Features (NEW):**
- `suspicious_process_score`: Detects ransomware-like processes
- `encryption_burst_score`: Identifies sudden encryption activity
- `process_spawn_rate`: Tracks rapid child process creation
- `security_tool_kill_attempts`: Monitors AV/security tool termination
- `outbound_connection_burst`: Detects C2 communication patterns
- `extension_spread_ratio`: Measures file rename/encryption spread

**Derived Features:**
- `process_anomaly_score`, `file_entropy_score`, `security_evasion_indicator`, `c2_communication_score`

## Architecture

```
Cloud VM/Server
    ↓
Live Telemetry Agent (collect_cloud_behavior.py)
    ├─ CPU/Memory monitoring (psutil)
    ├─ File activity tracking
    ├─ Process behavior analysis
    ├─ Network connection monitoring
    └─ Security tool status
    ↓
Flask API (app.py)
    ├─ /upload → File scan endpoint
    └─ /predict-behavior → Behavior analysis endpoint
    ↓
ML Pipeline (cloud_hybrid_pipeline.py)
    ├─ Random Forest (200 estimators)
    ├─ XGBoost (250 estimators)
    └─ Weighted Ensemble (40% RF + 60% XGB)
    ↓
Prediction: Normal / Ransomware + Confidence Score
```

## Project Structure

```
├── app.py                          # Flask web application
├── cloud_hybrid_pipeline.py        # ML training pipeline (ensemble models)
├── collect_cloud_behavior.py       # Live telemetry agent for cloud VMs
├── train_model.py                  # EXE classifier trainer
├── pre.py                          # Dataset preprocessing utility
├── hybrid_artifacts/               # Trained models and evaluation plots
│   ├── ensemble.joblib
│   ├── random_forest.joblib
│   ├── xgboost.joblib
│   ├── metadata.json
│   └── *.png (confusion matrices, ROC curves, feature importance)
├── templates/                      # Web UI
├── static/                         # CSS/JS assets
├── tests/                          # Unit tests
└── uploads/                        # Uploaded file storage
```

## Quick Start

### 1. Install Dependencies

```bash
# Core dependencies
pip install flask pandas scikit-learn pefile python-docx joblib

# Hybrid pipeline dependencies
pip install -r requirements-hybrid.txt

# Live telemetry agent
pip install psutil
```

### 2. Run the Flask Application

```bash
python app.py
```

Access the web interface at `http://127.0.0.1:5000`

### 3. Deploy Live Telemetry Agent (Cloud VM)

On your cloud server/VM, run the continuous monitoring agent:

```bash
python collect_cloud_behavior.py --endpoint http://your-flask-server:5000/predict-behavior --interval 5
```

The agent will:
- Monitor system resources every 5 seconds
- Detect suspicious process patterns
- Track file encryption activity
- Send telemetry to Flask API for real-time prediction

**Options:**
- `--dry-run`: Print telemetry locally without sending
- `--once`: Collect single sample and exit
- `--watch-dir /path/to/monitor`: Add custom directories to monitor
- `--interval 10`: Change sampling interval (seconds)

### 4. Train/Retrain Models

```bash
# Train hybrid ensemble model (recommended)
python cloud_hybrid_pipeline.py

# Train legacy EXE classifier
python train_model.py
```

## ML Models & Performance

### Ensemble Model (Best)
- **Architecture**: Weighted soft voting (40% Random Forest + 60% XGBoost)
- **Accuracy**: 98.5%
- **ROC-AUC**: 98.1%
- **Features**: 14 selected features (top correlation with ransomware label)

### Feature Importance (Top 5)
1. `thread_count` (0.75 correlation)
2. `process_anomaly_score`
3. `file_entropy_score`
4. `encryption_like_activity_indicator`
5. `network_anomaly_score`

### Training Datasets
- **CICIDS2017**: Cloud network intrusion dataset (DDoS, PortScan, Infiltration, Web Attack)
- **CIC-MalMem-2022**: Memory-based malware behavior
- **Ransomware Behavior Dataset**: File encryption patterns

## Cloud Deployment

### Recommended Platforms
- **AWS EC2**: Deploy Flask app + telemetry agents on EC2 instances
- **Azure VM**: Monitor Azure cloud workloads
- **GCP Compute Engine**: Real-time detection on GCP VMs
- **Heroku/Render**: Quick deployment for Flask API (free tier available)

### Deployment Steps (Example: Render)

1. Create `render.yaml`:
```yaml
services:
  - type: web
    name: ransomware-detector
    env: python
    buildCommand: pip install -r requirements-hybrid.txt
    startCommand: gunicorn app:app
```

2. Push to GitHub and connect to Render
3. Deploy agents on cloud VMs pointing to your Render URL

## API Endpoints

### POST /upload
Upload file for scanning (.exe, .docx, .txt)

**Response:**
```json
{
  "status": "ok",
  "result": "Ransomware Detected",
  "filename": "sample.exe",
  "confidence": 0.9234,
  "detector": "ml_pe_header"
}
```

### POST /predict-behavior
Real-time behavior analysis

**Request:**
```json
{
  "cpu_usage": 82.5,
  "memory_usage": 76.3,
  "file_modifications": 240,
  "file_extensions_changed": 35,
  "suspicious_process_score": 3,
  "encryption_burst_score": 5,
  "process_spawn_rate": 12,
  "security_tool_kill_attempts": 1,
  "outbound_connection_burst": 8,
  "extension_spread_ratio": 0.145,
  "packets": 1800,
  "flow_duration": 22.5,
  "bytes_sent": 950000,
  "bytes_received": 410000,
  "process_count": 120,
  "thread_count": 310,
  "api_calls": 450,
  "protocol": "tcp",
  "source_dataset": "cloud_agent:prod-server-01"
}
```

**Response:**
```json
{
  "status": "ok",
  "result": "Ransomware Detected",
  "prediction": 1,
  "prediction_label": "Ransomware",
  "probability_of_ransomware": 0.9567,
  "confidence": 0.9567,
  "detector": "hybrid_ensemble"
}
```


## Testing

```bash
# Run all tests
python -m unittest discover tests -v

# Test specific modules
python -m unittest tests.test_app -v
python -m unittest tests.test_cloud_hybrid_pipeline -v
python -m unittest tests.test_collect_cloud_behavior -v
```

## Known Limitations & Future Improvements

### Current Limitations
- DOCX/TXT scanning uses keyword heuristics (not ML-based)
- EXE scanning limited to 15 PE header features
- Hardcoded dataset paths in `cloud_hybrid_pipeline.py` (needs environment variables)
- No authentication/rate limiting on API endpoints
- Uploaded files not automatically cleaned up

### Recommended Improvements
- Add section entropy and import table analysis for EXE files
- Train dedicated text classifier for ransom note detection
- Implement JWT authentication for API endpoints
- Add Redis caching for model predictions
- Implement file upload cleanup scheduler
- Add Prometheus metrics for monitoring
- Support Docker containerization
- Add SIEM integration (Splunk, ELK)

## Security Considerations

⚠️ **Important**: This system is designed for research and educational purposes. For production deployment:

1. Enable authentication on all API endpoints
2. Implement rate limiting to prevent abuse
3. Use HTTPS/TLS for all communications
4. Sanitize and validate all file uploads
5. Run Flask with production WSGI server (gunicorn, uwsgi)
6. Implement audit logging for all predictions
7. Regularly update ML models with new ransomware samples

## Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Add tests for new features
4. Submit a pull request

## License

This project is for educational and research purposes. Use at your own risk.

## Citation

If you use this project in your research, please cite:

```
Ransomware Detection in Cloud Platforms using Machine Learning
Multi-source behavioral analysis with ensemble models
Dataset: CICIDS2017, CIC-MalMem-2022
```

## Contact

For questions or collaboration opportunities, please open an issue on GitHub.

---

**Built with**: Python, Flask, scikit-learn, XGBoost, psutil  
**Designed for**: Cloud security, ransomware detection, behavioral analysis  
**Status**: Active development
