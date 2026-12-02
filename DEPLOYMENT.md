# Cloud Deployment Guide

This guide explains how to deploy the Ransomware Detection System on cloud platforms.

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────┐
│                     Cloud Infrastructure                     │
├─────────────────────────────────────────────────────────────┤
│                                                               │
│  ┌──────────────────┐         ┌──────────────────┐          │
│  │  Flask API       │         │  Monitored VMs   │          │
│  │  (app.py)        │◄────────│  + Telemetry     │          │
│  │                  │  HTTP   │    Agents        │          │
│  │  - /upload       │         │                  │          │
│  │  - /predict-     │         │  collect_cloud_  │          │
│  │    behavior      │         │  behavior.py     │          │
│  └──────────────────┘         └──────────────────┘          │
│         │                              │                     │
│         │                              │                     │
│  ┌──────▼──────────────────────────────▼──────┐             │
│  │     ML Models (hybrid_artifacts/)          │             │
│  │  - ensemble.joblib                         │             │
│  │  - random_forest.joblib                    │             │
│  │  - xgboost.joblib                          │             │
│  └────────────────────────────────────────────┘             │
│                                                               │
└─────────────────────────────────────────────────────────────┘
```

## Option 1: Deploy on Render (Easiest - Free Tier)

### Step 1: Prepare Repository

1. Create `requirements.txt` (if not exists):
```txt
flask
pandas
scikit-learn
pefile
python-docx
joblib
xgboost
psutil
gunicorn
```

2. Create `Procfile`:
```
web: gunicorn app:app --bind 0.0.0.0:$PORT --timeout 120
```

3. Ensure `hybrid_artifacts/` folder has trained models

### Step 2: Deploy to Render

1. Push code to GitHub
2. Go to [render.com](https://render.com) and sign up
3. Click "New +" → "Web Service"
4. Connect your GitHub repository
5. Configure:
   - **Name**: ransomware-detector
   - **Environment**: Python 3
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn app:app --bind 0.0.0.0:$PORT`
6. Click "Create Web Service"

Your API will be live at: `https://ransomware-detector.onrender.com`

### Step 3: Deploy Telemetry Agents on Cloud VMs

On each VM you want to monitor:

```bash
# Install dependencies
pip install psutil requests

# Download agent script
wget https://raw.githubusercontent.com/your-repo/collect_cloud_behavior.py

# Run agent (replace with your Render URL)
python collect_cloud_behavior.py \
  --endpoint https://ransomware-detector.onrender.com/predict-behavior \
  --interval 10
```

---

## Option 2: Deploy on AWS EC2

### Step 1: Launch EC2 Instance

1. Go to AWS Console → EC2
2. Launch instance:
   - **AMI**: Ubuntu 22.04 LTS
   - **Instance Type**: t3.medium (2 vCPU, 4GB RAM)
   - **Security Group**: Allow ports 22 (SSH), 5000 (Flask), 80 (HTTP)

### Step 2: Install Dependencies

```bash
# SSH into instance
ssh -i your-key.pem ubuntu@your-ec2-ip

# Update system
sudo apt update && sudo apt upgrade -y

# Install Python and dependencies
sudo apt install python3-pip python3-venv -y

# Clone repository
git clone https://github.com/your-repo/ransomware-detection.git
cd ransomware-detection

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Step 3: Run Flask App with Gunicorn

```bash
# Install gunicorn
pip install gunicorn

# Run app
gunicorn app:app --bind 0.0.0.0:5000 --workers 4 --timeout 120
```

### Step 4: Setup Systemd Service (Production)

Create `/etc/systemd/system/ransomware-detector.service`:

```ini
[Unit]
Description=Ransomware Detection Flask API
After=network.target

[Service]
User=ubuntu
WorkingDirectory=/home/ubuntu/ransomware-detection
Environment="PATH=/home/ubuntu/ransomware-detection/venv/bin"
ExecStart=/home/ubuntu/ransomware-detection/venv/bin/gunicorn app:app --bind 0.0.0.0:5000 --workers 4 --timeout 120
Restart=always

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable ransomware-detector
sudo systemctl start ransomware-detector
sudo systemctl status ransomware-detector
```

### Step 5: Setup Nginx Reverse Proxy (Optional)

```bash
sudo apt install nginx -y
```

Create `/etc/nginx/sites-available/ransomware-detector`:

```nginx
server {
    listen 80;
    server_name your-domain.com;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Enable:
```bash
sudo ln -s /etc/nginx/sites-available/ransomware-detector /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl restart nginx
```

---

## Option 3: Deploy on Azure VM

### Step 1: Create Azure VM

```bash
# Using Azure CLI
az vm create \
  --resource-group ransomware-rg \
  --name ransomware-detector-vm \
  --image UbuntuLTS \
  --size Standard_B2s \
  --admin-username azureuser \
  --generate-ssh-keys

# Open port 5000
az vm open-port --port 5000 --resource-group ransomware-rg --name ransomware-detector-vm
```

### Step 2: Deploy Application

Follow same steps as AWS EC2 (Step 2-5 above)

---

## Option 4: Docker Deployment

### Step 1: Create Dockerfile

```dockerfile
FROM python:3.10-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Expose port
EXPOSE 5000

# Run application
CMD ["gunicorn", "app:app", "--bind", "0.0.0.0:5000", "--workers", "4", "--timeout", "120"]
```

### Step 2: Build and Run

```bash
# Build image
docker build -t ransomware-detector .

# Run container
docker run -d -p 5000:5000 --name ransomware-api ransomware-detector
```

### Step 3: Docker Compose (with monitoring)

Create `docker-compose.yml`:

```yaml
version: '3.8'

services:
  api:
    build: .
    ports:
      - "5000:5000"
    volumes:
      - ./hybrid_artifacts:/app/hybrid_artifacts
      - ./uploads:/app/uploads
    environment:
      - FLASK_ENV=production
    restart: always

  agent:
    build: .
    command: python collect_cloud_behavior.py --endpoint http://api:5000/predict-behavior --interval 10
    depends_on:
      - api
    restart: always
```

Run:
```bash
docker-compose up -d
```

---

## Telemetry Agent Deployment

### Systemd Service for Agent

Create `/etc/systemd/system/ransomware-agent.service`:

```ini
[Unit]
Description=Ransomware Detection Telemetry Agent
After=network.target

[Service]
User=ubuntu
WorkingDirectory=/home/ubuntu/ransomware-detection
Environment="PATH=/home/ubuntu/ransomware-detection/venv/bin"
ExecStart=/home/ubuntu/ransomware-detection/venv/bin/python collect_cloud_behavior.py --endpoint http://your-api-server:5000/predict-behavior --interval 10
Restart=always

[Install]
WantedBy=multi-user.target
```

Enable:
```bash
sudo systemctl enable ransomware-agent
sudo systemctl start ransomware-agent
```

### Windows Service (for Windows VMs)

Use NSSM (Non-Sucking Service Manager):

```powershell
# Download NSSM
Invoke-WebRequest -Uri https://nssm.cc/release/nssm-2.24.zip -OutFile nssm.zip
Expand-Archive nssm.zip

# Install service
.\nssm.exe install RansomwareAgent "C:\Python310\python.exe" "C:\ransomware-detection\collect_cloud_behavior.py --endpoint http://your-api:5000/predict-behavior --interval 10"

# Start service
.\nssm.exe start RansomwareAgent
```

---

## Monitoring & Logging

### Setup Logging

Add to `app.py`:

```python
import logging
from logging.handlers import RotatingFileHandler

if not app.debug:
    file_handler = RotatingFileHandler('logs/ransomware.log', maxBytes=10240000, backupCount=10)
    file_handler.setFormatter(logging.Formatter(
        '%(asctime)s %(levelname)s: %(message)s [in %(pathname)s:%(lineno)d]'
    ))
    file_handler.setLevel(logging.INFO)
    app.logger.addHandler(file_handler)
    app.logger.setLevel(logging.INFO)
    app.logger.info('Ransomware detector startup')
```

### Prometheus Metrics (Optional)

```bash
pip install prometheus-flask-exporter
```

Add to `app.py`:
```python
from prometheus_flask_exporter import PrometheusMetrics

metrics = PrometheusMetrics(app)
```

Access metrics at: `http://your-server:5000/metrics`

---

## Security Hardening

### 1. Enable HTTPS with Let's Encrypt

```bash
sudo apt install certbot python3-certbot-nginx -y
sudo certbot --nginx -d your-domain.com
```

### 2. Add API Authentication

Install:
```bash
pip install flask-jwt-extended
```

Update `app.py`:
```python
from flask_jwt_extended import JWTManager, jwt_required, create_access_token

app.config['JWT_SECRET_KEY'] = 'your-secret-key-change-this'
jwt = JWTManager(app)

@app.route('/predict-behavior', methods=['POST'])
@jwt_required()
def predict_behavior():
    # existing code
```

### 3. Rate Limiting

```bash
pip install flask-limiter
```

```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

@app.route('/predict-behavior', methods=['POST'])
@limiter.limit("10 per minute")
def predict_behavior():
    # existing code
```

---

## Performance Optimization

### 1. Model Caching with Redis

```bash
pip install redis
```

```python
import redis
import pickle

redis_client = redis.Redis(host='localhost', port=6379, db=0)

def get_cached_prediction(payload_hash):
    cached = redis_client.get(payload_hash)
    if cached:
        return pickle.loads(cached)
    return None

def cache_prediction(payload_hash, result):
    redis_client.setex(payload_hash, 3600, pickle.dumps(result))  # 1 hour TTL
```

### 2. Load Balancing (Multiple Workers)

Use Nginx upstream:

```nginx
upstream ransomware_backend {
    server 127.0.0.1:5001;
    server 127.0.0.1:5002;
    server 127.0.0.1:5003;
}

server {
    location / {
        proxy_pass http://ransomware_backend;
    }
}
```

---

## Cost Estimation

### Render (Free Tier)
- **Cost**: $0/month
- **Limitations**: Sleeps after 15 min inactivity, 512MB RAM

### AWS EC2 (t3.medium)
- **Cost**: ~$30/month
- **Specs**: 2 vCPU, 4GB RAM, 30GB storage

### Azure VM (B2s)
- **Cost**: ~$35/month
- **Specs**: 2 vCPU, 4GB RAM

### GCP Compute Engine (e2-medium)
- **Cost**: ~$25/month
- **Specs**: 2 vCPU, 4GB RAM

---

## Troubleshooting

### Issue: Model not loading
```bash
# Check if artifacts exist
ls -lh hybrid_artifacts/

# Retrain if missing
python cloud_hybrid_pipeline.py
```

### Issue: Agent can't connect to API
```bash
# Test endpoint
curl -X POST http://your-api:5000/predict-behavior \
  -H "Content-Type: application/json" \
  -d '{"cpu_usage": 50, "memory_usage": 60, ...}'

# Check firewall
sudo ufw status
sudo ufw allow 5000
```

### Issue: High memory usage
```bash
# Reduce gunicorn workers
gunicorn app:app --workers 2 --timeout 120

# Or use single-threaded mode
python app.py
```

---

## Next Steps

1. ✅ Deploy Flask API to cloud platform
2. ✅ Install telemetry agents on monitored VMs
3. ✅ Setup monitoring and logging
4. ✅ Enable HTTPS and authentication
5. ✅ Configure alerts for ransomware detections
6. ✅ Regularly retrain models with new data

For questions, open an issue on GitHub.
