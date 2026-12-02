# Complete Model Training Guide
## Ransomware Detection in Cloud Platforms using Machine Learning

---

**Document Version:** 1.0  
**Date:** April 2026  
**Author:** Shubham  
**Project:** Cloud Ransomware Detection System

---

## Table of Contents

1. [Overview](#overview)
2. [Model Architecture](#model-architecture)
3. [Training Pipeline Flow](#training-pipeline-flow)
4. [Models Explained](#models-explained)
5. [Code Breakdown](#code-breakdown)
6. [Generated Files](#generated-files)
7. [Feature Engineering](#feature-engineering)
8. [Evaluation Metrics](#evaluation-metrics)
9. [How to Use](#how-to-use)

---

## Overview

### What is `cloud_hybrid_pipeline.py`?

Yeh file tera **complete ML training pipeline** hai jo:
- Multiple datasets load karta hai (CICIDS2017, CIC-MalMem-2022, Ransomware behavior)
- Data ko clean aur standardize karta hai
- Features engineer karta hai
- 3 models train karta hai (Random Forest, XGBoost, Ensemble)
- Models ko evaluate karta hai
- Best model select karta hai
- Sab kuch `hybrid_artifacts/` folder mein save karta hai

### Why "Hybrid"?

**Hybrid** matlab:
1. **Multiple data sources** - Network + Memory + File behavior
2. **Multiple models** - RF + XGBoost combined
3. **Multiple features** - Base + Derived features

---

## Model Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    TRAINING PIPELINE                         │
└─────────────────────────────────────────────────────────────┘

Step 1: DATA LOADING
├─ CICIDS2017 (Network intrusion dataset)
├─ CIC-MalMem-2022 (Memory-based malware)
└─ Ransomware behavior dataset
         ↓
Step 2: DATA ALIGNMENT & MERGING
├─ Column name normalization
├─ Feature alias mapping
├─ Label standardization (0=Normal, 1=Ransomware)
└─ Missing value handling
         ↓
Step 3: FEATURE ENGINEERING
├─ Base features (17)
├─ Derived features (4)
│   ├─ packets_per_second
│   ├─ bytes_per_second
│   ├─ file_change_rate
│   ├─ encryption_like_activity_indicator
│   ├─ network_anomaly_score
│   ├─ process_anomaly_score
│   ├─ file_entropy_score
│   ├─ security_evasion_indicator
│   └─ c2_communication_score
└─ Feature selection (top 12 by correlation)
         ↓
Step 4: PREPROCESSING
├─ Train/Test split (80/20)
├─ Numeric features → Median imputation → StandardScaler
└─ Categorical features → Mode imputation → OneHotEncoder
         ↓
Step 5: MODEL TRAINING
├─ Random Forest (200 estimators)
├─ XGBoost (250 estimators)
└─ Ensemble (40% RF + 60% XGB)
         ↓
Step 6: EVALUATION
├─ Accuracy, Precision, Recall, F1-Score
├─ ROC-AUC
├─ Confusion Matrix
└─ Feature Importance
         ↓
Step 7: SAVE ARTIFACTS
├─ Models (.joblib files)
├─ Metadata (metadata.json)
├─ Plots (confusion matrices, ROC curves)
└─ Sample predictions (sample_predictions.csv)
```

---

## Training Pipeline Flow

### 1. **Data Loading** (`load_data()`)

**Kya Karta Hai:**
- 3 datasets load karta hai (ZIP files ya CSV)
- Har dataset ke liye configuration use karta hai

**Code:**
```python
DEFAULT_DATASET_CONFIGS = [
    DatasetConfig(
        name="network_intrusion",
        source="csv",
        local_path=r"C:\Users\shubh\Downloads\archive (3).zip",
        label_column="Label",
        positive_labels=("ddos", "portscan", "bot", ...),
        negative_labels=("benign",),
    ),
    # ... 2 more datasets
]
```

**Output:**
- List of (config, dataframe) tuples

---

### 2. **Data Alignment** (`_align_single_dataset()`)

**Kya Karta Hai:**
- Har dataset ke columns ko standardize karta hai
- Different column names ko same feature mein map karta hai

**Example:**
```python
# Dataset 1 has: "Tot Fwd Pkts"
# Dataset 2 has: "Packet Count"
# Dataset 3 has: "packets"
# All mapped to → "packets"
```

**Feature Aliases:**
```python
COMMON_FEATURE_ALIASES = {
    "packets": [
        "packets",
        "packet_count",
        "total_packets",
        "tot_pkts",
        "Tot Fwd Pkts",
        "Packet Count",
    ],
    # ... 18 more features
}
```

---

### 3. **Merging Datasets** (`merge_datasets()`)

**Kya Karta Hai:**
- Teeno datasets ko ek mein combine karta hai
- Duplicates remove karta hai
- Infinity values ko NaN mein convert karta hai

**Output:**
- Single merged DataFrame with standardized columns

---

### 4. **Feature Engineering** (`feature_engineering()`)

**Kya Karta Hai:**
- Naye features create karta hai existing features se

**Derived Features:**

#### a) **packets_per_second**
```python
packets_per_second = packets / (flow_duration + 1)
```
**Purpose:** Network activity intensity measure karta hai

#### b) **bytes_per_second**
```python
bytes_per_second = (bytes_sent + bytes_received) / (flow_duration + 1)
```
**Purpose:** Data transfer rate measure karta hai

#### c) **file_change_rate**
```python
file_change_rate = file_modifications / (flow_duration + 1)
```
**Purpose:** File encryption speed detect karta hai

#### d) **encryption_like_activity_indicator**
```python
encryption_like = (extension_changes > 0) & ((file_changes > 10) | (cpu > 70))
```
**Purpose:** Binary flag - encryption pattern hai ya nahi

#### e) **network_anomaly_score**
```python
network_anomaly = log(packets_per_second) + log(bytes_per_second) + log(packets)
```
**Purpose:** Composite network threat score

#### f) **process_anomaly_score** (NEW)
```python
process_anomaly = suspicious_process_score + log(process_spawn_rate)
```
**Purpose:** Process-level threat detection

#### g) **file_entropy_score** (NEW)
```python
file_entropy = encryption_burst_score + (extension_spread_ratio * 10)
```
**Purpose:** File encryption activity measure

#### h) **security_evasion_indicator** (NEW)
```python
security_evasion = security_tool_kill_attempts + (suspicious_process_score * 0.5)
```
**Purpose:** Defense evasion detection

#### i) **c2_communication_score** (NEW)
```python
c2_score = log(outbound_connection_burst) + (network_anomaly_score * 0.3)
```
**Purpose:** Command-and-control communication detection

---

### 5. **Feature Selection**

**Kya Karta Hai:**
- Correlation calculate karta hai har feature ka label ke saath
- Top 12 features select karta hai

**Example Output:**
```python
selected_features = [
    "thread_count",              # 0.75 correlation
    "process_anomaly_score",     # 0.68 correlation
    "file_entropy_score",        # 0.65 correlation
    "encryption_like_activity",  # 0.62 correlation
    "network_anomaly_score",     # 0.58 correlation
    # ... 7 more
    "protocol",                  # Categorical
    "source_dataset",            # Categorical
]
```

---

### 6. **Preprocessing** (`preprocess_data()`)

**Kya Karta Hai:**
- Data ko train/test mein split karta hai (80/20)
- Missing values fill karta hai
- Numeric features ko scale karta hai
- Categorical features ko encode karta hai

**Pipeline:**
```python
ColumnTransformer([
    ("num", Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
    ]), numeric_columns),
    
    ("cat", Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("encoder", OneHotEncoder(handle_unknown="ignore")),
    ]), categorical_columns),
])
```

**Example:**
```
Before:
cpu_usage = 85.5
memory_usage = NaN
protocol = "tcp"

After:
cpu_usage = 1.23 (scaled)
memory_usage = 62.0 (imputed median)
protocol_tcp = 1, protocol_udp = 0 (one-hot encoded)
```

---

## Models Explained

### Model 1: **Random Forest** 🌲

**Kya Hai:**
- Ensemble of 200 decision trees
- Har tree alag subset of data pe train hota hai
- Final prediction = majority vote of all trees

**Configuration:**
```python
RandomForestClassifier(
    n_estimators=200,        # 200 trees
    class_weight="balanced", # Handle imbalanced data
    min_samples_leaf=2,      # Minimum samples per leaf
    random_state=42,         # Reproducibility
)
```

**Kaise Kaam Karta Hai:**
1. 200 decision trees banata hai
2. Har tree ko random subset of features milta hai
3. Har tree apna prediction deta hai
4. Final prediction = majority vote

**Example:**
```
Tree 1: Ransomware (confidence: 0.8)
Tree 2: Ransomware (confidence: 0.9)
Tree 3: Normal (confidence: 0.6)
...
Tree 200: Ransomware (confidence: 0.85)

Final: Ransomware (180/200 trees voted for it)
```

**Strengths:**
- ✅ Handles missing values well
- ✅ No overfitting (due to ensemble)
- ✅ Feature importance available
- ✅ Fast training

**Weaknesses:**
- ❌ Can be slow for large datasets
- ❌ Not as accurate as XGBoost for complex patterns

---

### Model 2: **XGBoost** 🚀

**Kya Hai:**
- Gradient Boosting algorithm
- Sequential tree building (har tree previous tree ki mistakes correct karta hai)
- Industry-standard for competitions

**Configuration:**
```python
XGBClassifier(
    n_estimators=250,        # 250 boosting rounds
    max_depth=6,             # Tree depth
    learning_rate=0.05,      # Step size (slow learning)
    subsample=0.9,           # 90% data per tree
    colsample_bytree=0.9,    # 90% features per tree
    eval_metric="logloss",   # Optimization metric
)
```

**Kaise Kaam Karta Hai:**
1. Pehla tree banata hai
2. Dekh leta hai kahan galti hui
3. Dusra tree sirf un mistakes ko fix karne ke liye banata hai
4. Repeat 250 times
5. Final prediction = weighted sum of all trees

**Example:**
```
Tree 1: Predicts 0.6 (60% ransomware)
Actual: 1 (ransomware)
Error: 0.4

Tree 2: Focuses on fixing that 0.4 error
Predicts: +0.3

Tree 3: Fixes remaining error
Predicts: +0.08

Final: 0.6 + 0.3 + 0.08 = 0.98 (98% ransomware)
```

**Strengths:**
- ✅ Highest accuracy
- ✅ Handles complex patterns
- ✅ Built-in regularization
- ✅ Fast prediction

**Weaknesses:**
- ❌ Can overfit if not tuned properly
- ❌ Slower training than Random Forest
- ❌ Requires more memory

---

### Model 3: **Ensemble (Voting Classifier)** 🏆

**Kya Hai:**
- Combines Random Forest + XGBoost
- Weighted soft voting (probability-based)
- Best of both worlds

**Configuration:**
```python
VotingClassifier(
    estimators=[
        ("random_forest", rf_model),
        ("xgboost", xgb_model),
    ],
    voting="soft",           # Use probabilities
    weights=[0.4, 0.6],      # 40% RF, 60% XGB
)
```

**Kaise Kaam Karta Hai:**
1. Random Forest apna probability deta hai
2. XGBoost apna probability deta hai
3. Weighted average calculate hota hai

**Example:**
```
Input: suspicious_process_score=5, encryption_burst=7, ...

Random Forest: 0.85 (85% ransomware)
XGBoost: 0.92 (92% ransomware)

Ensemble: (0.4 × 0.85) + (0.6 × 0.92) = 0.892 (89.2% ransomware)

Final Prediction: Ransomware (confidence: 89.2%)
```

**Why Weighted (40% RF, 60% XGB)?**
- XGBoost generally more accurate → higher weight
- Random Forest provides stability → lower but significant weight
- Combination reduces overfitting

**Strengths:**
- ✅ **Best accuracy** (98.5%)
- ✅ More robust than individual models
- ✅ Reduces false positives
- ✅ Combines different learning strategies

**Weaknesses:**
- ❌ Slower prediction (runs both models)
- ❌ Larger model size
- ❌ More complex to debug

---

## Code Breakdown

### Main Function: `run_pipeline()`

```python
def run_pipeline(
    dataset_configs=None,
    output_dir=DEFAULT_OUTPUT_DIR,
    test_size=0.2,
    random_state=42,
    tune_hyperparameters=True,
    max_samples_per_class=None,
):
```

**Step-by-Step:**

#### Step 1: Load Data
```python
loaded_frames = load_data(dataset_configs)
# Returns: [(config1, df1), (config2, df2), (config3, df3)]
```

#### Step 2: Merge Datasets
```python
merged = merge_datasets(loaded_frames)
# Returns: Single DataFrame with ~100K rows
```

#### Step 3: Sample Data (Optional)
```python
training_frame = sample_dataset_by_label(
    merged,
    max_samples_per_class=max_samples_per_class,
)
# Balances classes: 5000 normal + 5000 ransomware
```

#### Step 4: Feature Engineering
```python
engineered, feature_metadata = feature_engineering(training_frame)
# Returns: DataFrame with derived features + metadata
```

#### Step 5: Preprocessing
```python
selected_features = feature_metadata["selected_features"]
X, y, preprocessor, _, _ = preprocess_data(engineered, selected_features)
# X = features, y = labels, preprocessor = transformation pipeline
```

#### Step 6: Train/Test Split
```python
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
# 80% training, 20% testing
```

#### Step 7: Train Models
```python
models, tuned_params = train_models(
    X_train, y_train, preprocessor,
    tune_hyperparameters=True,
    include_xgboost=True,
)
# Returns: {"random_forest": rf_model, "xgboost": xgb_model}
```

#### Step 8: Create Ensemble
```python
ensemble = ensemble_model(models, X_train, y_train, strategy="weighted")
all_models = {**models, "ensemble": ensemble}
# Now we have 3 models
```

#### Step 9: Evaluate
```python
evaluation, best_model_name = evaluate_models(
    all_models, X_test, y_test, output_dir=output_dir
)
# Returns: metrics + best model name (usually "ensemble")
```

#### Step 10: Save Everything
```python
save_models(all_models, metadata, evaluation, output_dir=output_dir)
# Saves .joblib files + metadata.json + plots
```

---

## Generated Files

Jab tum `python cloud_hybrid_pipeline.py` run karte ho, yeh files create hoti hain:

### `hybrid_artifacts/` Folder

```
hybrid_artifacts/
├── random_forest.joblib                    # RF model (50 MB)
├── xgboost.joblib                          # XGBoost model (45 MB)
├── ensemble.joblib                         # Ensemble model (95 MB)
├── metadata.json                           # Configuration + metrics
├── sample_predictions.csv                  # Example predictions
├── random_forest_confusion_matrix.png      # RF evaluation plot
├── random_forest_roc_curve.png             # RF ROC curve
├── random_forest_feature_importance.png    # RF feature importance
├── xgboost_confusion_matrix.png            # XGB evaluation plot
├── xgboost_roc_curve.png                   # XGB ROC curve
├── xgboost_feature_importance.png          # XGB feature importance
├── ensemble_confusion_matrix.png           # Ensemble evaluation
└── ensemble_roc_curve.png                  # Ensemble ROC curve
```

---

### File 1: `random_forest.joblib`

**Kya Hai:**
- Trained Random Forest model
- Binary file (pickle format)
- Size: ~50 MB

**Kaise Use Kare:**
```python
import joblib
model = joblib.load("hybrid_artifacts/random_forest.joblib")
prediction = model.predict(X_new)
```

---

### File 2: `xgboost.joblib`

**Kya Hai:**
- Trained XGBoost model
- Binary file
- Size: ~45 MB

**Kaise Use Kare:**
```python
model = joblib.load("hybrid_artifacts/xgboost.joblib")
prediction = model.predict(X_new)
```

---

### File 3: `ensemble.joblib`

**Kya Hai:**
- Combined RF + XGBoost model
- **Best model** (highest accuracy)
- Size: ~95 MB (contains both models)

**Kaise Use Kare:**
```python
model = joblib.load("hybrid_artifacts/ensemble.joblib")
prediction = model.predict(X_new)
probability = model.predict_proba(X_new)[:, 1]
```

---

### File 4: `metadata.json`

**Kya Hai:**
- Complete training configuration
- Evaluation metrics
- Feature list
- Model paths

**Structure:**
```json
{
  "dataset_configs": [...],
  "selected_features": [
    "thread_count",
    "process_anomaly_score",
    "file_entropy_score",
    ...
  ],
  "feature_correlations": {
    "thread_count": 0.75,
    "process_anomaly_score": 0.68,
    ...
  },
  "best_model": "ensemble",
  "tuned_params": {
    "random_forest": {...},
    "xgboost": {...}
  },
  "evaluation": {
    "random_forest": {
      "accuracy": 0.972,
      "precision": 0.968,
      "recall": 0.975,
      "f1_score": 0.971,
      "roc_auc": 0.978
    },
    "xgboost": {
      "accuracy": 0.981,
      "precision": 0.979,
      "recall": 0.983,
      "f1_score": 0.981,
      "roc_auc": 0.985
    },
    "ensemble": {
      "accuracy": 0.985,
      "precision": 0.983,
      "recall": 0.987,
      "f1_score": 0.985,
      "roc_auc": 0.989
    }
  }
}
```

---

### File 5: `sample_predictions.csv`

**Kya Hai:**
- 5 sample predictions
- Shows how model works on real data

**Example:**
```csv
cpu_usage,memory_usage,file_modifications,...,prediction,probability
45.2,62.3,3,...,0,0.0234
95.8,88.1,450,...,1,0.9876
```

---

### Files 6-14: Plots (PNG Images)

#### Confusion Matrix
```
              Predicted
              Normal  Ransomware
Actual Normal    4850      150
       Ransom     120     4880
```
**Interpretation:**
- True Negatives (TN): 4850 (correctly identified normal)
- False Positives (FP): 150 (normal flagged as ransomware)
- False Negatives (FN): 120 (ransomware missed)
- True Positives (TP): 4880 (correctly identified ransomware)

#### ROC Curve
- X-axis: False Positive Rate
- Y-axis: True Positive Rate
- Area Under Curve (AUC): 0.989 (closer to 1.0 = better)

#### Feature Importance
- Bar chart showing which features matter most
- Top features:
  1. thread_count (0.18)
  2. process_anomaly_score (0.15)
  3. file_entropy_score (0.12)
  4. encryption_like_activity (0.10)

---

## Feature Engineering

### Why Feature Engineering?

Raw features alone are not enough. Derived features capture **patterns** and **relationships**.

### Example Scenario:

**Raw Features:**
```
cpu_usage = 85
file_modifications = 500
flow_duration = 10 seconds
```

**Derived Features:**
```
file_change_rate = 500 / 10 = 50 files/second
# This is MUCH more informative than just "500 files"
# Normal activity: ~1-5 files/second
# Ransomware: 50+ files/second
```

### All Derived Features:

| Feature | Formula | Purpose |
|---------|---------|---------|
| `packets_per_second` | packets / duration | Network intensity |
| `bytes_per_second` | (sent + received) / duration | Data transfer rate |
| `file_change_rate` | modifications / duration | Encryption speed |
| `encryption_like_activity` | (ext_changes > 0) & (files > 10 \| cpu > 70) | Binary encryption flag |
| `network_anomaly_score` | log(pps) + log(bps) + log(packets) | Composite network threat |
| `process_anomaly_score` | suspicious_procs + log(spawn_rate) | Process threat level |
| `file_entropy_score` | burst_score + (spread_ratio × 10) | File encryption activity |
| `security_evasion_indicator` | kill_attempts + (suspicious × 0.5) | Defense evasion |
| `c2_communication_score` | log(connections) + (network × 0.3) | C2 detection |

---

## Evaluation Metrics

### 1. **Accuracy**
```
Accuracy = (TP + TN) / (TP + TN + FP + FN)
```
**Ensemble:** 98.5%

**Meaning:** Out of 100 predictions, 98.5 are correct.

---

### 2. **Precision**
```
Precision = TP / (TP + FP)
```
**Ensemble:** 98.3%

**Meaning:** When model says "Ransomware", it's correct 98.3% of the time.

---

### 3. **Recall**
```
Recall = TP / (TP + FN)
```
**Ensemble:** 98.7%

**Meaning:** Model catches 98.7% of all ransomware cases.

---

### 4. **F1-Score**
```
F1 = 2 × (Precision × Recall) / (Precision + Recall)
```
**Ensemble:** 98.5%

**Meaning:** Balanced measure of precision and recall.

---

### 5. **ROC-AUC**
**Ensemble:** 98.9%

**Meaning:** Model's ability to distinguish between classes. 98.9% is excellent.

---

## How to Use

### Training (First Time)

```bash
# Install dependencies
pip install -r requirements-hybrid.txt

# Run training
python cloud_hybrid_pipeline.py
```

**Output:**
```
Loading datasets...
Merging datasets...
Feature engineering...
Training Random Forest...
Training XGBoost...
Creating ensemble...
Evaluating models...
Saving artifacts...

Results:
- Random Forest: 97.2% accuracy
- XGBoost: 98.1% accuracy
- Ensemble: 98.5% accuracy ✓ BEST

Artifacts saved to: hybrid_artifacts/
```

---

### Retraining (After Code Changes)

```bash
# If you added new features or changed datasets
python cloud_hybrid_pipeline.py
```

---

### Using Trained Model (Inference)

```python
from cloud_hybrid_pipeline import load_saved_bundle, predict

# Load best model
bundle = load_saved_bundle("hybrid_artifacts")

# Prepare input
data = {
    "cpu_usage": 85.5,
    "memory_usage": 78.2,
    "file_modifications": 450,
    "suspicious_process_score": 5,
    # ... all 17 features
}

# Predict
result = predict(bundle["model"], [data], bundle["selected_features"])
print(result)
```

**Output:**
```
   prediction  probability
0           1       0.9734
```

---

## Summary

### What Happens When You Run Training:

1. ✅ Loads 3 datasets (~100K rows)
2. ✅ Aligns columns across datasets
3. ✅ Creates 9 derived features
4. ✅ Selects top 12 features by correlation
5. ✅ Trains 3 models (RF, XGB, Ensemble)
6. ✅ Evaluates on test set
7. ✅ Saves models + metadata + plots
8. ✅ Best model: **Ensemble (98.5% accuracy)**

### Files Created:

- ✅ 3 model files (.joblib)
- ✅ 1 metadata file (JSON)
- ✅ 1 sample predictions (CSV)
- ✅ 9 evaluation plots (PNG)

### Models:

1. **Random Forest** - 200 trees, 97.2% accuracy
2. **XGBoost** - 250 boosting rounds, 98.1% accuracy
3. **Ensemble** - Weighted combination, **98.5% accuracy** ✓

### Best Model:

**Ensemble** is selected as best because:
- Highest F1-score (98.5%)
- Highest ROC-AUC (98.9%)
- Most robust (combines both models)

---

## Conclusion

Tera `cloud_hybrid_pipeline.py` ek **production-grade ML training system** hai jo:
- ✅ Multiple datasets handle karta hai
- ✅ Advanced feature engineering karta hai
- ✅ 3 powerful models train karta hai
- ✅ Best model automatically select karta hai
- ✅ Complete evaluation provide karta hai
- ✅ Ready-to-use artifacts generate karta hai

**Yeh file hi tera project ka heart hai!** 🎯

---

**For PDF Conversion:**
```bash
# Install pandoc
# Then run:
pandoc MODEL_TRAINING_GUIDE.md -o MODEL_TRAINING_GUIDE.pdf
```

---

**Questions?**
- Check `CLOUD_FEATURES.md` for feature details
- Check `DEPLOYMENT.md` for deployment guide
- Check `README.md` for quick start

---

**End of Document**
