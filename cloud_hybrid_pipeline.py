from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import json
import os
import zipfile
import warnings

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import RandomizedSearchCV, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

os.environ.setdefault("MPLCONFIGDIR", str(Path(__file__).resolve().parent / ".matplotlib"))

try:
    from xgboost import XGBClassifier

    XGBOOST_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    XGBClassifier = None
    XGBOOST_AVAILABLE = False

try:
    import kagglehub
    from kagglehub import KaggleDatasetAdapter

    KAGGLEHUB_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    kagglehub = None
    KaggleDatasetAdapter = None
    KAGGLEHUB_AVAILABLE = False

try:
    import matplotlib.pyplot as plt
    import seaborn as sns

    PLOTTING_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    plt = None
    sns = None
    PLOTTING_AVAILABLE = False


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT_DIR = BASE_DIR / "hybrid_artifacts"

COMMON_FEATURE_ALIASES = {
    "cpu_usage": [
        "cpu_usage",
        "cpu",
        "cpu_percent",
        "cpu_utilization",
        "processor_usage",
        "cpuusage",
    ],
    "memory_usage": [
        "memory_usage",
        "memory",
        "mem_usage",
        "memory_percent",
        "memory_consumption",
        "ram_usage",
    ],
    "file_modifications": [
        "file_modifications",
        "file_changes",
        "modified_files",
        "writes",
        "write_count",
        "file_activity",
    ],
    "file_extensions_changed": [
        "file_extensions_changed",
        "extension_changes",
        "suspicious_extension_changes",
        "renamed_extensions",
        "extensions_modified",
    ],
    "packets": [
        "packets",
        "packet_count",
        "total_packets",
        "tot_pkts",
        "flow_packets_s",
        "fwd_packets_s",
    ],
    "flow_duration": [
        "flow_duration",
        "flow_duration_ms",
        "flow_duration_sec",
        "duration",
        "flow_durationus",
        "session_duration",
    ],
    "bytes_sent": [
        "bytes_sent",
        "sent_bytes",
        "outbound_bytes",
        "total_length_of_fwd_packets",
        "totlen_fwd_pkts",
        "source_bytes",
    ],
    "bytes_received": [
        "bytes_received",
        "received_bytes",
        "inbound_bytes",
        "total_length_of_bwd_packets",
        "totlen_bwd_pkts",
        "destination_bytes",
    ],
    "process_count": [
        "process_count",
        "num_processes",
        "processes",
        "running_processes",
    ],
    "thread_count": [
        "thread_count",
        "threads",
        "num_threads",
    ],
    "api_calls": [
        "api_calls",
        "api_call_count",
        "winapi_calls",
        "syscalls",
    ],
    "suspicious_process_score": [
        "suspicious_process_score",
        "suspicious_processes",
        "malicious_process_count",
    ],
    "encryption_burst_score": [
        "encryption_burst_score",
        "encryption_activity",
        "file_encryption_indicator",
    ],
    "process_spawn_rate": [
        "process_spawn_rate",
        "child_process_burst",
        "process_creation_rate",
    ],
    "security_tool_kill_attempts": [
        "security_tool_kill_attempts",
        "av_termination_attempts",
        "security_disable_count",
    ],
    "outbound_connection_burst": [
        "outbound_connection_burst",
        "c2_connection_count",
        "established_connections",
    ],
    "extension_spread_ratio": [
        "extension_spread_ratio",
        "extension_change_ratio",
        "file_rename_ratio",
    ],
    "protocol": [
        "protocol",
        "proto",
        "network_protocol",
    ],
    "source_dataset": [
        "source_dataset",
    ],
}

NUMERIC_FEATURES = [
    "cpu_usage",
    "memory_usage",
    "file_modifications",
    "file_extensions_changed",
    "packets",
    "flow_duration",
    "bytes_sent",
    "bytes_received",
    "process_count",
    "thread_count",
    "api_calls",
]
CATEGORICAL_FEATURES = ["protocol", "source_dataset"]
LABEL_ALIASES = [
    "label",
    "class",
    "target",
    "category",
    "malware",
    "benign",
    "attack",
    "result",
    "type",
]


@dataclass
class DatasetConfig:
    name: str
    source: str
    dataset_id: str | None = None
    file_path: str | None = None
    local_path: str | None = None
    dataframe: pd.DataFrame | None = None
    label_column: str | None = None
    default_label: int | None = None
    invert_binary_label: bool = False
    positive_labels: tuple[str, ...] = ("ransom", "malware", "attack", "intrusion", "anomaly")
    negative_labels: tuple[str, ...] = ("benign", "normal", "safe")
    column_aliases: dict[str, list[str]] = field(default_factory=dict)
    pandas_kwargs: dict = field(default_factory=dict)


DEFAULT_DATASET_CONFIGS = [
    DatasetConfig(
        name="network_intrusion",
        source="csv",
        local_path=r"C:\Users\shubh\Downloads\archive (3).zip",
        label_column="Label",
        positive_labels=("ddos", "portscan", "bot", "infiltration", "web attack", "ftp-patator", "ssh-patator", "dos"),
        negative_labels=("benign",),
        column_aliases={
            "protocol": ["Protocol", "protocol", " Destination Port"],
            "packets": ["Tot Fwd Pkts", "Total Fwd Packets", "Packet Count", " Total Fwd Packets"],
            "flow_duration": ["Flow Duration", "Duration"],
            "bytes_sent": ["Total Length of Fwd Packets", " Subflow Fwd Bytes"],
            "bytes_received": [" Total Length of Bwd Packets", " Subflow Bwd Bytes"],
            "cpu_usage": [" Flow Packets/s", "Fwd Packets/s"],
            "memory_usage": [" Average Packet Size", " Packet Length Mean"],
            "file_modifications": [" act_data_pkt_fwd", " Subflow Fwd Packets"],
            "file_extensions_changed": [" SYN Flag Count", " PSH Flag Count"],
        },
    ),
    DatasetConfig(
        name="cic_malmem_2022",
        source="csv",
        local_path=r"C:\Users\shubh\Downloads\archive (2).zip",
        label_column="Category",
        positive_labels=("ransom", "malware", "spyware", "trojan"),
        negative_labels=("benign",),
        column_aliases={
            "memory_usage": ["handles.avg_handles_per_proc", "handles.nhandles"],
            "process_count": ["pslist.nproc"],
            "thread_count": ["pslist.avg_threads", "handles.nthread"],
            "api_calls": ["callbacks.ncallbacks", "svcscan.nservices"],
            "cpu_usage": ["pslist.avg_threads", "pslist.nproc"],
            "file_modifications": ["handles.nfile", "malfind.ninjections"],
            "file_extensions_changed": ["malfind.uniqueInjections", "malfind.ninjections"],
            "packets": ["handles.nhandles", "modules.nmodules"],
            "flow_duration": ["svcscan.nactive", "callbacks.ncallbacks"],
            "bytes_sent": ["malfind.commitCharge", "handles.nsection"],
            "bytes_received": ["handles.nevent", "handles.nmutant"],
        },
    ),
    DatasetConfig(
        name="kaggle_file_activity",
        source="csv",
        local_path=r"C:\Users\shubh\Downloads\archive (1).zip",
        label_column="Benign",
        invert_binary_label=True,
        positive_labels=("0", "ransom", "malware", "encrypted"),
        negative_labels=("1", "normal", "benign", "safe"),
        column_aliases={
            "cpu_usage": ["MajorLinkerVersion", "Machine"],
            "memory_usage": ["SizeOfStackReserve", "ResourceSize"],
            "file_modifications": ["NumberOfSections", "ResourceSize"],
            "file_extensions_changed": ["BitcoinAddresses", "DllCharacteristics"],
            "packets": ["DebugSize", "ExportSize"],
            "flow_duration": ["DebugRVA", "ExportRVA"],
            "bytes_sent": ["IatVRA", "ResourceSize"],
            "bytes_received": ["SizeOfStackReserve", "DllCharacteristics"],
        },
    ),
]


def _normalize_name(value):
    return "".join(ch.lower() if ch.isalnum() else "_" for ch in str(value)).strip("_")


def _normalize_columns(df):
    renamed = {_normalize_name(column): column for column in df.columns}
    return renamed


def _resolve_column(df, candidates):
    normalized = _normalize_columns(df)
    for candidate in candidates:
        key = _normalize_name(candidate)
        if key in normalized:
            return normalized[key]
    return None


def _as_numeric(series):
    return pd.to_numeric(series, errors="coerce")


def _build_binary_label(df, config):
    if config.default_label is not None:
        return pd.Series(config.default_label, index=df.index, dtype="float64")

    label_candidates = [config.label_column] if config.label_column else []
    label_candidates.extend(LABEL_ALIASES)
    label_candidates = [candidate for candidate in label_candidates if candidate]
    label_column = _resolve_column(df, label_candidates)
    if label_column is None:
        raise KeyError(f"No label column found for dataset '{config.name}'")

    series = df[label_column]
    numeric_series = pd.to_numeric(series, errors="coerce")
    if numeric_series.notna().all():
        unique_values = set(numeric_series.astype(int).unique().tolist())
        if unique_values.issubset({0, 1}):
            labels = numeric_series.astype(int)
        else:
            labels = (numeric_series > 0).astype(int)
        if config.invert_binary_label:
            labels = 1 - labels
        return labels

    text = series.astype(str).str.strip().str.lower()
    positive_mask = pd.Series(False, index=text.index)
    negative_mask = pd.Series(False, index=text.index)

    for keyword in config.positive_labels:
        positive_mask |= text.str.contains(keyword.lower(), regex=False)
    for keyword in config.negative_labels:
        negative_mask |= text.str.contains(keyword.lower(), regex=False)

    labels = pd.Series(np.nan, index=text.index, dtype="float64")
    labels.loc[negative_mask] = 0
    labels.loc[positive_mask] = 1

    unresolved = labels.isna()
    if unresolved.any():
        labels.loc[unresolved] = np.where(text.loc[unresolved].eq("0"), 0, np.nan)
        labels.loc[unresolved] = np.where(text.loc[unresolved].eq("1"), 1, labels.loc[unresolved])

    return labels


def _ensure_optional_columns(df):
    frame = df.copy()
    for column in NUMERIC_FEATURES:
        if column not in frame.columns:
            frame[column] = np.nan
    for column in CATEGORICAL_FEATURES:
        if column not in frame.columns:
            frame[column] = "unknown"
    return frame


def load_data(dataset_configs=None):
    configs = dataset_configs or DEFAULT_DATASET_CONFIGS
    loaded_frames = []

    for config in configs:
        if config.source == "dataframe":
            if config.dataframe is None:
                raise ValueError(f"Dataset '{config.name}' was configured as dataframe but no DataFrame was provided")
            df = config.dataframe.copy()
        elif config.source == "csv":
            dataset_path = Path(config.local_path or config.file_path or "")
            if not dataset_path.exists():
                raise FileNotFoundError(
                    f"Dataset '{config.name}' was configured as CSV but was not found at {dataset_path}"
                )
            if dataset_path.suffix.lower() == ".zip":
                with zipfile.ZipFile(dataset_path) as archive:
                    member_names = [name for name in archive.namelist() if name.lower().endswith(".csv")]
                    if not member_names:
                        raise FileNotFoundError(f"No CSV files were found inside {dataset_path}")
                    frames = []
                    for member_name in member_names:
                        with archive.open(member_name) as member_file:
                            frames.append(pd.read_csv(member_file, **config.pandas_kwargs))
                    df = pd.concat(frames, ignore_index=True)
                df["source_zip"] = dataset_path.name
            else:
                df = pd.read_csv(dataset_path, **config.pandas_kwargs)
        elif config.source == "kagglehub":
            if not KAGGLEHUB_AVAILABLE:
                raise ImportError(
                    "kagglehub is required for Kaggle dataset loading. Install it with "
                    "`python -m pip install kagglehub[pandas-datasets]`."
                )
            if not config.dataset_id:
                raise ValueError(f"Dataset '{config.name}' is missing a Kaggle dataset id")
            if not config.file_path:
                raise ValueError(
                    f"Dataset '{config.name}' needs a concrete file_path inside the Kaggle dataset."
                )
            df = kagglehub.load_dataset(
                KaggleDatasetAdapter.PANDAS,
                config.dataset_id,
                config.file_path,
                **config.pandas_kwargs,
            )
        else:
            raise ValueError(f"Unsupported dataset source '{config.source}' for dataset '{config.name}'")

        df.columns = [str(column).strip() for column in df.columns]
        loaded_frames.append((config, df))

    return loaded_frames


def _align_single_dataset(config, df):
    standardized = pd.DataFrame(index=df.index)

    for feature_name in NUMERIC_FEATURES + ["protocol"]:
        candidates = list(config.column_aliases.get(feature_name, []))
        candidates.extend(COMMON_FEATURE_ALIASES.get(feature_name, []))
        candidates.append(feature_name)
        column_name = _resolve_column(df, candidates)

        if column_name is None:
            standardized[feature_name] = np.nan if feature_name in NUMERIC_FEATURES else "unknown"
        elif feature_name in NUMERIC_FEATURES:
            standardized[feature_name] = _as_numeric(df[column_name])
        else:
            standardized[feature_name] = df[column_name].astype(str).fillna("unknown")

    standardized["source_dataset"] = config.name
    standardized["label"] = _build_binary_label(df, config)

    standardized = standardized.dropna(subset=["label"])
    standardized["label"] = standardized["label"].astype(int)
    standardized["protocol"] = standardized["protocol"].fillna("unknown").astype(str)

    return standardized


def merge_datasets(loaded_frames):
    aligned_frames = [_align_single_dataset(config, df) for config, df in loaded_frames]
    merged = pd.concat(aligned_frames, ignore_index=True)
    merged = merged.replace([np.inf, -np.inf], np.nan)
    merged = merged.drop_duplicates().reset_index(drop=True)
    return _ensure_optional_columns(merged)


def sample_dataset_by_label(df, max_samples_per_class=None, random_state=42):
    if max_samples_per_class is None:
        return df.reset_index(drop=True)

    sampled_frames = []
    for _, group in df.groupby("label", group_keys=False):
        take = min(len(group), max_samples_per_class)
        sampled_frames.append(group.sample(n=take, random_state=random_state))

    sampled = pd.concat(sampled_frames, ignore_index=True)
    return sampled.sample(frac=1, random_state=random_state).reset_index(drop=True)


def feature_engineering(df, top_k=12):
    engineered = df.copy()
    engineered = _ensure_optional_columns(engineered)

    duration = engineered["flow_duration"].fillna(0).clip(lower=0) + 1
    engineered["packets_per_second"] = engineered["packets"].fillna(0) / duration
    engineered["bytes_per_second"] = (
        engineered["bytes_sent"].fillna(0) + engineered["bytes_received"].fillna(0)
    ) / duration
    engineered["file_change_rate"] = engineered["file_modifications"].fillna(0) / duration

    extension_changes = engineered["file_extensions_changed"].fillna(0)
    file_changes = engineered["file_modifications"].fillna(0)
    cpu = engineered["cpu_usage"].fillna(0)

    engineered["encryption_like_activity_indicator"] = (
        (extension_changes > 0) & ((file_changes > 10) | (cpu > 70))
    ).astype(int)
    engineered["network_anomaly_score"] = (
        np.log1p(engineered["packets_per_second"].fillna(0))
        + np.log1p(engineered["bytes_per_second"].fillna(0))
        + np.log1p(engineered["packets"].fillna(0))
    )

    # NEW: Cloud-specific derived features for ransomware detection
    # Process anomaly score: combines suspicious processes + spawn rate
    engineered["process_anomaly_score"] = (
        engineered.get("suspicious_process_score", pd.Series(0, index=engineered.index)).fillna(0)
        + np.log1p(engineered.get("process_spawn_rate", pd.Series(0, index=engineered.index)).fillna(0))
    )

    # File entropy score: combines encryption burst + extension spread
    engineered["file_entropy_score"] = (
        engineered.get("encryption_burst_score", pd.Series(0, index=engineered.index)).fillna(0)
        + (engineered.get("extension_spread_ratio", pd.Series(0, index=engineered.index)).fillna(0) * 10)
    )

    # Security evasion indicator: security tool kills + suspicious processes
    engineered["security_evasion_indicator"] = (
        engineered.get("security_tool_kill_attempts", pd.Series(0, index=engineered.index)).fillna(0)
        + (engineered.get("suspicious_process_score", pd.Series(0, index=engineered.index)).fillna(0) * 0.5)
    )

    # C2 communication indicator: outbound connections + network anomaly
    engineered["c2_communication_score"] = (
        np.log1p(engineered.get("outbound_connection_burst", pd.Series(0, index=engineered.index)).fillna(0))
        + (engineered["network_anomaly_score"] * 0.3)
    )

    numeric_candidates = [
        column
        for column in engineered.columns
        if column not in {"label", "protocol", "source_dataset"} and pd.api.types.is_numeric_dtype(engineered[column])
    ]
    if "label" in engineered.columns and engineered["label"].nunique(dropna=True) > 1:
        correlation_scores = (
            engineered[numeric_candidates + ["label"]]
            .corr(numeric_only=True)["label"]
            .drop(labels=["label"])
            .abs()
            .fillna(0)
            .sort_values(ascending=False)
        )
    else:
        correlation_scores = pd.Series(
            {column: 0.0 for column in numeric_candidates},
            dtype="float64",
        ).sort_values(ascending=False)

    selected_numeric = correlation_scores.head(top_k).index.tolist()
    selected_features = selected_numeric + [column for column in CATEGORICAL_FEATURES if column in engineered.columns]

    metadata = {
        "selected_features": selected_features,
        "correlation_scores": correlation_scores.to_dict(),
    }
    return engineered, metadata


def preprocess_data(df, selected_features):
    cleaned = df.copy()
    cleaned = cleaned.drop_duplicates().reset_index(drop=True)

    X = cleaned[selected_features].copy()
    y = cleaned["label"].astype(int).copy()

    numeric_columns = [
        column for column in selected_features if column in X.columns and pd.api.types.is_numeric_dtype(X[column])
    ]
    categorical_columns = [column for column in selected_features if column not in numeric_columns]

    preprocessor = ColumnTransformer(
        transformers=[
            (
                "num",
                Pipeline(
                    steps=[
                        ("imputer", SimpleImputer(strategy="median")),
                        ("scaler", StandardScaler()),
                    ]
                ),
                numeric_columns,
            ),
            (
                "cat",
                Pipeline(
                    steps=[
                        ("imputer", SimpleImputer(strategy="most_frequent")),
                        ("encoder", OneHotEncoder(handle_unknown="ignore")),
                    ]
                ),
                categorical_columns,
            ),
        ]
    )

    return X, y, preprocessor, numeric_columns, categorical_columns


def _build_random_forest_pipeline(preprocessor, random_state=42):
    return Pipeline(
        steps=[
            ("preprocessor", clone(preprocessor)),
            (
                "classifier",
                RandomForestClassifier(
                    random_state=random_state,
                    class_weight="balanced",
                    n_estimators=200,
                    min_samples_leaf=2,
                    n_jobs=1,
                ),
            ),
        ]
    )


def _build_xgboost_pipeline(preprocessor, random_state=42):
    if not XGBOOST_AVAILABLE:
        raise ImportError(
            "xgboost is required for the hybrid model. Install it with `python -m pip install xgboost`."
        )

    return Pipeline(
        steps=[
            ("preprocessor", clone(preprocessor)),
            (
                "classifier",
                XGBClassifier(
                    random_state=random_state,
                    eval_metric="logloss",
                    n_jobs=1,
                    n_estimators=250,
                    max_depth=6,
                    learning_rate=0.05,
                    subsample=0.9,
                    colsample_bytree=0.9,
                ),
            ),
        ]
    )


def train_models(
    X_train,
    y_train,
    preprocessor,
    tune_hyperparameters=True,
    include_xgboost=True,
    random_state=42,
):
    rf_pipeline = _build_random_forest_pipeline(preprocessor, random_state=random_state)

    if tune_hyperparameters:
        rf_search = RandomizedSearchCV(
            estimator=rf_pipeline,
            param_distributions={
                "classifier__n_estimators": [200, 300, 400],
                "classifier__max_depth": [None, 10, 18, 24],
                "classifier__min_samples_split": [2, 4, 8],
                "classifier__min_samples_leaf": [1, 2, 4],
            },
            n_iter=8,
            scoring="f1",
            cv=3,
            n_jobs=1,
            random_state=random_state,
        )
        rf_search.fit(X_train, y_train)
        best_rf = rf_search.best_estimator_
        rf_params = rf_search.best_params_
    else:
        rf_pipeline.fit(X_train, y_train)
        best_rf = rf_pipeline
        rf_params = {}

    models = {"random_forest": best_rf}
    model_params = {"random_forest": rf_params}

    if include_xgboost:
        xgb_pipeline = _build_xgboost_pipeline(preprocessor, random_state=random_state)
        if tune_hyperparameters:
            xgb_search = RandomizedSearchCV(
                estimator=xgb_pipeline,
                param_distributions={
                    "classifier__n_estimators": [200, 250, 300],
                    "classifier__max_depth": [4, 6, 8],
                    "classifier__learning_rate": [0.03, 0.05, 0.08],
                    "classifier__subsample": [0.8, 0.9, 1.0],
                    "classifier__colsample_bytree": [0.7, 0.85, 1.0],
                },
                n_iter=8,
                scoring="f1",
                cv=3,
                n_jobs=1,
                random_state=random_state,
            )
            xgb_search.fit(X_train, y_train)
            best_xgb = xgb_search.best_estimator_
            xgb_params = xgb_search.best_params_
        else:
            xgb_pipeline.fit(X_train, y_train)
            best_xgb = xgb_pipeline
            xgb_params = {}

        models["xgboost"] = best_xgb
        model_params["xgboost"] = xgb_params

    return models, model_params


def ensemble_model(models, X_train, y_train, strategy="weighted"):
    if "random_forest" not in models or "xgboost" not in models:
        raise ValueError("Both Random Forest and XGBoost models are required for ensemble learning.")

    if strategy == "soft":
        weights = [1.0, 1.0]
    else:
        weights = [0.4, 0.6]

    ensemble = VotingClassifier(
        estimators=[
            ("random_forest", clone(models["random_forest"])),
            ("xgboost", clone(models["xgboost"])),
        ],
        voting="soft",
        weights=weights,
    )
    ensemble.fit(X_train, y_train)
    return ensemble


def _model_probabilities(model, X):
    if hasattr(model, "predict_proba"):
        return model.predict_proba(X)[:, 1]
    return None


def _collect_metrics(model, X_test, y_test):
    predictions = model.predict(X_test)
    probabilities = _model_probabilities(model, X_test)

    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(y_test, predictions, zero_division=0)),
        "recall": float(recall_score(y_test, predictions, zero_division=0)),
        "f1_score": float(f1_score(y_test, predictions, zero_division=0)),
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
    }

    if probabilities is not None:
        metrics["roc_auc"] = float(roc_auc_score(y_test, probabilities))

    return metrics, predictions, probabilities


def _plot_confusion_matrix(matrix, model_name, output_dir):
    if not PLOTTING_AVAILABLE:
        return

    figure_path = output_dir / f"{model_name}_confusion_matrix.png"
    plt.figure(figsize=(5, 4))
    sns.heatmap(matrix, annot=True, fmt="d", cmap="Blues")
    plt.title(f"{model_name} Confusion Matrix")
    plt.xlabel("Predicted")
    plt.ylabel("Actual")
    plt.tight_layout()
    plt.savefig(figure_path)
    plt.close()


def _plot_roc_curve(probabilities, y_test, model_name, output_dir):
    if not PLOTTING_AVAILABLE or probabilities is None:
        return

    fpr, tpr, _ = roc_curve(y_test, probabilities)
    figure_path = output_dir / f"{model_name}_roc_curve.png"
    plt.figure(figsize=(6, 4))
    plt.plot(fpr, tpr, label=f"{model_name}")
    plt.plot([0, 1], [0, 1], linestyle="--", color="gray")
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title(f"{model_name} ROC Curve")
    plt.legend()
    plt.tight_layout()
    plt.savefig(figure_path)
    plt.close()


def _plot_feature_importance(model, model_name, output_dir, top_n=12):
    if not PLOTTING_AVAILABLE:
        return

    if not hasattr(model, "named_steps"):
        return

    classifier = model.named_steps.get("classifier")
    preprocessor = model.named_steps.get("preprocessor")
    if classifier is None or preprocessor is None or not hasattr(classifier, "feature_importances_"):
        return

    feature_names = preprocessor.get_feature_names_out()
    importances = pd.Series(classifier.feature_importances_, index=feature_names).sort_values(ascending=False)
    importances = importances.head(top_n)

    figure_path = output_dir / f"{model_name}_feature_importance.png"
    plt.figure(figsize=(8, 5))
    sns.barplot(x=importances.values, y=importances.index)
    plt.title(f"{model_name} Feature Importance")
    plt.xlabel("Importance")
    plt.ylabel("Feature")
    plt.tight_layout()
    plt.savefig(figure_path)
    plt.close()


def evaluate_models(models, X_test, y_test, output_dir=DEFAULT_OUTPUT_DIR):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    evaluation = {}
    for model_name, model in models.items():
        metrics, _, probabilities = _collect_metrics(model, X_test, y_test)
        evaluation[model_name] = metrics

        _plot_confusion_matrix(np.array(metrics["confusion_matrix"]), model_name, output_dir)
        _plot_roc_curve(probabilities, y_test, model_name, output_dir)
        _plot_feature_importance(model, model_name, output_dir)

    best_model_name = max(evaluation, key=lambda key: evaluation[key]["f1_score"])
    return evaluation, best_model_name


def save_models(models, metadata, evaluation, output_dir=DEFAULT_OUTPUT_DIR):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    saved_paths = {}
    for model_name, model in models.items():
        model_path = output_dir / f"{model_name}.joblib"
        joblib.dump(model, model_path)
        saved_paths[model_name] = str(model_path)

    metadata_path = output_dir / "metadata.json"
    serializable = {
        "dataset_configs": [asdict(config) for config in metadata.get("dataset_configs", [])],
        "selected_features": metadata.get("selected_features", []),
        "feature_correlations": metadata.get("feature_correlations", {}),
        "best_model": metadata.get("best_model"),
        "tuned_params": metadata.get("tuned_params", {}),
        "saved_paths": saved_paths,
        "evaluation": evaluation,
    }
    metadata_path.write_text(json.dumps(serializable, indent=2), encoding="utf-8")

    return saved_paths, metadata_path


def load_saved_bundle(output_dir=DEFAULT_OUTPUT_DIR):
    output_dir = Path(output_dir)
    metadata_path = output_dir / "metadata.json"
    if not metadata_path.exists():
        raise FileNotFoundError(f"Hybrid metadata was not found at {metadata_path}")

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    best_model_name = metadata["best_model"]
    model_path = Path(metadata["saved_paths"][best_model_name])
    model = joblib.load(model_path)

    return {
        "model": model,
        "best_model": best_model_name,
        "selected_features": metadata["selected_features"],
        "metadata": metadata,
    }


def _prepare_inference_frame(records, selected_features):
    if isinstance(records, pd.DataFrame):
        frame = records.copy()
    else:
        frame = pd.DataFrame(records)

    frame = _ensure_optional_columns(frame)
    if "protocol" not in frame.columns:
        frame["protocol"] = "unknown"
    if "source_dataset" not in frame.columns:
        frame["source_dataset"] = "realtime_simulation"

    if "label" not in frame.columns:
        frame["label"] = 0

    engineered, _ = feature_engineering(frame, top_k=max(len(selected_features), 1))
    for column in selected_features:
        if column not in engineered.columns:
            engineered[column] = np.nan
    return engineered[selected_features]


def predict(model, records, selected_features):
    prepared = _prepare_inference_frame(records, selected_features)
    predictions = model.predict(prepared)
    probabilities = _model_probabilities(model, prepared)

    result = prepared.copy()
    result["prediction"] = predictions
    if probabilities is not None:
        result["probability"] = probabilities
    return result


def simulate_realtime_data(reference_df, sample_size=5, random_state=42):
    sampled = reference_df.sample(n=min(sample_size, len(reference_df)), random_state=random_state).copy()

    noise_columns = [
        column
        for column in sampled.columns
        if column not in {"label", "protocol", "source_dataset"} and pd.api.types.is_numeric_dtype(sampled[column])
    ]
    rng = np.random.default_rng(random_state)
    for column in noise_columns:
        scale = max(float(sampled[column].std(skipna=True) or 1.0), 1.0)
        sampled[column] = sampled[column].fillna(0) + rng.normal(0, 0.05 * scale, size=len(sampled))

    sampled["source_dataset"] = "realtime_simulation"
    return sampled.reset_index(drop=True)


def run_pipeline(
    dataset_configs=None,
    output_dir=DEFAULT_OUTPUT_DIR,
    test_size=0.2,
    random_state=42,
    tune_hyperparameters=True,
    max_samples_per_class=None,
):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    loaded_frames = load_data(dataset_configs)
    merged = merge_datasets(loaded_frames)
    training_frame = sample_dataset_by_label(
        merged,
        max_samples_per_class=max_samples_per_class,
        random_state=random_state,
    )
    engineered, feature_metadata = feature_engineering(training_frame)

    selected_features = feature_metadata["selected_features"]
    X, y, preprocessor, _, _ = preprocess_data(engineered, selected_features)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )

    models, tuned_params = train_models(
        X_train,
        y_train,
        preprocessor,
        tune_hyperparameters=tune_hyperparameters,
        include_xgboost=True,
        random_state=random_state,
    )

    ensemble = ensemble_model(models, X_train, y_train, strategy="weighted")
    all_models = {**models, "ensemble": ensemble}

    evaluation, best_model_name = evaluate_models(all_models, X_test, y_test, output_dir=output_dir)
    simulation_frame = simulate_realtime_data(engineered.drop(columns=["label"]), sample_size=5, random_state=random_state)
    sample_predictions = predict(all_models[best_model_name], simulation_frame, selected_features)
    sample_predictions_path = output_dir / "sample_predictions.csv"
    sample_predictions.to_csv(sample_predictions_path, index=False)

    metadata = {
        "dataset_configs": dataset_configs or DEFAULT_DATASET_CONFIGS,
        "selected_features": selected_features,
        "feature_correlations": feature_metadata["correlation_scores"],
        "best_model": best_model_name,
        "tuned_params": tuned_params,
    }
    save_models(all_models, metadata, evaluation, output_dir=output_dir)

    return {
        "merged_shape": merged.shape,
        "training_shape": training_frame.shape,
        "selected_features": selected_features,
        "evaluation": evaluation,
        "best_model": best_model_name,
        "sample_predictions_path": str(sample_predictions_path),
    }


def main():
    try:
        results = run_pipeline()
    except Exception as exc:  # pragma: no cover - CLI guard
        warnings.warn(str(exc))
        raise

    print("Hybrid ransomware pipeline completed")
    print("Merged dataset shape:", results["merged_shape"])
    print("Best model:", results["best_model"])
    print("Selected features:", results["selected_features"])
    print("Sample predictions saved at:", results["sample_predictions_path"])


if __name__ == "__main__":
    main()
