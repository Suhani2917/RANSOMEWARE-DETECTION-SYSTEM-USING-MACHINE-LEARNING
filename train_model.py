from pathlib import Path
import pandas as pd
import pickle

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "data.csv"
MODEL_PATH = BASE_DIR / "ransomware_model.pkl"
FEATURES_PATH = BASE_DIR / "features.pkl"
TARGET_COLUMN = "Benign"


def load_data(file_path):
    try:
        df = pd.read_csv(file_path)

        df.columns = df.columns.str.strip()

        print("Dataset Loaded Successfully")
        print("Shape:", df.shape)

        return df

    except Exception as e:
        print("Error loading dataset:", e)
        return None


def preprocess_data(df):
    try:
        print("\nPreprocessing Started...")

        if TARGET_COLUMN not in df.columns:
            raise KeyError(f"Target column '{TARGET_COLUMN}' not found in dataset")

        print("\nClass Distribution:")
        print(df[TARGET_COLUMN].value_counts())

        df = df.dropna()

        X = df.drop(TARGET_COLUMN, axis=1)
        y = df[TARGET_COLUMN].astype(int)

        print("\nPreprocessing Done")
        print("Features Shape:", X.shape)
        print("Target Shape:", y.shape)

        return X, y

    except Exception as e:
        print("Error in preprocessing:", e)
        return None, None


def train_model(X, y):
    try:
        print("\nTraining Model...")

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        model = RandomForestClassifier(
            n_estimators=200,
            random_state=42,
            class_weight="balanced",
            min_samples_leaf=2,
            n_jobs=-1,
        )

        model.fit(X_train, y_train)

        print("Model Training Completed")

        train_acc = model.score(X_train, y_train)
        test_acc = model.score(X_test, y_test)

        print("\nTrain Accuracy:", train_acc)
        print("Test Accuracy:", test_acc)

        return model, X_test, y_test, X.columns

    except Exception as e:
        print("Error in training:", e)
        return None, None, None, None


def evaluate_model(model, X_test, y_test):
    try:
        print("\nEvaluating Model...")

        y_pred = model.predict(X_test)

        accuracy = accuracy_score(y_test, y_pred)

        print("\nAccuracy:", accuracy)
        print("\nClassification Report:\n", classification_report(y_test, y_pred))
        print("\nConfusion Matrix:\n", confusion_matrix(y_test, y_pred))

    except Exception as e:
        print("Error in evaluation:", e)


def save_artifacts(model, feature_names):
    try:
        with MODEL_PATH.open("wb") as f:
            pickle.dump(model, f)

        with FEATURES_PATH.open("wb") as f:
            pickle.dump(list(feature_names), f)

        print(f"\nModel saved as {MODEL_PATH.name}")
        print(f"Features saved as {FEATURES_PATH.name}")

    except Exception as e:
        print("Error saving artifacts:", e)


def main():
    df = load_data(DATASET_PATH)
    if df is None:
        return

    X, y = preprocess_data(df)
    if X is None:
        return

    model, X_test, y_test, feature_names = train_model(X, y)
    if model is None:
        return

    evaluate_model(model, X_test, y_test)
    save_artifacts(model, feature_names)

if __name__ == "__main__":
    main()
