from pathlib import Path

import pandas as pd


BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "data.csv"
OUTPUT_DIR = BASE_DIR / "output"
OUTPUT_FILE = OUTPUT_DIR / "processed_malware.csv"
TARGET_COLUMN = "Benign"


def load_dataset(file_path):
    df = pd.read_csv(file_path)
    df.columns = df.columns.str.strip()
    return df


def preprocess_dataset(df):
    df = df.dropna().copy()

    if TARGET_COLUMN not in df.columns:
        raise ValueError(f"Missing target column: {TARGET_COLUMN}")

    if not pd.api.types.is_numeric_dtype(df[TARGET_COLUMN]):
        df[TARGET_COLUMN] = df[TARGET_COLUMN].astype(str).str.lower().map(
            {"benign": 1, "malicious": 0, "safe": 1}
        )

    df[TARGET_COLUMN] = pd.to_numeric(df[TARGET_COLUMN], errors="coerce")
    df = df.dropna()
    df[TARGET_COLUMN] = df[TARGET_COLUMN].astype(int)

    return df


def main():
    df = load_dataset(INPUT_FILE)
    processed_df = preprocess_dataset(df)

    OUTPUT_DIR.mkdir(exist_ok=True)
    processed_df.to_csv(OUTPUT_FILE, index=False)

    print(f"Processed data saved to {OUTPUT_FILE}")
    print("Rows:", len(processed_df))
    print("Columns:", processed_df.shape[1])


if __name__ == "__main__":
    main()
