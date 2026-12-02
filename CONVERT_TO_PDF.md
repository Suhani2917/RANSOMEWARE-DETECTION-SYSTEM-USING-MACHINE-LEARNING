# How to Convert to PDF

## Option 1: Using Pandoc (Best Quality)

### Install Pandoc
```bash
# Windows (using Chocolatey)
choco install pandoc

# Or download from: https://pandoc.org/installing.html
```

### Convert to PDF
```bash
pandoc MODEL_TRAINING_GUIDE.md -o MODEL_TRAINING_GUIDE.pdf --pdf-engine=xelatex
```

---

## Option 2: Using Online Tools (Easiest)

1. Go to: https://www.markdowntopdf.com/
2. Upload `MODEL_TRAINING_GUIDE.md`
3. Click "Convert"
4. Download PDF

---

## Option 3: Using VS Code Extension

1. Install extension: "Markdown PDF" by yzane
2. Open `MODEL_TRAINING_GUIDE.md`
3. Press `Ctrl+Shift+P`
4. Type "Markdown PDF: Export (pdf)"
5. PDF will be created in same folder

---

## Option 4: Using Chrome/Edge

1. Open `MODEL_TRAINING_GUIDE.md` in VS Code
2. Press `Ctrl+Shift+V` (Markdown Preview)
3. Right-click → "Open in Browser"
4. Press `Ctrl+P` → "Save as PDF"

---

## Recommended: Option 1 (Pandoc)

Best formatting, professional look, proper page breaks.
