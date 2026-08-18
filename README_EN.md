# CleanFlow

CleanFlow is an open-source Windows 10/11 desktop cleanup and uninstall utility. It does not depend on a remote service; scanning and cleanup run locally.

## Core capabilities

- Cleanup for temporary files, recycle bin, and browser cache
- Deep clean for residue, browser data, duplicate files, and system-level items
- App uninstall and force-remove preview
- Space analysis for folders and large files
- System maintenance and startup-item management

## Local development

Requirements:

- Windows 10/11
- Python 3.10+
- Node.js 18+

```powershell
git clone https://github.com/CleanFlow-app/CleanFlow.git
cd CleanFlow

python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

cd frontend
cmd /c npm install
cmd /c npm run build
cd ..

python app.py
```

Frontend dev mode:

```powershell
cd frontend
cmd /c npm run dev
```

Desktop shell dev mode:

```powershell
python app.py --dev
```

## Packaging

Build the frontend, then generate the desktop executable with the existing `PyInstaller` spec:

```powershell
cd frontend
cmd /c npm run build
cd ..
pyinstaller --clean CleanFlow.spec
```

CleanFlow is released under the MIT License.
