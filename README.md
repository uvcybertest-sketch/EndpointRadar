# 🔍 EndpointRadar — Browser Extension

A lightweight browser extension that scans and extracts all API endpoints from any webpage, including those found in JavaScript files, inline scripts, network requests, and HTML attributes.

---

## 📁 Folder Structure

```
endpoint-extractor/
├── manifest.json          # Extension manifest (permissions, metadata)
├── background.js          # Service worker – monitors network requests
├── content.js             # Content script – scans DOM & inline scripts
├── popup/
│   ├── popup.html         # Extension popup UI
│   ├── popup.js           # Popup logic & endpoint rendering
│   └── popup.css          # Popup styling
├── icons/
│   ├── icon16.png
│   ├── icon48.png
│   └── icon128.png
└── README.md              # This file
```

---

## 🚀 Features

- Extracts REST API endpoints from page source, inline `<script>` tags, and loaded JS files
- Detects common patterns: `/api/`, `/v1/`, `/graphql`, `/rest/`, etc.
- Displays HTTP methods where identifiable (GET, POST, PUT, DELETE)
- One-click copy of individual endpoints or full list export
- Works on any webpage — no data is sent externally

---

## 📦 How to Extract the ZIP

1. Locate the downloaded `.zip` file (e.g., `endpoint-extractor.zip`) in your **Downloads** folder.
2. **Windows:** Right-click the file → **Extract All...** → choose a destination folder → click **Extract**.  
   **macOS:** Double-click the `.zip` file — it will extract automatically into the same folder.  
   **Linux:** Run the following command in your terminal:
   ```bash
   unzip endpoint-extractor.zip -d endpoint-extractor/
   ```
3. You should now have an `endpoint-extractor/` folder containing all the extension files.

---

## 🌐 How to Add to Your Browser

### Google Chrome / Microsoft Edge / Brave

1. Open your browser and navigate to the extensions page:
   - **Chrome:** `chrome://extensions`
   - **Edge:** `edge://extensions`
   - **Brave:** `brave://extensions`
2. Enable **Developer Mode** using the toggle in the top-right corner.
3. Click **"Load unpacked"**.
4. Browse to and select the extracted `endpoint-extractor/` folder.
5. The extension will appear in your toolbar. Click the puzzle icon 🧩 to pin it for easy access.

### Firefox

1. Open Firefox and navigate to `about:debugging#/runtime/this-firefox`.
2. Click **"Load Temporary Add-on..."**.
3. Navigate into the extracted `endpoint-extractor/` folder and select the `manifest.json` file.
4. The extension is now active for the current browser session.

> **Note for Firefox:** Temporary add-ons are removed when the browser restarts. For a permanent install, the extension would need to be submitted to the Firefox Add-ons store or signed by Mozilla.

---

## 🛠️ Usage

1. Navigate to any webpage you want to analyze.
2. Click the **Endpoint Extractor** icon in the browser toolbar.
3. The popup will display all detected endpoints on the current page.
4. Use the **Copy** button next to any endpoint to copy it, or click **Export All** to download the full list as a `.txt` file.

---

## ⚠️ Disclaimer

This tool is intended for **authorized security testing, development, and debugging** purposes only. Always ensure you have permission before analyzing endpoints on websites you do not own.

---

## 📄 License

MIT License — free to use, modify, and distribute.
