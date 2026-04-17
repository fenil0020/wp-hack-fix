# Quick Start Guide

## 🚀 Get Started in 5 Minutes

### Prerequisites
- ✅ Production scanner working on port 5000
- ✅ WordPress site with admin access
- ✅ Python 3.7+ installed

---

## Step 1: Install Dependencies (30 seconds)

```bash
cd C:/Users/Hardy/wordpress-security-audits/plugin-integration
pip install -r requirements.txt
```

**Expected output:**
```
Successfully installed flask-3.0.0 requests-2.31.0
```

---

## Step 2: Start Dashboard Server (10 seconds)

**Open NEW terminal window:**

```bash
cd C:/Users/Hardy/wordpress-security-audits/plugin-integration
python dashboard-server.py
```

**Expected output:**
```
✅ Successfully imported AuditOrchestrator from production code

======================================================================
🔒 SECURITY SCANNER DASHBOARD SERVER
======================================================================
Dashboard URL: http://localhost:5001
Production Scanner: http://localhost:5000 (still running independently)
======================================================================
```

**✅ Dashboard now running at:** http://localhost:5001

---

## Step 3: Install WordPress Plugin (2 minutes)

1. **Download plugin:**
   - File: `C:\Users\Hardy\wordpress-security-audits\plugin-integration\wp-security-scanner.zip`

2. **Upload to WordPress:**
   - WordPress Admin → Plugins → Add New
   - Click "Upload Plugin"
   - Choose `wp-security-scanner.zip`
   - Click "Install Now"
   - Click "Activate"

3. **Get API key:**
   - WordPress Admin → Settings → Security Scanner
   - Click "📋 Copy API Key"

**✅ Plugin installed!**

---

## Step 4: Add Site to Dashboard (30 seconds)

1. **Open dashboard:**
   - http://localhost:5001

2. **Click "Add New Site"**

3. **Enter details:**
   - **Site URL:** `https://yoursite.com`
   - **API Key:** (paste from WordPress)

4. **Click "Verify & Add Site"**

**✅ Site connected!**

---

## Step 5: Run Your First Scan (30 seconds + scan time)

1. **Click "🔍 Scan Now"** next to your site

2. **Confirm** the dialog

3. **Watch progress** in Terminal 2 (dashboard-server.py)

4. **Wait for completion** (2-10 minutes depending on site size)

**Terminal output:**
```
🔍 STARTING SECURITY SCAN
Site: https://yoursite.com
📡 Requesting files from WordPress plugin...
✅ WordPress responded: 2,134 files
📥 Downloading ZIP...
✅ Download complete: 1.2 GB
🔍 Starting security analysis...
✅ SCAN COMPLETED SUCCESSFULLY!
Job ID: yoursite-com-20251113-140522
```

5. **View results:**
   - http://localhost:5000 (production server)
   - Your scan appears in the list!

**✅ First scan complete!**

---

## 🎯 You're All Set!

### What's Running:

**Terminal 1:** Production Server (port 5000)
- Manual ZIP uploads still work
- View all scan reports

**Terminal 2:** Dashboard Server (port 5001)
- Manage WordPress sites
- One-click scanning
- Beautiful UI

### Both work independently! ✅

---

## Next Steps

### Scan More Sites
1. Install plugin on other WordPress sites
2. Add them to dashboard
3. Scan all sites with one click each

### Monitor Progress
- Dashboard auto-refreshes every 30 seconds
- Terminal shows real-time progress
- View results on port 5000

### Explore Features
- View scan history per site
- Delete sites from dashboard
- Re-scan after fixing issues

---

## Need Help?

### Common Issues

**"ModuleNotFoundError: No module named 'flask'"**
```bash
pip install -r requirements.txt
```

**"Connection timeout"**
- Site might be large (increase timeout in dashboard-server.py)
- Check WordPress is online
- Verify API key is correct

**"Plugin not found (404)"**
- Verify plugin is activated
- Settings → Permalinks → Save Changes
- Test: `curl https://yoursite.com/wp-json/`

**"Both servers conflict"**
- Make sure production is on port 5000
- Make sure dashboard is on port 5001
- Kill old processes:
  ```bash
  # Windows
  tasklist | findstr python
  taskkill /F /PID <process_id>
  ```

---

## Pro Tips

### Keyboard Shortcuts
- **Ctrl+C**: Stop server
- **F5**: Refresh dashboard
- **Ctrl+Shift+T**: New terminal tab

### Best Practices
- Keep both servers running
- Add all your sites at once
- Scan during off-peak hours
- Review results thoroughly

### Time Savings
| Method | Time | Effort |
|--------|------|--------|
| Manual | 35+ min | High |
| Plugin | 30 sec | Low |
| **Saved** | **34 min** | **95%** |

---

## Success! 🎉

You're now scanning WordPress sites with one click!

**Questions?** Check README.md for detailed documentation.

**Issues?** Review the Troubleshooting section.

**Ready for more?** Consider deploying to cloud for team access!
