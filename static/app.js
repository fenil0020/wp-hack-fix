/**
 * WordPress Security Audit Platform - Shared JavaScript Utilities
 * Handles API calls, UI interactions, and state management
 */

// ==========================================
// API CLIENT
// ==========================================
class APIClient {
    constructor(baseURL = '') {
        this.baseURL = baseURL;
    }

    async request(endpoint, options = {}) {
        const url = `${this.baseURL}${endpoint}`;
        try {
            const response = await fetch(url, options);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }
            return await response.json();
        } catch (error) {
            console.error(`API Error: ${endpoint}`, error);
            throw error;
        }
    }

    // Jobs & Audits
    async getJobs() {
        return this.request('/api/jobs');
    }

    async getJobStatus(jobId) {
        return this.request(`/api/status/${jobId}`);
    }

    async deleteJob(jobId) {
        return this.request(`/api/delete-job/${jobId}`);
    }

    async clearJobs() {
        return this.request('/api/clear-jobs');
    }

    // Reports
    async getReports(jobId) {
        return this.request(`/api/reports/${jobId}`);
    }

    async getParsedReports(jobId) {
        return this.request(`/api/reports/${jobId}/parsed`);
    }

    // Fixes
    async previewFix(issueData) {
        return this.request('/api/fix/preview', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(issueData)
        });
    }

    async applyFixes(jobId, issueIds) {
        return this.request('/api/fix/apply', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ job_id: jobId, issue_ids: issueIds })
        });
    }

    async getFixProgress(fixId) {
        return this.request(`/api/fix/progress/${fixId}`);
    }
}

// Global API client instance
const api = new APIClient();

// ==========================================
// UI UTILITIES
// ==========================================
function showToast(message, type = 'info', duration = 3000) {
    const toast = document.createElement('div');
    toast.className = `alert alert-${type}`;
    toast.style.cssText = `
        position: fixed;
        top: 20px;
        right: 20px;
        z-index: 3000;
        min-width: 300px;
        animation: slideInRight 0.3s ease;
    `;
    toast.innerHTML = `
        <div class="alert-content">
            <div class="alert-title">${message}</div>
        </div>
    `;
    document.body.appendChild(toast);

    setTimeout(() => {
        toast.style.animation = 'fadeOut 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    }, duration);
}

function showModal(title, content, buttons = []) {
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal">
            <div class="modal-header">
                <h2 class="modal-title">${title}</h2>
                <button class="modal-close" onclick="this.closest('.modal-overlay').remove()">✕</button>
            </div>
            <div class="modal-body">
                ${content}
            </div>
            ${buttons.length > 0 ? `
                <div class="modal-footer">
                    ${buttons.map(btn => `
                        <button class="btn ${btn.class || 'btn-secondary'}"
                                onclick="${btn.onclick}">
                            ${btn.label}
                        </button>
                    `).join('')}
                </div>
            ` : ''}
        </div>
    `;
    document.body.appendChild(modal);

    // Close on overlay click
    modal.addEventListener('click', (e) => {
        if (e.target === modal) {
            modal.remove();
        }
    });

    return modal;
}

function updateProgress(elementId, percent, text = '') {
    const container = document.getElementById(elementId);
    if (!container) return;

    const bar = container.querySelector('.progress-bar');
    if (bar) {
        bar.style.width = `${Math.max(5, percent)}%`;
        bar.textContent = text || `${percent}%`;
    }
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return Math.round(bytes / Math.pow(k, i) * 100) / 100 + ' ' + sizes[i];
}

function formatDate(dateString) {
    const date = new Date(dateString);
    return date.toLocaleString('en-US', {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}

function getSeverityIcon(severity) {
    const icons = {
        critical: '🔴',
        high: '🟠',
        medium: '🟡',
        low: '🟢'
    };
    return icons[severity] || '⚪';
}

function getSeverityClass(severity) {
    return `badge-${severity}`;
}

// ==========================================
// POLLING & REAL-TIME UPDATES
// ==========================================
class ProgressPoller {
    constructor(endpoint, callback, interval = 2000) {
        this.endpoint = endpoint;
        this.callback = callback;
        this.interval = interval;
        this.pollerId = null;
        this.active = false;
    }

    start() {
        if (this.active) return;
        this.active = true;
        this.poll();
    }

    async poll() {
        if (!this.active) return;

        try {
            const data = await api.request(this.endpoint);
            this.callback(data);

            // Continue polling if still active
            if (this.active) {
                this.pollerId = setTimeout(() => this.poll(), this.interval);
            }
        } catch (error) {
            console.error('Polling error:', error);
            this.stop();
        }
    }

    stop() {
        this.active = false;
        if (this.pollerId) {
            clearTimeout(this.pollerId);
            this.pollerId = null;
        }
    }
}

// ==========================================
// ISSUE SELECTION MANAGER
// ==========================================
class IssueSelector {
    constructor() {
        this.selected = new Set();
    }

    toggle(issueId) {
        if (this.selected.has(issueId)) {
            this.selected.delete(issueId);
        } else {
            this.selected.add(issueId);
        }
        this.updateUI();
    }

    selectAll(issueIds) {
        issueIds.forEach(id => this.selected.add(id));
        this.updateUI();
    }

    deselectAll() {
        this.selected.clear();
        this.updateUI();
    }

    getSelected() {
        return Array.from(this.selected);
    }

    getCount() {
        return this.selected.size;
    }

    updateUI() {
        // Update checkbox states
        document.querySelectorAll('.issue-checkbox').forEach(checkbox => {
            checkbox.checked = this.selected.has(checkbox.dataset.issueId);
        });

        // Update selection counter
        const counter = document.getElementById('selected-count');
        if (counter) {
            counter.textContent = this.getCount();
        }
    }
}

// Global issue selector instance
const issueSelector = new IssueSelector();

// ==========================================
// FILE UPLOAD HANDLER
// ==========================================
function initializeUploadZone() {
    const uploadZone = document.getElementById('uploadZone');
    const fileInput = document.getElementById('fileInput');

    if (!uploadZone || !fileInput) return;

    uploadZone.addEventListener('click', () => fileInput.click());

    uploadZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        uploadZone.classList.add('dragover');
    });

    uploadZone.addEventListener('dragleave', () => {
        uploadZone.classList.remove('dragover');
    });

    uploadZone.addEventListener('drop', (e) => {
        e.preventDefault();
        uploadZone.classList.remove('dragover');
        if (e.dataTransfer.files[0]) {
            uploadFile(e.dataTransfer.files[0]);
        }
    });

    fileInput.addEventListener('change', (e) => {
        if (e.target.files[0]) {
            uploadFile(e.target.files[0]);
        }
    });
}

async function uploadFile(file) {
    const formData = new FormData();
    formData.append('file', file);

    try {
        showToast('Uploading...', 'info');

        const response = await fetch('/api/upload', {
            method: 'POST',
            body: formData
        });

        const data = await response.json();

        if (response.ok) {
            showToast(`✓ Upload successful! Audit started for: ${data.client_name}`, 'success');
            setTimeout(() => location.reload(), 1000);
        } else {
            showToast(`✗ Error: ${data.error || 'Upload failed'}`, 'critical');
        }
    } catch (error) {
        showToast(`✗ Upload failed: ${error.message}`, 'critical');
    }
}

// ==========================================
// DELETE FUNCTIONS
// ==========================================
async function deleteJob(jobId) {
    if (!confirm('Delete this job?')) return;

    try {
        await api.deleteJob(jobId);
        showToast('Job deleted', 'success');
        location.reload();
    } catch (error) {
        showToast('Failed to delete job', 'critical');
    }
}

async function clearAllJobs() {
    if (!confirm('Clear all completed and failed jobs?')) return;

    try {
        await api.clearJobs();
        showToast('Jobs cleared', 'success');
        location.reload();
    } catch (error) {
        showToast('Failed to clear jobs', 'critical');
    }
}

// ==========================================
// NAVIGATION
// ==========================================
function navigateTo(page, params = {}) {
    const queryString = new URLSearchParams(params).toString();
    const url = queryString ? `/${page}?${queryString}` : `/${page}`;
    window.location.href = url;
}

function getQueryParam(name) {
    const params = new URLSearchParams(window.location.search);
    return params.get(name);
}

// ==========================================
// INITIALIZE ON PAGE LOAD
// ==========================================
document.addEventListener('DOMContentLoaded', () => {
    // Initialize upload zone if present
    initializeUploadZone();

    console.log('WordPress Security Audit Platform - Ready');
});

// Export for use in HTML
window.api = api;
window.showToast = showToast;
window.showModal = showModal;
window.updateProgress = updateProgress;
window.formatBytes = formatBytes;
window.formatDate = formatDate;
window.getSeverityIcon = getSeverityIcon;
window.getSeverityClass = getSeverityClass;
window.ProgressPoller = ProgressPoller;
window.issueSelector = issueSelector;
window.deleteJob = deleteJob;
window.clearAllJobs = clearAllJobs;
window.navigateTo = navigateTo;
window.getQueryParam = getQueryParam;
